//! Server host identity — the Zajil analogue of an SSH host key.
//!
//! Every Zajil server generates a long-term ML-KEM-768 keypair on first
//! boot and persists it under `<data_dir>/host_identity/` (the way sshd
//! keeps `ssh_host_*_key`). The public half is presented to every client
//! as the very first message of every connection, together with an
//! SSH-style `SHA256:<base64>` fingerprint.
//!
//! Clients make an explicit **trust decision**, exactly like SSH:
//!
//! - unknown server → show the fingerprint, ask "trust?"; a `yes` stores
//!   the fingerprint in the client's `known_hosts` file (trust on first
//!   use);
//! - known server with a matching fingerprint → connect silently;
//! - known server with a *changed* fingerprint → loud warning (possible
//!   man-in-the-middle) and an explicit re-trust decision.
//!
//! Presenting a key is not enough to impersonate a server: after the
//! trust decision the client encapsulates a fresh secret against the
//! presented key ([`client_encapsulate`]) and the server must decapsulate
//! it and return `SHA-256(shared_secret || nonce)`
//! ([`server_proof`]). Only the holder of the host secret key can do
//! that, so a copied-down public key is useless.

use std::path::{Path, PathBuf};

use base64::{
    engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD},
    Engine,
};
use kyberlib::{KemCore, MlKem768, MlKem768Ciphertext, MlKem768DecapKey, MlKem768EncapKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{challenge_proof, ct_eq, AuthError, KeyPair, PROOF_LEN};

/// Sub-directory of the server data dir holding the host key files.
pub const HOST_DIR: &str = "host_identity";
/// Server-side secret host key file (JSON, contains both key halves).
pub const HOST_SECRET_FILE: &str = "host_key.json";
/// Server-side public host key file, SSH-style one-line format.
pub const HOST_PUBLIC_FILE: &str = "host_key.pub";
/// The key algorithm identifier presented on the wire.
pub const HOST_ALGORITHM: &str = MlKem768::ALGORITHM_ID;

/// Current host key file format version.
const FORMAT_VERSION: u32 = 1;

/// The server's long-term host identity: keypair plus its fingerprint.
pub struct HostIdentity {
    pub keys: KeyPair,
    /// `SHA256:<base64(no-pad)>` over the raw encapsulation key bytes.
    pub fingerprint: String,
}

/// Compute the SSH-style fingerprint of a host encapsulation key.
///
/// `SHA256:` followed by the unpadded base64 of the SHA-256 digest of the
/// raw key bytes — the same shape OpenSSH prints for host keys.
pub fn fingerprint(enc_key: &MlKem768EncapKey) -> String {
    let digest = Sha256::digest(enc_key.as_bytes());
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// On-disk form of the host secret key (plaintext JSON, like sshd host
/// keys; protect the server's data directory).
#[derive(Serialize, Deserialize)]
struct HostKeyFile {
    version: u32,
    algorithm: String,
    dec_key: String, // base64
    enc_key: String, // base64
}

/// Load the server's host identity, generating and persisting a fresh
/// keypair on first boot. `dir` is `<data_dir>/host_identity`.
///
/// # Errors
///
/// [`AuthError`] on IO / JSON / KEM failure.
pub fn load_or_create(dir: impl AsRef<Path>) -> Result<HostIdentity, AuthError> {
    let dir = dir.as_ref();
    std::fs::create_dir_all(dir)?;

    let secret_path: PathBuf = dir.join(HOST_SECRET_FILE);
    let keys = if secret_path.exists() {
        let file: HostKeyFile = serde_json::from_str(&std::fs::read_to_string(&secret_path)?)?;
        if file.version != FORMAT_VERSION {
            return Err(AuthError::BadFileFormat(format!("host key version {}", file.version)));
        }
        if file.algorithm != HOST_ALGORITHM {
            return Err(AuthError::BadFileFormat(format!("host key algorithm {}", file.algorithm)));
        }
        KeyPair {
            dec_key: MlKem768DecapKey::try_from_slice(&B64.decode(&file.dec_key)?)?,
            enc_key: MlKem768EncapKey::try_from_slice(&B64.decode(&file.enc_key)?)?,
        }
    } else {
        let (dec_key, enc_key) = MlKem768::generate(&mut OsRng)?;
        let keys = KeyPair { dec_key, enc_key };

        let file = HostKeyFile {
            version: FORMAT_VERSION,
            algorithm: HOST_ALGORITHM.to_string(),
            dec_key: B64.encode(keys.dec_key.as_bytes()),
            enc_key: B64.encode(keys.enc_key.as_bytes()),
        };
        std::fs::write(&secret_path, serde_json::to_vec_pretty(&file)?)?;
        std::fs::write(
            dir.join(HOST_PUBLIC_FILE),
            format!("{} {} zajil-server\n", HOST_ALGORITHM, B64.encode(keys.enc_key.as_bytes())),
        )?;
        keys
    };

    Ok(HostIdentity {
        fingerprint: fingerprint(&keys.enc_key),
        keys,
    })
}

/// Parse the host encapsulation key a server presented (base64 raw
/// bytes) — the client side of [`ServerMsg::HostIdentity`].
///
/// # Errors
///
/// [`AuthError::BaseE64`] / [`AuthError::Kyber`] on malformed input.
pub fn parse_host_public_key(b64_key: &str) -> Result<MlKem768EncapKey, AuthError> {
    let bytes = B64.decode(b64_key)?;
    Ok(MlKem768EncapKey::try_from_slice(&bytes)?)
}

/// Client side of the possession proof: encapsulate a fresh secret
/// against the server's presented host key. The returned
/// `expected_proof` is what a genuine server must answer with — keep it
/// client-side and compare with [`verify_host_proof`].
///
/// # Errors
///
/// [`AuthError::Kyber`] on KEM failure.
pub struct HostChallenge {
    /// Raw ML-KEM-768 ciphertext to send as `ClientMsg::HostChallenge`.
    pub ciphertext: Vec<u8>,
    /// Nonce bound into the proof (32 bytes, base64 on the wire).
    pub nonce: [u8; PROOF_LEN],
    /// The proof the server is expected to return.
    pub expected_proof: [u8; PROOF_LEN],
}

pub fn client_encapsulate(enc_key: &MlKem768EncapKey) -> Result<HostChallenge, AuthError> {
    let mut nonce = [0u8; PROOF_LEN];
    OsRng.fill_bytes(&mut nonce);
    let (ciphertext, shared_secret) = enc_key.encapsulate(&mut OsRng)?;
    let expected_proof = challenge_proof(shared_secret.as_bytes(), &nonce);
    Ok(HostChallenge {
        ciphertext: ciphertext.as_bytes().to_vec(),
        nonce,
        expected_proof,
    })
}

/// Server side of the possession proof: decapsulate the client's
/// challenge with the host secret key and derive the response proof.
///
/// # Errors
///
/// [`AuthError::Kyber`] if the ciphertext is malformed.
pub fn server_proof(
    dec_key: &MlKem768DecapKey,
    ciphertext: &[u8],
    nonce: &[u8; PROOF_LEN],
) -> Result<[u8; PROOF_LEN], AuthError> {
    let ct = MlKem768Ciphertext::try_from_slice(ciphertext)?;
    let shared_secret = dec_key.decapsulate(&ct);
    Ok(challenge_proof(shared_secret.as_bytes(), nonce))
}

/// Client side: verify the server's possession proof (constant time).
pub fn verify_host_proof(expected: &[u8; PROOF_LEN], proof: &[u8]) -> bool {
    let Ok(proof) = <[u8; PROOF_LEN]>::try_from(proof) else {
        return false;
    };
    ct_eq(expected, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "auth_pq_host_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fingerprint_is_stable_and_ssh_shaped() {
        let keys = client::generate_key().unwrap();
        let fp1 = fingerprint(&keys.enc_key);
        let fp2 = fingerprint(&keys.enc_key);
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("SHA256:"));
        // unpadded base64 of a 32-byte digest = 43 chars
        assert_eq!(fp1["SHA256:".len()..].len(), 43);

        let other = client::generate_key().unwrap();
        assert_ne!(fingerprint(&other.enc_key), fp1);
    }

    #[test]
    fn host_identity_persists_across_reloads() {
        let dir = tmpdir("persist");
        let first = load_or_create(&dir).unwrap();
        let second = load_or_create(&dir).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.keys.dec_key.as_bytes(), second.keys.dec_key.as_bytes());
        assert!(dir.join(HOST_SECRET_FILE).exists());
        let pub_line = std::fs::read_to_string(dir.join(HOST_PUBLIC_FILE)).unwrap();
        assert!(pub_line.starts_with(&format!("{HOST_ALGORITHM} ")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn possession_proof_roundtrip() {
        let host = load_or_create(tmpdir("proof")).unwrap();

        let challenge = client_encapsulate(&host.keys.enc_key).unwrap();
        let proof = server_proof(&host.keys.dec_key, &challenge.ciphertext, &challenge.nonce)
            .unwrap();
        assert!(verify_host_proof(&challenge.expected_proof, &proof));

        // a tampered proof must fail
        let mut bad = proof;
        bad[0] ^= 1;
        assert!(!verify_host_proof(&challenge.expected_proof, &bad));

        // a truncated proof must fail
        assert!(!verify_host_proof(&challenge.expected_proof, &proof[..16]));

        // a server without the host secret key cannot answer
        let impostor = client::generate_key().unwrap();
        let wrong = server_proof(&impostor.dec_key, &challenge.ciphertext, &challenge.nonce)
            .unwrap();
        assert!(!verify_host_proof(&challenge.expected_proof, &wrong));
    }

    #[test]
    fn parse_host_public_key_roundtrip() {
        let keys = client::generate_key().unwrap();
        let b64 = B64.encode(keys.enc_key.as_bytes());
        let parsed = parse_host_public_key(&b64).unwrap();
        assert_eq!(parsed.as_bytes(), keys.enc_key.as_bytes());
        assert!(parse_host_public_key("!!!not base64!!!").is_err());
    }
}
