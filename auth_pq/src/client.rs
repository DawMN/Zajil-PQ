//! Client side: key generation, password-encrypted key files, and
//! answering the server's KEM challenge.

use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kyberlib::{KemCore, MlKem768, MlKem768Ciphertext, MlKem768DecapKey, MlKem768EncapKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;

use super::{
    aead_decrypt, aead_encrypt, challenge_proof, derive_key, parse_public_key_line, AuthError,
    KeyPair, PrivateKeyFile, PrivateKeyPayload, FORMAT_VERSION, KDF_ID, NONCE_LEN, PRIVATE_KEY_EXT,
    PUBLIC_KEY_EXT, SALT_LEN,
};

/// Generate a fresh ML-KEM-768 keypair for a user.
///
/// # Returns
///
/// The decapsulation (private) key and encapsulation (public) key.
///
/// # Errors
///
/// [`AuthError::Kyber`] if the RNG fails.
///
/// # Examples
///
/// ```no_run
/// fn main() -> Result<(), auth_pq::AuthError> {
///     let keys = auth_pq::client::generate_key()?;
///     Ok(())
/// }
/// ```
pub fn generate_key() -> Result<KeyPair, AuthError> {
    let (dec_key, enc_key) = MlKem768::generate(&mut OsRng)?;
    Ok(KeyPair { dec_key, enc_key })
}

/// Store the private key password-encrypted in `<username>.key`
/// (the ML-KEM analogue of an SSH `id_*` file protected by a passphrase).
///
/// # Errors
///
/// [`AuthError`] on file or crypto failure.
pub fn store_key_in_file(
    password: &str,
    username: &str,
    keys: &KeyPair,
) -> Result<PathBuf, AuthError> {
    // the payload that gets encrypted: both halves of the keypair
    let payload = PrivateKeyPayload {
        username: username.to_string(),
        dec_key: B64.encode(keys.dec_key.as_bytes()),
        enc_key: B64.encode(keys.enc_key.as_bytes()),
    };
    let plaintext = serde_json::to_vec(&payload)?;

    // random salt + nonce, per file
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key(password, &salt)?;
    let ciphertext = aead_encrypt(&key, &nonce, &plaintext)?;

    let file = PrivateKeyFile {
        version: FORMAT_VERSION,
        kdf: KDF_ID.to_string(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        comment: username.to_string(),
        ciphertext: B64.encode(ciphertext),
    };

    let path = PathBuf::from(format!("{username}.{PRIVATE_KEY_EXT}"));
    std::fs::write(&path, serde_json::to_vec_pretty(&file)?)?;
    Ok(path)
}

/// Read a password-encrypted private key file.
///
/// # Errors
///
/// [`AuthError::BadPassword`] if the password is wrong or the file is
/// corrupted; [`AuthError::BadFileFormat`] for unknown formats.
pub fn read_key_from_file(path: &Path, password: &str) -> Result<KeyPair, AuthError> {
    let data = std::fs::read(path)?;
    let file: PrivateKeyFile = serde_json::from_slice(&data)?;

    if file.version != FORMAT_VERSION {
        return Err(AuthError::BadFileFormat(format!("version {}", file.version)));
    }
    if file.kdf != KDF_ID {
        return Err(AuthError::BadFileFormat(format!("kdf {}", file.kdf)));
    }

    let salt = B64.decode(&file.salt)?;
    let nonce: [u8; NONCE_LEN] = B64
        .decode(&file.nonce)?
        .as_slice()
        .try_into()
        .map_err(|_| AuthError::BadFileFormat("bad nonce length".into()))?;
    let ciphertext = B64.decode(&file.ciphertext)?;

    let key = derive_key(password, &salt)?;
    let plaintext = aead_decrypt(&key, &nonce, &ciphertext)?;

    let payload: PrivateKeyPayload = serde_json::from_slice(&plaintext)?;
    let dec_bytes = B64.decode(&payload.dec_key)?;
    let enc_bytes = B64.decode(&payload.enc_key)?;

    Ok(KeyPair {
        // dec_key: MlKem768::DecapsulationKey::try_from_slice(&dec_bytes)?,
        // enc_key: MlKem768::EncapsulationKey::try_from_slice(&enc_bytes)?,
        dec_key: MlKem768DecapKey::try_from_slice(&dec_bytes)?,
        enc_key: MlKem768EncapKey::try_from_slice(&enc_bytes)?,
    })
}

/// Export the public key as an SSH-style one-liner:
/// `ml-kem-768 <base64> <comment>` — this is what you hand to the server
/// admin (or paste into a room's key-management UI).
pub fn export_public_key(keys: &KeyPair, comment: &str) -> String {
    format!(
        "{} {} {comment}",
        MlKem768::ALGORITHM_ID,
        B64.encode(keys.enc_key.as_bytes())
    )
}

/// Save the public key to `<username>.pub` in the SSH-style one-line format.
pub fn save_public_key(username: &str, keys: &KeyPair) -> Result<PathBuf, AuthError> {
    let path = PathBuf::from(format!("{username}.{PUBLIC_KEY_EXT}"));
    std::fs::write(&path, format!("{}\n", export_public_key(keys, username)))?;
    Ok(path)
}

/// Parse a public key line as produced by [`export_public_key`] /
/// [`save_public_key`] — the server side uses this when a new user key is
/// submitted.
pub fn parse_public_key(line: &str) -> Result<(MlKem768EncapKey, String), AuthError> {
    parse_public_key_line(line)
}

/// Answer a server challenge: decapsulate the ciphertext with the private
/// key and return `SHA-256(shared_secret || nonce)` as the proof.
///
/// # Errors
///
/// [`AuthError::InvalidKeyLength`] if the ciphertext is malformed.
pub fn answer_challenge(
    keys: &KeyPair,
    ciphertext: &[u8],
    nonce: &[u8; super::PROOF_LEN],
) -> Result<[u8; super::PROOF_LEN], AuthError> {
    let ct = MlKem768Ciphertext::try_from_slice(ciphertext)?;
    let shared_secret = keys.dec_key.decapsulate(&ct);
    Ok(challenge_proof(shared_secret.as_bytes(), nonce))
}

/// Convenience helper for a register-new-user flow: produce the JSON blob
/// a client can POST to the server's key-management endpoint.
pub fn registration_payload(username: &str, keys: &KeyPair) -> String {
    json!({
        "username": username,
        "public_key": export_public_key(keys, username),
    })
    .to_string()
}

// kept from the original skeleton: joining the chat with the key belongs
// to the Zajil client's connection protocol, not to this library.
