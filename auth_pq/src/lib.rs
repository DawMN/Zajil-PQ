//! # auth_pq
//!
//! Post-quantum, SSH-style key-file authentication for Zajil.
//!
//! - **Client side** ([`client`]): generate an ML-KEM-768 keypair and store
//!   the private (decapsulation) key in a password-encrypted key file
//!   (`<username>.key`), the way SSH stores an `id_*` file behind a
//!   passphrase. The public key is exported in a one-line
//!   `ml-kem-768 <base64> <comment>` format.
//! - **Server side** ([`server`]): a per-room authorized-keys store
//!   (`<room>.keys` files, like SSH's `authorized_keys` but scoped to a
//!   room) and a KEM challenge: the server encapsulates a fresh shared
//!   secret against the user's registered public key, and the user must
//!   prove possession of the private key by returning
//!   `SHA-256(shared_secret || nonce)`.
//!
//! Key file layout (JSON):
//!
//! ```json
//! {
//!   "version": 1,
//!   "kdf": "argon2id-v19",
//!   "salt": "<base64>",
//!   "nonce": "<base64>",
//!   "comment": "<username>",
//!   "ciphertext": "<base64 AES-256-GCM over the serialized keys>"
//! }
//! ```

pub mod client;
pub mod host;
pub mod server;
pub mod session;

pub use session::SessionKey;

// Re-exported ML-KEM types so downstream crates (Zajil server/client) do
// not need to depend on kyberlib directly.
pub use kyberlib::{MlKem768Ciphertext, MlKem768DecapKey, MlKem768EncapKey};

use std::fmt::{self};

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use argon2::Argon2;
use base64::{DecodeError, Engine, engine::general_purpose::STANDARD as B64};
use kyberlib::MlKem768;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// File extension for encrypted private key files (`<username>.key`)
pub const PRIVATE_KEY_EXT: &str = "key";
/// File extension for public key files (`<username>.pub`)
pub const PUBLIC_KEY_EXT: &str = "pub";
/// File extension for per-room authorized key stores (`<room>.keys`)
pub const AUTHORIZED_KEYS_EXT: &str = "keys";

/// Identifier of the KDF used for the private key file
const KDF_ID: &str = "argon2id-v19";
/// Current private key file format version
const FORMAT_VERSION: u32 = 1;
/// Salt length for the password KDF
const SALT_LEN: usize = 32;
/// AES-GCM nonce length
const NONCE_LEN: usize = 12;
/// Length of the challenge proof (SHA-256 output)
pub const PROOF_LEN: usize = 32;

/// Everything that can go wrong while doing PQ key-file auth.
#[derive(Debug)]
pub enum AuthError {
    Io(std::io::Error),
    Json(serde_json::Error),
    /// Key file could not be decrypted (wrong password / corrupted file)
    BadPassword,
    /// Key material had the wrong length
    InvalidKeyLength,
    /// No key registered for this user in this room
    KeyNotFound,
    /// Room names are restricted to `[A-Za-z0-9_-]`
    InvalidRoomName,
    /// Unknown KDF or unsupported file format version
    BadFileFormat(String),
    /// AES-GCM decryption under a session/room key failed (wrong key or
    /// tampered data) — distinct from [`AuthError::BadPassword`], which is
    /// about the password-encrypted key file.
    DecryptFailed,
    /// Usernames are restricted to `[A-Za-z0-9_-]` (max 32 chars)
    InvalidUsername,
    Kdf(argon2::Error),
    Aead(aes_gcm::Error),
    Kyber(kyberlib::KyberLibError),
    BaseE64(base64::DecodeError),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Io(e) => write!(f, "io error: {e}"),
            AuthError::Json(e) => write!(f, "json error: {e}"),
            AuthError::BadPassword => write!(f, "could not decrypt key file (wrong password?)"),
            AuthError::InvalidKeyLength => write!(f, "key material has the wrong length"),
            AuthError::KeyNotFound => write!(f, "no key registered for this user in this room"),
            AuthError::InvalidRoomName => {
                write!(f, "room name may only contain [A-Za-z0-9_-]")
            }
            AuthError::BadFileFormat(why) => write!(f, "unsupported key file format: {why}"),
            AuthError::DecryptFailed => {
                write!(f, "decryption failed (wrong key or tampered data)")
            }
            AuthError::InvalidUsername => {
                write!(f, "username may only contain [A-Za-z0-9_-] (max 32 chars)")
            }
            AuthError::Kdf(e) => write!(f, "password derivation failed: {e}"),
            AuthError::Aead(e) => write!(f, "encryption failure: {e}"),
            AuthError::Kyber(e) => write!(f, "kyber error: {e}"),
            AuthError::BaseE64(e) => write!(f, "Base64 error: {e}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<std::io::Error> for AuthError {
    fn from(e: std::io::Error) -> Self {
        AuthError::Io(e)
    }
}
impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        AuthError::Json(e)
    }
}
impl From<argon2::Error> for AuthError {
    fn from(e: argon2::Error) -> Self {
        AuthError::Kdf(e)
    }
}
impl From<aes_gcm::Error> for AuthError {
    fn from(e: aes_gcm::Error) -> Self {
        AuthError::Aead(e)
    }
}
impl From<kyberlib::KyberLibError> for AuthError {
    fn from(e: kyberlib::KyberLibError) -> Self {
        AuthError::Kyber(e)
    }
}
impl From<base64::DecodeError> for AuthError {
    fn from(value: DecodeError) -> Self {
        AuthError::BaseE64(value)
    }
}

/// An ML-KEM-768 keypair.
///
/// `dec_key` is the private side (what goes into the password-encrypted
/// key file); `enc_key` is the public side (what the server registers).
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub dec_key: MlKem768DecapKey,
    pub enc_key: MlKem768EncapKey,
}

/// The plaintext stored (encrypted) inside a private key file
#[derive(Serialize, Deserialize)]
struct PrivateKeyPayload {
    username: String,
    dec_key: String, // base64
    enc_key: String, // base64
}

/// The on-disk private key file envelope
#[derive(Serialize, Deserialize)]
struct PrivateKeyFile {
    version: u32,
    kdf: String,
    salt: String,   // base64
    nonce: String,  // base64
    comment: String,
    ciphertext: String, // base64
}

/// Derive a 32-byte AES key from a password + salt using Argon2id
fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], AuthError> {
    let mut key = [0u8; 32];
    Argon2::default().hash_password_into(password.as_bytes(), salt, &mut key)?;
    Ok(key)
}

/// Encrypt `plaintext` with AES-256-GCM under `key`
fn aead_encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>, AuthError> {
    let cipher = match Aes256Gcm::new_from_slice(key) {
        Ok(ciph) => ciph,
        Err(_) => return Err(AuthError::Aead(aes_gcm::Error))
    };
    let ciphertext = cipher.encrypt(&Nonce::from(*nonce), plaintext)?;
    Ok(ciphertext)
}

/// Decrypt AES-256-GCM data; maps failures to [`AuthError::BadPassword`]
fn aead_decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>, AuthError> {
    let cipher = match Aes256Gcm::new_from_slice(key) {
        Ok(ciph) => ciph ,
        Err(_) => return Err(AuthError::BadPassword)
    };
    cipher
        .decrypt(&Nonce::from(*nonce), ciphertext)
        .map_err(|_| AuthError::BadPassword)
}

/// Compute the challenge proof: SHA-256(shared_secret || nonce)
fn challenge_proof(shared_secret: &[u8], nonce: &[u8; PROOF_LEN]) -> [u8; PROOF_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(shared_secret);
    hasher.update(nonce);
    hasher
        .finalize()
        .as_slice()
        .try_into()
        .expect("SHA-256 output is 32 bytes")
}

/// Constant-time comparison of two proof values
fn ct_eq(a: &[u8; PROOF_LEN], b: &[u8; PROOF_LEN]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate a room name so it is safe to use as a file name
fn is_valid_room_name(room: &str) -> bool {
    !room.is_empty()
        && room
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Validate a username: 1..=32 chars of `[A-Za-z0-9_-]`.
/// Same charset as room names so both are safe as file names.
pub fn is_valid_username(username: &str) -> bool {
    is_valid_room_name(username) && username.len() <= 32
}

/// Parse a username through [`is_valid_username`], mapping failures to
/// [`AuthError::InvalidUsername`].
pub fn check_username(username: &str) -> Result<(), AuthError> {
    if is_valid_username(username) {
        Ok(())
    } else {
        Err(AuthError::InvalidUsername)
    }
}

/// Parse an SSH-style one-line public key: `ml-kem-768 <base64> <comment>`
fn parse_public_key_line(line: &str) -> Result<(MlKem768EncapKey, String), AuthError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != MlKem768::ALGORITHM_ID {
        return Err(AuthError::BadFileFormat("expected `ml-kem-768 <base64> <comment>`".into()));
    }
    let bytes = match B64.decode(parts[1]){
        Ok(byte) => byte,
        Err(_) => return Err(AuthError::KeyNotFound)
    };
    let key = MlKem768EncapKey::try_from_slice(&bytes)?;
    Ok((key, parts[2].to_string()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::client;
    use crate::server;

    #[test]
    fn key_file_roundtrip() {
        let keys = client::generate_key().unwrap();

        // wrong password must not decrypt
        client::store_key_in_file("correct horse", "alice", &keys).unwrap();
        assert!(client::read_key_from_file(Path::new("alice.key"), "wrong").is_err());

        // right password round-trips to the same key material
        let loaded = client::read_key_from_file(Path::new("alice.key"), "correct horse").unwrap();
        assert_eq!(loaded.dec_key.as_bytes(), keys.dec_key.as_bytes());
        assert_eq!(loaded.enc_key.as_bytes(), keys.enc_key.as_bytes());

        std::fs::remove_file("alice.key").ok();
    }

    #[test]
    fn challenge_roundtrip() {
        let keys = client::generate_key().unwrap();

        // server issues the challenge and remembers the expected proof
        let (challenge, expected) = server::issue_challenge(&keys.enc_key).unwrap();

        // client answers using only the private key
        let proof = client::answer_challenge(&keys, &challenge.ciphertext, &challenge.nonce).unwrap();
        assert!(server::verify_proof(&expected, &proof));

        // a wrong proof must be rejected
        let mut bad = proof;
        bad[0] ^= 1;
        assert!(!server::verify_proof(&expected, &bad));
    }

    #[test]
    fn room_store_roundtrip() {
        let keys = client::generate_key().unwrap();
        let dir = std::env::temp_dir().join(format!("auth_pq_test_{}", std::process::id()));

        {
            let mut store = server::RoomKeyStore::open(&dir).unwrap();
            store.create_room("general").unwrap();
            store.add_user("general", "alice", &keys.enc_key).unwrap();
            store.create_room("private/lounge").unwrap_err(); // invalid name
        }

        // reopen from disk: keys were persisted per room
        let store = server::RoomKeyStore::open(&dir).unwrap();
        let found = store.user_key("general", "alice").unwrap();
        assert_eq!(found.as_bytes(), keys.enc_key.as_bytes());
        assert!(store.user_key("general", "bob").is_err());
        assert!(store.user_key("lobby", "alice").is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verified_users_roundtrip() {
        let keys = client::generate_key().unwrap();
        let dir = std::env::temp_dir().join(format!("auth_pq_verified_{}", std::process::id()));

        {
            let mut verified = server::VerifiedUsers::open(&dir).unwrap();
            assert!(!verified.contains("alice"));
            verified
                .add_public_key_line(&client::export_public_key(&keys, "alice"))
                .unwrap();
            assert!(verified.contains("alice"));
        }

        // reopened from disk
        let verified = server::VerifiedUsers::open(&dir).unwrap();
        let found = verified.user_key("alice").unwrap();
        assert_eq!(found.as_bytes(), keys.enc_key.as_bytes());
        assert!(verified.user_key("bob").is_err());

        // a key line whose comment names a different user than the one we
        // register under would be an admin mistake; the line form always
        // registers under the comment.
        let mut verified = verified;
        assert!(verified.remove_user("alice").unwrap());
        assert!(!verified.contains("alice"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn username_validation() {
        assert!(super::is_valid_username("alice"));
        assert!(super::is_valid_username("re_1-X"));
        assert!(!super::is_valid_username(""));
        assert!(!super::is_valid_username("has space"));
        assert!(!super::is_valid_username("bad/name"));
        assert!(!super::is_valid_username(&"x".repeat(33)));
        assert!(super::is_valid_username(&"x".repeat(32)));
    }
}
