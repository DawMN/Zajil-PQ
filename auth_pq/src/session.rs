//! Session keys: the two per-boot symmetric keys the Zajil server keeps
//! in RAM (one tier for authorized users, one for non-authorized users)
//! plus the per-room keys they protect on delivery.
//!
//! Key hierarchy used by Zajil:
//!
//! ```text
//! ML-KEM-768 (auth_pq key files)
//!     └─ encapsulates──▶ SessionKey (tier: authorized | guest)   [RAM only]
//!                            └─ wraps──▶ room key                [RAM only on client]
//!                                     └─ seals──▶ chat bodies   [RAM only]
//! ```
//!
//! A `SessionKey` never touches disk on the client: after the client
//! decapsulates it, it lives only in a local variable for the lifetime
//! of the process.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::rngs::OsRng;
use rand::RngCore;

use super::{aead_decrypt, aead_encrypt, AuthError, NONCE_LEN};

/// Length of a sealed payload prefix that carries the AES-GCM nonce
pub const SEALED_NONCE_PREFIX: usize = NONCE_LEN;

/// A 32-byte AES-256-GCM key that exists only in memory.
///
/// Produced either by [`SessionKey::random`] (server side, at boot) or by
/// [`SessionKey::from_bytes`] (client side, right after decapsulating the
/// bytes the server sent).
#[derive(Clone)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    /// Generate a fresh random key (server side).
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        SessionKey(bytes)
    }

    /// Build a key from raw bytes (client side, after decapsulation).
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidKeyLength`] unless exactly 32 bytes are given.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AuthError::InvalidKeyLength)?;
        Ok(SessionKey(arr))
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Wrap raw key material (e.g. a room key) for delivery to one client:
    /// encrypt under this session key with a fresh nonce, return the two
    /// base64 halves to put on the wire.
    ///
    /// # Errors
    ///
    /// [`AuthError::Aead`] if encryption fails.
    pub fn wrap(&self, key_material: &[u8]) -> Result<(String, String), AuthError> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = aead_encrypt(&self.0, &nonce, key_material)?;
        Ok((B64.encode(nonce), B64.encode(ciphertext)))
    }

    /// Undo [`SessionKey::wrap`]: recover the wrapped key material from
    /// the base64 nonce/ciphertext pair received on the wire.
    ///
    /// # Errors
    ///
    /// [`AuthError::DecryptFailed`] on bad base64, bad lengths, wrong key
    /// or tampered ciphertext.
    pub fn unwrap(&self, nonce_b64: &str, ciphertext_b64: &str) -> Result<Vec<u8>, AuthError> {
        let nonce: [u8; NONCE_LEN] = B64
            .decode(nonce_b64)?
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::BadFileFormat("wrapped nonce has the wrong length".into()))?;
        let ciphertext = B64.decode(ciphertext_b64)?;
        aead_decrypt(&self.0, &nonce, &ciphertext).map_err(|_| AuthError::DecryptFailed)
    }

    /// Seal a message body for a room: `base64(nonce || ciphertext)` as a
    /// single wire string under this key (the room key on the client).
    ///
    /// # Errors
    ///
    /// [`AuthError::Aead`] if encryption fails.
    pub fn seal(&self, plaintext: &[u8]) -> Result<String, AuthError> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = aead_encrypt(&self.0, &nonce, plaintext)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(B64.encode(sealed))
    }

    /// Open a body sealed by [`SessionKey::seal`].
    ///
    /// # Errors
    ///
    /// [`AuthError::DecryptFailed`] on bad base64/length, wrong key or
    /// tampered data.
    pub fn open(&self, sealed_b64: &str) -> Result<Vec<u8>, AuthError> {
        let sealed = B64.decode(sealed_b64)?;
        if sealed.len() < SEALED_NONCE_PREFIX {
            return Err(AuthError::DecryptFailed);
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| AuthError::DecryptFailed)?;
        aead_decrypt(&self.0, &nonce, ciphertext).map_err(|_| AuthError::DecryptFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::SessionKey;

    #[test]
    fn wrap_unwrap_roundtrip() {
        let session = SessionKey::random();
        let room_material = SessionKey::random();

        let (nonce_b64, ct_b64) = session.wrap(room_material.as_bytes()).unwrap();
        let recovered = session.unwrap(&nonce_b64, &ct_b64).unwrap();
        assert_eq!(recovered, room_material.as_bytes());
    }

    #[test]
    fn unwrap_with_wrong_key_fails() {
        let (nonce_b64, ct_b64) = SessionKey::random().wrap(b"secret material").unwrap();
        let impostor = SessionKey::random();
        assert!(impostor.unwrap(&nonce_b64, &ct_b64).is_err());
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = SessionKey::random();
        let sealed = key.seal(b"hello room").unwrap();
        assert_eq!(key.open(&sealed).unwrap(), b"hello room");
    }

    #[test]
    fn open_with_wrong_key_fails() {
        let sealed = SessionKey::random().seal(b"private").unwrap();
        let impostor = SessionKey::random();
        assert!(impostor.open(&sealed).is_err());
    }

    #[test]
    fn from_bytes_rejects_wrong_length() {
        assert!(SessionKey::from_bytes(&[0u8; 31]).is_err());
        assert!(SessionKey::from_bytes(&[0u8; 33]).is_err());
        assert!(SessionKey::from_bytes(&[0u8; 32]).is_ok());
    }
}
