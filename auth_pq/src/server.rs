//! Server side: per-room authorized-key management and the KEM challenge
//! used to authenticate users (proof of possession of the private key).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kyberlib::MlKem768EncapKey;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};

use super::{challenge_proof, ct_eq, check_username, AuthError, AUTHORIZED_KEYS_EXT, PROOF_LEN};

/// Serialized form of one room's authorized keys:
/// username -> base64 encapsulation (public) key
#[derive(Default, Serialize, Deserialize)]
struct AuthorizedKeysFile {
    users: HashMap<String, String>,
}

/// A persisted key store with one authorized-keys file per room:
/// `<dir>/<room>.keys`. Rooms are created on demand, mirroring how the
/// Zajil server creates chat rooms on demand.
///
/// # Examples
///
/// ```no_run
/// fn main() -> Result<(), auth_pq::AuthError> {
///     let mut store = auth_pq::server::RoomKeyStore::open("authorized_keys")?;
///     store.create_room("general")?;
///     // when a new user hands you their public key line:
///     // store.add_user("general", "alice", &keys.enc_key)?;
///     let found = store.user_key("general", "alice")?;
///     let (challenge, expected) = auth_pq::server::issue_challenge(&found)?;
///     // ... send challenge to the client, get the proof back, then:
///     // auth_pq::server::verify_proof(&expected, &proof);
///     Ok(())
/// }
/// ```
pub struct RoomKeyStore {
    dir: PathBuf,
    rooms: HashMap<String, AuthorizedKeysFile>,
}

impl RoomKeyStore {
    /// Open (or create) the key store directory, loading every
    /// `<room>.keys` file found in it.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, AuthError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let mut rooms = HashMap::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some(AUTHORIZED_KEYS_EXT) {
                if let Some(room) = path.file_stem().and_then(|s| s.to_str()) {
                    let data = std::fs::read_to_string(&path)?;
                    rooms.insert(room.to_string(), serde_json::from_str(&data)?);
                }
            }
        }

        Ok(Self { dir, rooms })
    }

    /// Create an empty room key file. Fails with
    /// [`AuthError::InvalidRoomName`] for names that are unsafe as file
    /// names, and [`AuthError::BadFileFormat`] if the room already exists.
    pub fn create_room(&mut self, room: &str) -> Result<(), AuthError> {
        if !super::is_valid_room_name(room) {
            return Err(AuthError::InvalidRoomName);
        }
        if self.rooms.contains_key(room) {
            return Err(AuthError::BadFileFormat(format!("room '{room}' already exists")));
        }
        self.rooms.insert(room.to_string(), AuthorizedKeysFile::default());
        self.save_room(room)
    }

    /// Register (or overwrite) a user's public key for a room and persist
    /// the change to disk. The room is created on demand.
    pub fn add_user(
        &mut self,
        room: &str,
        username: &str,
        enc_key: &MlKem768EncapKey,
    ) -> Result<(), AuthError> {
        if !super::is_valid_room_name(room) {
            return Err(AuthError::InvalidRoomName);
        }
        let file = self
            .rooms
            .entry(room.to_string())
            .or_insert_with(AuthorizedKeysFile::default);
        file.users
            .insert(username.to_string(), B64.encode(enc_key.as_bytes()));
        self.save_room(room)
    }

    /// Remove a user's key from a room. Returns `false` if the user was
    /// not registered.
    pub fn remove_user(&mut self, room: &str, username: &str) -> Result<bool, AuthError> {
        let Some(file) = self.rooms.get_mut(room) else {
            return Err(AuthError::KeyNotFound);
        };
        let removed = file.users.remove(username).is_some();
        if removed {
            self.save_room(room)?;
        }
        Ok(removed)
    }

    /// Look up a user's registered public key in a room.
    ///
    /// # Errors
    ///
    /// [`AuthError::KeyNotFound`] if the room or user is unknown.
    pub fn user_key(&self, room: &str, username: &str) -> Result<MlKem768EncapKey, AuthError> {
        let file = self.rooms.get(room).ok_or(AuthError::KeyNotFound)?;
        let b64 = file.users.get(username).ok_or(AuthError::KeyNotFound)?;
        let bytes = B64.decode(b64)?;
        Ok(MlKem768EncapKey::try_from_slice(&bytes)?)
    }

    /// List the registered users of a room (empty if the room has no
    /// keys yet).
    pub fn users(&self, room: &str) -> Vec<&str> {
        self.rooms
            .get(room)
            .map(|file| file.users.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// List all room names known to this store.
    pub fn rooms(&self) -> Vec<&str> {
        self.rooms.keys().map(String::as_str).collect()
    }

    /// Persist one room's authorized keys to `<dir>/<room>.keys`
    fn save_room(&self, room: &str) -> Result<(), AuthError> {
        let file = self.rooms.get(room).ok_or(AuthError::KeyNotFound)?;
        let path = self.dir.join(format!("{room}.{AUTHORIZED_KEYS_EXT}"));
        std::fs::write(&path, serde_json::to_vec_pretty(file)?)?;
        Ok(())
    }
}

/// A challenge issued to a client: a fresh KEM ciphertext plus the nonce
/// bound into the proof.
pub struct Challenge {
    pub nonce: [u8; PROOF_LEN],
    /// Raw ML-KEM-768 ciphertext bytes to send over the wire
    pub ciphertext: Vec<u8>,
}

/// Issue an authentication challenge for a user's registered public key.
///
/// The server encapsulates a fresh shared secret against the user's key;
/// only someone holding the corresponding private key can recover it.
///
/// # Returns
///
/// The challenge to send to the client, and the expected proof to compare
/// against (keep this server-side; do not send it).
pub fn issue_challenge(
    enc_key: &MlKem768EncapKey,
) -> Result<(Challenge, [u8; PROOF_LEN]), AuthError> {
    let mut nonce = [0u8; PROOF_LEN];
    OsRng.fill_bytes(&mut nonce);

    let (ciphertext, shared_secret) = enc_key.encapsulate(&mut OsRng)?;
    let expected = challenge_proof(shared_secret.as_bytes(), &nonce);

    Ok((
        Challenge {
            nonce,
            ciphertext: ciphertext.as_bytes().to_vec(),
        },
        expected,
    ))
}

/// Verify a client's proof against the expected value (constant time).
pub fn verify_proof(expected: &[u8; PROOF_LEN], proof: &[u8]) -> bool {
    let Ok(proof) = <[u8; PROOF_LEN]>::try_from(proof) else {
        return false;
    };
    ct_eq(expected, &proof)
}

/// The server's global list of verified users: `username -> base64
/// encapsulation (public) key`, persisted to `<dir>/verified.json`.
///
/// A user on this list who connects with the matching private key is put
/// into the *authorized* tier (receives the authorized session key
/// encapsulated); everyone else lands in the guest tier. This is the
/// Zajil analogue of an SSH server's global trust list, separate from the
/// per-room authorized keys in [`RoomKeyStore`].
///
/// # Examples
///
/// ```no_run
/// fn main() -> Result<(), auth_pq::AuthError> {
///     let mut verified = auth_pq::server::VerifiedUsers::open("zajil_data")?;
///     // register a public key line the admin received out-of-band:
///     verified.add_public_key_line("ml-kem-768 <base64> alice")?;
///     assert!(verified.contains("alice"));
///     Ok(())
/// }
/// ```
pub struct VerifiedUsers {
    dir: PathBuf,
    users: HashMap<String, String>,
}

/// On-disk form of the verified users list
#[derive(Default, Serialize, Deserialize)]
struct VerifiedUsersFile {
    users: HashMap<String, String>,
}

/// File the verified-users list is persisted to
const VERIFIED_USERS_FILE: &str = "verified.json";

impl VerifiedUsers {
    /// Open (or create) the verified-users list in `dir`.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on io/json failure.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, AuthError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let path = dir.join(VERIFIED_USERS_FILE);
        let users = if path.exists() {
            let file: VerifiedUsersFile = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            file.users
        } else {
            VerifiedUsersFile::default().users
        };

        Ok(Self { dir, users })
    }

    /// Register (or overwrite) a user's encapsulation key and persist.
    /// Rejects invalid usernames.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidUsername`] for names outside `[A-Za-z0-9_-]`.
    pub fn add_user(
        &mut self,
        username: &str,
        enc_key: &MlKem768EncapKey,
    ) -> Result<(), AuthError> {
        super::check_username(username)?;
        self.users
            .insert(username.to_string(), B64.encode(enc_key.as_bytes()));
        self.save()
    }

    /// Register a user from an SSH-style public key line
    /// (`ml-kem-768 <base64> <comment>`); the comment is used as the
    /// username.
    ///
    /// # Errors
    ///
    /// [`AuthError::BadFileFormat`] for malformed lines.
    pub fn add_public_key_line(&mut self, line: &str) -> Result<String, AuthError> {
        let (enc_key, username) = super::client::parse_public_key(line)?;
        self.add_user(&username, &enc_key)?;
        Ok(username)
    }

    /// Remove a user. Returns `false` if they were not on the list.
    pub fn remove_user(&mut self, username: &str) -> Result<bool, AuthError> {
        let removed = self.users.remove(username).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Is this username on the verified list?
    pub fn contains(&self, username: &str) -> bool {
        self.users.contains_key(username)
    }

    /// Look up a verified user's registered encapsulation key.
    ///
    /// # Errors
    ///
    /// [`AuthError::KeyNotFound`] if the user is unknown.
    pub fn user_key(&self, username: &str) -> Result<MlKem768EncapKey, AuthError> {
        let b64 = self.users.get(username).ok_or(AuthError::KeyNotFound)?;
        let bytes = B64.decode(b64)?;
        Ok(MlKem768EncapKey::try_from_slice(&bytes)?)
    }

    /// The verified usernames (sorted for stable display).
    pub fn users(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.users.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Persist to `<dir>/verified.json`.
    fn save(&self) -> Result<(), AuthError> {
        let path = self.dir.join(VERIFIED_USERS_FILE);
        let file = VerifiedUsersFile {
            users: self.users.clone(),
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&file)?)?;
        Ok(())
    }
}

/// The registry of every identity the server has ever assigned:
/// `username -> base64 encapsulation (public) key`, persisted to
/// `<dir>/users.json`.
///
/// Usernames are **server-assigned** in the format `{prefix}-NNNNNN` with
/// a random 6-digit number (see [`UserRegistry::assign_username`]): the
/// user picks only the readable prefix (e.g. `dawood` → `dawood-000000`),
/// the server draws the digits. A username is bound to exactly one key
/// and one key to exactly one username, so re-registering the same key
/// hands back the same identity (recovery after losing the local key
/// *file*, not the key itself).
///
/// Registration is not trust: a registered identity still connects in
/// the guest tier until the admin adds it to [`VerifiedUsers`].
pub struct UserRegistry {
    dir: PathBuf,
    users: HashMap<String, String>,
}

/// On-disk form of the user registry
#[derive(Default, Serialize, Deserialize)]
struct UserRegistryFile {
    users: HashMap<String, String>,
}

/// File the user registry is persisted to
const USER_REGISTRY_FILE: &str = "users.json";

/// Upper bound (inclusive) of the random identity number
const USER_NUMBER_MAX: u32 = 999_999;

impl UserRegistry {
    /// Open (or create) the user registry in `dir`.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on io/json failure.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, AuthError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let path = dir.join(USER_REGISTRY_FILE);
        let users = if path.exists() {
            let file: UserRegistryFile = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            file.users
        } else {
            HashMap::new()
        };

        Ok(Self { dir, users })
    }

    /// Bind `username` to `enc_key` and persist. Both the username and
    /// the key must be fresh.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidUsername`] for names outside the allowed
    /// charset; [`AuthError::BadFileFormat`] if the username or the key
    /// is already registered.
    pub fn register(
        &mut self,
        username: &str,
        enc_key: &MlKem768EncapKey,
    ) -> Result<(), AuthError> {
        check_username(username)?;
        if self.users.contains_key(username) {
            return Err(AuthError::BadFileFormat(format!(
                "username '{username}' is already registered"
            )));
        }
        let key_b64 = B64.encode(enc_key.as_bytes());
        if self.users.values().any(|k| *k == key_b64) {
            return Err(AuthError::BadFileFormat(
                "this key is already registered under another username".into(),
            ));
        }
        self.users.insert(username.to_string(), key_b64);
        self.save()
    }

    /// Is this username registered?
    pub fn contains(&self, username: &str) -> bool {
        self.users.contains_key(username)
    }

    /// Look up a registered user's encapsulation key.
    ///
    /// # Errors
    ///
    /// [`AuthError::KeyNotFound`] if the username is unknown.
    pub fn user_key(&self, username: &str) -> Result<MlKem768EncapKey, AuthError> {
        let b64 = self.users.get(username).ok_or(AuthError::KeyNotFound)?;
        let bytes = B64.decode(b64)?;
        Ok(MlKem768EncapKey::try_from_slice(&bytes)?)
    }

    /// The username a key is registered under, if any (identity
    /// recovery for clients that lost their key file).
    pub fn username_of_key(&self, enc_key: &MlKem768EncapKey) -> Option<String> {
        let key_b64 = B64.encode(enc_key.as_bytes());
        self.users
            .iter()
            .find(|(_, k)| **k == key_b64)
            .map(|(u, _)| u.clone())
    }

    /// Draw a random free `{prefix}-NNNNNN` username (6 digits, zero
    /// padded). The number space is 10^6, so collisions are rare; still
    /// the loop re-draws until it lands on an unregistered name.
    pub fn assign_username(&self, prefix: &str) -> String {
        loop {
            let n: u32 = OsRng.gen_range(0..=USER_NUMBER_MAX);
            let candidate = format!("{prefix}-{n:06}");
            if !self.users.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Validate a user-chosen username prefix: same charset as a
    /// username (`[A-Za-z0-9_-]`), at most 25 chars so the final
    /// `{prefix}-NNNNNN` name stays within the 32-char username limit.
    pub fn validate_prefix(prefix: &str) -> Result<(), AuthError> {
        if prefix.is_empty() {
            return Err(AuthError::InvalidUsername);
        }
        if prefix.len() > 25 {
            return Err(AuthError::InvalidUsername);
        }
        check_username(prefix)
    }

    /// Every registered username (sorted for stable display).
    pub fn users(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.users.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Persist to `<dir>/users.json`.
    fn save(&self) -> Result<(), AuthError> {
        let path = self.dir.join(USER_REGISTRY_FILE);
        let file = UserRegistryFile {
            users: self.users.clone(),
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&file)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use crate::client;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "auth_pq_registry_{tag}_{}_{}",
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
    fn assigned_usernames_match_user_nnnnnn_format() {
        let registry = UserRegistry::open(tmpdir("format")).unwrap();
        for _ in 0..64 {
            let name = registry.assign_username("user");
            assert!(name.starts_with("user-"));
            let digits = &name["user-".len()..];
            assert_eq!(digits.len(), 6);
            assert!(digits.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn register_lookup_and_recovery() {
        let dir = tmpdir("lookup");
        let keys = client::generate_key().unwrap();
        let mut registry = UserRegistry::open(&dir).unwrap();

        let name = registry.assign_username("user");
        registry.register(&name, &keys.enc_key).unwrap();

        assert!(registry.contains(&name));
        assert_eq!(
            registry.user_key(&name).unwrap().as_bytes(),
            keys.enc_key.as_bytes()
        );
        assert_eq!(registry.username_of_key(&keys.enc_key).unwrap(), name);

        // the same key cannot be registered twice
        let fresh = registry.assign_username("user");
        assert!(registry.register(&fresh, &keys.enc_key).is_err());

        // reopen from disk: registration persisted
        let registry = UserRegistry::open(&dir).unwrap();
        assert!(registry.contains(&name));
        assert_eq!(registry.username_of_key(&keys.enc_key).unwrap(), name);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn assign_username_never_collides_with_registered_names() {
        let dir = tmpdir("collide");
        let mut registry = UserRegistry::open(&dir).unwrap();
        for _ in 0..16 {
            let name = registry.assign_username("user");
            let keys = client::generate_key().unwrap();
            registry.register(&name, &keys.enc_key).unwrap();
        }
        let next = registry.assign_username("user");
        assert!(!registry.contains(&next));
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::UserRegistry;

    #[test]
    fn prefixes_honor_the_charset_and_length_limits() {
        assert!(UserRegistry::validate_prefix("dawood").is_ok());
        assert!(UserRegistry::validate_prefix("re_1-X").is_ok());
        assert!(UserRegistry::validate_prefix("").is_err());
        assert!(UserRegistry::validate_prefix("has space").is_err());
        assert!(UserRegistry::validate_prefix("bad/name").is_err());
        assert!(UserRegistry::validate_prefix(&"x".repeat(26)).is_err());
        assert!(UserRegistry::validate_prefix(&"x".repeat(25)).is_ok());
    }

    #[test]
    fn assigned_names_use_the_requested_prefix() {
        let dir = std::env::temp_dir().join(format!(
            "auth_pq_prefix_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let registry = UserRegistry::open(&dir).unwrap();
        for _ in 0..16 {
            let name = registry.assign_username("dawood");
            assert!(name.starts_with("dawood-"), "{name}");
            assert!(name.len() <= 32);
            let digits = &name["dawood-".len()..];
            assert_eq!(digits.len(), 6);
            assert!(digits.bytes().all(|b| b.is_ascii_digit()));
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
