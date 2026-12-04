//! Shared server state: rooms, identity stores, the host identity and
//! the per-connection notification channels.

use tokio::sync::{broadcast, Mutex, watch};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use auth_pq::host::{HostIdentity, HOST_DIR};
use auth_pq::server::{RoomKeyStore, UserRegistry, VerifiedUsers};
use auth_pq::session::SessionKey;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use zajil_proto::{ServerMsg, StoredMessage};

use crate::dm::DmQueue;
use crate::error_ln;
use crate::ratelimit::IpGuard;

const BROADCAST_CAP: usize = 100;
/// Capacity of the per-user notification channel (DM requests etc.).
const NOTIFY_CAP: usize = 64;

/// The two per-boot session keys. `authorized` is only ever delivered
/// KEM-encapsulated to verified users; `guest` goes to everyone else.
pub(crate) struct SessionKeys {
    pub authorized: SessionKey,
    pub guest: SessionKey,
}

impl SessionKeys {
    fn generate() -> Self {
        Self {
            authorized: SessionKey::random(),
            guest: SessionKey::random(),
        }
    }
}

/// A chat room. The room key persists in `<data_dir>/rooms/<name>.json`
/// next to the (already sealed) history so content stays readable across
/// restarts; clients only ever receive the key wrapped under their
/// session key.
pub(crate) struct Room {
    pub public: bool,
    pub key: SessionKey,
    pub tx: broadcast::Sender<String>,
    pub users: HashSet<String>,
    pub history: Vec<StoredMessage>,
}

impl Room {
    pub fn fresh_key() -> SessionKey {
        SessionKey::random()
    }

    pub fn fresh_channel() -> broadcast::Sender<String> {
        broadcast::channel(BROADCAST_CAP).0
    }
}

/// Everything shared between connections.
pub struct AppState {
    pub(crate) data_dir: PathBuf,
    /// usernames currently connected (reservation against duplicates)
    pub(crate) usernames: Mutex<HashSet<String>>,
    /// the server's global verified-users list (admin trust)
    pub(crate) verified: Mutex<VerifiedUsers>,
    /// every assigned identity: username -> public key (registration)
    pub(crate) registry: Mutex<UserRegistry>,
    /// per-room authorized keys (auth_pq, SSH `authorized_keys` style)
    pub(crate) room_keys: Mutex<RoomKeyStore>,
    pub(crate) rooms: Mutex<BTreeMap<String, Room>>,
    pub(crate) keys: SessionKeys,
    /// the server's long-term host identity (SSH host-key analogue)
    pub(crate) host: HostIdentity,
    /// last encapsulation key each username presented on Hello — lets the
    /// admin run `/verify <user>` without asking for a key line again
    pub(crate) seen_keys: Mutex<HashMap<String, Vec<u8>>>,
    /// per-IP abuse guard (cooldowns)
    pub(crate) ip_guard: Mutex<IpGuard>,
    /// persistent offline DM request queues
    pub(crate) dm_queue: DmQueue,
    /// one channel per connected username for server-pushed messages
    /// (DM requests/answers): username → sender
    pub(crate) notify: Mutex<HashMap<String, broadcast::Sender<ServerMsg>>>,
    /// Graceful shutdown signal: `Some(reason)` once the server is going
    /// down. Every connection task watches this, tells its client
    /// (`ServerShutdown` + `Goodbye`) and closes cleanly instead of
    /// dying as a broken pipe when the process exits.
    pub(crate) shutdown: watch::Sender<Option<String>>,
    /// Number of connection tasks currently alive — used to wait for a
    /// clean drain before the process exits.
    active_conns: AtomicUsize,
}

impl AppState {
    /// Load (or initialize) all persisted state under `data_dir`.
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self, auth_pq::AuthError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(data_dir.join("rooms"))?;

        let verified = VerifiedUsers::open(&data_dir)?;
        let registry = UserRegistry::open(&data_dir)?;
        let room_keys = RoomKeyStore::open(data_dir.join("authorized"))?;
        let host = auth_pq::host::load_or_create(data_dir.join(HOST_DIR))?;
        let mut rooms = load_rooms(&data_dir.join("rooms"))?;

        // seed the default public room on first boot
        if rooms.is_empty() {
            let room = Room {
                public: true,
                key: Room::fresh_key(),
                tx: Room::fresh_channel(),
                users: HashSet::new(),
                history: Vec::new(),
            };
            save_room(&data_dir.join("rooms"), "general", &room);
            rooms.insert("general".to_string(), room);
        }

        Ok(Self {
            data_dir: data_dir.clone(),
            usernames: Mutex::new(HashSet::new()),
            verified: Mutex::new(verified),
            registry: Mutex::new(registry),
            room_keys: Mutex::new(room_keys),
            rooms: Mutex::new(rooms),
            keys: SessionKeys::generate(),
            host,
            seen_keys: Mutex::new(HashMap::new()),
            ip_guard: Mutex::new(IpGuard::new()),
            dm_queue: DmQueue::open(&data_dir),
            notify: Mutex::new(HashMap::new()),
            shutdown: watch::channel(None).0,
            active_conns: AtomicUsize::new(0),
        })
    }

    /// A fresh watcher for the shutdown signal. `changed()` resolves as
    /// soon as the server is going down; the value is the reason.
    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<Option<String>> {
        self.shutdown.subscribe()
    }

    /// Begin a graceful shutdown: every connected session is notified
    /// with the reason and the accept loop stops taking new connections.
    /// Idempotent — the first reason wins.
    pub(crate) fn begin_shutdown(&self, reason: impl Into<String>) {
        if self.shutdown.borrow().is_some() {
            return; // already going down
        }
        self.shutdown.send_replace(Some(reason.into()));
    }

    /// True once [`AppState::begin_shutdown`] has been called.
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutdown.borrow().is_some()
    }

    /// Bookkeeping for the drain counter (one unit per connection task).
    pub(crate) fn conn_started(&self) {
        self.active_conns.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn conn_finished(&self) {
        self.active_conns.fetch_sub(1, Ordering::SeqCst);
    }

    /// How many connection tasks are still alive.
    pub(crate) fn active_conns(&self) -> usize {
        self.active_conns.load(Ordering::SeqCst)
    }

    /// Wait until every connection task has finished (clean drain after
    /// the shutdown notification) or `timeout` elapses. Returns true if
    /// the drain completed within the timeout.
    pub(crate) async fn wait_for_drain(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.active_conns() > 0 {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        true
    }

    /// The verified usernames, for the boot banner.
    pub async fn verified_names(&self) -> Vec<String> {
        self.verified
            .lock()
            .await
            .users()
            .into_iter()
            .map(String::from)
            .collect()
    }

    /// The registered usernames, for the boot banner.
    pub async fn registered_names(&self) -> Vec<String> {
        self.registry
            .lock()
            .await
            .users()
            .into_iter()
            .map(String::from)
            .collect()
    }

    /// Open a notification channel for a connected username.
    pub(crate) async fn open_notify_channel(&self, username: &str) -> broadcast::Receiver<ServerMsg> {
        let mut notify = self.notify.lock().await;
        let (tx, rx) = broadcast::channel(NOTIFY_CAP);
        notify.insert(username.to_string(), tx);
        rx
    }

    /// Close (and drop) the notification channel of a disconnected user.
    pub(crate) async fn close_notify_channel(&self, username: &str) {
        self.notify.lock().await.remove(username);
    }
}

/// Persisted room file: `<data_dir>/rooms/<name>.json`
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct RoomFile {
    pub name: String,
    pub public: bool,
    pub key: String, // base64
    pub history: Vec<StoredMessage>,
}

/// Load every room file found in the rooms directory.
pub(crate) fn load_rooms(dir: &Path) -> Result<BTreeMap<String, Room>, auth_pq::AuthError> {
    let mut rooms = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let file: RoomFile = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        let key = SessionKey::from_bytes(&B64.decode(&file.key)?)?;
        let name = file.name;
        rooms.insert(
            name.clone(),
            Room {
                public: file.public,
                key,
                tx: Room::fresh_channel(),
                users: HashSet::new(),
                history: file.history,
            },
        );
    }
    Ok(rooms)
}

/// Persist one room.
pub(crate) fn save_room(dir: &Path, room_name: &str, room: &Room) {
    let file = RoomFile {
        name: room_name.to_string(),
        public: room.public,
        key: B64.encode(room.key.as_bytes()),
        history: room.history.clone(),
    };
    let path = dir.join(format!("{room_name}.json"));
    if let Err(e) = std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap_or_default()) {
        error_ln(&format!("could not persist room '{room_name}': {e}"));
    }
}
