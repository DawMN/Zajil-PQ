//! Private-message (DM) room requests between registered users.
//!
//! A DM is a server-created **private** room whose authorized-keys store
//! holds exactly the two participants; chat inside it is sealed under
//! the room key end-to-end like any other room. The room name is a
//! random `dm-NNNNNN` assigned by the server.
//!
//! Request lifecycle:
//!
//! 1. `ClientMsg::DmRequest { username }` from the requester.
//! 2. The server looks the target up in the user registry:
//!    - unknown target: verified requesters are told the user does not
//!      exist; unverified ones get a deliberately vague denial — the
//!      difference prevents unverified users from *enumerating*
//!      usernames by probing.
//!    - known target online: the request is delivered live.
//!    - known target offline: the request is queued on disk
//!      (`dm_queue/<target>.json`) and replayed when they next connect.
//! 3. The target answers with `ClientMsg::DmRespond`; on accept the
//!    server creates the room, authorizes both users and notifies both.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use zajil_proto::{ServerMsg, Tier};

use crate::{error_ln, info_ln, warn_ln};
use crate::state::AppState;

/// Sub-directory of the data dir holding the offline request queues.
const QUEUE_DIR: &str = "dm_queue";
/// Maximum queued requests per target (anti-hoarding).
const MAX_QUEUED_PER_TARGET: usize = 32;
/// The deliberately vague denial for unverified requesters. MUST NOT
/// mention whether the target exists (anti-enumeration).
const GENERIC_DENY: &str = "your request could not be processed";

/// One queued offline request.
#[derive(Clone, Serialize, Deserialize)]
struct QueuedRequest {
    from: String,
    at_unix: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct QueueFile {
    requests: Vec<QueuedRequest>,
}

/// The persistent offline request queue, one JSON file per target user.
pub struct DmQueue {
    dir: PathBuf,
}

impl DmQueue {
    pub fn open(data_dir: &std::path::Path) -> Self {
        let dir = data_dir.join(QUEUE_DIR);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            error_ln(&format!("could not create dm queue dir: {e}"));
        }
        Self { dir }
    }

    fn path(&self, target: &str) -> PathBuf {
        self.dir.join(format!("{target}.json"))
    }

    fn load(&self, target: &str) -> QueueFile {
        std::fs::read_to_string(self.path(target))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self, target: &str, file: &QueueFile) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        std::fs::write(self.path(target), json).map_err(|e| e.to_string())
    }

    /// Queue a request from `from` for `target`. Returns `false` when an
    /// identical request is already queued (idempotent).
    pub fn queue(&self, target: &str, from: &str) -> Result<bool, String> {
        let mut file = self.load(target);
        if file.requests.iter().any(|r| r.from == from) {
            return Ok(false);
        }
        let at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        file.requests.push(QueuedRequest {
            from: from.to_string(),
            at_unix,
        });
        if file.requests.len() > MAX_QUEUED_PER_TARGET {
            return Err("the request queue of this user is full".into());
        }
        self.save(target, &file)?;
        Ok(true)
    }

    /// Drain every queued request for `target` (called at login).
    pub fn take_all(&self, target: &str) -> Vec<String> {
        let file = self.load(target);
        if file.requests.is_empty() {
            return Vec::new();
        }
        std::fs::remove_file(self.path(target)).ok();
        file.requests.into_iter().map(|r| r.from).collect()
    }

    /// Remove a queued request (e.g. declined after replay).
    pub fn remove(&self, target: &str, from: &str) {
        let mut file = self.load(target);
        let before = file.requests.len();
        file.requests.retain(|r| r.from != from);
        if file.requests.len() != before {
            if file.requests.is_empty() {
                std::fs::remove_file(self.path(target)).ok();
            } else {
                self.save(target, &file).ok();
            }
        }
    }

    /// Is a request from `from` queued for `target`?
    #[allow(dead_code)]
    pub fn has(&self, target: &str, from: &str) -> bool {
        self.load(target).requests.iter().any(|r| r.from == from)
    }
}

/// Push one message to a connected user's private notify channel.
/// Silently does nothing if the user is not connected anymore.
pub async fn notify_one(state: &AppState, username: &str, msg: ServerMsg) {
    if let Some(tx) = state.notify.lock().await.get(username) {
        tx.send(msg).ok();
    }
}

/// Draw a random free `dm-NNNNNN` room name; the caller holds the rooms
/// lock while creating the room under this name.
fn draw_dm_room_name(rooms: &std::collections::BTreeMap<String, crate::state::Room>) -> String {
    loop {
        let n: u32 = OsRng.gen_range(0..=999_999);
        let candidate = format!("dm-{n:06}");
        if !rooms.contains_key(&candidate) {
            return candidate;
        }
    }
}

/// Handle `ClientMsg::DmRequest`. Returns the reply for the requester.
pub async fn handle_request(
    state: &AppState,
    requester: &str,
    tier: Tier,
    target: &str,
) -> ServerMsg {
    if target == requester {
        return ServerMsg::Error {
            message: "you cannot open a DM with yourself".into(),
        };
    }

    // Anti-enumeration: only verified requesters learn whether a
    // username exists at all.
    let registered = state.registry.lock().await.contains(target);
    if !registered {
        return if tier == Tier::Authorized {
            ServerMsg::Error {
                message: format!("user '{target}' does not exist"),
            }
        } else {
            ServerMsg::Error {
                message: GENERIC_DENY.into(),
            }
        };
    }

    // Deliver live when the target is connected, otherwise queue.
    let delivered = {
        let notify = state.notify.lock().await;
        match notify.get(target) {
            Some(tx) => tx
                .send(ServerMsg::DmRequestIncoming {
                    from: requester.to_string(),
                })
                .is_ok(),
            None => false,
        }
    };
    if delivered {
        return ServerMsg::DmRequestSent {
            to: target.to_string(),
            queued: false,
        };
    }

    match state.dm_queue.queue(target, requester) {
        Ok(_) => ServerMsg::DmRequestSent {
            to: target.to_string(),
            queued: true,
        },
        Err(e) => ServerMsg::Error { message: e },
    }
}

/// Handle `ClientMsg::DmRespond` from `responder` about a request from
/// `from`. On accept this creates the private DM room, authorizes both
/// participants and notifies both sides.
pub async fn handle_respond(state: &AppState, responder: &str, from: &str, accept: bool) {
    // Drop any stale queued copy either way.
    state.dm_queue.remove(responder, from);

    if !accept {
        notify_one(
            state,
            from,
            ServerMsg::DmRequestDeclined {
                peer: responder.to_string(),
            },
        )
        .await;
        return;
    }

    // Both participants must be registered identities.
    let (responder_key, from_key) = {
        let registry = state.registry.lock().await;
        (
            registry.user_key(responder).ok(),
            registry.user_key(from).ok(),
        )
    };
    let (Some(responder_key), Some(from_key)) = (responder_key, from_key) else {
        warn_ln(&format!(
            "dm accept from '{responder}' for unknown user '{from}' ignored"
        ));
        return;
    };

    // Create the private room with exactly the two participants.
    let room_name = {
        let mut rooms = state.rooms.lock().await;
        let name = draw_dm_room_name(&rooms);
        let room = crate::state::Room {
            public: false,
            key: crate::state::Room::fresh_key(),
            tx: crate::state::Room::fresh_channel(),
            users: Default::default(),
            history: Vec::new(),
        };
        crate::state::save_room(&state.data_dir.join("rooms"), &name, &room);
        rooms.insert(name.clone(), room);
        name
    };

    {
        let mut room_keys = state.room_keys.lock().await;
        room_keys.add_user(&room_name, responder, &responder_key).ok();
        room_keys.add_user(&room_name, from, &from_key).ok();
    }

    info_ln(&format!(
        "dm room '{room_name}' created for '{responder}' and '{from}'"
    ));

    notify_one(
        state,
        responder,
        ServerMsg::DmRequestAccepted {
            room: room_name.clone(),
            peer: from.to_string(),
        },
    )
    .await;
    notify_one(
        state,
        from,
        ServerMsg::DmRequestAccepted {
            room: room_name,
            peer: responder.to_string(),
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zajil_dm_{tag}_{}_{}",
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
    fn queue_take_and_dedupe() {
        let dir = tmpdir("queue");
        let q = DmQueue::open(&dir);

        assert_eq!(q.queue("user-000001", "user-000002").unwrap(), true);
        // duplicate is idempotent
        assert_eq!(q.queue("user-000001", "user-000002").unwrap(), false);
        assert!(q.has("user-000001", "user-000002"));

        // a second requester queues independently
        assert_eq!(q.queue("user-000001", "user-000003").unwrap(), true);

        // drain at login
        let mut drained = q.take_all("user-000001");
        drained.sort();
        assert_eq!(drained, vec!["user-000002", "user-000003"]);
        // drained → empty afterwards
        assert!(q.take_all("user-000001").is_empty());
    }

    #[test]
    fn remove_one_request_keeps_others() {
        let dir = tmpdir("remove");
        let q = DmQueue::open(&dir);
        q.queue("t", "a").unwrap();
        q.queue("t", "b").unwrap();
        q.remove("t", "a");
        assert!(!q.has("t", "a"));
        assert!(q.has("t", "b"));
        // removing the last entry deletes the file entirely
        q.remove("t", "b");
        assert!(!q.has("t", "b"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn queue_file_persists_across_reopen() {
        let dir = tmpdir("persist");
        {
            let q = DmQueue::open(&dir);
            q.queue("user-424242", "user-111111").unwrap();
        }
        let q = DmQueue::open(&dir);
        assert!(q.has("user-424242", "user-111111"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn queue_full_is_an_error() {
        let dir = tmpdir("full");
        let q = DmQueue::open(&dir);
        for i in 0..MAX_QUEUED_PER_TARGET {
            q.queue("t", &format!("u{i}")).unwrap();
        }
        assert!(q.queue("t", "overflow").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
