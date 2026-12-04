//! Admin commands: room/user/rate-limit management. Executed by the
//! admin TUI (interactive server terminal) or the legacy line console
//! (piped IO). Replies carry a severity so both frontends color them
//! consistently (bold green / yellow / red).

use crate::logging::Level;
use crate::net;
use crate::state::AppState;

/// One console round-trip: either a reply to display or a shutdown.
pub enum AdminReply {
    Text { text: String, level: Level },
    Quit,
}

impl AdminReply {
    /// The reply text ("" for Quit) — used by tests and the legacy console.
    #[allow(dead_code)]
    pub fn text(&self) -> &str {
        match self {
            AdminReply::Quit => "",
            AdminReply::Text { text, .. } => text,
        }
    }
}

fn ok(text: impl Into<String>) -> AdminReply {
    AdminReply::Text { text: text.into(), level: Level::Ok }
}

fn warn(text: impl Into<String>) -> AdminReply {
    AdminReply::Text { text: text.into(), level: Level::Warn }
}

fn err(text: impl Into<String>) -> AdminReply {
    AdminReply::Text { text: text.into(), level: Level::Err }
}

/// Execute one admin command. Returns the console response.
pub async fn admin_command(state: &AppState, input: &str) -> AdminReply {
    let input = input.trim();
    if input.is_empty() {
        return ok("");
    }
    let mut parts = input.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    let args: Vec<&str> = parts.collect();

    match (cmd, args.as_slice()) {
        ("/help", _) => warn(
            "commands: /help /list /users /rooms /verify <user> [key] /unverify <user> \
             /mkroom <name> <public|private> /auth <room> <user> /deauth <room> <user> \
             /ratelimit /quit",
        ),

        ("/list", _) => {
            let names = state.usernames.lock().await;
            if names.is_empty() {
                ok("no users connected")
            } else {
                let mut v: Vec<&str> = names.iter().map(String::as_str).collect();
                v.sort_unstable();
                ok(format!("connected: {}", v.join(", ")))
            }
        }

        ("/users", _) => {
            let registry = state.registry.lock().await;
            let users = registry.users();
            if users.is_empty() {
                ok("no registered users yet")
            } else {
                ok(format!("registered ({}): {}", users.len(), users.join(", ")))
            }
        }

        ("/ratelimit", _) => {
            let mut guard = state.ip_guard.lock().await;
            let lines = guard.summarize();
            if lines.is_empty() {
                ok("no tracked addresses, no active cooldowns")
            } else {
                // any active cooldown turns the summary into a warning
                let cooling = lines.iter().any(|l| l.contains("cooling"));
                let text = lines.join("\n");
                if cooling {
                    warn(text)
                } else {
                    ok(text)
                }
            }
        }

        ("/rooms", _) => {
            let rooms = state.rooms.lock().await;
            let rk = state.room_keys.lock().await;
            let mut lines = Vec::new();
            for (name, room) in rooms.iter() {
                let users = rk.users(name).join(", ");
                lines.push(format!(
                    "  {name} [{}] authorized: {}",
                    if room.public { "public" } else { "private" },
                    if users.is_empty() { "-" } else { &users }
                ));
            }
            if lines.is_empty() {
                ok("no rooms")
            } else {
                ok(lines.join("\n"))
            }
        }

        ("/verify", [username]) => {
            let seen = state.seen_keys.lock().await.get(*username).cloned();
            let Some(bytes) = seen else {
                return err("user never connected (no key seen yet)");
            };
            let key = match auth_pq::MlKem768EncapKey::try_from_slice(&bytes) {
                Ok(key) => key,
                Err(_) => return err("stored key bytes are malformed"),
            };
            // the verified-list guard must drop before the push (it
            // re-reads the list to tell connected clients)
            let added = state.verified.lock().await.add_user(username, &key);
            match added {
                Ok(()) => {
                    net::push_verification_change(state, username).await;
                    ok(format!("'{username}' added to the verified users list"))
                }
                Err(e) => err(format!("failed: {e}")),
            }
        }

        ("/verify", [username, rest @ ..]) => {
            // `/verify alice <b64key>` or `/verify alice ml-kem-768 <b64> alice`
            let line = match (rest.len(), rest.first()) {
                (1, Some(b64)) => format!("ml-kem-768 {b64} {username}"),
                (2.., Some(&"ml-kem-768")) => rest.join(" "),
                _ => {
                    return warn("usage: /verify <user> | /verify <user> <b64-key>");
                }
            };
            let added = state.verified.lock().await.add_public_key_line(&line);
            match added {
                Ok(name) => {
                    net::push_verification_change(state, &name).await;
                    ok(format!("'{name}' added to the verified users list"))
                }
                Err(e) => err(format!("failed: {e}")),
            }
        }

        ("/unverify", [username]) => {
            let removed = state.verified.lock().await.remove_user(username);
            match removed {
                Ok(true) => {
                    net::push_verification_change(state, username).await;
                    ok(format!("'{username}' removed from the verified users list"))
                }
                Ok(false) => warn(format!("'{username}' was not on the verified list")),
                Err(e) => err(format!("failed: {e}")),
            }
        }

        ("/mkroom", [name, mode]) => {
            if auth_pq::check_username(name).is_err() {
                return err("invalid room name (use [A-Za-z0-9_-])");
            }
            let public = match *mode {
                "public" => true,
                "private" => false,
                _ => return warn("usage: /mkroom <name> <public|private>"),
            };
            match net::create_room(state, name, public).await {
                Ok(()) => ok(format!("room '{name}' created ({mode})")),
                Err(e) => err(e),
            }
        }

        ("/auth", [room, username]) => {
            let room_exists = state.rooms.lock().await.contains_key(*room);
            if !room_exists {
                return err(format!("room '{room}' does not exist"));
            }
            // key source, in order: what they presented on Hello, their
            // registered key, their verified-list entry
            let key: Result<auth_pq::MlKem768EncapKey, auth_pq::AuthError> = {
                let seen = state.seen_keys.lock().await.get(*username).cloned();
                if let Some(bytes) = seen {
                    auth_pq::MlKem768EncapKey::try_from_slice(&bytes)
                        .map_err(auth_pq::AuthError::from)
                } else if let Ok(k) = state.registry.lock().await.user_key(username) {
                    Ok(k)
                } else {
                    state.verified.lock().await.user_key(username)
                }
            };
            match key {
                Ok(key) => match state.room_keys.lock().await.add_user(room, username, &key) {
                    Ok(()) => ok(format!("'{username}' authorized for room '{room}'")),
                    Err(e) => err(format!("failed: {e}")),
                },
                Err(_) => err("user never connected and is not registered"),
            }
        }

        ("/deauth", [room, username]) => {
            match state.room_keys.lock().await.remove_user(room, username) {
                Ok(true) => ok(format!("'{username}' de-authorized from room '{room}'")),
                Ok(false) => warn(format!("'{username}' was not authorized for '{room}'")),
                Err(e) => err(format!("failed: {e}")),
            }
        }

        ("/quit", _) => AdminReply::Quit,

        _ => err(format!("unknown command '{cmd}' — try /help")),
    }
}
