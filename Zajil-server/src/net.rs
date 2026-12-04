//! Connection handling: host-identity presentation, the registration /
//! login handshake, the locked session main loop and room plumbing.
//!
//! Per-connection flow:
//!
//! 1. **Host identity first** — the server presents its long-term
//!    ML-KEM-768 host key and fingerprint (the SSH host-key analogue).
//!    The client makes its trust decision and then verifies possession
//!    via `HostChallenge`/`HostProof` before ever identifying itself.
//! 2. **Hello** — `Register` (server assigns a random `user-NNNNNN`) or
//!    `Login` (existing identity).
//! 3. **Challenge → Proof** — KEM challenge against the presented key;
//!    the answer locks the session identity: from here on the username
//!    is fixed and a re-handshake is refused.
//! 4. **Session + Rooms** — tier key (authorized: KEM-encapsulated; guest:
//!    raw), room list, then replay of queued DM requests.
//! 5. Main loop: rooms, chat relay, DM requests, server notifications.

use rand::rngs::OsRng;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::sync::watch;

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use auth_pq::client;
use auth_pq::session::SessionKey;
use auth_pq::MlKem768EncapKey;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use zajil_proto::{ClientMsg, HelloMode, RoomInfo, ServerMsg, StoredMessage, Tier, WrappedKey};

use crate::dm;
use crate::state::{save_room, AppState, Room};
use crate::{error_ln, info_ln, warn_ln};

// ---------------------------------------------------------------------------
// wire helpers
// ---------------------------------------------------------------------------

/// Send one JSON message as a `\n`-terminated line.
pub(crate) async fn send_msg<T: serde::Serialize>(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    msg: &T,
) -> std::io::Result<()> {
    writer
        .write_all(serde_json::to_string(msg).unwrap().as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    Ok(())
}

/// Read one JSON line; `None` on EOF or malformed input.
async fn read_msg(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> std::io::Result<Option<ClientMsg>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    Ok(serde_json::from_str(line.trim()).ok())
}

// ---------------------------------------------------------------------------
// accept loop
// ---------------------------------------------------------------------------

/// Decrements the drain counter when the connection task ends — however
/// it ends (error, EOF, shutdown, panic).
struct ConnGuard {
    state: Arc<AppState>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.conn_finished();
    }
}

/// Resolve the shutdown reason once the server is going down. Handles
/// both "shutdown already started" and "shutdown starts while waiting".
async fn shutdown_reason(rx: &mut watch::Receiver<Option<String>>) -> Option<String> {
    let current = rx.borrow_and_update().clone();
    if current.is_some() {
        return current;
    }
    if rx.changed().await.is_err() {
        return None; // sender dropped (state gone) — treat as no shutdown
    }
    rx.borrow_and_update().clone()
}

/// Accept loop; split out of `main` so tests can drive it directly.
/// Returns once the shutdown signal fires — connected sessions are
/// notified by their own tasks, then the caller drains and exits.
pub async fn serve(listener: TcpListener, state: std::sync::Arc<AppState>) -> std::io::Result<()> {
    let mut shutdown_rx = state.shutdown_rx();
    // consume the initial (None) value so changed() fires on the transition
    let _ = shutdown_rx.borrow_and_update();
    loop {
        let (socket, addr) = tokio::select! {
            pair = listener.accept() => pair?,
            _ = shutdown_rx.changed() => return Ok(()),
        };
        let state = state.clone();
        state.conn_started();
        tokio::spawn(async move {
            let _guard = ConnGuard { state: state.clone() };
            let ip = addr.ip();

            // ---- per-IP gate: refuse EVERYTHING while cooling down ----
            if let Err(secs) = state.ip_guard.lock().await.register_connection(ip) {
                refuse_while_cooling(socket, secs).await;
                warn_ln(&format!("connection from {ip} refused: cooling down {secs}s"));
                return;
            }

            if let Err(e) = handle_client(socket, ip, state).await {
                warn_ln(&format!("client {addr} error: {e}"));
            }
        });
    }
}

/// Answer a cooling-down IP with `RateLimited` and close without reading
/// a single input line.
async fn refuse_while_cooling(socket: TcpStream, secs: u64) {
    let mut socket = socket;
    let msg = ServerMsg::RateLimited {
        retry_after_secs: secs,
        reason: "your address is cooling down after too many connections or \
                 failed authentications"
            .into(),
    };
    let line = serde_json::to_string(&msg).unwrap_or_default();
    let _ = socket.write_all(line.as_bytes()).await;
    let _ = socket.write_all(b"\n").await;
    let _ = socket.shutdown().await;
}

// ---------------------------------------------------------------------------
// connection handling
// ---------------------------------------------------------------------------

async fn handle_client(socket: TcpStream, ip: IpAddr, state: std::sync::Arc<AppState>) -> std::io::Result<()> {
    let mut shutdown_rx = state.shutdown_rx();
    let (reader, mut writer) = socket.into_split();
    let mut reader = BufReader::new(reader);

    // ---- 1. host identity: always the first server message ----------------
    send_msg(
        &mut writer,
        &ServerMsg::HostIdentity {
            algorithm: auth_pq::host::HOST_ALGORITHM.to_string(),
            public_key: B64.encode(state.host.keys.enc_key.as_bytes()),
            fingerprint: state.host.fingerprint.clone(),
        },
    )
    .await?;

    // ---- 2. mandatory host possession challenge ----------------------------
    // The client encapsulates a fresh secret against the presented host
    // key; answering proves this server actually holds it. Refusing
    // clients that skip the challenge keeps the exchange strict (SSH
    // does the same as part of its key exchange).
    let Some(ClientMsg::HostChallenge { ciphertext, nonce }) = read_msg(&mut reader).await? else {
        // silence, garbage, or an early Hello: drop without a warning
        return Ok(());
    };
    let proof = match (
        B64.decode(&nonce),
        B64.decode(&ciphertext),
    ) {
        (Ok(n), Ok(ct)) => {
            let Ok(n) = <[u8; 32]>::try_from(n.as_slice()) else {
                return Ok(()); // malformed nonce: drop
            };
            match auth_pq::host::server_proof(&state.host.keys.dec_key, &ct, &n) {
                Ok(proof) => proof,
                Err(_) => return Ok(()), // bad ciphertext: drop
            }
        }
        _ => return Ok(()), // malformed challenge: drop
    };
    send_msg(&mut writer, &ServerMsg::HostProof { proof: B64.encode(proof) }).await?;

    // ---- 3. expect Hello --------------------------------------------------
    let Some(ClientMsg::Hello {
        mode,
        username,
        public_key,
    }) = read_msg(&mut reader).await?
    else {
        return Ok(()); // silence or garbage before Hello: just drop
    };

    // ---- 4. handshake: prove the key, lock the identity, deliver key ------
    let (tier, username) = match handshake(&mut reader, &mut writer, &state, ip, mode, username, &public_key)
        .await
    {
        Ok(pair) => pair,
        Err(reason) => {
            // handshake() already told the client why; drop the connection
            error_ln(&format!("dropped connection from {ip}: {reason}"));
            return Ok(());
        }
    };

    info_ln(&format!("'{username}' authenticated as {tier:?} tier"));

    // the presented key (already proven during the handshake) — kept so
    // per-message verification lookups reflect the admin's CURRENT
    // verified list, not the tier frozen at connect time
    let presented_key = match client::parse_public_key(&public_key) {
        Ok((key, _)) => key,
        Err(_) => return Ok(()), // unreachable: the handshake proved this key line
    };

    // The per-connection session key == the tier's key. After this point
    // it exists only in RAM on both sides.
    let session_key = match tier {
        Tier::Authorized => state.keys.authorized.clone(),
        Tier::Guest => state.keys.guest.clone(),
    };

    // ---- 5. room list -----------------------------------------------------
    match build_room_infos(&state, &username, &session_key).await {
        Ok(rooms) => send_msg(&mut writer, &ServerMsg::Rooms { rooms }).await?,
        Err(e) => {
            send_msg(&mut writer, &ServerMsg::Error { message: e.to_string() }).await?;
            state.usernames.lock().await.remove(&username);
            return Ok(());
        }
    }

    // ---- 6. replay queued DM requests (offline queue) ----------------------
    for from in state.dm_queue.take_all(&username) {
        info_ln(&format!("replaying queued dm request to '{username}' from '{from}'"));
        send_msg(&mut writer, &ServerMsg::DmRequestIncoming { from }).await?;
    }

    // ---- 7. notification channel + main loop -------------------------------
    let mut notify_rx = Some(state.open_notify_channel(&username).await);

    let mut current_room: Option<String> = None;
    let mut rx: Option<broadcast::Receiver<String>> = None;
    let mut line = String::new();
    // set when the whole server goes down — drives the goodbye sequence
    let mut shutdown_msg: Option<String> = None;

    loop {
        tokio::select! {
            // the whole server is going down: notify + close cleanly
            reason = shutdown_reason(&mut shutdown_rx) => {
                if let Some(reason) = reason {
                    shutdown_msg = Some(reason);
                    break;
                }
                // sender dropped without a shutdown: keep serving
                continue;
            }

            // broadcasts from the room we are in (already JSON chat lines)
            broadcast_line = async {
                match rx.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match broadcast_line {
                    Ok(text) => {
                        writer.write_all(text.as_bytes()).await?;
                        writer.write_all(b"\n").await?;
                    }
                    // slow client fell behind: drop backlog, keep going
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }

            // server-pushed notifications (DM requests and answers)
            notify_msg = async {
                match notify_rx.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match notify_msg {
                    Ok(msg) => send_msg(&mut writer, &msg).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }

            read = reader.read_line(&mut line) => {
                if read? == 0 {
                    break; // EOF
                }
                let Ok(msg) = serde_json::from_str::<ClientMsg>(line.trim()) else {
                    line.clear();
                    send_msg(&mut writer, &ServerMsg::Error { message: "malformed message".into() }).await?;
                    continue;
                };

                match msg {
                    ClientMsg::Join { room } => {
                        match join_room(&state, &username, &room, &mut current_room, &mut rx).await {
                            Ok(()) => {
                                let (wrapped_key, history) =
                                    room_payload(&state, &room, &session_key).await;
                                send_msg(&mut writer, &ServerMsg::RoomData {
                                    name: room,
                                    wrapped_key,
                                    history,
                                }).await?;
                            }
                            Err(reason) => {
                                send_msg(&mut writer, &ServerMsg::Error { message: reason }).await?;
                            }
                        }
                    }
                    ClientMsg::Leave => {
                        leave_room(&state, &username, &mut current_room, &mut rx).await;
                        let rooms = build_room_infos(&state, &username, &session_key)
                            .await
                            .unwrap_or_default();
                        send_msg(&mut writer, &ServerMsg::Rooms { rooms }).await?;
                    }
                    ClientMsg::Rooms => {
                        let rooms = build_room_infos(&state, &username, &session_key)
                            .await
                            .unwrap_or_default();
                        send_msg(&mut writer, &ServerMsg::Rooms { rooms }).await?;
                    }
                    ClientMsg::Message { body } => {
                        relay_message(&state, &username, &presented_key, current_room.as_deref(), body).await;
                    }
                    ClientMsg::DmRequest { username: target } => {
                        // anti-enumeration granularity follows the user's
                        // current verification, not the handshake tier
                        let tier = tier_for(&state, &username, &presented_key).await;
                        let reply = dm::handle_request(&state, &username, tier, &target).await;
                        send_msg(&mut writer, &reply).await?;
                    }
                    ClientMsg::DmRespond { from, accept } => {
                        dm::handle_respond(&state, &username, &from, accept).await;
                    }
                    ClientMsg::Quit => break,
                    // The session identity is locked: no re-handshake.
                    ClientMsg::Hello { .. } | ClientMsg::Proof { .. } | ClientMsg::HostChallenge { .. } => {
                        send_msg(&mut writer, &ServerMsg::Error {
                            message: "unexpected message for this state (identity is locked for the session)".into(),
                        }).await?;
                    }
                }
                line.clear();
            }
        }
    }

    // ---- cleanup -----------------------------------------------------------
    leave_room(&state, &username, &mut current_room, &mut rx).await;
    state.usernames.lock().await.remove(&username);
    state.close_notify_channel(&username).await;
    if let Some(reason) = shutdown_msg {
        // the whole server is going down: say so explicitly so the client
        // can show the reason instead of a raw connection error
        send_msg(&mut writer, &ServerMsg::ServerShutdown { reason }).await.ok();
        info_ln(&format!("'{username}' notified of server shutdown"));
    }
    send_msg(&mut writer, &ServerMsg::Goodbye).await.ok();
    info_ln(&format!("'{username}' disconnected"));
    Ok(())
}

// ---------------------------------------------------------------------------
// handshake
// ---------------------------------------------------------------------------

/// Tell the client why the connection is being dropped; optionally count
/// the failure with the per-IP guard. Returns the reason for logging.
async fn reject(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    ip: IpAddr,
    state: &AppState,
    reason: &str,
    count_failure: bool,
) -> String {
    send_msg(writer, &ServerMsg::Error { message: reason.to_string() })
        .await
        .ok();
    if count_failure {
        state.ip_guard.lock().await.record_auth_failure(ip);
    }
    reason.to_string()
}

/// Tell the client the reason and return it (for drops that are not
/// "auth failures", e.g. an identity that is already connected).
async fn drop_with_error(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    reason: String,
) -> String {
    send_msg(writer, &ServerMsg::Error { message: reason.clone() })
        .await
        .ok();
    reason
}

/// Reserve the username for this connection.
async fn reserve_username(state: &AppState, username: &str) -> Result<(), String> {
    let mut names = state.usernames.lock().await;
    if !names.insert(username.to_string()) {
        return Err("this identity is already connected (username taken)".into());
    }
    Ok(())
}

/// The tier a successfully proven identity connects in: authorized only
/// when the admin's verified list carries exactly this key for the name.
async fn tier_for(state: &AppState, username: &str, enc_key: &MlKem768EncapKey) -> Tier {
    let verified = state.verified.lock().await;
    match verified.user_key(username) {
        Ok(k) if k.as_bytes() == enc_key.as_bytes() => Tier::Authorized,
        _ => Tier::Guest,
    }
}

/// Push a verification-status change to connected clients: the affected
/// user themselves (their own badge) and every room whose authorized list
/// contains them (member-list badges). Live update only — stored room
/// history is never touched. Called by admin `/verify` and `/unverify`.
pub(crate) async fn push_verification_change(state: &AppState, username: &str) {
    // the user's own connection (if connected): report the key-matched
    // status — exactly what their message stamps now use (`tier_for`)
    let own_tx = state.notify.lock().await.get(username).cloned();
    if let Some(tx) = own_tx {
        let seen = state.seen_keys.lock().await.get(username).cloned();
        if let Some(bytes) = seen {
            if let Ok(key) = MlKem768EncapKey::try_from_slice(&bytes) {
                let verified = tier_for(state, username, &key).await == Tier::Authorized;
                tx.send(ServerMsg::VerifiedChanged {
                    username: username.to_string(),
                    verified,
                })
                .ok();
            }
        }
    }

    // member lists: same rule `build_room_infos` applies to `unverified`
    // (locks taken in the same order: rooms → room_keys → verified)
    let rooms = state.rooms.lock().await;
    let room_keys = state.room_keys.lock().await;
    let verified = state.verified.lock().await.contains(username);
    let msg = serde_json::to_string(&ServerMsg::VerifiedChanged {
        username: username.to_string(),
        verified,
    })
    .unwrap();
    for (name, room) in rooms.iter() {
        if room_keys.users(name).iter().any(|u| *u == username) {
            room.tx.send(msg.clone()).ok();
        }
    }
}

/// Issue the KEM challenge and verify the client's proof. Any failure is
/// fatal (the spec requires dropping on encapsulation failure).
async fn run_challenge(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    ip: IpAddr,
    state: &AppState,
    enc_key: &MlKem768EncapKey,
) -> Result<(), String> {
    // KEM encapsulation for the challenge; failure ⇒ drop (spec)
    let (challenge, expected_proof) = match auth_pq::server::issue_challenge(enc_key) {
        Ok(pair) => pair,
        Err(e) => {
            let reason = format!("key encapsulation for this connection failed: {e}");
            return Err(reject(writer, ip, state, &reason, false).await);
        }
    };
    send_msg(
        writer,
        &ServerMsg::Challenge {
            nonce: B64.encode(challenge.nonce),
            ciphertext: B64.encode(&challenge.ciphertext),
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    // the client must prove possession of the decapsulation key
    let Some(ClientMsg::Proof { proof }) =
        read_msg(reader).await.map_err(|e| e.to_string())?
    else {
        return Err("no proof received".into());
    };
    let proof_ok = B64
        .decode(&proof)
        .ok()
        .filter(|p| auth_pq::server::verify_proof(&expected_proof, p))
        .is_some();
    if !proof_ok {
        let reason = "challenge proof rejected";
        return Err(reject(writer, ip, state, reason, true).await);
    }
    Ok(())
}

/// Handshake after [`ClientMsg::Hello`]: prove possession of the key,
/// lock the session identity and deliver the tier session key.
///
/// - `Register`: the comment on the key line is ignored; the username
///   carries the user-chosen prefix and the server assigns a random
///   `{prefix}-NNNNNN` (or the identity the key is already registered
///   under is re-issued, prefix irrelevant). Any failure before
///   registration
///   leaves no trace; the proof comes first so a failed attempt never
///   registers an unproven key.
/// - `Login`: the name must be registered and the presented key must
///   match — an unknown name and a wrong key yield the *same* generic
///   error so usernames cannot be probed.
async fn handshake(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    state: &AppState,
    ip: IpAddr,
    mode: HelloMode,
    username: Option<String>,
    public_key: &str,
) -> Result<(Tier, String), String> {
    // the SSH-style public key line
    let (enc_key, comment) = match client::parse_public_key(public_key) {
        Ok(pair) => pair,
        Err(e) => {
            let reason = format!("unusable public key: {e}");
            return Err(reject(writer, ip, state, &reason, true).await);
        }
    };

    let (tier, username) = match mode {
        // ---- register: assign a random {prefix}-NNNNNN --------------------
        HelloMode::Register => {
            // the client picks only the readable prefix; the server draws
            // the number (None defaults to the `user` prefix)
            let prefix = username.clone().unwrap_or_else(|| "user".into());
            if auth_pq::server::UserRegistry::validate_prefix(&prefix).is_err() {
                let reason = "invalid name prefix (use [A-Za-z0-9_-], max 25 chars)";
                return Err(reject(writer, ip, state, reason, true).await);
            }

            // prove possession before anything is registered
            run_challenge(reader, writer, ip, state, &enc_key).await?;

            // identity recovery: a key that is already registered keeps
            // its name; a fresh key draws a random free number under the
            // requested prefix
            let username = {
                let mut registry = state.registry.lock().await;
                match registry.username_of_key(&enc_key) {
                    Some(existing) => {
                        info_ln(&format!("identity '{existing}' re-issued for a known key from {ip}"));
                        existing
                    }
                    None => {
                        let assigned = registry.assign_username(&prefix);
                        if let Err(e) = registry.register(&assigned, &enc_key) {
                            return Err(reject(writer, ip, state, &format!("registration failed: {e}"), false).await);
                        }
                        info_ln(&format!("registered new identity '{assigned}' from {ip}"));
                        assigned
                    }
                }
            };

            if let Err(reason) = reserve_username(state, &username).await {
                return Err(drop_with_error(writer, reason).await);
            }

            // tell the client which identity it now owns (before the
            // session key — clients persist their key file under this name)
            send_msg(writer, &ServerMsg::Registered { username: username.clone() })
                .await
                .map_err(|e| e.to_string())?;

            (tier_for(state, &username, &enc_key).await, username)
        }

        // ---- login: existing registered identity --------------------------
        HelloMode::Login => {
            let Some(name) = username else {
                return Err(reject(writer, ip, state, "login requires a username", true).await);
            };
            if auth_pq::check_username(&name).is_err() {
                let reason = "invalid username (use [A-Za-z0-9_-], max 32 chars)";
                return Err(reject(writer, ip, state, reason, true).await);
            }
            if comment != name {
                let reason = "public key comment must match the username";
                return Err(reject(writer, ip, state, reason, true).await);
            }

            // unknown name and wrong key give the SAME generic answer so
            // usernames cannot be probed by difference in error text
            let key_matches = match state.registry.lock().await.user_key(&name) {
                Ok(registered) => registered.as_bytes() == enc_key.as_bytes(),
                Err(_) => false,
            };
            if !key_matches {
                let reason = "login failed: unknown username or key does not match";
                return Err(reject(writer, ip, state, reason, true).await);
            }

            if let Err(reason) = reserve_username(state, &name).await {
                return Err(drop_with_error(writer, reason).await);
            }

            // challenge → proof; on failure release the reservation
            if let Err(reason) = run_challenge(reader, writer, ip, state, &enc_key).await {
                state.usernames.lock().await.remove(&name);
                return Err(reason);
            }
            (tier_for(state, &name, &enc_key).await, name)
        }
    };

    // remember the key so the admin can `/verify <user>` later
    state
        .seen_keys
        .lock()
        .await
        .insert(username.clone(), enc_key.as_bytes().to_vec());

    // deliver the tier session key
    if let Err(reason) = deliver_session_key(writer, state, tier, &enc_key).await {
        state.usernames.lock().await.remove(&username);
        return Err(reason);
    }

    Ok((tier, username))
}

/// Wrap and send the tier session key: authorized users receive it
/// KEM-encapsulated, guests receive the raw guest key. On failure the
/// client is told why before the connection drops.
async fn deliver_session_key(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    state: &AppState,
    tier: Tier,
    enc_key: &MlKem768EncapKey,
) -> Result<(), String> {
    let inner = async {
        match tier {
        Tier::Authorized => {
            // encapsulate a fresh KEM secret and use it as a KEK to wrap
            // the authorized session key; any KEM failure ⇒ drop (spec)
            let (ciphertext, secret) = enc_key.encapsulate(&mut OsRng).map_err(|e| {
                format!("session key encapsulation failed: {e}")
            })?;
            let kek = SessionKey::from_bytes(secret.as_bytes())
                .map_err(|e| format!("session key derivation failed: {e}"))?;
            let wrapped = kek
                .wrap(state.keys.authorized.as_bytes())
                .map_err(|e| format!("session key wrapping failed: {e}"))?;
            let wrapped = WrappedKey {
                nonce: wrapped.0,
                ciphertext: wrapped.1,
            };
            send_msg(
                writer,
                &ServerMsg::Session {
                    tier: Tier::Authorized,
                    key: B64.encode(ciphertext.as_bytes()),
                    wrapped: Some(wrapped),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        Tier::Guest => {
            send_msg(
                writer,
                &ServerMsg::Session {
                    tier: Tier::Guest,
                    key: B64.encode(state.keys.guest.as_bytes()),
                    wrapped: None,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        }
        Ok::<(), String>(())
    };

    if let Err(reason) = inner.await {
        send_msg(writer, &ServerMsg::Error { message: reason.clone() })
            .await
            .ok();
        return Err(reason);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// rooms
// ---------------------------------------------------------------------------

/// Build the room list for one user: **only rooms the user may join**
/// (public rooms, plus private rooms this user is authorized for).
/// Rooms the user is not authorized for are not listed at all — the
/// client must not even learn their name. Every listed room carries its
/// authorized users, the chat content and the room key wrapped under
/// the user's session key.
pub(crate) async fn build_room_infos(
    state: &AppState,
    username: &str,
    session_key: &SessionKey,
) -> Result<Vec<RoomInfo>, auth_pq::AuthError> {
    let rooms = state.rooms.lock().await;
    let room_keys = state.room_keys.lock().await;
    let verified = state.verified.lock().await;

    let mut infos = Vec::new();
    for (name, room) in rooms.iter() {
        let authorized: Vec<String> = room_keys
            .users(name)
            .into_iter()
            .map(String::from)
            .collect();
        let unverified: Vec<String> = authorized
            .iter()
            .filter(|u| !verified.contains(u))
            .cloned()
            .collect();

        // visibility gate: public rooms are listed for everyone; a
        // private room is only listed for users authorized for it —
        // everyone else never learns it exists
        let may_join = room.public || authorized.iter().any(|u| u == username);
        if !may_join {
            continue;
        }

        let (nonce, ciphertext) = session_key.wrap(room.key.as_bytes())?;
        infos.push(RoomInfo {
            name: name.clone(),
            public: room.public,
            authorized,
            unverified,
            may_join,
            wrapped_key: Some(WrappedKey { nonce, ciphertext }),
            history: room.history.clone(),
        });
    }
    Ok(infos)
}

/// Wrapped room key + history for one room (the `RoomData` payload).
async fn room_payload(
    state: &AppState,
    room_name: &str,
    session_key: &SessionKey,
) -> (WrappedKey, Vec<StoredMessage>) {
    let rooms = state.rooms.lock().await;
    if let Some(room) = rooms.get(room_name) {
        if let Ok((nonce, ciphertext)) = session_key.wrap(room.key.as_bytes()) {
            return (WrappedKey { nonce, ciphertext }, room.history.clone());
        }
    }
    (
        WrappedKey {
            nonce: String::new(),
            ciphertext: String::new(),
        },
        Vec::new(),
    )
}

/// Handle `Join`: switch rooms if allowed, announce the join. Returns an
/// error message for the client when the room is unknown or private.
async fn join_room(
    state: &AppState,
    username: &str,
    room_name: &str,
    current_room: &mut Option<String>,
    rx: &mut Option<broadcast::Receiver<String>>,
) -> Result<(), String> {
    // access check
    let allowed = {
        let rooms = state.rooms.lock().await;
        let room_keys = state.room_keys.lock().await;
        match rooms.get(room_name) {
            Some(room) => room.public || room_keys.user_key(room_name, username).is_ok(),
            None => false,
        }
    };
    if !allowed {
        return Err(format!(
            "room '{room_name}' does not exist or is private (ask the admin to authorize you)"
        ));
    }

    leave_room(state, username, current_room, rx).await;

    {
        let mut rooms = state.rooms.lock().await;
        if let Some(room) = rooms.get_mut(room_name) {
            room.users.insert(username.to_string());
            *rx = Some(room.tx.clone().subscribe());
            // announce the join, sealed under the room key
            let text = format!("*** {username} joined {room_name} ***");
            if let Ok(sealed) = room.key.seal(text.as_bytes()) {
                room.tx
                    .send(
                        serde_json::to_string(&ServerMsg::Chat {
                            room: room_name.to_string(),
                            from: "server".into(),
                            verified: true,
                            body: sealed,
                        })
                        .unwrap(),
                    )
                    .ok();
            }
        }
    }
    *current_room = Some(room_name.to_string());
    info_ln(&format!("'{username}' joined room '{room_name}'"));
    Ok(())
}

/// Leave the current room (if any) and announce it.
async fn leave_room(
    state: &AppState,
    username: &str,
    current_room: &mut Option<String>,
    rx: &mut Option<broadcast::Receiver<String>>,
) {
    let Some(name) = current_room.take() else {
        return;
    };
    *rx = None;

    let mut rooms = state.rooms.lock().await;
    if let Some(room) = rooms.get_mut(&name) {
        room.users.remove(username);
        let text = format!("*** {username} left {name} ***");
        if let Ok(sealed) = room.key.seal(text.as_bytes()) {
            room.tx
                .send(
                    serde_json::to_string(&ServerMsg::Chat {
                        room: name.clone(),
                        from: "server".into(),
                        verified: true,
                        body: sealed,
                    })
                    .unwrap(),
                )
                .ok();
        }
    }
    drop(rooms);
    info_ln(&format!("'{username}' left room '{name}'"));
}

/// Handle `Message`: append to the room history, persist, broadcast.
/// The body is already sealed under the room key by the client — the
/// server relays and stores it without ever seeing the plaintext.
/// The author's flag is looked up fresh per message, so a mid-session
/// verify/unverify applies to the next line while old history keeps the
/// send-time status it was stamped with.
async fn relay_message(
    state: &AppState,
    username: &str,
    enc_key: &MlKem768EncapKey,
    current_room: Option<&str>,
    body: String,
) {
    let Some(room_name) = current_room else {
        return;
    };
    let verified = tier_for(state, username, enc_key).await == Tier::Authorized;
    let mut rooms = state.rooms.lock().await;
    if let Some(room) = rooms.get_mut(room_name) {
        room.history.push(StoredMessage {
            from: username.to_string(),
            verified,
            body: body.clone(),
        });
        save_room(&state.data_dir.join("rooms"), room_name, room);
        room.tx
            .send(
                serde_json::to_string(&ServerMsg::Chat {
                    room: room_name.to_string(),
                    from: username.to_string(),
                    verified,
                    body,
                })
                .unwrap(),
            )
            .ok();
    }
}

/// Create a fresh private room (admin `/mkroom` and DM rooms).
pub(crate) async fn create_room(state: &AppState, name: &str, public: bool) -> Result<(), String> {
    let mut rooms = state.rooms.lock().await;
    if rooms.contains_key(name) {
        return Err(format!("room '{name}' already exists"));
    }
    let room = Room {
        public,
        key: Room::fresh_key(),
        tx: Room::fresh_channel(),
        users: HashSet::new(),
        history: Vec::new(),
    };
    save_room(&state.data_dir.join("rooms"), name, &room);
    rooms.insert(name.to_string(), room);
    Ok(())
}
