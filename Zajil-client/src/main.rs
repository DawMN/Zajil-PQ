//! Zajil client — post-quantum authenticated chat TUI.
//!
//! Connection flow (protocol v2, SSH-style):
//!
//! 1. **Connect screen**: the user types the server address (`host` or
//!    `host:port`, default port 6060 — nothing is hardcoded).
//! 2. **Trust decision**: the server presents its ML-KEM-768 host key
//!    and fingerprint. First contact asks "trust this server?" (the
//!    answer is pinned in `zajil_known_hosts`); a changed fingerprint
//!    triggers a man-in-the-middle warning. The server must then prove
//!    possession of the key before anything else happens.
//! 3. **Identity menu**: register a new identity — the user picks a name
//!    PREFIX (e.g. `dawood`) and a passphrase; the server assigns the
//!    number and the username becomes `dawood-NNNNNN` — or log in with an
//!    existing `<username>.key` file.
//! 4. The client proves possession of its key (KEM challenge/proof);
//!    the identity is locked for the whole session.
//! 5. The session key arrives KEM-encapsulated (verified users) or raw
//!    (guests); rooms carry their keys wrapped under it. Session keys
//!    and room keys live only in RAM.
//! 6. Chat bodies are sealed/opened with the room key. Every line is
//!    colored: participants get a fixed per-user color (never bold);
//!    server lines are bold — green for success, yellow for warns, red
//!    for errors. The room list only contains rooms this user may join.
//!    Commands: `/rooms`, `/leave`, `/dm <user>` (request a private room;
//!    queued when the peer is offline), `/accept`/`/decline`, `/quit`.
//! 7. A cooling-down IP receives `RateLimited` with the seconds left;
//!    the client shows a live countdown before returning to the
//!    connect screen.

mod tui;
mod trust;

use std::time::Duration;

use auth_pq::client;
use auth_pq::session::SessionKey;
use auth_pq::KeyPair;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::broadcast;
use zajil_proto::{ClientMsg, HelloMode, ServerMsg, Tier, WrappedKey};

use tui::{username_of_key_file, App, ChatLine, Level, PasswordMode, Screen};
use trust::TrustState;

/// Where a user's identity (id) file lives: `<username>.key` in the
/// client's working directory, exactly what auth_pq writes.
fn id_file_path(username: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{username}.key"))
}

/// All identity key files (`<username>.key`) found in `dir`, sorted by
/// file name — what the login screen offers for selection.
fn list_key_files_in(dir: &std::path::Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry.path().extension().and_then(|ext| ext.to_str()) == Some(auth_pq::PRIVATE_KEY_EXT)
        })
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    files.sort();
    files
}

/// Key files in the client's working directory — the same directory
/// [`id_file_path`] resolves against.
fn list_key_files() -> Vec<String> {
    list_key_files_in(std::path::Path::new("."))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut terminal = ratatui::init();

    let result = run_app(&mut terminal).await;

    ratatui::restore();
    result
}

/// Send one JSON message as a line.
async fn send_msg(writer: &mut OwnedWriteHalf, msg: &ClientMsg) -> std::io::Result<()> {
    writer
        .write_all(serde_json::to_string(msg).unwrap().as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    Ok(())
}

/// Build one chat pane line from a decrypted server message: lines from
/// the "server" author (join notices etc.) are server lines; everything
/// else is a participant line (fixed per-user color, never bold).
fn chat_line(from: &str, verified: bool, text: &str) -> ChatLine {
    if from == "server" {
        if text.starts_with("***") {
            // join/leave announcements are successes
            ChatLine::server(Level::Ok, text)
        } else {
            ChatLine::server(Level::Warn, text)
        }
    } else {
        ChatLine::user(from, verified, text)
    }
}

/// Parse the server lines into structured messages and feed the UI loop.
fn spawn_reader(
    mut reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    msg_tx: broadcast::Sender<ServerMsg>,
) {
    tokio::spawn(async move {
        let mut line = String::new();
        // true once the server told us goodbye/shutdown itself — then the
        // synthetic connection-lost notice below must stay silent so the
        // real reason (shown by the UI) is not clobbered
        let mut saw_goodbye = false;
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Ok(msg) = serde_json::from_str::<ServerMsg>(line.trim()) {
                        saw_goodbye |= matches!(
                            msg,
                            ServerMsg::Goodbye | ServerMsg::ServerShutdown { .. }
                        );
                        if msg_tx.send(msg).is_err() {
                            break;
                        }
                    }
                    // malformed lines are ignored rather than killing the UI
                }
            }
        }
        // connection gone (EOF or I/O error — e.g. the server crashed or
        // the network dropped): tell the UI explicitly so it can fail safe
        // instead of discovering a broken pipe on the next send
        if !saw_goodbye {
            let _ = msg_tx.send(ServerMsg::Error {
                message: "connection lost — the server is unreachable".into(),
            });
            let _ = msg_tx.send(ServerMsg::Goodbye);
        }
    });
}

/// Politely say goodbye and drop the connection.
async fn drop_writer(writer: &mut Option<OwnedWriteHalf>) {
    if let Some(w) = writer.as_mut() {
        send_msg(w, &ClientMsg::Quit).await.ok();
    }
    *writer = None;
}

/// Reset everything that belongs to a session (keys are RAM-only).
fn reset_session(
    app: &mut App,
    keys: &mut Option<KeyPair>,
    session_key: &mut Option<SessionKey>,
    room_key: &mut Option<SessionKey>,
    writer: &mut Option<OwnedWriteHalf>,
) {
    *writer = None;
    *keys = None;
    *session_key = None;
    *room_key = None;
    app.username.clear();
    app.prefix.clear();
    app.pending_password = None;
    app.self_verified = false;
    app.current_room = None;
    app.rooms.clear();
    app.messages.clear();
    app.pending_dms.clear();
    app.trusted_fingerprint = None;
    app.host_label.clear();
}

async fn run_app(terminal: &mut ratatui::DefaultTerminal) -> Result<(), Box<dyn std::error::Error>> {
    let mut app = App::new();

    // ---- identity + session material: RAM only, never persisted ----------
    let mut keys: Option<KeyPair> = None;
    let mut session_key: Option<SessionKey> = None;
    let mut room_key: Option<SessionKey> = None;

    // ---- network plumbing --------------------------------------------------
    let (msg_tx, mut msg_rx) = broadcast::channel::<ServerMsg>(100);
    // keep a sender alive so `msg_rx.recv()` parks (instead of erroring)
    // during the pre-connection phase
    let _tx_keepalive = msg_tx.clone();
    let mut writer: Option<OwnedWriteHalf> = None;
    // host-identity exchange completed but not yet trusted by the user
    let mut pending_stage: Option<trust::Stage1> = None;

    let mut events = EventStream::new();

    loop {
        terminal.draw(|frame| app.draw(frame))?;

        tokio::select! {
            // 1. Keyboard input
            maybe_event = events.next() => {
                let Some(Ok(event)) = maybe_event else { break };
                if let Event::Key(key) = event {
                    if key.kind != KeyEventKind::Release {
                        // the quit-confirmation overlay intercepts EVERY key
                        if app.quit_confirm {
                            match key.code {
                                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                                    // politely say goodbye, then quit
                                    drop_writer(&mut writer).await;
                                    app.should_quit = true;
                                }
                                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                                    app.quit_confirm = false;
                                }
                                _ => {}
                            }
                        // Ctrl-C at ANY moment asks before quitting — in raw
                        // mode it arrives as Char('c') + CONTROL, not SIGINT
                        } else if key.modifiers.contains(KeyModifiers::CONTROL)
                            && key.code == KeyCode::Char('c')
                        {
                            app.quit_confirm = true;
                        } else {
                        match key.code {
                            KeyCode::Enter => match &app.screen {
                                Screen::Connect => {
                                    let input = app.input.clone();
                                    match trust::connect_stage1(&input).await {
                                        Err(e) => app.error = Some(e),
                                        Ok(trust::ConnectOutcome::RateLimited { retry_after_secs }) => {
                                            app.error = None;
                                            app.screen = Screen::Cooldown {
                                                seconds_left: retry_after_secs,
                                                total: retry_after_secs,
                                            };
                                        }
                                        Ok(trust::ConnectOutcome::Stage(stage)) => {
                                            app.host_label = stage.label.clone();
                                            match trust::evaluate(&stage.label, &stage.fingerprint) {
                                                // pinned & matching: connect silently
                                                TrustState::Trusted => {
                                                    app.trusted_fingerprint =
                                                        Some(stage.fingerprint.clone());
                                                    match trust::verify_possession(stage).await {
                                                        Err(e) => {
                                                            app.error = Some(e);
                                                            app.screen = Screen::Connect;
                                                        }
                                                        Ok((w, r)) => {
                                                            spawn_reader(r, msg_tx.clone());
                                                            writer = Some(w);
                                                            app.error = None;
                                                            app.messages.clear();
                                                            app.pending_dms.clear();
                                                            app.screen = Screen::IdentityMenu;
                                                        }
                                                    }
                                                }
                                                // first contact or changed key: ask the user
                                                state @ (TrustState::New(_) | TrustState::Changed(_)) => {
                                                    let changed =
                                                        matches!(state, TrustState::Changed(_));
                                                    let fp = match &state {
                                                        TrustState::New(fp) | TrustState::Changed(fp) => fp.clone(),
                                                        _ => unreachable!(),
                                                    };
                                                    pending_stage = Some(stage);
                                                    app.error = None;
                                                    app.screen = Screen::Trust { fingerprint: fp, changed };
                                                }
                                            }
                                        }
                                    }
                                }
                                Screen::RegisterName => {
                                    let prefix = app.input.trim().to_string();
                                    // mirror the server-side validation
                                    let valid = auth_pq::server::UserRegistry::validate_prefix(&prefix).is_ok();
                                    if valid {
                                        app.prefix = prefix;
                                        app.input.clear();
                                        app.error = None;
                                        app.screen =
                                            Screen::Password { mode: PasswordMode::Set };
                                    } else {
                                        app.error = Some(
                                            "invalid prefix — use [A-Za-z0-9_-], max 25 chars"
                                                .into(),
                                        );
                                    }
                                }
                                Screen::Username => {
                                    let name = app.input.trim().to_string();
                                    if auth_pq::is_valid_username(&name) {
                                        let id_file = id_file_path(&name);
                                        if !id_file.exists() {
                                            app.error = Some(format!(
                                                "no key file '{}' in this directory — register first",
                                                id_file.display()
                                            ));
                                        } else {
                                            app.username = name;
                                            app.input.clear();
                                            app.error = None;
                                            app.screen = Screen::Password { mode: PasswordMode::Unlock };
                                        }
                                    } else {
                                        app.error =
                                            Some("use [A-Za-z0-9_-] only (max 32 chars)".into());
                                    }
                                }
                                Screen::Password { mode } => {
                                    let pass = std::mem::take(&mut app.input);
                                    match mode {
                                        PasswordMode::Set => {
                                            if pass.is_empty() {
                                                app.error = Some("passphrase must not be empty".into());
                                            } else {
                                                app.pending_password = Some(pass);
                                                app.error = None;
                                                app.screen =
                                                    Screen::Password { mode: PasswordMode::Confirm };
                                            }
                                        }
                                        PasswordMode::Confirm => {
                                            if Some(&pass) == app.pending_password.as_ref() {
                                                // generate the identity keypair now
                                                match client::generate_key() {
                                                    Ok(generated) => {
                                                        keys = Some(generated);
                                                        app.error = None;
                                                        // ask the server to register this key;
                                                        // the username comes back assigned
                                                        let hello = ClientMsg::Hello {
                                                            mode: HelloMode::Register,
                                                            username: Some(app.prefix.clone()),
                                                            public_key: client::export_public_key(
                                                                keys.as_ref().unwrap(),
                                                                "register",
                                                            ),
                                                        };
                                                        if let Some(w) = writer.as_mut() {
                                                            send_msg(w, &hello).await.ok();
                                                            app.screen = Screen::Connecting {
                                                                status: "registering — the server is assigning your username...".into(),
                                                            };
                                                        } else {
                                                            app.error =
                                                                Some("not connected".into());
                                                            app.screen = Screen::Connect;
                                                        }
                                                    }
                                                    Err(e) => {
                                                        app.error = Some(format!(
                                                            "key generation failed: {e}"
                                                        ));
                                                    }
                                                }
                                            } else {
                                                app.pending_password = None;
                                                app.error =
                                                    Some("passphrases do not match".into());
                                                app.screen =
                                                    Screen::Password { mode: PasswordMode::Set };
                                            }
                                        }
                                        PasswordMode::Unlock => {
                                            let id_file = id_file_path(&app.username);
                                            match client::read_key_from_file(&id_file, &pass) {
                                                Ok(loaded) => {
                                                    keys = Some(loaded);
                                                    app.error = None;
                                                    let hello = ClientMsg::Hello {
                                                        mode: HelloMode::Login,
                                                        username: Some(app.username.clone()),
                                                        public_key: client::export_public_key(
                                                            keys.as_ref().unwrap(),
                                                            &app.username,
                                                        ),
                                                    };
                                                    if let Some(w) = writer.as_mut() {
                                                        send_msg(w, &hello).await.ok();
                                                        app.screen = Screen::Connecting {
                                                            status: "logging in — proving your identity...".into(),
                                                        };
                                                    } else {
                                                        app.error = Some("not connected".into());
                                                        app.screen = Screen::Connect;
                                                    }
                                                }
                                                Err(_) => {
                                                    app.error = Some(
                                                        "wrong passphrase or corrupted key file"
                                                            .into(),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                Screen::Connecting { .. } => {
                                    if app.error.is_some() {
                                        // fatal handshake error: start over
                                        reset_session(&mut app, &mut keys, &mut session_key, &mut room_key, &mut writer);
                                        app.input.clear();
                                        app.screen = Screen::Connect;
                                    }
                                }
                                Screen::RoomMenu { selected } => {
                                    // the server only ever lists rooms this
                                    // user may join — no locked entries exist
                                    let Some(room) = app.rooms.get(*selected).cloned() else {
                                        continue;
                                    };
                                    app.error = None;
                                    if let Some(w) = writer.as_mut() {
                                        send_msg(w, &ClientMsg::Join { room: room.name })
                                            .await.ok();
                                    }
                                }
                                Screen::Chat => {
                                    let msg = std::mem::take(&mut app.input);
                                    if msg.is_empty() {
                                        continue;
                                    }
                                    if msg == "/quit" || msg == "/exit" {
                                        if let Some(w) = writer.as_mut() {
                                            send_msg(w, &ClientMsg::Quit).await.ok();
                                        }
                                        app.should_quit = true;
                                    } else if msg == "/rooms" {
                                        if let Some(w) = writer.as_mut() {
                                            send_msg(w, &ClientMsg::Rooms).await.ok();
                                        }
                                    } else if msg == "/leave" {
                                        if let Some(w) = writer.as_mut() {
                                            send_msg(w, &ClientMsg::Leave).await.ok();
                                        }
                                    } else if msg == "/help" {
                                        app.messages.push(ChatLine::server(
                                            Level::Warn,
                                            "commands: /rooms /leave /dm <user> /accept <user> /decline <user> /quit",
                                        ));
                                    } else if let Some(arg) = msg.strip_prefix("/dm ") {
                                        let target = arg.trim().to_string();
                                        if auth_pq::is_valid_username(&target) {
                                            if let Some(w) = writer.as_mut() {
                                                send_msg(w, &ClientMsg::DmRequest { username: target.clone() }).await.ok();
                                            }
                                            let me = if app.username.is_empty() {
                                                "you".to_string()
                                            } else {
                                                app.username.clone()
                                            };
                                            app.messages
                                                .push(ChatLine::user(&me, app.self_verified, format!("/dm {target}")));
                                        } else {
                                            app.messages.push(ChatLine::server(
                                                Level::Warn,
                                                "usage: /dm <prefix-NNNNNN> — request a private chat",
                                            ));
                                        }
                                    } else if let Some(arg) = msg.strip_prefix("/accept ") {
                                        let from = arg.trim().to_string();
                                        if let Some(w) = writer.as_mut() {
                                            send_msg(w, &ClientMsg::DmRespond { from: from.clone(), accept: true }).await.ok();
                                        }
                                        let me = if app.username.is_empty() {
                                            "you".to_string()
                                        } else {
                                            app.username.clone()
                                        };
                                        app.messages
                                            .push(ChatLine::user(&me, app.self_verified, format!("/accept {from}")));
                                    } else if let Some(arg) = msg.strip_prefix("/decline ") {
                                        let from = arg.trim().to_string();
                                        if let Some(w) = writer.as_mut() {
                                            send_msg(w, &ClientMsg::DmRespond { from: from.clone(), accept: false }).await.ok();
                                        }
                                        app.pending_dms.retain(|u| u != &from);
                                        let me = if app.username.is_empty() {
                                            "you".to_string()
                                        } else {
                                            app.username.clone()
                                        };
                                        app.messages
                                            .push(ChatLine::user(&me, app.self_verified, format!("/decline {from}")));
                                    } else if msg.starts_with('/') {
                                        app.messages.push(ChatLine::server(
                                            Level::Warn,
                                            "unknown command — try /help",
                                        ));
                                    } else {
                                        match (room_key.as_ref(), writer.as_mut()) {
                                            (Some(rk), Some(w)) => {
                                                let body = rk.seal(msg.as_bytes())?;
                                                send_msg(w, &ClientMsg::Message { body }).await.ok();
                                            }
                                            _ => {
                                                app.messages.push(ChatLine::server(
                                                    Level::Warn,
                                                    "join a room before talking",
                                                ));
                                            }
                                        }
                                    }
                                }
                                Screen::Trust { .. } | Screen::IdentityMenu | Screen::Cooldown { .. } => {}
                            },
                            KeyCode::Up => {
                                if let Screen::RoomMenu { selected } = &mut app.screen {
                                    *selected = selected
                                        .saturating_sub(1)
                                        .min(app.rooms.len().saturating_sub(1));
                                } else if matches!(app.screen, Screen::Username)
                                    && !app.key_files.is_empty()
                                {
                                    // the login screen's key list: move the
                                    // highlight and pre-fill the username field
                                    app.key_selected = app.key_selected.saturating_sub(1);
                                    app.input =
                                        username_of_key_file(&app.key_files[app.key_selected])
                                            .to_string();
                                }
                            }
                            KeyCode::Down => {
                                if let Screen::RoomMenu { selected } = &mut app.screen {
                                    *selected =
                                        (*selected + 1).min(app.rooms.len().saturating_sub(1));
                                } else if matches!(app.screen, Screen::Username)
                                    && !app.key_files.is_empty()
                                {
                                    app.key_selected = (app.key_selected + 1)
                                        .min(app.key_files.len() - 1);
                                    app.input =
                                        username_of_key_file(&app.key_files[app.key_selected])
                                            .to_string();
                                }
                            }
                            KeyCode::Esc => {
                                match &app.screen {
                                    Screen::Connecting { .. } => {
                                        drop_writer(&mut writer).await;
                                        reset_session(&mut app, &mut keys, &mut session_key, &mut room_key, &mut writer);
                                        app.screen = Screen::Connect;
                                    }
                                    Screen::Trust { .. } => {
                                        pending_stage = None;
                                        app.error =
                                            Some("connection aborted — server not trusted".into());
                                        app.screen = Screen::Connect;
                                    }
                                    Screen::IdentityMenu | Screen::RegisterName => {
                                        if matches!(&app.screen, Screen::RegisterName) {
                                            app.screen = Screen::IdentityMenu;
                                        } else {
                                            drop_writer(&mut writer).await;
                                            reset_session(&mut app, &mut keys, &mut session_key, &mut room_key, &mut writer);
                                            app.screen = Screen::Connect;
                                        }
                                    }
                                    Screen::Cooldown { .. } => {
                                        app.screen = Screen::Connect;
                                    }
                                    _ => {}
                                }
                            }
                            KeyCode::Char(c) => match &app.screen {
                                Screen::Connect
                                | Screen::RegisterName
                                | Screen::Username
                                | Screen::Password { .. }
                                | Screen::Chat => app.input.push(c),
                                // the SSH-style trust prompt: y = trust, n = abort
                                Screen::Trust { .. } => {
                                    if c == 'y' || c == 'Y' {
                                        if let Some(stage) = pending_stage.take() {
                                            let fp = stage.fingerprint.clone();
                                            let label = stage.label.clone();
                                            trust::save(&label, &fp);
                                            app.trusted_fingerprint = Some(fp);
                                            match trust::verify_possession(stage).await {
                                                Err(e) => {
                                                    app.error = Some(e);
                                                    app.screen = Screen::Connect;
                                                }
                                                Ok((w, r)) => {
                                                    spawn_reader(r, msg_tx.clone());
                                                    writer = Some(w);
                                                    app.error = None;
                                                    app.messages.clear();
                                                    app.pending_dms.clear();
                                                    app.screen = Screen::IdentityMenu;
                                                }
                                            }
                                        }
                                    } else if c == 'n' || c == 'N' {
                                        pending_stage = None;
                                        app.error = Some(
                                            "connection aborted — server not trusted".into(),
                                        );
                                        app.screen = Screen::Connect;
                                    }
                                }
                                Screen::IdentityMenu => {
                                    if c == 'r' || c == 'R' {
                                        app.input.clear();
                                        app.error = None;
                                        app.screen = Screen::RegisterName;
                                    } else if c == 'l' || c == 'L' {
                                        app.input.clear();
                                        app.error = None;
                                        // scan the directory so the login
                                        // screen can list and pick key files
                                        app.key_files = list_key_files();
                                        app.key_selected = 0;
                                        app.screen = Screen::Username;
                                    }
                                }
                                Screen::RoomMenu { .. } | Screen::Connecting { .. } | Screen::Cooldown { .. } => {}
                            },
                            KeyCode::Backspace => {
                                app.input.pop();
                            }
                            _ => {}
                        }
                        }
                    }
                }
            }

            // 2. Incoming messages from the server
            result = msg_rx.recv() => {
                match result {
                    Ok(msg) => match msg {
                        ServerMsg::HostIdentity { .. } | ServerMsg::HostProof { .. } => {
                            // handled inline during the trust exchange
                        }
                        ServerMsg::RateLimited { retry_after_secs, reason } => {
                            reset_session(&mut app, &mut keys, &mut session_key, &mut room_key, &mut writer);
                            app.error = Some(reason);
                            app.screen = Screen::Cooldown {
                                seconds_left: retry_after_secs,
                                total: retry_after_secs,
                            };
                        }
                        ServerMsg::Challenge { nonce, ciphertext } => {
                            let Some(k) = keys.as_ref() else { continue };
                            let Ok(nonce) = <[u8; 32]>::try_from(B64.decode(&nonce).unwrap()) else {
                                continue;
                            };
                            let Ok(ct) = B64.decode(&ciphertext) else { continue };
                            let proof = client::answer_challenge(k, &ct, &nonce)?;
                            if let Some(w) = writer.as_mut() {
                                send_msg(w, &ClientMsg::Proof { proof: B64.encode(proof) }).await.ok();
                            }
                            if let Screen::Connecting { status } = &mut app.screen {
                                *status = "challenge answered, awaiting session key...".into();
                            }
                        }
                        ServerMsg::Registered { username } => {
                            // persist the key files under the assigned name
                            let stored = match (keys.as_ref(), app.pending_password.as_ref()) {
                                (Some(k), Some(pass)) => {
                                    client::store_key_in_file(pass, &username, k)
                                        .and_then(|_| client::save_public_key(&username, k))
                                        .map(|_| ())
                                }
                                _ => Err(auth_pq::AuthError::BadPassword),
                            };
                            match stored {
                                Ok(()) => {
                                    app.username = username.clone();
                                    app.pending_password = None;
                                    if let Screen::Connecting { status } = &mut app.screen {
                                        *status = format!(
                                            "registered as {username} — awaiting session key..."
                                        );
                                    }
                                }
                                Err(e) => {
                                    app.error = Some(format!(
                                        "could not store identity file: {e}"
                                    ));
                                }
                            }
                        }
                        ServerMsg::Session { tier, key, wrapped } => {
                            let Some(k) = keys.as_ref() else { continue };
                            session_key = Some(match tier {
                                Tier::Authorized => {
                                    // decapsulate the KEM secret (KEK), then
                                    // unwrap the authorized session key
                                    let ct = auth_pq::MlKem768Ciphertext::try_from_slice(
                                        &B64.decode(&key)?,
                                    )?;
                                    let kek = SessionKey::from_bytes(
                                        k.dec_key.decapsulate(&ct).as_bytes(),
                                    )?;
                                    let wrapped = wrapped
                                        .ok_or("authorized session without a wrapped key")?;
                                    let WrappedKey { nonce, ciphertext } = wrapped;
                                    SessionKey::from_bytes(
                                        &kek.unwrap(&nonce, &ciphertext)?,
                                    )?
                                }
                                Tier::Guest => SessionKey::from_bytes(&B64.decode(&key)?)?,
                            });
                            app.self_verified = tier == Tier::Authorized;
                            if let Screen::Connecting { status } = &mut app.screen {
                                *status = "session key ready, loading rooms...".into();
                            }
                        }
                        ServerMsg::Rooms { rooms } => {
                            app.rooms = rooms;
                            app.screen = Screen::RoomMenu { selected: 0 };
                        }
                        ServerMsg::VerifiedChanged { username, verified } => {
                            if username == app.username {
                                app.self_verified = verified;
                                app.messages.push(ChatLine::server(
                                    if verified { Level::Ok } else { Level::Warn },
                                    if verified {
                                        "you are now verified".to_string()
                                    } else {
                                        "your verified status was revoked".to_string()
                                    },
                                ));
                            }
                            // member lists: refresh every cached room without
                            // leaving the current chat view
                            for room in &mut app.rooms {
                                if room.authorized.iter().any(|u| u == &username) {
                                    if verified {
                                        room.unverified.retain(|u| u != &username);
                                    } else if !room.unverified.iter().any(|u| u == &username) {
                                        room.unverified.push(username.clone());
                                    }
                                }
                            }
                        }
                        ServerMsg::RoomData { name, wrapped_key, history } => {
                            let Some(sk) = session_key.as_ref() else { continue };
                            let WrappedKey { nonce, ciphertext } = wrapped_key;
                            let material = sk.unwrap(&nonce, &ciphertext)?;
                            room_key = Some(SessionKey::from_bytes(&material)?);
                            // decrypt the chat content we already have
                            let mut lines = Vec::with_capacity(history.len());
                            for stored in history {
                                let text = match room_key.as_ref().unwrap().open(&stored.body) {
                                    Ok(raw) => String::from_utf8_lossy(&raw).into_owned(),
                                    Err(_) => "<unable to decrypt>".to_string(),
                                };
                                lines.push(chat_line(&stored.from, stored.verified, &text));
                            }
                            app.messages = lines;
                            app.current_room = Some(name);
                            app.screen = Screen::Chat;
                        }
                        ServerMsg::Chat { room, from, verified, body } => {
                            let in_room = app.current_room.as_deref() == Some(room.as_str());
                            if !(in_room && room_key.is_some()) {
                                continue;
                            }
                            let text = match room_key.as_ref().unwrap().open(&body) {
                                Ok(raw) => String::from_utf8_lossy(&raw).into_owned(),
                                Err(_) => "<unable to decrypt>".to_string(),
                            };
                            app.messages.push(chat_line(&from, verified, &text));
                        }
                        ServerMsg::DmRequestSent { to, queued } => {
                            if queued {
                                app.messages.push(ChatLine::server(
                                    Level::Warn,
                                    format!("DM request to {to} queued — delivered when they connect"),
                                ));
                            } else {
                                app.messages.push(ChatLine::server(
                                    Level::Ok,
                                    format!("DM request delivered to {to}"),
                                ));
                            }
                        }
                        ServerMsg::DmRequestIncoming { from } => {
                            if !app.pending_dms.contains(&from) {
                                app.pending_dms.push(from.clone());
                            }
                            app.messages.push(ChatLine::server(
                                Level::Ok,
                                format!("DM request from {from} — /accept {from} or /decline {from}"),
                            ));
                        }
                        ServerMsg::DmRequestAccepted { room, peer } => {
                            app.pending_dms.retain(|u| u != &peer);
                            app.messages.push(ChatLine::server(
                                Level::Ok,
                                format!("DM with {peer} ready — joining {room}"),
                            ));
                            if let Some(w) = writer.as_mut() {
                                send_msg(w, &ClientMsg::Join { room }).await.ok();
                            }
                        }
                        ServerMsg::DmRequestDeclined { peer } => {
                            app.pending_dms.retain(|u| u != &peer);
                            app.messages.push(ChatLine::server(
                                Level::Warn,
                                format!("{peer} declined your DM request"),
                            ));
                        }
                        ServerMsg::Error { message } => {
                            if matches!(app.screen, Screen::Chat | Screen::RoomMenu { .. }) {
                                app.messages.push(ChatLine::server(Level::Err, message.clone()));
                            }
                            app.error = Some(message);
                        }
                        ServerMsg::ServerShutdown { reason } => {
                            // the whole server is going down, not just this
                            // connection — show the reason, then the follow-up
                            // Goodbye returns to the connect screen
                            let text = format!("server shutting down: {reason}");
                            if matches!(app.screen, Screen::Chat | Screen::RoomMenu { .. }) {
                                app.messages.push(ChatLine::server(Level::Warn, text.clone()));
                            }
                            app.error = Some(text);
                        }
                        ServerMsg::Goodbye => {
                            if !app.should_quit && !matches!(app.screen, Screen::Connect) {
                                // the server dropped us: back to the connect screen
                                reset_session(&mut app, &mut keys, &mut session_key, &mut room_key, &mut writer);
                                // keep a more specific error set by ServerShutdown
                                // or the reader's connection-lost notice
                                if app.error.is_none() {
                                    app.error = Some("server closed the connection".into());
                                }
                                app.screen = Screen::Connect;
                            }
                        }
                    },
                    Err(broadcast::error::RecvError::Closed) => app.should_quit = true,
                    Err(broadcast::error::RecvError::Lagged(_)) => {} // dropped some; keep going
                }
            }

            // 3. Cooldown countdown: tick once per second while cooling down
            _ = tokio::time::sleep(Duration::from_secs(1)),
              if matches!(app.screen, Screen::Cooldown { .. }) => {
                if let Screen::Cooldown { seconds_left, .. } = &mut app.screen {
                    *seconds_left = seconds_left.saturating_sub(1);
                    if *seconds_left == 0 {
                        app.screen = Screen::Connect;
                    }
                }
            }
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{chat_line, id_file_path};
    use crate::tui::{Level, LineKind};
    use crate::trust;

    #[test]
    fn participant_lines_are_user_lines() {
        let line = chat_line("alice", true, "hi");
        assert!(matches!(
            line.kind,
            LineKind::User { ref name, verified: true } if name == "alice"
        ));
        assert_eq!(line.text, "hi");
    }

    #[test]
    fn unverified_participants_carry_the_flag() {
        let line = chat_line("bob", false, "hi");
        assert!(matches!(
            line.kind,
            LineKind::User { verified: false, .. }
        ));
    }

    #[test]
    fn join_notices_are_success_server_lines() {
        let line = chat_line("server", true, "*** alice joined general ***");
        assert!(matches!(line.kind, LineKind::Server(Level::Ok)));
    }

    #[test]
    fn id_file_path_follows_auth_pq_convention() {
        assert_eq!(
            id_file_path("user-123456"),
            std::path::PathBuf::from("user-123456.key")
        );
    }

    #[test]
    fn key_file_listing_is_sorted_and_filtered() {
        let dir = std::env::temp_dir().join(format!(
            "zajil_client_keys_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["b.key", "a.key", "notes.txt", "x.pub"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        assert_eq!(super::list_key_files_in(&dir), vec!["a.key", "b.key"]);
        // a missing directory yields an empty list, not a panic
        assert!(super::list_key_files_in(&dir.join("missing")).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn usernames_strip_the_key_extension() {
        use crate::tui::username_of_key_file;
        assert_eq!(username_of_key_file("dawood-372766.key"), "dawood-372766");
        assert_eq!(username_of_key_file("oddname"), "oddname");
    }

    #[test]
    fn user_colors_are_stable_per_name() {
        use crate::tui::user_color;
        assert_eq!(user_color("dawood-000001"), user_color("dawood-000001"));
        // the palette has 10 entries — a couple of names must differ
        let a = user_color("alice");
        let mut different = false;
        for name in ["bob", "carol", "dave", "dawood-000000", "user-999999"] {
            if user_color(name) != a {
                different = true;
                break;
            }
        }
        assert!(different, "palette never varies across names");
    }

    #[test]
    fn trust_module_re_exports_usable_defaults() {
        assert_eq!(trust::DEFAULT_PORT, 6060);
        assert_eq!(trust::KNOWN_HOSTS_FILE, "zajil_known_hosts");
    }
}
