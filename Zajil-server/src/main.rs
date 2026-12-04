//! Zajil server — post-quantum authenticated chat.
//!
//! Connection lifecycle (protocol v2):
//!
//! 1. On accept the server presents its **host identity** — a long-term
//!    ML-KEM-768 keypair created on first boot and persisted under
//!    `<data_dir>/host_identity/` (the sshd host-key analogue), with an
//!    SSH-style `SHA256:` fingerprint. The client decides whether to
//!    trust the server (trust-on-first-use, like SSH) and verifies the
//!    server actually holds the key.
//! 2. The client sends `Hello`: `Register` (no username — the server
//!    assigns a random `user-NNNNNN` bound to the presented key) or
//!    `Login` (an existing registered identity). Possession of the key
//!    is proven with a KEM challenge; **the identity is then locked for
//!    the whole session**.
//! 3. Tiers: an identity is *authorized* only when the admin has added
//!    it to the verified-users list (the registered key must match) —
//!    those receive the authorized session key encapsulated; everyone
//!    else is a guest. Registration alone does not grant trust.
//! 4. The server sends the room list; each room carries its authorized
//!    users, chat content and — where the user may join — its room key
//!    wrapped under that user's session key. Chat bodies are sealed
//!    under the room key; the server relays and stores them without
//!    seeing the plaintext.
//! 5. DM requests between registered users: delivered live when the
//!    peer is online, queued on disk otherwise; on accept the server
//!    creates a private `dm-NNNNNN` room with exactly the two
//!    participants.
//! 6. Per-IP abuse guard: >8 connections/60 s or 5 failed handshakes/
//!    5 min trips a cooldown (60 s, doubling per repeat violation within
//!    10 min, capped at 15 min). A cooling-down IP gets one
//!    `RateLimited` message and then every input is refused.
//!
//! The two session keys (authorized / guest) are generated at boot and
//! exist only in RAM — on the server and, after decapsulation, on the
//! client.

mod admin;
mod admin_tui;
mod dm;
mod logging;
mod net;
mod ratelimit;
#[cfg(test)]
mod tests;

mod state;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;

use colored_print::println_colored;
use logging::Level;


const DEFAULT_DATA_DIR: &str = "zajil_data";
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:6060";

pub(crate) fn error_ln(message: &str) {
    logging::push(Level::Err, format!("[-] {message}"));
}

pub(crate) fn warn_ln(message: &str) {
    logging::push(Level::Warn, format!("[!] {message}"));
}

pub(crate) fn succ_ln(message: &str) {
    logging::push(Level::Ok, format!("[+] {message}"));
}

pub(crate) fn info_ln(message: &str) {
    logging::push(Level::Ok, format!("[i] {message}"));
}

/// Admin console: a ratatui TUI (the same look as the client) whenever a
/// terminal is attached; a colored line console when stdout is piped
/// (tests, background runs). Both drive the same `admin_command`.
async fn run_admin_console(state: Arc<state::AppState>) {
    if std::io::stdout().is_terminal() {
        let fp = state.host.fingerprint.clone();
        if let Err(e) = admin_tui::run(state.clone(), fp).await {
            error_ln(&format!("admin tui failed: {e}"));
        }
        info_ln("shutting down by admin request");
        // graceful: every connected client gets ServerShutdown + Goodbye
        state.begin_shutdown("admin request");
        return;
    }

    // ---- legacy line console (piped IO) -----------------------------------
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        stdout.write_all(b"admin> ").await.ok();
        stdout.flush().await.ok();
        let Ok(Some(input)) = lines.next_line().await else {
            break; // stdin closed (e.g. server run without a console)
        };
        match admin::admin_command(&state, &input).await {
            admin::AdminReply::Quit => {
                info_ln("shutting down by admin request");
                // graceful: every connected client gets ServerShutdown + Goodbye
                state.begin_shutdown("admin request");
                break;
            }
            admin::AdminReply::Text { text, level } => {
                if !text.is_empty() {
                    stdout.write_all(text.as_bytes()).await.ok();
                    stdout.write_all(b"\n").await.ok();
                    let _ = level; // colors come from the event log echo
                }
            }
        }
    }
}

/// Watch for SIGINT (Ctrl-C) / SIGTERM and turn them into the same
/// graceful shutdown as an admin `/quit` — connected clients are notified
/// instead of seeing the TCP socket die under them.
async fn run_signal_watcher(state: Arc<state::AppState>) {
    #[cfg(unix)]
    let term = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
    if !state.is_shutting_down() {
        info_ln("shutting down on termination signal — notifying connected clients");
        state.begin_shutdown("server received a termination signal");
    }
}

#[tokio::main]
async fn main() {
    println_colored!(
        r" _____      _ _ _                                    
|__  /__ _ (_|_) |      ___  ___ _ ____   _____ _ __ 
  / // _` || | | |_____/ __|/ _ \ '__\ \ / / _ \ '__|
 / /| (_| || | | |_____\__ \  __/ |   \ V /  __/ |   
/____\__,_|/ |_|_|     |___/\___|_|    \_/ \___|_|   
         |__/                                        
"
    );

    // usage: zajil-server [data_dir] [listen_addr]
    let data_dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_DATA_DIR.into());
    let listen_addr = std::env::args()
        .nth(2)
        .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.into());

    let listener = match TcpListener::bind(&listen_addr).await {
        Ok(l) => {
            info_ln(&format!("binding to {listen_addr} done"));
            l
        }
        Err(error) => {
            error_ln(&format!("failed to bind {listen_addr}: {error}"));
            std::process::exit(1);
        }
    };

    let state = match state::AppState::new(&data_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error_ln(&format!("failed to load state from '{data_dir}': {e}"));
            std::process::exit(1);
        }
    };

    succ_ln("Zajil PQ chat server started");
    info_ln(&format!("data directory: {data_dir}"));
    info_ln(&format!(
        "host identity fingerprint: {}",
        state.host.fingerprint
    ));
    info_ln("  → clients are asked to trust this fingerprint on first contact (SSH-style)");
    let registered = state.registered_names().await;
    if registered.is_empty() {
        info_ln("registered users: (none yet — clients register on first connect)");
    } else {
        info_ln(&format!(
            "registered users ({}): {}",
            registered.len(),
            registered.join(", ")
        ));
    }
    let verified = state.verified_names().await;
    if verified.is_empty() {
        info_ln("verified users: (none yet — /verify <user> after they connect)");
    } else {
        info_ln(&format!("verified users: {}", verified.join(", ")));
    }
    info_ln("admin commands: /help /list /users /rooms /verify <user> [key] /unverify <user> /mkroom <name> <public|private> /auth <room> <user> /deauth <room> <user> /ratelimit /quit");
    info_ln("two session keys generated for this boot (authorized + guest), RAM only");
    info_ln("abuse guard: >8 conn/60s or 5 failed handshakes/5min ⇒ cooldown (60s, doubling, cap 15min)");

    tokio::spawn(run_admin_console(state.clone()));
    tokio::spawn(run_signal_watcher(state.clone()));
    if let Err(e) = net::serve(listener, state.clone()).await {
        error_ln(&format!("accept loop failed: {e}"));
    }

    // ---- graceful drain -----------------------------------------------------
    // Connections got their ServerShutdown + Goodbye; give them a moment
    // to finish the goodbye sequence before the process exits.
    if state.wait_for_drain(Duration::from_secs(5)).await {
        info_ln("all connections closed cleanly — goodbye");
    } else {
        warn_ln(&format!(
            "shutdown timeout with {} connection(s) still open — exiting anyway",
            state.active_conns()
        ));
    }
}
