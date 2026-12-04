//! Client-side trust handling — the SSH `known_hosts` analogue plus the
//! server-address parsing for the configurable connect screen.
//!
//! Trust model (exactly like SSH):
//!
//! - The server presents its ML-KEM-768 host key and an `SHA256:`
//!   fingerprint as the first message of every connection.
//! - **First contact**: the fingerprint is shown and the user is asked
//!   whether to trust the server. Accepting stores the fingerprint in
//!   `zajil_known_hosts` (trust on first use).
//! - **Later contacts**: a matching fingerprint connects silently.
//! - **Changed fingerprint**: a loud warning (possible man-in-the-middle)
//!   and an explicit accept-new-key decision.
//! - Presenting the key is not enough: the client encapsulates a fresh
//!   secret against the presented key and the server must prove
//!   possession (`auth_pq::host`), so a copied-down public key is
//!   useless.
//!
//! Identity files (`<user-NNNNNN>.key`) live in the working directory
//! (auth_pq convention); `zajil_known_hosts` follows the same convention.

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use auth_pq::MlKem768EncapKey;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;
use zajil_proto::{ClientMsg, ServerMsg};

/// The client's pinned server fingerprints (SSH `known_hosts` analogue).
pub const KNOWN_HOSTS_FILE: &str = "zajil_known_hosts";
/// Default port when the user types an address without one.
pub const DEFAULT_PORT: u16 = 6060;
/// Timeout for one round of the host-identity exchange.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the trust decision can end up.
pub enum TrustState {
    /// Fingerprint matches the pinned one — connect silently.
    Trusted,
    /// First contact with this host: ask the user (TOFU).
    New(String),
    /// The host presents a DIFFERENT key than pinned: warn loudly.
    Changed(String),
}

/// Path of the known-hosts file: in the working directory unless
/// overridden by `$ZAJIL_KNOWN_HOSTS`.
pub fn known_hosts_path() -> PathBuf {
    std::env::var("ZAJIL_KNOWN_HOSTS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(KNOWN_HOSTS_FILE))
}

/// All pinned entries: `(host, fingerprint)`.
fn load_from(path: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(host), Some(fp)) if !host.starts_with('#') => {
                    Some((host.to_string(), fp.to_string()))
                }
                _ => None,
            }
        })
        .collect()
}

/// Look up the pinned fingerprint for `host`, if any.
#[allow(dead_code)]
pub fn lookup(host: &str) -> Option<String> {
    lookup_from(&known_hosts_path(), host)
}

pub fn lookup_from(path: &Path, host: &str) -> Option<String> {
    load_from(path)
        .into_iter()
        .find(|(h, _)| h == host)
        .map(|(_, fp)| fp)
}

/// Pin (or update) the fingerprint for `host`.
pub fn save(host: &str, fingerprint: &str) {
    save_from(&known_hosts_path(), host, fingerprint);
}

pub fn save_from(path: &Path, host: &str, fingerprint: &str) {
    let mut entries: Vec<(String, String)> = load_from(path)
        .into_iter()
        .filter(|(h, _)| h != host)
        .collect();
    entries.push((host.to_string(), fingerprint.to_string()));
    let body: String = entries
        .iter()
        .map(|(h, fp)| format!("{h} {fp}\n"))
        .collect();
    std::fs::write(path, body).ok();
}

/// Forget a pinned host (e.g. after an explicit un-trust).
#[allow(dead_code)]
pub fn remove(host: &str) {
    remove_from(&known_hosts_path(), host);
}

#[allow(dead_code)]
pub fn remove_from(path: &Path, host: &str) {
    let entries: Vec<(String, String)> = load_from(path)
        .into_iter()
        .filter(|(h, _)| h != host)
        .collect();
    let body: String = entries
        .iter()
        .map(|(h, fp)| format!("{h} {fp}\n"))
        .collect();
    std::fs::write(path, body).ok();
}

/// Evaluate a presented fingerprint against the pinned state.
pub fn evaluate(host: &str, fingerprint: &str) -> TrustState {
    evaluate_from(&known_hosts_path(), host, fingerprint)
}

pub fn evaluate_from(path: &Path, host: &str, fingerprint: &str) -> TrustState {
    match lookup_from(path, host) {
        None => TrustState::New(fingerprint.to_string()),
        Some(pinned) if pinned == fingerprint => TrustState::Trusted,
        Some(_) => TrustState::Changed(fingerprint.to_string()),
    }
}

// ---------------------------------------------------------------------------
// address parsing
// ---------------------------------------------------------------------------

/// Parse what the user typed on the connect screen into
/// `(label, socket address)`. An address without a port gets the
/// default port 6060.
///
/// # Errors
///
/// A human-readable message when the input cannot be resolved.
pub fn parse_address(input: &str) -> Result<(String, std::net::SocketAddr), String> {
    let raw = input.trim();
    let candidate = if raw.is_empty() {
        format!("127.0.0.1:{DEFAULT_PORT}")
    } else if raw.rfind(':').is_some() {
        raw.to_string()
    } else {
        format!("{raw}:{DEFAULT_PORT}")
    };

    let mut addrs = match candidate.to_socket_addrs() {
        Ok(addrs) => addrs,
        Err(_) => {
            return Err(format!(
                "cannot resolve '{candidate}' (use host or host:port)"
            ))
        }
    };
    match addrs.next() {
        Some(addr) => Ok((candidate, addr)),
        None => Err(format!("'{candidate}' did not resolve to any address")),
    }
}

// ---------------------------------------------------------------------------
// stage 1 of connecting: host identity + possession proof
// ---------------------------------------------------------------------------

/// Outcome of stage 1: either the host-identity handshake succeeded, or
/// the server refused our IP (cooldown) before presenting any identity.
pub enum ConnectOutcome {
    Stage(Stage1),
    /// The server put our IP in cooldown; `retry_after_secs` drives the
    /// client's countdown screen.
    RateLimited { retry_after_secs: u64 },
}

/// Everything learned before the user identifies themselves.
pub struct Stage1 {
    /// `host:port` as typed (the known_hosts key).
    pub label: String,
    pub writer: OwnedWriteHalf,
    pub reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    pub fingerprint: String,
    pub host_key: MlKem768EncapKey,
}

/// Connect, receive the server's host identity. The caller then renders
/// the trust decision ([`TrustState`]) and, on acceptance, calls
/// [`verify_possession`].
pub async fn connect_stage1(input: &str) -> Result<ConnectOutcome, String> {
    let (label, addr) = parse_address(input)?;
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timed out (5s)".to_string())?
        .map_err(|e| format!("connect to {label} failed: {e}"))?;

    let (reader, writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // the server's FIRST message is its host identity
    let line = read_line_timed(&mut reader).await?;
    let msg: ServerMsg = serde_json::from_str(line.trim())
        .map_err(|_| "server did not speak the Zajil protocol".to_string())?;
    let ServerMsg::HostIdentity {
        algorithm,
        public_key,
        fingerprint,
    } = msg
    else {
        // a cooling-down IP is refused before any host identity is sent
        let ServerMsg::RateLimited { retry_after_secs, .. } = msg else {
            return Err("expected the server's host identity first".into());
        };
        return Ok(ConnectOutcome::RateLimited { retry_after_secs });
    };
    if algorithm != auth_pq::host::HOST_ALGORITHM {
        return Err(format!("unsupported host key algorithm '{algorithm}'"));
    }
    if !fingerprint.starts_with("SHA256:") {
        return Err("malformed host key fingerprint".into());
    }
    let host_key = auth_pq::host::parse_host_public_key(&public_key)
        .map_err(|_| "malformed host public key".to_string())?;

    Ok(ConnectOutcome::Stage(Stage1 {
        label,
        writer,
        reader,
        fingerprint,
        host_key,
    }))
}

/// After the user chose to trust (or a pinned fingerprint matched):
/// make the server prove it actually HOLDS the host key. Returns the
/// still-open halves of the connection.
pub async fn verify_possession(stage: Stage1) -> Result<(OwnedWriteHalf, BufReader<tokio::net::tcp::OwnedReadHalf>), String> {
    let Stage1 {
        mut writer,
        mut reader,
        host_key,
        ..
    } = stage;

    let challenge = auth_pq::host::client_encapsulate(&host_key)
        .map_err(|e| format!("host challenge failed: {e}"))?;
    let msg = ClientMsg::HostChallenge {
        ciphertext: B64.encode(&challenge.ciphertext),
        nonce: B64.encode(challenge.nonce),
    };
    writer
        .write_all(serde_json::to_string(&msg).unwrap().as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.write_all(b"\n").await.map_err(|e| e.to_string())?;

    let line = read_line_timed(&mut reader).await?;
    let msg: ServerMsg = serde_json::from_str(line.trim())
        .map_err(|_| "server did not answer the host challenge".to_string())?;
    let ServerMsg::HostProof { proof } = msg else {
        return Err("expected the server's host proof".into());
    };
    let proof = B64.decode(&proof).map_err(|_| "malformed host proof".to_string())?;
    if !auth_pq::host::verify_host_proof(&challenge.expected_proof, &proof) {
        // SSH refuses hard here, and so do we.
        return Err(
            "server failed to prove possession of its host key — refusing to continue"
                .into(),
        );
    }
    Ok((writer, reader))
}

/// Read one line with the handshake timeout.
async fn read_line_timed(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<String, String> {
    let mut line = String::new();
    tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| "timed out waiting for the server".to_string())?
        .map_err(|e| format!("connection lost: {e}"))?;
    if line.is_empty() {
        return Err("server closed the connection before identifying itself".into());
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_parsing() {
        // bare host → default port, label normalized
        let (label, addr) = parse_address("127.0.0.1").unwrap();
        assert_eq!(label, "127.0.0.1:6060");
        assert_eq!(addr.port(), 6060);

        let (label, addr) = parse_address(" localhost ").unwrap();
        assert_eq!(label, "localhost:6060");
        assert_eq!(addr.port(), 6060);

        // explicit port wins
        let (label, addr) = parse_address("127.0.0.1:7070").unwrap();
        assert_eq!(label, "127.0.0.1:7070");
        assert_eq!(addr.port(), 7070);
        let (label, addr) = parse_address("localhost:1").unwrap();
        assert_eq!(label, "localhost:1");
        assert_eq!(addr.port(), 1);

        // empty → default
        assert_eq!(parse_address("").unwrap().0, "127.0.0.1:6060");
        assert_eq!(parse_address("   ").unwrap().0, "127.0.0.1:6060");

        // garbage → error
        assert!(parse_address("not a host!").is_err());
    }

    #[test]
    fn known_hosts_roundtrip_and_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "zajil_trust_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_hosts");

        assert_eq!(lookup_from(&path, "a:1"), None);
        assert!(matches!(
            evaluate_from(&path, "a:1", "SHA256:aaa"),
            TrustState::New(_)
        ));

        save_from(&path, "a:1", "SHA256:aaa");
        save_from(&path, "b:2", "SHA256:bbb");
        assert_eq!(lookup_from(&path, "a:1").unwrap(), "SHA256:aaa");
        assert!(matches!(
            evaluate_from(&path, "a:1", "SHA256:aaa"),
            TrustState::Trusted
        ));

        // changed key is detected
        assert!(matches!(
            evaluate_from(&path, "a:1", "SHA256:zzz"),
            TrustState::Changed(_)
        ));

        // re-saving replaces the pinned value instead of appending
        save_from(&path, "a:1", "SHA256:ccc");
        assert_eq!(lookup_from(&path, "a:1").unwrap(), "SHA256:ccc");
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw.lines().count(), 2);
        assert!(raw.lines().all(|l| l.matches("a:1").count() <= 1));

        // removal works
        remove_from(&path, "a:1");
        assert_eq!(lookup_from(&path, "a:1"), None);
        assert_eq!(lookup_from(&path, "b:2").unwrap(), "SHA256:bbb");

        std::fs::remove_dir_all(&dir).ok();
    }
}
