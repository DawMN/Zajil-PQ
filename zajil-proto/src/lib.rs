//! Zajil wire protocol: the JSON message types exchanged as one JSON
//! object per `\n`-terminated line over TCP between the Zajil client and
//! the Zajil server.
//!
//! Shared by both binaries so the two sides can never drift apart. This
//! crate is deliberately dumb — plain serde data, no crypto and no IO.
//! All binary fields (keys, ciphertexts, nonces) travel as base64.
//!
//! Connection lifecycle (protocol v2):
//!
//! 1. On accept the server immediately sends [`ServerMsg::HostIdentity`]:
//!    its long-term ML-KEM-768 host key and an SSH-style fingerprint.
//!    The client decides whether to trust the server (trust-on-first-use,
//!    exactly like SSH `known_hosts`), then proves the server holds the
//!    key via [`ClientMsg::HostChallenge`] / [`ServerMsg::HostProof`].
//! 2. The client sends [`ClientMsg::Hello`]: either `Register` (the
//!    client sends its chosen name prefix — the server assigns a random
//!    `{prefix}-NNNNNN` name) or `Login` (an existing registered
//!    username).
//! 3. The server issues a KEM [`ServerMsg::Challenge`]; the client answers
//!    with a [`ClientMsg::Proof`] proving possession of the decapsulation
//!    key. The identity is then locked for the whole session.
//! 4. The server sends [`ServerMsg::Session`] (tier key) and the room
//!    list; chat bodies are sealed under per-room keys end-to-end.

use serde::{Deserialize, Serialize};

/// Which tier a connection was authenticated into.
///
/// - [`Tier::Authorized`]: the username is on the server's verified-users
///   list and proved possession of the registered private key. Receives
///   the *authorized* session key encapsulated (ML-KEM) — the SSH-style
///   trust path.
/// - [`Tier::Guest`]: everyone else. Receives the *guest* session key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Authorized,
    Guest,
}

/// What the client wants to do at handshake time.
///
/// - [`HelloMode::Register`]: no username yet — the server assigns a
///   random `user-NNNNNN` name bound to the presented key. If the key is
///   already registered, the same username is re-issued (identity
///   recovery after losing the local key *file*, not the key itself).
/// - [`HelloMode::Login`]: the username names an existing registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloMode {
    Register,
    Login,
}

/// One chat line as stored and sent: metadata in the clear, body sealed.
///
/// `body` is `base64(12-byte AES-GCM nonce || ciphertext)` produced by
/// `auth_pq::SessionKey::seal` under the *room key*, so room content is
/// unreadable without the key — including in the room's at-rest history.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub from: String,
    /// false → clients render the `[not verified]` badge
    pub verified: bool,
    pub body: String,
}

/// One room as it appears in the room list the server sends.
///
/// - `authorized`: usernames allowed into a private room (the per-room
///   authorized-keys store — the SSH `authorized_keys` analogue).
/// - `unverified`: which of those are NOT on the verified-users list.
/// - `may_join`: this client may join (room is public, or the user is
///   authorized for it).
/// - `wrapped_key` / `history`: only meaningful when `may_join` is true —
///   the room key AES-GCM-wrapped under *this client's* session key, and
///   the chat content as sealed bodies.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoomInfo {
    pub name: String,
    pub public: bool,
    pub authorized: Vec<String>,
    pub unverified: Vec<String>,
    pub may_join: bool,
    pub wrapped_key: Option<WrappedKey>,
    pub history: Vec<StoredMessage>,
}

/// AES-GCM-wrapped key material as delivered on the wire: base64 nonce
/// and ciphertext halves produced by `auth_pq::SessionKey::wrap`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WrappedKey {
    pub nonce: String,
    pub ciphertext: String,
}

/// Client → server messages (one JSON object per line).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Second message of every connection (after the host-identity
    /// exchange): identity + public key. `public_key` is the SSH-style
    /// line `ml-kem-768 <base64> <comment>`.
    ///
    /// - `Register`: `username` carries the user-chosen *prefix* (e.g.
    ///   `dawood`); the server assigns the full name `{prefix}-NNNNNN`
    ///   with a random number. `None` defaults to the `user` prefix.
    ///   The key-line comment is ignored.
    /// - `Login`: `username` is `Some(name)` and the key-line comment
    ///   must equal it.
    Hello {
        mode: HelloMode,
        username: Option<String>,
        public_key: String,
    },
    /// Reply to a `ServerMsg::Challenge`: base64 proof
    /// `SHA-256(shared_secret || nonce)` — proves possession of the
    /// decapsulation key.
    Proof { proof: String },
    /// Part of the host-identity handshake: the client encapsulated a
    /// fresh secret against the server's presented host key; the server
    /// must decapsulate and prove possession (`ServerMsg::HostProof`).
    HostChallenge { ciphertext: String, nonce: String },
    /// Ask the server to open a private DM room with a registered user.
    /// The request is delivered live if the peer is online, otherwise
    /// queued until they next connect.
    DmRequest { username: String },
    /// Accept or decline a DM request from `from` (received earlier as
    /// `ServerMsg::DmRequestIncoming`).
    DmRespond { from: String, accept: bool },
    /// Ask for the room list (also triggered by the client's `/rooms`).
    Rooms,
    /// Join a room; the server replies with `ServerMsg::RoomData`.
    Join { room: String },
    /// Leave the current room (client's `/leave`); the server replies
    /// with a fresh `Rooms`.
    Leave,
    /// Send a chat line to the current room. `body` is sealed under the
    /// room key (`SessionKey::seal`) — the server relays it without ever
    /// seeing the plaintext.
    Message { body: String },
    /// Politely disconnect.
    Quit,
}

/// Server → client messages (one JSON object per line).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// First message of every connection: the server's long-term host
    /// identity. `public_key` is the raw base64 encapsulation key,
    /// `fingerprint` an SSH-style `SHA256:<base64>` digest the client can
    /// pin (known_hosts).
    HostIdentity {
        algorithm: String,
        public_key: String,
        fingerprint: String,
    },
    /// Reply to a `ClientMsg::HostChallenge`: base64 proof
    /// `SHA-256(shared_secret || nonce)` proving the server actually
    /// holds the host key it presented (not just copied it).
    HostProof { proof: String },
    /// The client's IP exceeded the abuse limits and is cooling down.
    /// Sent immediately on connect; every input from that IP is refused
    /// and the connection closes right after. `retry_after_secs` is what
    /// clients render as a countdown.
    RateLimited {
        retry_after_secs: u64,
        reason: String,
    },
    /// Recoverable problem or the reason for an imminent drop.
    Error { message: String },
    /// ML-KEM challenge for the presented key: encapsulation-key
    /// ciphertext plus the nonce bound into the proof. Sent on both the
    /// register and the login path — the answer locks the session
    /// identity. Encapsulation failure here → the server drops.
    Challenge { nonce: String, ciphertext: String },
    /// Registration (or key-based identity recovery) succeeded; this is
    /// the username the server assigned to the presented key.
    Registered { username: String },
    /// The session key for this connection, per tier:
    /// - `Authorized`: `key` is the base64 ML-KEM ciphertext of a fresh
    ///   KEM secret; `wrapped` is that secret (used as a KEK) encrypting
    ///   the actual authorized session key. The client decapsulates,
    ///   unwraps, and keeps the result in RAM only.
    /// - `Guest`: `key` is the base64 raw guest session key; `wrapped` is
    ///   empty (guests receive the tier key without KEM protection).
    Session {
        tier: Tier,
        key: String,
        wrapped: Option<WrappedKey>,
    },
    /// The room list (name, visibility, authorized users, content and —
    /// where the user may join — the room key wrapped under their session
    /// key).
    Rooms { rooms: Vec<RoomInfo> },
    /// Full state of the room just joined: room key wrapped under the
    /// session key + the chat content (sealed bodies).
    RoomData {
        name: String,
        wrapped_key: WrappedKey,
        history: Vec<StoredMessage>,
    },
    /// One chat line for `room`; `body` is sealed under the room key.
    Chat {
        room: String,
        from: String,
        verified: bool,
        body: String,
    },
    /// A user's verified status changed while connected (admin `/verify`
    /// or `/unverify`). Live update only — never stored in room history.
    /// Sent to the affected user (their own badge) and broadcast to every
    /// room whose authorized list contains them (member-list badges);
    /// history keeps the send-time status each message was stamped with.
    VerifiedChanged { username: String, verified: bool },
    /// A DM request was handed to the peer: `queued == false` means it
    /// was delivered live, `true` means the peer was offline and the
    /// server will present it when they next connect.
    DmRequestSent { to: String, queued: bool },
    /// A DM request from user `from` arrived for this client (live or
    /// replayed from the offline queue at login).
    DmRequestIncoming { from: String },
    /// The peer accepted a DM request: the private room `room` now
    /// exists with exactly the two participants authorized.
    DmRequestAccepted { room: String, peer: String },
    /// The peer declined the DM request.
    DmRequestDeclined { peer: String },
    /// The whole server is going down (admin quit or a termination
    /// signal), not just this connection. Sent to every authenticated
    /// session before [`ServerMsg::Goodbye`]; `reason` says why so the
    /// client can show it instead of a raw connection error.
    ServerShutdown { reason: String },
    /// The server is closing the connection.
    Goodbye,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_roundtrip_through_json() {
        let hello = ClientMsg::Hello {
            mode: HelloMode::Register,
            username: None,
            public_key: "ml-kem-768 AAAA register".into(),
        };
        let line = serde_json::to_string(&hello).unwrap();
        assert!(line.contains("\"type\":\"hello\""));
        assert!(line.contains("\"mode\":\"register\""));
        let back: ClientMsg = serde_json::from_str(&line).unwrap();
        assert!(matches!(back, ClientMsg::Hello { mode: HelloMode::Register, username: None, .. }));

        let login = ClientMsg::Hello {
            mode: HelloMode::Login,
            username: Some("user-123456".into()),
            public_key: "ml-kem-768 AAAA user-123456".into(),
        };
        let back: ClientMsg = serde_json::from_str(&serde_json::to_string(&login).unwrap()).unwrap();
        assert!(matches!(back, ClientMsg::Hello { mode: HelloMode::Login, username: Some(ref u), .. } if u == "user-123456"));

        let session = ServerMsg::Session {
            tier: Tier::Authorized,
            key: "QUJD".into(),
            wrapped: Some(WrappedKey {
                nonce: "AA==".into(),
                ciphertext: "AQ==".into(),
            }),
        };
        let line = serde_json::to_string(&session).unwrap();
        assert!(line.contains("\"type\":\"session\""));
        let back: ServerMsg = serde_json::from_str(&line).unwrap();
        assert!(matches!(back, ServerMsg::Session { tier: Tier::Authorized, .. }));
    }

    #[test]
    fn new_v2_messages_roundtrip() {
        let host = ServerMsg::HostIdentity {
            algorithm: "ml-kem-768".into(),
            public_key: "QUJD".into(),
            fingerprint: "SHA256:abc".into(),
        };
        let line = serde_json::to_string(&host).unwrap();
        assert!(line.contains("\"type\":\"host_identity\""));
        let back: ServerMsg = serde_json::from_str(&line).unwrap();
        assert!(matches!(back, ServerMsg::HostIdentity { ref fingerprint, .. } if fingerprint == "SHA256:abc"));

        let lim = ServerMsg::RateLimited {
            retry_after_secs: 60,
            reason: "too many failed attempts".into(),
        };
        let back: ServerMsg = serde_json::from_str(&serde_json::to_string(&lim).unwrap()).unwrap();
        assert!(matches!(back, ServerMsg::RateLimited { retry_after_secs: 60, .. }));

        let ch = ClientMsg::HostChallenge {
            ciphertext: "QUJD".into(),
            nonce: "AQ==".into(),
        };
        let back: ClientMsg = serde_json::from_str(&serde_json::to_string(&ch).unwrap()).unwrap();
        assert!(matches!(back, ClientMsg::HostChallenge { .. }));

        let req = ClientMsg::DmRequest {
            username: "user-000001".into(),
        };
        let back: ClientMsg = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert!(matches!(back, ClientMsg::DmRequest { ref username } if username == "user-000001"));

        let resp = ClientMsg::DmRespond {
            from: "user-000001".into(),
            accept: true,
        };
        let back: ClientMsg = serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
        assert!(matches!(back, ClientMsg::DmRespond { accept: true, .. }));

        let sent = ServerMsg::DmRequestSent {
            to: "user-000002".into(),
            queued: true,
        };
        let back: ServerMsg = serde_json::from_str(&serde_json::to_string(&sent).unwrap()).unwrap();
        assert!(matches!(back, ServerMsg::DmRequestSent { queued: true, .. }));

        let incoming = ServerMsg::DmRequestIncoming {
            from: "user-000001".into(),
        };
        let back: ServerMsg =
            serde_json::from_str(&serde_json::to_string(&incoming).unwrap()).unwrap();
        assert!(matches!(back, ServerMsg::DmRequestIncoming { ref from } if from == "user-000001"));

        let accepted = ServerMsg::DmRequestAccepted {
            room: "dm-654321".into(),
            peer: "user-000002".into(),
        };
        let back: ServerMsg =
            serde_json::from_str(&serde_json::to_string(&accepted).unwrap()).unwrap();
        assert!(matches!(back, ServerMsg::DmRequestAccepted { ref room, .. } if room == "dm-654321"));

        let reg = ServerMsg::Registered {
            username: "user-777777".into(),
        };
        let back: ServerMsg = serde_json::from_str(&serde_json::to_string(&reg).unwrap()).unwrap();
        assert!(matches!(back, ServerMsg::Registered { ref username } if username == "user-777777"));

        let down = ServerMsg::ServerShutdown {
            reason: "admin quit".into(),
        };
        let line = serde_json::to_string(&down).unwrap();
        assert!(line.contains("\"type\":\"server_shutdown\""));
        let back: ServerMsg = serde_json::from_str(&line).unwrap();
        assert!(matches!(back, ServerMsg::ServerShutdown { ref reason } if reason == "admin quit"));
    }

    #[test]
    fn room_info_roundtrip() {
        let info = RoomInfo {
            name: "general".into(),
            public: true,
            authorized: vec!["alice".into()],
            unverified: vec!["bob".into()],
            may_join: true,
            wrapped_key: Some(WrappedKey {
                nonce: "AA==".into(),
                ciphertext: "AQ==".into(),
            }),
            history: vec![StoredMessage {
                from: "alice".into(),
                verified: true,
                body: "Ag==".into(),
            }],
        };
        let line = serde_json::to_string(&info).unwrap();
        let back: RoomInfo = serde_json::from_str(&line).unwrap();
        assert_eq!(back.authorized, vec!["alice"]);
        assert_eq!(back.unverified, vec!["bob"]);
        assert!(back.wrapped_key.is_some());
        assert_eq!(back.history.len(), 1);
    }
}
