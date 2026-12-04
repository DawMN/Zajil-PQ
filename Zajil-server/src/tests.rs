//! Integration tests: real TCP clients driving the whole protocol.

use super::*;
use crate::admin::admin_command;

/// Helper for tests: run a command and get the plain reply text back.
async fn admin_text(state: &std::sync::Arc<crate::state::AppState>, cmd: &str) -> String {
    match admin_command(state, cmd).await {
        crate::admin::AdminReply::Quit => "__QUIT__".to_string(),
        crate::admin::AdminReply::Text { text, .. } => text,
    }
}
use crate::net::serve;
use crate::ratelimit::CONN_LIMIT;
use crate::state::AppState;
use auth_pq::client;
use auth_pq::session::SessionKey;
use crate::net::send_msg;
use auth_pq::KeyPair;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tokio::io::AsyncBufReadExt;
use tokio::net::{TcpListener, TcpStream};
use zajil_proto::{ClientMsg, HelloMode, RoomInfo, ServerMsg, Tier as ProtoTier, WrappedKey};

static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

async fn temp_dir(tag: &str) -> std::path::PathBuf {
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "zajil_test_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_server(dir: &std::path::Path) -> (std::net::SocketAddr, Arc<AppState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(AppState::new(dir).unwrap());
    tokio::spawn(serve(listener, state.clone()));
    (addr, state)
}

/// A minimal protocol client for tests: walks the host-identity dance
/// exactly like the real client, then does the Hello handshake.
struct TestClient {
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl TestClient {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (reader, writer) = stream.into_split();
        Self {
            reader: tokio::io::BufReader::new(reader),
            writer,
        }
    }

    async fn send(&mut self, msg: &ClientMsg) {
        send_msg(&mut self.writer, msg).await.unwrap();
    }

    async fn recv(&mut self) -> Option<ServerMsg> {
        let mut line = String::new();
        if self.reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return None;
        }
        serde_json::from_str(line.trim()).ok()
    }

    async fn expect(&mut self) -> ServerMsg {
        self.recv().await.expect("server closed the connection")
    }

    /// The server must open every connection with its host identity and
    /// prove possession of the host key. Returns the fingerprint.
    async fn host_identity(&mut self) -> String {
        let ServerMsg::HostIdentity {
            algorithm,
            public_key,
            fingerprint,
        } = self.expect().await
        else {
            panic!("expected HostIdentity as the first message");
        };
        assert_eq!(algorithm, auth_pq::host::HOST_ALGORITHM);
        assert!(fingerprint.starts_with("SHA256:"));

        // possession proof: encapsulate to the host key, check the answer
        let host_key = auth_pq::host::parse_host_public_key(&public_key).unwrap();
        let challenge = auth_pq::host::client_encapsulate(&host_key).unwrap();
        self.send(&ClientMsg::HostChallenge {
            ciphertext: B64.encode(&challenge.ciphertext),
            nonce: B64.encode(challenge.nonce),
        })
        .await;
        let ServerMsg::HostProof { proof } = self.expect().await else {
            panic!("expected HostProof");
        };
        assert!(auth_pq::host::verify_host_proof(
            &challenge.expected_proof,
            &B64.decode(&proof).unwrap()
        ));
        fingerprint
    }

    /// Full host-identity + hello → (session, rooms); returns the tier,
    /// the (assigned or logged-in) username, the session key and rooms.
    async fn handshake(
        &mut self,
        mode: HelloMode,
        username: Option<&str>,
        keys: &KeyPair,
    ) -> (ProtoTier, String, SessionKey, Vec<RoomInfo>) {
        self.host_identity().await;

        let comment = username.unwrap_or("register");
        self.send(&ClientMsg::Hello {
            mode,
            username: username.map(String::from),
            public_key: client::export_public_key(keys, comment),
        })
        .await;

        // register: Challenge → Proof → Registered → Session
        // login:    Challenge → Proof → Session
        let mut assigned = username.unwrap_or_default().to_string();
        let mut session: Option<(ProtoTier, String, Option<WrappedKey>)> = None;
        for _ in 0..10 {
            match self.expect().await {
                ServerMsg::Registered { username } => {
                    assert_eq!(mode, HelloMode::Register);
                    assigned = username;
                }
                ServerMsg::Challenge { nonce, ciphertext } => {
                    let nonce: [u8; 32] = B64.decode(&nonce).unwrap().try_into().unwrap();
                    let ct = B64.decode(&ciphertext).unwrap();
                    let proof = client::answer_challenge(keys, &ct, &nonce).unwrap();
                    self.send(&ClientMsg::Proof {
                        proof: B64.encode(proof),
                    })
                    .await;
                }
                ServerMsg::Session { tier, key, wrapped } => {
                    session = Some((tier, key, wrapped));
                    break;
                }
                other => panic!("unexpected message after Hello: {other:?}"),
            }
        }
        let (tier, key, wrapped) = session.expect("handshake never delivered a Session");

        let session_key = match tier {
            ProtoTier::Authorized => {
                let ct = auth_pq::MlKem768Ciphertext::try_from_slice(&B64.decode(&key).unwrap())
                    .unwrap();
                let kek = SessionKey::from_bytes(keys.dec_key.decapsulate(&ct).as_bytes()).unwrap();
                let wrapped = wrapped.expect("authorized session must carry a wrapped key");
                SessionKey::from_bytes(&kek.unwrap(&wrapped.nonce, &wrapped.ciphertext).unwrap())
                    .unwrap()
            }
            ProtoTier::Guest => SessionKey::from_bytes(&B64.decode(&key).unwrap()).unwrap(),
        };

        let ServerMsg::Rooms { rooms } = self.expect().await else {
            panic!("expected Rooms");
        };
        (tier, assigned, session_key, rooms)
    }
}

// ---------------------------------------------------------------------------
// registration & identity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_flow_end_to_end() {
    let dir = temp_dir("register").await;
    let (addr, state) = spawn_server(&dir).await;
    let keys = client::generate_key().unwrap();
    let mut bob = TestClient::connect(addr).await;

    let (tier, name, session_key, rooms) = bob.handshake(HelloMode::Register, None, &keys).await;
    assert_eq!(tier, ProtoTier::Guest);
    // server-assigned name: user-NNNNNN, random 6 digits
    assert_eq!(name.len(), 11);
    assert!(name.starts_with("user-"));
    assert!(name[5..].bytes().all(|b| b.is_ascii_digit()));
    // the delivered key IS the server's guest key
    assert_eq!(session_key.as_bytes(), state.keys.guest.as_bytes());
    // the registry now knows the identity
    assert!(state.registry.lock().await.contains(&name));

    // one default public room with its key wrapped for us
    assert_eq!(rooms.len(), 1);
    assert_eq!(rooms[0].name, "general");
    assert!(rooms[0].public);
    assert!(rooms[0].may_join);
    let wrapped = rooms[0].wrapped_key.as_ref().unwrap();
    let material = session_key.unwrap(&wrapped.nonce, &wrapped.ciphertext).unwrap();

    bob.send(&ClientMsg::Join { room: "general".into() }).await;
    let ServerMsg::RoomData { name: room_name, wrapped_key, history } = bob.expect().await else {
        panic!("expected RoomData");
    };
    assert_eq!(room_name, "general");
    assert!(history.is_empty());
    let room_key =
        SessionKey::from_bytes(&session_key.unwrap(&wrapped_key.nonce, &wrapped_key.ciphertext).unwrap())
            .unwrap();
    assert_eq!(room_key.as_bytes(), material.as_slice());

    // send a message sealed under the room key
    bob.send(&ClientMsg::Message {
        body: room_key.seal(b"hello from bob").unwrap(),
    })
    .await;

    // first the join notice (from "server"), then our own echo
    let ServerMsg::Chat { from, verified, body, .. } = bob.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");
    assert!(verified);
    assert_eq!(room_key.open(&body).unwrap(), format!("*** {name} joined general ***").as_bytes());

    let ServerMsg::Chat { from, verified, body, .. } = bob.expect().await else {
        panic!("expected echo");
    };
    assert_eq!(from, name);
    assert!(!verified); // registered but not admin-verified yet
    assert_eq!(room_key.open(&body).unwrap(), b"hello from bob");

    // the room list now carries the stored (sealed) history
    bob.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = bob.expect().await else {
        panic!("expected Rooms");
    };
    assert_eq!(rooms[0].history.len(), 1);
    assert_eq!(rooms[0].history[0].from, name);
    assert!(!rooms[0].history[0].verified);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn registration_names_are_random_and_keys_recover_their_identity() {
    let dir = temp_dir("randname").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys_a = client::generate_key().unwrap();
    let keys_b = client::generate_key().unwrap();

    let mut a = TestClient::connect(addr).await;
    let (_, name_a, _, _) = a.handshake(HelloMode::Register, None, &keys_a).await;
    let mut b = TestClient::connect(addr).await;
    let (_, name_b, _, _) = b.handshake(HelloMode::Register, None, &keys_b).await;

    // both names valid, distinct (collision odds 1e-6)
    for n in [&name_a, &name_b] {
        assert_eq!(n.len(), 11);
        assert!(n.starts_with("user-"));
    }
    assert_ne!(name_a, name_b);

    // re-registering with the SAME key re-issues the SAME identity —
    // but only once the first session is gone (identity is per-connection)
    a.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut a2 = TestClient::connect(addr).await;
    let (_, recovered, _, _) = a2.handshake(HelloMode::Register, None, &keys_a).await;
    assert_eq!(recovered, name_a);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn login_unknown_or_wrong_key_gives_one_generic_error() {
    let dir = temp_dir("badlogin").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut real = TestClient::connect(addr).await;
    let (_, name, _, _) = real.handshake(HelloMode::Register, None, &keys).await;
    real.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let _ = state;

    // unknown username — the error must not echo the probed name
    let mut probe = TestClient::connect(addr).await;
    probe.host_identity().await;
    probe
        .send(&ClientMsg::Hello {
            mode: HelloMode::Login,
            username: Some("user-654321".into()),
            public_key: client::export_public_key(&keys, "user-654321"),
        })
        .await;
    let ServerMsg::Error { message } = probe.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("login failed"), "{message}");
    assert!(!message.contains("user-654321"), "{message}");
    assert!(probe.recv().await.is_none()); // dropped

    // registered username but WRONG key — identical generic message
    let impostor = client::generate_key().unwrap();
    let mut mallory = TestClient::connect(addr).await;
    mallory.host_identity().await;
    mallory
        .send(&ClientMsg::Hello {
            mode: HelloMode::Login,
            username: Some(name.clone()),
            public_key: client::export_public_key(&impostor, &name),
        })
        .await;
    let ServerMsg::Error { message: m2 } = mallory.expect().await else {
        panic!("expected Error");
    };
    assert_eq!(m2, message);
    assert!(mallory.recv().await.is_none());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn wrong_proof_drops_connection() {
    let dir = temp_dir("badproof").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut carol = TestClient::connect(addr).await;
    carol.host_identity().await;
    carol
        .send(&ClientMsg::Hello {
            mode: HelloMode::Register,
            username: None,
            public_key: client::export_public_key(&keys, "register"),
        })
        .await;
    let ServerMsg::Challenge { nonce, ciphertext } = carol.expect().await else {
        panic!("expected Challenge");
    };
    let nonce: [u8; 32] = B64.decode(&nonce).unwrap().try_into().unwrap();
    let ct = B64.decode(&ciphertext).unwrap();
    let mut proof = client::answer_challenge(&keys, &ct, &nonce).unwrap();
    proof[0] ^= 1; // tamper
    carol.send(&ClientMsg::Proof { proof: B64.encode(proof) }).await;

    let ServerMsg::Error { message } = carol.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("rejected"));
    assert!(carol.recv().await.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn bad_public_key_drops_connection() {
    let dir = temp_dir("badkey").await;
    let (addr, _state) = spawn_server(&dir).await;

    let mut mallory = TestClient::connect(addr).await;
    mallory.host_identity().await;
    mallory
        .send(&ClientMsg::Hello {
            mode: HelloMode::Register,
            username: None,
            public_key: "ml-kem-768 AAAA register".into(), // 3 garbage bytes
        })
        .await;
    let ServerMsg::Error { .. } = mallory.expect().await else {
        panic!("expected Error");
    };
    // dropped
    assert!(mallory.recv().await.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn duplicate_login_is_rejected() {
    let dir = temp_dir("taken").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut first = TestClient::connect(addr).await;
    let (_, name, _, _) = first.handshake(HelloMode::Register, None, &keys).await;

    // a second connection with the same identity cannot take over
    let mut second = TestClient::connect(addr).await;
    second.host_identity().await;
    second
        .send(&ClientMsg::Hello {
            mode: HelloMode::Login,
            username: Some(name.clone()),
            public_key: client::export_public_key(&keys, &name),
        })
        .await;
    let ServerMsg::Error { message } = second.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("taken"), "{message}");
    assert!(second.recv().await.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn identity_is_locked_for_the_session() {
    let dir = temp_dir("locked").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut eve = TestClient::connect(addr).await;
    let (_, name, _, _) = eve.handshake(HelloMode::Register, None, &keys).await;

    // no re-handshake, no host re-challenge: the identity is bound
    eve.send(&ClientMsg::Hello {
        mode: HelloMode::Register,
        username: None,
        public_key: client::export_public_key(&keys, "register"),
    })
    .await;
    let ServerMsg::Error { message } = eve.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("unexpected") && message.contains("locked"), "{message}");

    eve.send(&ClientMsg::HostChallenge {
        ciphertext: "QUJD".into(),
        nonce: "AQ==".into(),
    })
    .await;
    let ServerMsg::Error { message } = eve.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("unexpected"), "{message}");

    // the connection survives; the identity stays the same
    eve.send(&ClientMsg::Rooms).await;
    assert!(matches!(eve.expect().await, ServerMsg::Rooms { .. }));
    let _ = name;
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// rooms & admin
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registration_uses_the_client_chosen_prefix() {
    let dir = temp_dir("prefix").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut dawood = TestClient::connect(addr).await;
    let (_, name, _, _) = dawood
        .handshake(HelloMode::Register, Some("dawood"), &keys)
        .await;

    // dawood-NNNNNN with exactly 6 digits
    assert!(name.starts_with("dawood-"), "{name}");
    let digits = &name["dawood-".len()..];
    assert_eq!(digits.len(), 6);
    assert!(digits.bytes().all(|b| b.is_ascii_digit()));

    // a second dawood gets a DIFFERENT number, same prefix
    let keys2 = client::generate_key().unwrap();
    let mut dawood2 = TestClient::connect(addr).await;
    let (_, name2, _, _) = dawood2
        .handshake(HelloMode::Register, Some("dawood"), &keys2)
        .await;
    assert!(name2.starts_with("dawood-") && name2 != name, "{name2}");

    // an invalid prefix is rejected before the challenge
    let keys3 = client::generate_key().unwrap();
    let mut bad = TestClient::connect(addr).await;
    bad.host_identity().await;
    bad.send(&ClientMsg::Hello {
        mode: HelloMode::Register,
        username: Some("bad prefix!".to_string()),
        public_key: client::export_public_key(&keys3, "register"),
    })
    .await;
    let ServerMsg::Error { message } = bad.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("invalid name prefix"), "{message}");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn guest_cannot_join_private_room() {
    let dir = temp_dir("private").await;
    let (addr, state) = spawn_server(&dir).await;
    crate::net::create_room(&state, "secret", false).await.unwrap();

    let keys = client::generate_key().unwrap();
    let mut bob = TestClient::connect(addr).await;
    let (_, _, _, rooms) = bob.handshake(HelloMode::Register, None, &keys).await;

    // rooms the user is not authorized for are NOT listed at all —
    // the client must not even learn the private room's name
    assert!(!rooms.iter().any(|r| r.name == "secret"));
    assert!(rooms.iter().any(|r| r.name == "general")); // public room listed

    bob.send(&ClientMsg::Join { room: "secret".into() }).await;
    let ServerMsg::Error { message } = bob.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("private"));

    // connection survives the refusal
    bob.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = bob.expect().await else {
        panic!("expected Rooms");
    };
    // still hidden after the failed join attempt
    assert!(!rooms.iter().any(|r| r.name == "secret"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn admin_verify_promotes_a_connected_user() {
    let dir = temp_dir("admver").await;
    let (addr, state) = spawn_server(&dir).await;

    // bob registers (guest tier) and joins general
    let keys = client::generate_key().unwrap();
    let mut bob = TestClient::connect(addr).await;
    let (tier, name, session_key, rooms) = bob.handshake(HelloMode::Register, None, &keys).await;
    assert_eq!(tier, ProtoTier::Guest);
    let general = rooms.iter().find(|r| r.name == "general").unwrap();
    let wrapped = general.wrapped_key.as_ref().unwrap();
    let room_key = SessionKey::from_bytes(
        &session_key.unwrap(&wrapped.nonce, &wrapped.ciphertext).unwrap(),
    )
    .unwrap();

    bob.send(&ClientMsg::Join { room: "general".into() }).await;
    let ServerMsg::RoomData { .. } = bob.expect().await else {
        panic!("expected RoomData");
    };

    // bob speaks while still unverified
    bob.send(&ClientMsg::Message {
        body: room_key.seal(b"pre-verify hello").unwrap(),
    })
    .await;
    let ServerMsg::Chat { from, .. } = bob.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");
    let ServerMsg::Chat { from, verified, .. } = bob.expect().await else {
        panic!("expected echo");
    };
    assert_eq!(from, name);
    assert!(!verified);

    // a second member watches the room
    let keys_w = client::generate_key().unwrap();
    let mut watcher = TestClient::connect(addr).await;
    let (_, _, w_session, w_rooms) = watcher.handshake(HelloMode::Register, None, &keys_w).await;
    let w_general = w_rooms.iter().find(|r| r.name == "general").unwrap();
    let w_wrapped = w_general.wrapped_key.as_ref().unwrap();
    let _w_room_key = SessionKey::from_bytes(
        &w_session.unwrap(&w_wrapped.nonce, &w_wrapped.ciphertext).unwrap(),
    )
    .unwrap();
    watcher.send(&ClientMsg::Join { room: "general".into() }).await;
    let ServerMsg::RoomData { history, .. } = watcher.expect().await else {
        panic!("expected RoomData");
    };
    // the watcher loads bob's pre-verify line from history: still unverified
    assert_eq!(history.len(), 1);
    assert!(!history[0].verified);
    let ServerMsg::Chat { from, .. } = watcher.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");
    // bob sees the watcher join
    let ServerMsg::Chat { from, .. } = bob.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");

    // the admin verifies the connected user — live, no reconnect
    let out = admin_text(&state, &format!("/verify {name}")).await;
    assert!(out.contains("verified users list"), "{out}");
    assert!(state.verified.lock().await.contains(&name));

    // bob is told live through his notification channel (general has no
    // authorized users, so no member-list broadcast fires here — the
    // authorized-room path has its own test below)
    let ServerMsg::VerifiedChanged { username, verified } = bob.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert_eq!(username, name);
    assert!(verified);

    // bob's NEXT message is stamped verified — old history keeps its flag
    bob.send(&ClientMsg::Message {
        body: room_key.seal(b"post-verify hello").unwrap(),
    })
    .await;
    let ServerMsg::Chat { from, verified, .. } = bob.expect().await else {
        panic!("expected echo");
    };
    assert_eq!(from, name);
    assert!(verified);
    let ServerMsg::Chat { from, verified, .. } = watcher.expect().await else {
        panic!("expected chat");
    };
    assert_eq!(from, name);
    assert!(verified);

    // stored history: pre-verify entry false, post-verify entry true
    let history = state.rooms.lock().await.get("general").unwrap().history.clone();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].from, name);
    assert!(!history[0].verified);
    assert!(history[1].verified);

    // the session tier/key material still only changes on reconnect
    bob.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut bob2 = TestClient::connect(addr).await;
    let (tier, _, session_key2, _) = bob2.handshake(HelloMode::Login, Some(&name), &keys).await;
    assert_eq!(tier, ProtoTier::Authorized);
    assert_eq!(session_key2.as_bytes(), state.keys.authorized.as_bytes());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn verify_pushes_room_member_list_update_to_authorized_members() {
    let dir = temp_dir("admverroom").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut eve = TestClient::connect(addr).await;
    let (_, eve_name, _, _) = eve.handshake(HelloMode::Register, None, &keys).await;
    let keys_w = client::generate_key().unwrap();
    let mut watcher = TestClient::connect(addr).await;
    let (_, w_name, _, _) = watcher.handshake(HelloMode::Register, None, &keys_w).await;

    // a private room both are authorized for
    let out = admin_text(&state, "/mkroom warroom private").await;
    assert!(out.contains("created"), "{out}");
    let out = admin_text(&state, &format!("/auth warroom {eve_name}")).await;
    assert!(out.contains("authorized for room"), "{out}");
    let out = admin_text(&state, &format!("/auth warroom {w_name}")).await;
    assert!(out.contains("authorized for room"), "{out}");

    eve.send(&ClientMsg::Join { room: "warroom".into() }).await;
    let ServerMsg::RoomData { .. } = eve.expect().await else {
        panic!("expected RoomData");
    };
    let ServerMsg::Chat { from, .. } = eve.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");

    watcher.send(&ClientMsg::Join { room: "warroom".into() }).await;
    let ServerMsg::RoomData { .. } = watcher.expect().await else {
        panic!("expected RoomData");
    };
    let ServerMsg::Chat { from, .. } = watcher.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");
    // eve sees the watcher join
    let ServerMsg::Chat { from, .. } = eve.expect().await else {
        panic!("expected join notice");
    };
    assert_eq!(from, "server");

    // verifying eve reaches eve twice (notification channel + warroom
    // broadcast, whose authorized list contains her) and the watcher once
    // (broadcast only) — member lists refresh live, no reconnect
    admin_text(&state, &format!("/verify {eve_name}")).await;
    let ServerMsg::VerifiedChanged { username, verified } = eve.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert_eq!(username, eve_name);
    assert!(verified);
    let ServerMsg::VerifiedChanged { verified, .. } = eve.expect().await else {
        panic!("expected room-broadcast VerifiedChanged");
    };
    assert!(verified);
    let ServerMsg::VerifiedChanged { username, verified } = watcher.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert_eq!(username, eve_name);
    assert!(verified);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn admin_unverify_updates_a_connected_user_live() {
    let dir = temp_dir("admunver").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut bob = TestClient::connect(addr).await;
    let (_, name, _, _) = bob.handshake(HelloMode::Register, None, &keys).await;

    // verify while bob is online: live promotion, no reconnect
    admin_text(&state, &format!("/verify {name}")).await;
    let ServerMsg::VerifiedChanged { verified, .. } = bob.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert!(verified);

    // unverify while still online: the badge returns
    let out = admin_text(&state, &format!("/unverify {name}")).await;
    assert!(out.contains("removed"), "{out}");
    let ServerMsg::VerifiedChanged { username, verified } = bob.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert_eq!(username, name);
    assert!(!verified);

    // reconnect: back to the guest tier
    bob.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut bob2 = TestClient::connect(addr).await;
    let (tier, _, session_key, _) = bob2.handshake(HelloMode::Login, Some(&name), &keys).await;
    assert_eq!(tier, ProtoTier::Guest);
    assert_eq!(session_key.as_bytes(), state.keys.guest.as_bytes());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn admin_room_commands() {
    let dir = temp_dir("admroom").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    let mut eve = TestClient::connect(addr).await;
    let (_, name, _, _) = eve.handshake(HelloMode::Register, None, &keys).await;

    // create a private room and authorize eve through the console
    let out = admin_text(&state, "/mkroom warroom private").await;
    assert!(out.contains("created"), "{out}");
    let out = admin_text(&state, &format!("/auth warroom {name}")).await;
    assert!(out.contains("authorized for room"), "{out}");

    eve.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = eve.expect().await else {
        panic!("expected Rooms");
    };
    let warroom = rooms.iter().find(|r| r.name == "warroom").unwrap();
    assert!(!warroom.public);
    assert!(warroom.may_join);
    assert_eq!(warroom.authorized, vec![name.clone()]);
    assert_eq!(warroom.unverified, vec![name.clone()]); // authorized but not verified

    // de-authorize: the room disappears from her list entirely
    let out = admin_text(&state, &format!("/deauth warroom {name}")).await;
    assert!(out.contains("de-authorized"), "{out}");
    eve.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = eve.expect().await else {
        panic!("expected Rooms");
    };
    assert!(!rooms.iter().any(|r| r.name == "warroom"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn rooms_and_registry_survive_restart() {
    let dir = temp_dir("restart").await;
    let name: String;
    let keys = client::generate_key().unwrap();
    {
        let (addr, _state) = spawn_server(&dir).await;
        let mut bob = TestClient::connect(addr).await;
        let (_, assigned, session_key, _) = bob.handshake(HelloMode::Register, None, &keys).await;
        name = assigned;
        bob.send(&ClientMsg::Join { room: "general".into() }).await;
        let ServerMsg::RoomData { wrapped_key, .. } = bob.expect().await else {
            panic!("expected RoomData");
        };
        let room_key = SessionKey::from_bytes(
            &session_key.unwrap(&wrapped_key.nonce, &wrapped_key.ciphertext).unwrap(),
        )
        .unwrap();
        bob.send(&ClientMsg::Message {
            body: room_key.seal(b"persisted hello").unwrap(),
        })
        .await;
        // consume join notice + echo so the message is persisted
        bob.recv().await;
        bob.recv().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        bob.send(&ClientMsg::Quit).await;
    }

    // restart on the same data dir: registry + history persist and are
    // still readable with the *new* wrapped key (room key persisted)
    let (addr, _state) = spawn_server(&dir).await;
    let mut bob = TestClient::connect(addr).await;
    let (tier, _, session_key, rooms) = bob.handshake(HelloMode::Login, Some(&name), &keys).await;
    assert_eq!(tier, ProtoTier::Guest);
    assert_eq!(rooms[0].history.len(), 1);
    let wrapped = rooms[0].wrapped_key.as_ref().unwrap();
    let room_key = SessionKey::from_bytes(
        &session_key.unwrap(&wrapped.nonce, &wrapped.ciphertext).unwrap(),
    )
    .unwrap();
    assert_eq!(
        room_key.open(&rooms[0].history[0].body).unwrap(),
        b"persisted hello"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn host_identity_is_stable_across_restarts() {
    let dir = temp_dir("hostid").await;
    let fp;
    {
        let (addr, _state) = spawn_server(&dir).await;
        let mut c = TestClient::connect(addr).await;
        fp = c.host_identity().await;
    }
    assert!(fp.starts_with("SHA256:"));
    assert_eq!(fp["SHA256:".len()..].len(), 43); // unpadded sha256 b64

    // same data dir → same host key → same fingerprint
    let (addr, _state) = spawn_server(&dir).await;
    let mut c = TestClient::connect(addr).await;
    assert_eq!(c.host_identity().await, fp);
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// DM requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dm_request_live_and_accept() {
    let dir = temp_dir("dm-live").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys_a = client::generate_key().unwrap();
    let keys_b = client::generate_key().unwrap();
    let mut a = TestClient::connect(addr).await;
    let (_, name_a, session_a, _) = a.handshake(HelloMode::Register, None, &keys_a).await;
    let mut b = TestClient::connect(addr).await;
    let (_, name_b, session_b, _) = b.handshake(HelloMode::Register, None, &keys_b).await;

    // A asks for a DM with B (online → delivered live)
    a.send(&ClientMsg::DmRequest { username: name_b.clone() }).await;
    let ServerMsg::DmRequestSent { to, queued } = a.expect().await else {
        panic!("expected DmRequestSent");
    };
    assert_eq!(to, name_b);
    assert!(!queued);

    let ServerMsg::DmRequestIncoming { from } = b.expect().await else {
        panic!("expected DmRequestIncoming");
    };
    assert_eq!(from, name_a);

    // B accepts: server creates the private dm room and notifies both
    b.send(&ClientMsg::DmRespond { from: name_a.clone(), accept: true }).await;
    let ServerMsg::DmRequestAccepted { room, peer } = b.expect().await else {
        panic!("expected DmRequestAccepted");
    };
    assert_eq!(peer, name_a);
    assert!(room.starts_with("dm-") && room.len() == 9);
    let ServerMsg::DmRequestAccepted { room: room_a, peer: peer_a } = a.expect().await else {
        panic!("expected DmRequestAccepted for the requester");
    };
    assert_eq!(room_a, room);
    assert_eq!(peer_a, name_b);

    // the room is private with exactly the two participants
    a.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = a.expect().await else {
        panic!("expected Rooms");
    };
    let info = rooms.iter().find(|r| r.name == room).unwrap();
    assert!(!info.public);
    let mut auth = info.authorized.clone();
    auth.sort();
    let mut expected = vec![name_a.clone(), name_b.clone()];
    expected.sort();
    assert_eq!(auth, expected);

    // both join and chat end-to-end sealed
    a.send(&ClientMsg::Join { room: room.clone() }).await;
    let ServerMsg::RoomData { wrapped_key, .. } = a.expect().await else {
        panic!("expected RoomData for a");
    };
    let key_a = SessionKey::from_bytes(
        &session_a.unwrap(&wrapped_key.nonce, &wrapped_key.ciphertext).unwrap(),
    )
    .unwrap();
    let ServerMsg::Chat { from, body, .. } = a.expect().await else {
        panic!("expected join notice for a");
    };
    assert_eq!(from, "server");
    assert_eq!(key_a.open(&body).unwrap(), format!("*** {name_a} joined {room} ***").into_bytes());

    b.send(&ClientMsg::Join { room: room.clone() }).await;
    let ServerMsg::RoomData { wrapped_key, .. } = b.expect().await else {
        panic!("expected RoomData for b");
    };
    let key_b = SessionKey::from_bytes(
        &session_b.unwrap(&wrapped_key.nonce, &wrapped_key.ciphertext).unwrap(),
    )
    .unwrap();
    assert_eq!(key_a.as_bytes(), key_b.as_bytes());
    let ServerMsg::Chat { from, body, .. } = b.expect().await else {
        panic!("expected join notice for b");
    };
    assert_eq!(from, "server");
    let _ = body;

    // a sees b's join notice
    let ServerMsg::Chat { from, body, .. } = a.expect().await else {
        panic!("expected join notice of b for a");
    };
    assert_eq!(from, "server");
    assert_eq!(key_a.open(&body).unwrap(), format!("*** {name_b} joined {room} ***").into_bytes());

    a.send(&ClientMsg::Message { body: key_a.seal(b"hello dm").unwrap() }).await;
    let ServerMsg::Chat { from, verified, body, .. } = a.expect().await else {
        panic!("expected echo");
    };
    assert_eq!(from, name_a);
    assert!(!verified);
    assert_eq!(key_a.open(&body).unwrap(), b"hello dm");
    let ServerMsg::Chat { from, verified, body, .. } = b.expect().await else {
        panic!("expected delivery to b");
    };
    assert_eq!(from, name_a);
    assert!(!verified);
    assert_eq!(key_b.open(&body).unwrap(), b"hello dm");

    std::fs::remove_dir_all(&dir).ok();
    let _ = state;
}

#[tokio::test]
async fn dm_request_queues_for_offline_peer_and_replays_at_login() {
    let dir = temp_dir("dm-queue").await;
    let (addr, state) = spawn_server(&dir).await;

    // C registers and leaves (offline)
    let keys_c = client::generate_key().unwrap();
    let mut c = TestClient::connect(addr).await;
    let (_, name_c, _, _) = c.handshake(HelloMode::Register, None, &keys_c).await;
    c.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // A requests a DM with the offline C
    let keys_a = client::generate_key().unwrap();
    let mut a = TestClient::connect(addr).await;
    let (_, name_a, _, _) = a.handshake(HelloMode::Register, None, &keys_a).await;
    a.send(&ClientMsg::DmRequest { username: name_c.clone() }).await;
    let ServerMsg::DmRequestSent { to, queued } = a.expect().await else {
        panic!("expected DmRequestSent");
    };
    assert_eq!(to, name_c);
    assert!(queued);
    assert!(state.dm_queue.has(&name_c, &name_a));

    // C logs back in: the queued request is replayed
    let mut c2 = TestClient::connect(addr).await;
    let (_, _, _, _) = c2.handshake(HelloMode::Login, Some(&name_c), &keys_c).await;
    let ServerMsg::DmRequestIncoming { from } = c2.expect().await else {
        panic!("expected replayed DmRequestIncoming");
    };
    assert_eq!(from, name_a);
    assert!(!state.dm_queue.has(&name_c, &name_a)); // drained

    // C accepts while A is still online
    c2.send(&ClientMsg::DmRespond { from: name_a.clone(), accept: true }).await;
    let ServerMsg::DmRequestAccepted { room, peer } = c2.expect().await else {
        panic!("expected DmRequestAccepted");
    };
    assert_eq!(peer, name_a);
    let ServerMsg::DmRequestAccepted { room: room_a, .. } = a.expect().await else {
        panic!("expected DmRequestAccepted for a");
    };
    assert_eq!(room_a, room);

    // the room persists; C (now offline) will find it on next login
    c2.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut c3 = TestClient::connect(addr).await;
    let (_, _, _, rooms) = c3.handshake(HelloMode::Login, Some(&name_c), &keys_c).await;
    let info = rooms.iter().find(|r| r.name == room).expect("dm room persisted");
    assert!(info.may_join);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn dm_unknown_user_error_granularity_depends_on_verification() {
    let dir = temp_dir("dm-gran").await;
    let (addr, state) = spawn_server(&dir).await;

    // unverified requester: deliberately vague denial
    let keys_v = client::generate_key().unwrap();
    let mut v = TestClient::connect(addr).await;
    let (_, name_v, _, _) = v.handshake(HelloMode::Register, None, &keys_v).await;
    v.send(&ClientMsg::DmRequest { username: "user-888888".into() }).await;
    let ServerMsg::Error { message } = v.expect().await else {
        panic!("expected Error");
    };
    assert!(!message.contains("user-888888"), "leaked the probed name: {message}");
    assert!(!message.contains("does not exist"), "leaked existence: {message}");

    // DMing yourself is refused for everyone
    v.send(&ClientMsg::DmRequest { username: name_v.clone() }).await;
    let ServerMsg::Error { message } = v.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("yourself"), "{message}");

    // the admin verifies → the CURRENT connection is told live and gets
    // the precise answer without reconnecting
    admin_text(&state, &format!("/verify {name_v}")).await;
    let ServerMsg::VerifiedChanged { username, verified } = v.expect().await else {
        panic!("expected VerifiedChanged");
    };
    assert_eq!(username, name_v);
    assert!(verified);
    v.send(&ClientMsg::DmRequest { username: "user-888888".into() }).await;
    let ServerMsg::Error { message } = v.expect().await else {
        panic!("expected Error");
    };
    assert!(message.contains("user-888888") && message.contains("does not exist"), "{message}");

    // a fresh login walks the authorized path as before
    v.send(&ClientMsg::Quit).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut v2 = TestClient::connect(addr).await;
    let (tier, _, _, _) = v2.handshake(HelloMode::Login, Some(&name_v), &keys_v).await;
    assert_eq!(tier, ProtoTier::Authorized);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn dm_decline_notifies_requester_without_creating_a_room() {
    let dir = temp_dir("dm-decline").await;
    let (addr, _state) = spawn_server(&dir).await;

    let keys_a = client::generate_key().unwrap();
    let keys_b = client::generate_key().unwrap();
    let mut a = TestClient::connect(addr).await;
    let (_, name_a, _, _) = a.handshake(HelloMode::Register, None, &keys_a).await;
    let mut b = TestClient::connect(addr).await;
    let (_, name_b, _, _) = b.handshake(HelloMode::Register, None, &keys_b).await;

    a.send(&ClientMsg::DmRequest { username: name_b.clone() }).await;
    assert!(matches!(a.expect().await, ServerMsg::DmRequestSent { queued: false, .. }));
    let ServerMsg::DmRequestIncoming { from } = b.expect().await else {
        panic!("expected DmRequestIncoming");
    };
    assert_eq!(from, name_a);

    b.send(&ClientMsg::DmRespond { from: name_a.clone(), accept: false }).await;
    let ServerMsg::DmRequestDeclined { peer } = a.expect().await else {
        panic!("expected DmRequestDeclined");
    };
    assert_eq!(peer, name_b);

    // no dm room was created
    a.send(&ClientMsg::Rooms).await;
    let ServerMsg::Rooms { rooms } = a.expect().await else {
        panic!("expected Rooms");
    };
    assert!(rooms.iter().all(|r| !r.name.starts_with("dm-")));
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// per-IP abuse guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ip_cooldown_after_failed_handshakes() {
    let dir = temp_dir("cool-auth").await;
    let (addr, state) = spawn_server(&dir).await;

    let keys = client::generate_key().unwrap();
    // 5 failed logins from 127.0.0.1 trip the cooldown
    for _ in 0..5 {
        let mut c = TestClient::connect(addr).await;
        c.host_identity().await; // not cooling yet
        c.send(&ClientMsg::Hello {
            mode: HelloMode::Login,
            username: Some("user-000000".into()),
            public_key: client::export_public_key(&keys, "user-000000"),
        })
        .await;
        let ServerMsg::Error { message } = c.expect().await else {
            panic!("expected Error");
        };
        assert!(message.contains("login failed"));
        assert!(c.recv().await.is_none()); // dropped
    }

    // the 6th connection is refused with a countdown and NO host identity
    let mut c = TestClient::connect(addr).await;
    let ServerMsg::RateLimited { retry_after_secs, reason } = c.expect().await else {
        panic!("expected RateLimited");
    };
    assert!((50..=60).contains(&retry_after_secs), "{retry_after_secs}");
    assert!(!reason.is_empty());
    assert!(c.recv().await.is_none()); // closed without reading any input

    // and the admin can see it
    let out = admin_text(&state, "/ratelimit").await;
    assert!(out.contains("COOLING DOWN"), "{out}");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn ip_cooldown_stops_connection_flood() {
    let dir = temp_dir("cool-flood").await;
    let (addr, _state) = spawn_server(&dir).await;

    // more than CONN_LIMIT bare connections inside the window
    for _ in 0..CONN_LIMIT {
        let c = TestClient::connect(addr).await;
        drop(c);
    }
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    // the next connection from the same IP gets the countdown first
    let mut c = TestClient::connect(addr).await;
    let ServerMsg::RateLimited { retry_after_secs, .. } = c.expect().await else {
        panic!("expected RateLimited");
    };
    assert!((50..=60).contains(&retry_after_secs), "{retry_after_secs}");
    assert!(c.recv().await.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// graceful shutdown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn server_shutdown_notifies_connected_clients() {
    let dir = temp_dir("shutdown").await;
    let (addr, state) = spawn_server(&dir).await;

    // an authenticated client sitting in the session main loop
    let keys = client::generate_key().unwrap();
    let mut alice = TestClient::connect(addr).await;
    let (_tier, name, _session_key, _rooms) =
        alice.handshake(HelloMode::Register, None, &keys).await;
    assert!(state.active_conns() >= 1, "connection counter must be live");

    // the whole server goes down (admin /quit path)
    state.begin_shutdown("maintenance");

    // the client is told WHY before the connection closes — no broken pipe
    let ServerMsg::ServerShutdown { reason } = alice.expect().await else {
        panic!("expected ServerShutdown");
    };
    assert_eq!(reason, "maintenance");
    let ServerMsg::Goodbye = alice.expect().await else {
        panic!("expected Goodbye after ServerShutdown");
    };
    assert!(alice.recv().await.is_none()); // then a clean EOF

    // the username reservation was released for the next boot
    assert!(!state.usernames.lock().await.contains(&name));

    // the accept loop stops: new connections are no longer served
    match tokio::time::timeout(
        std::time::Duration::from_millis(500),
        TcpStream::connect(addr),
    )
    .await
    {
        // accept loop already exited: the OS may still queue connections —
        // if TCP connects, no host identity ever arrives, so read EOF
        Ok(Ok(stream)) => {
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap_or(0);
            assert_eq!(n, 0, "a stopped server must not greet new clients");
        }
        Ok(Err(_)) => {} // connection refused — also fine
        Err(_) => panic!("connect hung while the accept loop should be gone"),
    }

    // every connection task drained (clean exit for main)
    assert!(state.wait_for_drain(std::time::Duration::from_secs(2)).await);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn shutdown_signal_before_any_client_is_a_noop_for_state() {
    let dir = temp_dir("shutdown-early").await;
    let (_addr, state) = spawn_server(&dir).await;

    assert!(!state.is_shutting_down());
    state.begin_shutdown("first reason wins");
    // idempotent: a second begin_shutdown does not overwrite the reason
    state.begin_shutdown("second reason");
    assert_eq!(
        state.shutdown_rx().borrow().clone().as_deref(),
        Some("first reason wins")
    );
    assert!(state.wait_for_drain(std::time::Duration::from_secs(1)).await);
    std::fs::remove_dir_all(&dir).ok();
}
