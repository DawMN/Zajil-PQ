# Zajil — Post-Quantum End-to-End Encrypted Chat

Zajil is a Rust chat system with **SSH-style, post-quantum authentication** and
**end-to-end encrypted rooms**. The server authenticates users with ML-KEM-768
key files (no passwords on the wire), never sees message plaintext, and clients
decide whether to trust the server the same way SSH does — with a fingerprint
and `known_hosts` pinning.

```
cargo build --release
cargo test --release          # 66 tests across the workspace
```

## Workspace layout

| Crate | Purpose |
|---|---|
| `zajil-proto` | The wire protocol: JSON messages (`ClientMsg` / `ServerMsg`), one object per newline over TCP. No crypto, no IO — shared by both sides so they can never drift. |
| `auth_pq` | Post-quantum key-file authentication: ML-KEM-768 keypairs, Argon2id-encrypted key files, KEM challenges, session keys, server host identity. |
| `Zajil-server` | Async TCP server (tokio): host identity, registration, tiers, rooms, DM queueing, per-IP rate limiting, admin console. |
| `Zajil-client` | ratatui TUI client: connect screen, trust decision, registration/login, room menu, sealed chat. |

## Security model

### Key hierarchy

```
ML-KEM-768 key file (<user-NNNNNN>.key, passphrase-encrypted)
    └─ KEM challenge/proof ──▶ identity locked for the session
            └─ encapsulates ──▶ SessionKey (tier: authorized | guest)  [RAM only]
                    └─ wraps ──▶ room key                                 [RAM only]
                              └─ seals ──▶ chat bodies (AES-256-GCM)
```

- **Key files** (`<username>.key`): a fresh ML-KEM-768 keypair whose private
  key is encrypted with AES-256-GCM under an Argon2id-derived passphrase key —
  the SSH `id_*` file model. There is no recovery: lose the passphrase, lose
  the identity.
- **Server-assigned usernames with a user-chosen prefix**: on registration
  the user picks only a readable name *prefix* (e.g. `dawood`) and the server
  assigns the number: the username becomes `dawood-NNNNNN`, bound to the
  presented public key. Prefixes use `[A-Za-z0-9_-]` and are capped at 25
  characters so the full name stays within 32 chars. A prefix you cannot
  influence is nothing — the number is always server-random.
- **Identity lock**: after the KEM challenge is answered, the identity cannot
  change for the lifetime of the connection.
- **Two trust tiers**: `authorized` (the admin verified this exact key) and
  `guest`. Registration alone grants no trust. Each tier has its own session
  key, generated at boot, held **only in RAM** on both sides.
- **End-to-end room encryption**: every chat body is sealed client-side with
  AES-256-GCM under the per-room key. The server relays and stores ciphertext
  only; metadata (author, timestamp) is in the clear. Room keys are delivered
  wrapped under each user's own session key.
- **Room visibility**: the server only ever lists rooms the user may join —
  public rooms, plus private rooms the user is authorized for. Unauthorized
  users never even learn a private room's *name*.
- **Chat line colors**: each participant gets a fixed color derived by
  hashing their username (identical in every client, never bold). Server
  lines are bold: green for success, yellow for warns, red for errors.
- **Server trust (TOFU, like SSH)**: on every connection the server presents
  its long-term ML-KEM-768 host key and an `SHA256:` fingerprint (persisted in
  `zajil_data/host_identity/`). First contact shows the fingerprint and asks
  *trust this server?*; accepting pins it in the client's `zajil_known_hosts`.
  A changed fingerprint raises a man-in-the-middle warning and requires an
  explicit accept-new-key decision. Presenting the key is not enough: the
  client encapsulates a fresh secret against it and the server must prove
  possession.
- **Per-IP rate limiting**: more than 8 connections per 60 s or 5 failed
  handshakes per 5 min trips a cooldown (60 s base, doubling per repeat
  violation within 10 min, capped at 15 min). A cooling-down IP gets one
  `RateLimited` message (with the seconds left, rendered as a live countdown)
  and then every input is refused.
- **Anti-enumeration errors**: DM requests to unknown users return a generic
  error to unverified callers; verified users are told explicitly that the
  user does not exist.

### What the server can and cannot see

| | |
|---|---|
| Sees | usernames, public keys, room membership, message metadata (author, time), sealed ciphertext |
| Cannot see | message plaintext, room keys (delivered wrapped per user), session keys (RAM only, KEM-encapsulated) |

## Running

### Server

```bash
cd Zajil-server
cargo run --release
```

Or from the workspace root — `Zajil-server` is the workspace's `default-run`
binary, so a bare `cargo run` starts the server:

```bash
cargo run --release -p Zajil-server
```

Arguments are **positional**: `zajil-server [data_dir] [listen_addr]`
(defaults: `./zajil_data`, `127.0.0.1:6060`), for example:

```bash
cargo run --release -- ./zajil_data 0.0.0.0:6060
```

The server boots an interactive **admin console** on stdin:
<img width="1897" height="954" alt="image" src="https://github.com/user-attachments/assets/1f8e8527-6aaa-4bcd-bece-8118384581b7" />

| Command | Effect |
|---|---|
| `/help` | list commands |
| `/list` | connected users |
| `/users` | registered identities |
| `/rooms` | rooms and their authorized users |
| `/verify <user> [key]` | add a user (optionally with a key line) to the verified list |
| `/unverify <user>` | revoke verification |
| `/mkroom <name> <public\|private>` | create a room |
| `/auth <room> <user>` | authorize a user for a private room |
| `/deauth <room> <user>` | revoke room authorization |
| `/ratelimit` | show the current per-IP limiter state |
| `/quit` | shut down |

The admin console is the **same ratatui TUI as the client** (when a terminal
is attached): a cyan event log where success lines are bold green, warns bold
yellow and errors bold red, and a green command box with history (Up/Down).
When stdout is piped (tests, background runs) it falls back to a colored line
console with identical commands.

State persists under `zajil_data/`: `rooms/<name>.json` (room config +
sealed history), `authorized/<room>.keys` (per-room authorized public keys),
`verified.json`, and `host_identity/` (the long-term server host key).

**Graceful shutdown** — `/quit`, Esc/Ctrl-C in the admin TUI, and
SIGINT/SIGTERM all go through the same path: the server tells every
connected client `server_shutdown` (with the reason) followed by `goodbye`,
closes each session cleanly, stops accepting, and exits 0 once all
connections have drained (5 s cap). Clients never see a broken pipe: they
show the reason and return to the connect screen, ready to reconnect. If
the server dies hard (crash, kill -9), clients detect the lost TCP stream
themselves, show "connection lost — the server is unreachable", and return
to the connect screen instead of crashing on the next send.

### Client

```bash
cd Zajil-client
cargo run --release
```

1. **Connect** — type the server address as `host` or `host:port`
   (default port 6060; nothing is hardcoded).
2. **Trust decision** — verify the fingerprint out-of-band and press `Y`
   (pinned for future connections in `zajil_known_hosts`).
3. **Identity** — press `R` to register: type your name *prefix*
   (e.g. `dawood`), pick a passphrase, and the server assigns
   `dawood-NNNNNN` with the key file written locally — or `L` to log in
   with an existing `<username>.key`.
4. **Rooms** — join `general` or any room you are authorized for.
<img width="1897" height="954" alt="image" src="https://github.com/user-attachments/assets/ae5089ec-1c32-48db-a453-447e70998921" />

Chat commands:

```
/rooms                back to the room menu
/leave                leave the current room
/dm <user-NNNNNN>     request a private DM room (queued if the peer is offline)
/accept <user>        accept a DM request — a private dm-NNNNNN room is created
/decline <user>       decline a DM request
/quit                 disconnect
```

DM requests to offline peers are queued on disk and delivered when they log
in. On acceptance the server creates a private `dm-NNNNNN` room with exactly
the two participants, and both clients join it automatically.

## Protocol (v2) lifecycle

1. `HostIdentity` — server presents host key + fingerprint (first message of
   every connection).
2. `HostChallenge` / `HostProof` — client encapsulates against the presented
   key; server proves possession.
3. `Hello { Register | Login }` — identity + public key line
   (`ml-kem-768 <base64> <comment>`); Register carries the user-chosen
   name prefix, the server answers with the full assigned name.
4. `Challenge` / `Proof` — KEM possession proof;
   `SHA-256(shared_secret ‖ nonce)`, verified in constant time.
5. `Session` — tier session key (encapsulated for authorized users) + room
   list with wrapped room keys.
6. `VerifiedChanged` — admin `/verify` / `/unverify` of a connected user is
   pushed live: their own badge and the room member lists update
   immediately and their next messages carry the new status; stored
   history keeps each message's send-time status.
7. Sealed chat, DM requests, rate limiting — as described above.

## Known limitations

- **No transport encryption beyond the handshake**: the TCP stream itself is
  plaintext JSON. Message *bodies* are end-to-end sealed, but metadata and
  protocol traffic are visible to a passive network observer. A TLS layer is
  the natural next step.
- **At-rest room keys**: the room key is persisted (plaintext base64) next to
  the sealed history in `zajil_data/rooms/<name>.json`, so disk-level access
  to the server's data directory defeats room confidentiality. Sealing it
  under a master key is a planned hardening.
- Verification is manual (admin `/verify`); there is no web of trust.
