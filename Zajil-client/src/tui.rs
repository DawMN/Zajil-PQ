use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph},
    Frame,
};

use zajil_proto::RoomInfo;

/// What the password screen is asking for
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordMode {
    /// No identity yet: set a new passphrase, then register with the
    /// server (the server assigns the `user-NNNNNN` name)
    Set,
    /// Repeat the new passphrase (only when creating an identity)
    Confirm,
    /// Existing key file: unlock it and log in
    Unlock,
}

/// Severity of a server line — bold green / bold yellow / bold red.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Err,
}

/// Who produced a chat line.
#[derive(Clone, Debug)]
pub enum LineKind {
    /// a chat participant — rendered in a fixed per-user color, never bold
    User { name: String, verified: bool },
    /// the server — rendered bold in the severity color
    Server(Level),
}

/// One line of the chat pane: kind + payload text.
#[derive(Clone, Debug)]
pub struct ChatLine {
    pub kind: LineKind,
    pub text: String,
}

impl ChatLine {
    pub fn user(name: &str, verified: bool, text: impl Into<String>) -> Self {
        Self { kind: LineKind::User { name: name.to_string(), verified }, text: text.into() }
    }

    pub fn server(level: Level, text: impl Into<String>) -> Self {
        Self { kind: LineKind::Server(level), text: text.into() }
    }
}

/// Fixed color palette for chat participants: the username is hashed
/// (FNV-1a) into the palette so every user keeps the same color in every
/// client. User lines are NEVER bold — bold is reserved for server lines.
const USER_PALETTE: [Color; 10] = [
    Color::LightBlue,
    Color::LightCyan,
    Color::LightGreen,
    Color::LightYellow,
    Color::LightMagenta,
    Color::Gray,
    Color::Blue,
    Color::Cyan,
    Color::Green,
    Color::Magenta,
];

/// Deterministic per-user chat color.
pub fn user_color(name: &str) -> Color {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    USER_PALETTE[(hash as usize) % USER_PALETTE.len()]
}

/// The username a key file name stands for: `dawood-372766.key` →
/// `dawood-372766` (files are written as `<username>.key`).
pub fn username_of_key_file(file: &str) -> &str {
    file.strip_suffix(".key").unwrap_or(file)
}

/// Bold severity style for server lines.
fn server_style(level: Level) -> Style {
    let color = match level {
        Level::Ok => Color::Green,
        Level::Warn => Color::Yellow,
        Level::Err => Color::Red,
    };
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

/// Which screen the app is currently showing
#[derive(Debug)]
pub enum Screen {
    /// Server address input (host[:port], default port 6060)
    Connect,
    /// SSH-style trust decision: `changed == false` → first contact
    /// (trust on first use), `changed == true` → the fingerprint differs
    /// from the pinned one (possible man-in-the-middle).
    Trust { fingerprint: String, changed: bool },
    /// Register a new identity or log in with an existing one
    IdentityMenu,
    /// Registration: type the user-chosen NAME PREFIX (e.g. `dawood`);
    /// the server assigns the full `dawood-NNNNNN` username
    RegisterName,
    /// Login: type the existing username (prefix-NNNNNN)
    Username,
    /// Passphrase for the identity key file
    Password { mode: PasswordMode },
    /// Talking to the server (registration/login/handshake in progress)
    Connecting { status: String },
    /// Show the room menu (rooms from the server + highlighted selection)
    RoomMenu { selected: usize },
    /// The chat itself
    Chat,
    /// The server put our IP in cooldown; countdown before retry
    Cooldown { seconds_left: u64, total: u64 },
}

#[derive(Debug)]
pub struct App {
    pub screen: Screen,
    pub messages: Vec<ChatLine>,
    pub input: String,
    pub should_quit: bool,
    pub error: Option<String>,
    /// the username (assigned at registration or typed at login)
    pub username: String,
    /// the user-chosen name prefix during registration (e.g. `dawood`)
    pub prefix: String,
    /// password typed on the `Set` screen, re-checked on `Confirm`
    pub pending_password: Option<String>,
    /// the room list as last sent by the server (drives the menu)
    pub rooms: Vec<RoomInfo>,
    /// whether THIS user is on the server's verified list
    pub self_verified: bool,
    pub current_room: Option<String>,
    /// server address as typed on the connect screen (known_hosts key)
    pub host_label: String,
    /// fingerprint accepted (or pinned) for the current server
    pub trusted_fingerprint: Option<String>,
    /// usernames that sent us a DM request we have not answered yet
    pub pending_dms: Vec<String>,
    /// Ctrl-C was pressed: the quit-confirmation overlay is showing over
    /// whatever screen is active
    pub quit_confirm: bool,
    /// identity key files (`<username>.key`) found in the current
    /// directory, listed and selectable on the login screen
    pub key_files: Vec<String>,
    /// highlighted entry in [`App::key_files`]
    pub key_selected: usize,
}

impl App {
    pub fn new() -> Self {
        Self {
            screen: Screen::Connect,
            messages: Vec::new(),
            input: String::new(),
            should_quit: false,
            error: None,
            username: String::new(),
            prefix: String::new(),
            pending_password: None,
            rooms: Vec::new(),
            self_verified: false,
            current_room: None,
            host_label: String::new(),
            trusted_fingerprint: None,
            pending_dms: Vec::new(),
            quit_confirm: false,
            key_files: Vec::new(),
            key_selected: 0,
        }
    }

    // This is the draw function, called by terminal.draw()
    pub fn draw(&self, frame: &mut Frame) {
        match &self.screen {
            Screen::Connect => self.draw_connect(frame),
            Screen::Trust { fingerprint, changed } => {
                self.draw_trust(frame, fingerprint, *changed)
            }
            Screen::IdentityMenu => self.draw_identity_menu(frame),
            Screen::RegisterName => self.draw_register_name(frame),
            Screen::Username => self.draw_username(frame),
            Screen::Password { mode } => self.draw_password(frame, mode),
            Screen::Connecting { status } => self.draw_connecting(frame, status),
            Screen::RoomMenu { selected } => self.draw_room_menu(frame, *selected),
            Screen::Chat => self.draw_chat(frame),
            Screen::Cooldown { seconds_left, total } => {
                self.draw_cooldown(frame, *seconds_left, *total)
            }
        }

        // the Ctrl-C confirmation sits over EVERY screen
        if self.quit_confirm {
            self.draw_quit_confirm(frame);
        }
    }

    fn title_with_error(base: &str, error: &Option<String>) -> String {
        match error {
            Some(err) => format!(" {base} | Error: {err} "),
            None => format!(" {base} "),
        }
    }

    fn draw_connect(&self, frame: &mut Frame) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let prompt = Paragraph::new(
            "Welcome to Zajil — post-quantum end-to-end encrypted chat\n\
             \n\
             Connect to a server: type its address as `host` or `host:port`\n\
             (an address without a port uses the default port 6060).\n\
             \n\
             On the first contact you will be shown the server's key fingerprint\n\
             and asked to trust it — exactly like SSH.",
        )
        .alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        let title = Self::title_with_error(" Server address (host[:port]) ", &self.error);
        let input = Paragraph::new(self.input.as_str())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(Color::Green)),
            );
        frame.render_widget(input, chunks[1]);
    }

    fn draw_trust(&self, frame: &mut Frame, fingerprint: &str, changed: bool) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let text = if changed {
            format!(
                "WARNING: SERVER IDENTIFICATION HAS CHANGED!\n\
                 \n\
                 Someone could be eavesdropping on you right now\n\
                 (man-in-the-middle attack)! It is also possible that the\n\
                 server just changed its host key.\n\
                 \n\
                 Host:          {}\n\
                 New fingerprint: {}\n\
                 \n\
                 Press Y to accept the new fingerprint and update the pin,\n\
                 N or Esc to abort.",
                self.host_label, fingerprint
            )
        } else {
            format!(
                "The authenticity of host '{}' can't be established.\n\
                 \n\
                 ML-KEM-768 host key fingerprint is:\n\
                 {}\n\
                 \n\
                 Verify it with the server operator out-of-band, then:\n\
                 Press Y to trust this server and remember the fingerprint,\n\
                 N or Esc to abort the connection.",
                self.host_label, fingerprint
            )
        };
        let border_color = if changed { Color::Red } else { Color::Yellow };
        let prompt = Paragraph::new(text).alignment(Alignment::Left);
        frame.render_widget(prompt, chunks[0]);

        let title = if changed {
            " Possible man-in-the-middle — trust this NEW key? (y/N) ".to_string()
        } else {
            " Trust this server? (y/N) ".to_string()
        };
        let panel = Paragraph::new("")
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(border_color)),
            );
        frame.render_widget(panel, chunks[1]);
    }

    fn draw_identity_menu(&self, frame: &mut Frame) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(frame.area());

        let fp = self
            .trusted_fingerprint
            .as_deref()
            .unwrap_or("unverified");
        let text = format!(
            "Connected to {} — host fingerprint verified: {}\n\
             \n\
             [R] Register a new identity\n\
             \n\
             A fresh ML-KEM-768 keypair is generated, protected by a\n\
             passphrase you choose. You pick a NAME PREFIX (e.g. dawood)\n\
             and the SERVER assigns the number: dawood-NNNNNN.\n\
             \n\
             [L] Log in with an existing identity\n\
             \n\
             You already have an identity key file (<prefix-NNNNNN>.key)\n\
             in this directory from a previous registration.\n\
             \n\
             [Esc] Disconnect",
            self.host_label, fp
        );
        let title = Self::title_with_error(" Identity ", &self.error);
        let panel = Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
        frame.render_widget(panel, chunks[0]);

        let hint = Paragraph::new("R: register | L: login | Esc: disconnect")
            .style(Style::default().fg(Color::DarkGray));
        frame.render_widget(hint, chunks[1]);
    }

    fn draw_register_name(&self, frame: &mut Frame) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let prompt = Paragraph::new(
            "Registering a NEW identity.\n\
             \n\
             Type the name PREFIX you want (e.g. `dawood`). The server\n\
             assigns the 6-digit number and your username becomes\n\
             `<prefix>-NNNNNN` — e.g. dawood-348211. The prefix may use\n\
             [A-Za-z0-9_-] and is capped at 25 characters.",
        )
        .alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        let title = Self::title_with_error(" Name prefix (server adds -NNNNNN) ", &self.error);
        let input = Paragraph::new(self.input.as_str())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(Color::Green)),
            );
        frame.render_widget(input, chunks[1]);
    }

    fn draw_username(&self, frame: &mut Frame) {
        // the key list gets its own chunk sized to its content (the box
        // borders add two rows); with no keys it still shows the hint box
        let list_height = if self.key_files.is_empty() {
            3
        } else {
            (self.key_files.len() as u16 + 2).min(frame.area().height / 2)
        };
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(list_height),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let prompt = Paragraph::new(
            "Type your registered username (prefix-NNNNNN) and press Enter.\n\
             Its identity key file (<username>.key) must be in this directory.",
        )
        .alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        // every identity in this directory; the entry matching the typed
        // username is highlighted, otherwise the Up/Down selection
        let highlight = self
            .key_files
            .iter()
            .position(|f| username_of_key_file(f) == self.input)
            .unwrap_or(self.key_selected);
        let items: Vec<ListItem> = if self.key_files.is_empty() {
            vec![ListItem::new(Line::from(
                "(no .key files in this directory — register first)",
            ))
            .style(Style::default().fg(Color::DarkGray))]
        } else {
            self.key_files
                .iter()
                .map(|file| ListItem::new(file.as_str()))
                .collect()
        };
        let mut state = ListState::default();
        if !self.key_files.is_empty() {
            state.select(Some(highlight.min(self.key_files.len() - 1)));
        }
        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Identity key files in this directory (Up/Down to pick) ")
                    .border_style(Style::default().fg(Color::Cyan)),
            )
            .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan))
            .highlight_symbol("> ");
        frame.render_stateful_widget(list, chunks[1], &mut state);

        let title = Self::title_with_error(" Username ", &self.error);
        let input = Paragraph::new(self.input.as_str()).block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Green)),
        );
        frame.render_widget(input, chunks[2]);
    }

    /// Centered Ctrl-C confirmation overlay — drawn over the active screen.
    fn draw_quit_confirm(&self, frame: &mut Frame) {
        let area = frame.area();
        let (width, height) = (48u16, 7u16);
        let rect = Rect {
            x: area.x + area.width.saturating_sub(width) / 2,
            y: area.y + area.height.saturating_sub(height) / 2,
            width: width.min(area.width),
            height: height.min(area.height),
        };
        frame.render_widget(Clear, rect);
        let dialog = Paragraph::new(
            "Ctrl-C pressed — unsent input is lost.\n\n\
             Y/Enter: quit — N/Esc: stay",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Really quit? ")
                .border_style(Style::default().fg(Color::Red)),
        );
        frame.render_widget(dialog, rect);
    }

    fn draw_password(&self, frame: &mut Frame, mode: &PasswordMode) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let prompt_text = match mode {
            PasswordMode::Set => format!(
                "Registering as a NEW identity under the prefix '{}'.\n\
                 Choose a passphrase: an ML-KEM-768 keypair will be generated and,\n\
                 once the server assigns the number ({}-NNNNNN), stored in\n\
                 '<username>.key', encrypted with this passphrase.\n\
                 There is no recovery — if you forget it, the identity is lost.",
                self.host_label, self.prefix
            ),
            PasswordMode::Confirm => {
                "Repeat the passphrase to confirm it.".to_string()
            }
            PasswordMode::Unlock => format!(
                "Unlock the identity key file '{}.key'.\n\
                 Enter its passphrase to log in as this identity.",
                self.username
            ),
        };
        let prompt = Paragraph::new(prompt_text).alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        let title = Self::title_with_error(" Passphrase ", &self.error);
        // never render the actual password
        let masked = "\u{2022}".repeat(self.input.chars().count());
        let input = Paragraph::new(masked)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(Color::Green)),
            );
        frame.render_widget(input, chunks[1]);
    }

    fn draw_connecting(&self, frame: &mut Frame, status: &str) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let identity = if self.username.is_empty() {
            "(server will assign your username)".to_string()
        } else if self.self_verified {
            format!("{} (verified)", self.username)
        } else {
            format!("{} [not verified]", self.username)
        };
        let prompt = Paragraph::new(format!("{status}\n{identity}")).alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        let title = Self::title_with_error(" Connecting ", &self.error);
        let action = if self.error.is_some() {
            "Enter: back"
        } else {
            "Esc: cancel"
        };
        let panel = Paragraph::new(action)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(Style::default().fg(Color::Yellow)),
            );
        frame.render_widget(panel, chunks[1]);
    }

    fn draw_room_menu(&self, frame: &mut Frame, selected: usize) {
        let has_pending = !self.pending_dms.is_empty();
        let chunks = Layout::vertical([
            Constraint::Min(0),    // Room list
            Constraint::Length(1), // Hint line
        ])
        .split(frame.area());

        let items: Vec<ListItem> = self
            .rooms
            .iter()
            .map(|room| {
                let line1 = format!(
                    "# {}  ({})",
                    room.name,
                    if room.public { "public" } else { "private" }
                );
                let authorized = if room.authorized.is_empty() {
                    "no authorized users".to_string()
                } else {
                    room.authorized
                        .iter()
                        .map(|u| {
                            if room.unverified.contains(u) {
                                format!("{u} [not verified]")
                            } else {
                                u.clone()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                ListItem::new(vec![
                    Line::from(line1),
                    Line::from(authorized).style(Style::default().fg(Color::DarkGray)),
                ])
            })
            .collect();

        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Pick a room ")
                    .border_style(Style::default().fg(Color::Cyan)),
            )
            .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan))
            .highlight_symbol("> ");

        let mut state = ListState::default();
        state.select(Some(selected));
        frame.render_stateful_widget(list, chunks[0], &mut state);

        let hint_text = if has_pending {
            format!(
                "Up/Down: move | Enter: join | pending DM requests: {} (answer in chat with /accept <user>)",
                self.pending_dms.join(", ")
            )
        } else {
            "Up/Down: move | Enter: join".to_string()
        };
        let hint = Paragraph::new(hint_text).style(Style::default().fg(Color::DarkGray));
        frame.render_widget(hint, chunks[1]);
    }

    fn draw_chat(&self, frame: &mut Frame) {
        let chunks = Layout::vertical([
            Constraint::Min(0),    // Chat history
            Constraint::Length(3), // Input line
        ])
        .split(frame.area());

        let room = self.current_room.as_deref().unwrap_or("-");
        let me = if self.self_verified {
            self.username.clone()
        } else {
            format!("{} [not verified]", self.username)
        };
        let history: Vec<Line> = self
            .messages
            .iter()
            .map(|line| match &line.kind {
                // server lines: bold, colored by severity
                LineKind::Server(level) => {
                    Line::from(Span::styled(line.text.clone(), server_style(*level)))
                }
                // user lines: fixed per-user color, never bold
                LineKind::User { name, verified } => {
                    let color = user_color(name);
                    let mut spans = vec![Span::styled(name.clone(), Style::default().fg(color))];
                    if !verified {
                        spans.push(Span::styled(
                            " [not verified]",
                            Style::default().fg(Color::DarkGray),
                        ));
                    }
                    spans.push(Span::styled(": ", Style::default().fg(color)));
                    spans.push(Span::styled(line.text.clone(), Style::default().fg(color)));
                    Line::from(spans)
                }
            })
            .collect();
        let chat = Paragraph::new(history).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Chat #{room} — you are {me} "))
                .border_style(Style::default().fg(Color::Cyan)),
        );
        frame.render_widget(chat, chunks[0]);

        let input = Paragraph::new(self.input.as_str()).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Message (/rooms /leave /dm <user> /accept /decline /quit) ")
                .border_style(Style::default().fg(Color::Green)),
        );
        frame.render_widget(input, chunks[1]);
    }

    fn draw_cooldown(&self, frame: &mut Frame, seconds_left: u64, total: u64) {
        let chunks = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let bar_len = 30usize;
        let filled = if total == 0 {
            0
        } else {
            ((total - seconds_left) as usize * bar_len / total as usize).min(bar_len)
        };
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(bar_len - filled));

        let text = format!(
            "The server refused this address: too many connections or\n\
             failed authentications (brute-force protection).\n\
             \n\
             Cooling down: [{bar}] {seconds_left}s / {total}s\n\
             \n\
             All input to the server is refused until the cooldown ends.\n\
             The screen returns to the connect form automatically."
        );
        let prompt = Paragraph::new(text).alignment(Alignment::Center);
        frame.render_widget(prompt, chunks[0]);

        let panel = Paragraph::new("Esc: back now")
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Rate limited ")
                    .border_style(Style::default().fg(Color::Red)),
            );
        frame.render_widget(panel, chunks[1]);
    }
}
