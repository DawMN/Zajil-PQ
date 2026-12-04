//! Admin console TUI — the same ratatui look as the user chat client:
//! bordered panes with cyan titles, a green command input, and colored
//! event lines (bold green success / bold yellow warns / bold red errors).

use std::sync::Arc;

use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

use crate::admin::{admin_command, AdminReply};
use crate::logging::{self, Level, LogLine};
use crate::state::AppState;

/// Style one log line by severity — server lines are always **bold**.
fn level_style(level: Level) -> Style {
    let color = match level {
        Level::Ok => Color::Green,
        Level::Warn => Color::Yellow,
        Level::Err => Color::Red,
    };
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn draw(
    frame: &mut Frame,
    log: &[LogLine],
    input: &str,
    fingerprint: &str,
    quit_confirm: bool,
) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3), // header
        Constraint::Min(0),    // event log
        Constraint::Length(3), // command input
    ])
    .split(frame.area());

    // header — same visual language as the client
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            "Zajil server admin",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  —  host fingerprint {fingerprint}"),
            Style::default().fg(Color::DarkGray),
        ),
    ]))
    .alignment(Alignment::Center)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Admin console (same TUI as the client) ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(header, chunks[0]);

    // event log — tail of the global ring, colored by severity
    let height = chunks[1].height.saturating_sub(2) as usize;
    let tail = if log.len() > height { &log[log.len() - height..] } else { log };
    let lines: Vec<Line> = tail
        .iter()
        .map(|l| Line::from(Span::styled(l.text.clone(), level_style(l.level))))
        .collect();
    let log_widget = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Server events (/help /list /users /rooms /verify /unverify /mkroom /auth /deauth /ratelimit) ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(log_widget, chunks[1]);

    // command input
    let input_widget = Paragraph::new(input).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Admin command — Enter: run | Up/Down: history | Esc: quit ")
            .border_style(Style::default().fg(Color::Green)),
    );
    frame.render_widget(input_widget, chunks[2]);

    // the Ctrl-C confirmation sits over the console — confirming it
    // shuts the whole server down, so it always asks first
    if quit_confirm {
        let (width, height) = (52u16, 7u16);
        let rect = Rect {
            x: area.x + area.width.saturating_sub(width) / 2,
            y: area.y + area.height.saturating_sub(height) / 2,
            width: width.min(area.width),
            height: height.min(area.height),
        };
        frame.render_widget(Clear, rect);
        let dialog = Paragraph::new(
            "Ctrl-C pressed — confirming stops the server and drops\n\
             every connected client.\n\n\
             Y/Enter: shut down — N/Esc: keep running",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Really shut the server down? ")
                .border_style(Style::default().fg(Color::Red)),
        );
        frame.render_widget(dialog, rect);
    }
}

fn push_reply(log: &mut Vec<LogLine>, reply: AdminReply) -> bool {
    match reply {
        AdminReply::Quit => true,
        AdminReply::Text { text, level } => {
            for line in text.lines() {
                log.push(LogLine { level, text: line.to_string() });
            }
            false
        }
    }
}

/// Run the admin TUI until the admin quits (or stdin closes).
pub async fn run(state: Arc<AppState>, fingerprint: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut terminal = ratatui::init();
    logging::set_tui_active(true);

    let result = async {
        let mut events = EventStream::new();
        let mut input = String::new();
        let mut history: Vec<String> = Vec::new();
        let mut history_idx: Option<usize> = None;
        let mut log: Vec<LogLine> = Vec::new();
        // Ctrl-C asks before shutting the server down
        let mut quit_confirm = false;

        loop {
            // fold in the latest server events (pushed by connection tasks)
            log.extend(logging::drain_new());

            terminal.draw(|f| draw(f, &log, &input, &fingerprint, quit_confirm))?;

            tokio::select! {
                maybe_event = events.next() => {
                    let Some(Ok(event)) = maybe_event else { break };
                    if let Event::Key(key) = event {
                        if key.kind != KeyEventKind::Release {
                            if quit_confirm {
                                // the confirmation intercepts EVERY key
                                match key.code {
                                    KeyCode::Char('y' | 'Y') | KeyCode::Enter => break,
                                    KeyCode::Char('n' | 'N') | KeyCode::Esc => quit_confirm = false,
                                    _ => {}
                                }
                                continue;
                            }
                            // in raw mode Ctrl-C arrives as Char('c') + CONTROL
                            if key.modifiers.contains(KeyModifiers::CONTROL)
                                && key.code == KeyCode::Char('c')
                            {
                                quit_confirm = true;
                                continue;
                            }
                            match key.code {
                                KeyCode::Enter => {
                                    let cmd = std::mem::take(&mut input);
                                    if cmd.trim().is_empty() {
                                        continue;
                                    }
                                    history.push(cmd.clone());
                                    history_idx = None;
                                    log.push(LogLine {
                                        level: Level::Ok,
                                        text: format!("admin> {cmd}"),
                                    });
                                    let reply = admin_command(&state, &cmd).await;
                                    if push_reply(&mut log, reply) {
                                        break;
                                    }
                                }
                                KeyCode::Up => {
                                    if history.is_empty() {
                                        continue;
                                    }
                                    let idx = match history_idx {
                                        Some(i) => i.saturating_sub(1),
                                        None => history.len() - 1,
                                    };
                                    history_idx = Some(idx);
                                    input = history[idx].clone();
                                }
                                KeyCode::Down => {
                                    if let Some(i) = history_idx {
                                        if i + 1 < history.len() {
                                            history_idx = Some(i + 1);
                                            input = history[i + 1].clone();
                                        } else {
                                            history_idx = None;
                                            input.clear();
                                        }
                                    }
                                }
                                KeyCode::Esc => break,
                                KeyCode::Char(c) => {
                                    input.push(c);
                                    history_idx = None;
                                }
                                KeyCode::Backspace => {
                                    input.pop();
                                }
                                _ => {}
                            }
                        }
                    }
                }
                // redraw tick so events pushed by other tasks appear
                _ = tokio::time::sleep(std::time::Duration::from_millis(400)) => {}
            }
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;

    logging::set_tui_active(false);
    ratatui::restore();
    result
}
