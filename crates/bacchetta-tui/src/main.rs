//! bacchetta-tui — terminal front end for the bacchetta provisioning
//! server. Four surfaces over the server's own state: device
//! inventory, read-only diagnostics, the pending-approvals
//! queue whose verdicts come from the server's gate, and the
//! Intune page (device rows + action palette, presentation
//! only). The TUI
//! holds no execution path: mutations are composed and judged
//! here, never run from here.
//!
//! Usage:
//! - `bacchetta-tui` — interactive TUI over `$BACCHETTA_HOME`'s inventory.
//! - `bacchetta-tui capture-text <path>` — render the fixture fleet's
//!   surfaces to a text file (captures/tests; no terminal needed).
//!
//! Fonts: a terminal renders with the terminal's font — the TUI
//! cannot choose it. The estate default is Daddy Time Mono Nerd
//! Font; see this crate's README for the terminal configuration
//! that selects it.

#![forbid(unsafe_code)]

mod app;
mod ui;

use std::time::Duration;

use app::{App, Editing, View};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::Terminal;
use ratatui::backend::{CrosstermBackend, TestBackend};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("capture-text") {
        let path = args
            .get(1)
            .map(String::as_str)
            .unwrap_or("bacchetta-tui-capture.txt");
        return capture_text(path).map_err(|e| std::io::Error::other(e.to_string()));
    }
    let home = bacchetta_ui_core::model::home_dir().map_err(std::io::Error::other)?;
    run(App::load(home))
}

/// Render the fixture fleet's surfaces into a text file: one
/// section per view, plus the approvals view a second time with a
/// presented approver so all three verdict states appear.
fn capture_text(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let backend = TestBackend::new(112, 34);
    let mut terminal = Terminal::new(backend)?;
    let mut app = App::fixture();
    app.insert_query_state(
        "pixel-8",
        "diagnostics",
        app::QueryState::Done(
            "{\n  \"device\": \"pixel-8\",\n  \"model\": \"Pixel 8\",\n  \"android\": \"15\",\n  \"battery_percent\": 87\n}"
                .to_string(),
        ),
    );
    let mut out = String::new();
    for (view, heading) in [
        (View::Inventory, "INVENTORY"),
        (View::Diagnostics, "DIAGNOSTICS"),
        (View::Approvals, "APPROVALS (no approver presented)"),
        (View::Intune, "INTUNE"),
    ] {
        app.view = view;
        if view == View::Approvals {
            app.selected = 0;
            app.compose_pending();
            app.selected = 3;
            app.compose_pending();
            app.selected = 0;
        }
        terminal.draw(|frame| ui::draw(frame, &app))?;
        out.push_str(&format!("\n===== {heading} =====\n"));
        out.push_str(&buffer_text(terminal.backend()));
    }
    app.begin_edit(Editing::Approver);
    app.edit_buffer = "operator".to_string();
    app.commit_edit();
    terminal.draw(|frame| ui::draw(frame, &app))?;
    out.push_str("\n===== APPROVALS (approver presented) =====\n");
    out.push_str(&buffer_text(terminal.backend()));
    std::fs::write(path, out)?;
    println!("bacchetta-tui: capture written to {path}");
    Ok(())
}

fn buffer_text(backend: &TestBackend) -> String {
    let buffer = backend.buffer();
    let area = buffer.area;
    let mut text = String::new();
    for y in 0..area.height {
        let mut line = String::new();
        for x in 0..area.width {
            line.push_str(buffer[(x, y)].symbol());
        }
        text.push_str(line.trim_end());
        text.push('\n');
    }
    text
}

fn run(mut app: App) -> std::io::Result<()> {
    terminal::enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let result = loop {
        if let Err(e) = terminal.draw(|frame| ui::draw(frame, &app)) {
            break Err(e);
        }
        app.poll_queries();
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
        {
            match handle_key(&mut app, key) {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(e) => break Err(e),
            }
        }
    };
    terminal::disable_raw_mode()?;
    crossterm::execute!(std::io::stdout(), LeaveAlternateScreen)?;
    result
}

/// Returns Ok(true) when the app should quit.
fn handle_key(app: &mut App, key: KeyEvent) -> std::io::Result<bool> {
    if app.editing.is_some() {
        match key.code {
            KeyCode::Enter => app.commit_edit(),
            KeyCode::Esc => app.cancel_edit(),
            KeyCode::Backspace => {
                app.edit_buffer.pop();
            }
            KeyCode::Char(c) => app.edit_buffer.push(c),
            _ => {}
        }
        return Ok(false);
    }
    match key.code {
        KeyCode::Char('q') => return Ok(true),
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            return Ok(true);
        }
        KeyCode::Tab => app.view = app.view.next(),
        KeyCode::Char('1') => app.view = View::Inventory,
        KeyCode::Char('2') => app.view = View::Diagnostics,
        KeyCode::Char('3') => app.view = View::Approvals,
        KeyCode::Char('4') => app.view = View::Intune,
        KeyCode::Up | KeyCode::Char('k') => match app.view {
            View::Approvals => {
                if app.compose_selected > 0 {
                    app.compose_selected -= 1;
                }
            }
            View::Intune => app.move_intune_selection(-1),
            _ => app.move_selection(-1),
        },
        KeyCode::Down | KeyCode::Char('j') => match app.view {
            View::Approvals => {
                if app.compose_selected + 1 < app.pending.len() {
                    app.compose_selected += 1;
                }
            }
            View::Intune => app.move_intune_selection(1),
            _ => app.move_selection(1),
        },
        KeyCode::Enter if app.view == View::Inventory => {
            app.view = View::Diagnostics;
            app.start_query("diagnostics");
        }
        KeyCode::Char('r') if app.view == View::Diagnostics => app.start_query("diagnostics"),
        KeyCode::Char('l') if app.view == View::Diagnostics => app.start_query("packages"),
        KeyCode::Char('[') if app.view == View::Approvals => app.cycle_action(-1),
        KeyCode::Char(']') if app.view == View::Approvals => app.cycle_action(1),
        KeyCode::Char('n') if app.view == View::Approvals => app.compose_pending(),
        KeyCode::Char('x') if app.view == View::Approvals => app.remove_selected_pending(),
        KeyCode::Char('p') if app.view == View::Approvals => app.begin_edit(Editing::Package),
        KeyCode::Char('A') if app.view == View::Approvals => app.begin_edit(Editing::Approver),
        _ => {}
    }
    Ok(false)
}
