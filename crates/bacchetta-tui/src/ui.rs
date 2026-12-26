//! Rendering. Every colour comes from `bacchetta_ui_core::theme` —
//! this module holds no colour literals of its own. The mapping
//! functions are the TUI's effective tokens; the theme-agreement
//! test reads them back and compares against the canonical set.

use bacchetta_ui_core::theme::{Rgb, TOKENS};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

use crate::app::{App, Editing, QueryState, View};

/// The TUI's effective theme tokens, mapped from the canonical
/// definition in bacchetta-ui-core. Read back by the theme-agreement
/// test; the render path goes through the colour mappers below.
#[allow(dead_code)]
pub fn effective_tokens() -> bacchetta_ui_core::theme::Tokens {
    TOKENS
}

fn color(rgb: Rgb) -> Color {
    Color::Rgb(rgb.r, rgb.g, rgb.b)
}

pub fn fg_color() -> Color {
    color(TOKENS.fg)
}

pub fn bg_color() -> Color {
    color(TOKENS.bg)
}

fn base() -> Style {
    Style::default().fg(fg_color()).bg(bg_color())
}

fn secondary() -> Style {
    Style::default().fg(color(TOKENS.secondary)).bg(bg_color())
}

fn panel_style() -> Style {
    Style::default().fg(fg_color()).bg(color(TOKENS.panel))
}

fn bordered(title: &str) -> Block<'_> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(color(TOKENS.border)).bg(bg_color()))
        .style(base())
}

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    frame.render_widget(Paragraph::new("").style(base()), area);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(2),
        ])
        .split(area);
    draw_header(frame, app, rows[0]);
    match app.view {
        View::Inventory => draw_inventory(frame, app, rows[1]),
        View::Diagnostics => draw_diagnostics(frame, app, rows[1]),
        View::Approvals => draw_approvals(frame, app, rows[1]),
        View::Intune => draw_intune(frame, app, rows[1]),
    }
    draw_footer(frame, app, rows[2]);
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![Span::styled(
        " BACCHETTA ",
        Style::default()
            .fg(bg_color())
            .bg(fg_color())
            .add_modifier(Modifier::BOLD),
    )];
    spans.push(Span::styled(" device provisioning  ", base()));
    for view in View::ALL {
        let label = format!(" {} ", view.title());
        let style = if view == app.view {
            panel_style().add_modifier(Modifier::BOLD)
        } else {
            secondary()
        };
        spans.push(Span::styled(label, style));
        spans.push(Span::raw(" "));
    }
    let block = bordered("bacchetta-tui");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(Line::from(spans)).style(base()), inner);
}

fn device_list<'a>(app: &'a App, title: &'a str) -> (List<'a>, ListState) {
    let items: Vec<ListItem> = app
        .devices
        .iter()
        .map(|d| {
            ListItem::new(Line::from(vec![
                Span::styled(d.id.clone(), base().add_modifier(Modifier::BOLD)),
                Span::styled(format!("  {}", d.label), secondary()),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(bordered(title))
        .highlight_style(panel_style().add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    let mut state = ListState::default();
    if !app.devices.is_empty() {
        state.select(Some(app.selected));
    }
    (list, state)
}

fn draw_inventory(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);
    let (list, mut state) = device_list(app, "devices");
    frame.render_stateful_widget(list, cols[0], &mut state);
    let text = match app.selected_device() {
        Some(d) => {
            let caps: Vec<String> = d
                .capabilities()
                .iter()
                .map(|c| c.as_str().to_string())
                .collect();
            vec![
                Line::from(Span::styled(
                    d.label.clone(),
                    base().add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(format!("id          {}", d.id)),
                Line::from(format!("platform    {}", d.platform.as_str())),
                Line::from(format!("enrollment  {}", d.enrollment.as_str())),
                Line::from(format!("transport   {}", d.transport)),
                Line::from(""),
                Line::from(Span::styled("declared capabilities", secondary())),
                Line::from(if caps.is_empty() {
                    "  (none — inventory presence only)".to_string()
                } else {
                    format!("  {}", caps.join(", "))
                }),
            ]
        }
        None => vec![Line::from("no devices in inventory")],
    };
    frame.render_widget(
        Paragraph::new(text)
            .block(bordered("detail"))
            .style(base())
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}

fn draw_diagnostics(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(area);
    let (list, mut state) = device_list(app, "devices");
    frame.render_stateful_widget(list, cols[0], &mut state);
    let mut lines: Vec<Line> = vec![Line::from(Span::styled(
        "read-only queries — diagnostics never pass the gate",
        secondary(),
    ))];
    if let Some(device) = app.selected_device() {
        for (kind, heading) in [("diagnostics", "diagnostics"), ("packages", "package list")] {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("── {} · {}", device.id, heading),
                base().add_modifier(Modifier::BOLD),
            )));
            match app.query_state(&device.id, kind) {
                Some(QueryState::Running) => lines.push(Line::from("running…")),
                Some(QueryState::Done(text)) => {
                    for l in text.lines() {
                        lines.push(Line::from(l.to_string()));
                    }
                }
                Some(QueryState::Failed(e)) => {
                    lines.push(Line::from(format!("error: {e}")));
                }
                None => lines.push(Line::from(Span::styled(
                    "(not run yet — r: diagnostics · l: package list)",
                    secondary(),
                ))),
            }
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(bordered("output"))
            .style(base())
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}

fn draw_approvals(frame: &mut Frame, app: &App, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(8)])
        .split(area);
    let approval = app.presented_approval();
    let items: Vec<ListItem> = app
        .pending
        .iter()
        .map(|p| {
            let verdict = p.verdict_line(&app.devices, approval.as_ref());
            let package = p.package.as_deref().unwrap_or("—");
            ListItem::new(Line::from(format!(
                "#{} {} → {} [{}] :: {}",
                p.seq,
                p.action.as_str(),
                p.device_id,
                package,
                verdict
            )))
        })
        .collect();
    let mut state = ListState::default();
    if !app.pending.is_empty() {
        state.select(Some(app.compose_selected.min(app.pending.len() - 1)));
    }
    let list = List::new(items)
        .block(bordered(
            "pending actions — the gate decides; this UI never executes",
        ))
        .highlight_style(panel_style().add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, rows[0], &mut state);

    let action =
        crate::app::COMPOSABLE_ACTIONS[app.compose_action % crate::app::COMPOSABLE_ACTIONS.len()];
    let device_label = app
        .selected_device()
        .map(|d| d.id.as_str())
        .unwrap_or("(none)");
    let compose = vec![
        Line::from(vec![
            Span::styled("compose  ", secondary()),
            Span::styled(format!("action [ {} ]", action.as_str()), base()),
            Span::styled(format!("   device {}", device_label), base()),
        ]),
        Line::from(vec![
            Span::styled("package  ", secondary()),
            Span::styled(
                if app.package_text.is_empty() {
                    "(none — p to edit)".to_string()
                } else {
                    app.package_text.clone()
                },
                base(),
            ),
            Span::styled("   approver ", secondary()),
            Span::styled(
                if app.approver.is_empty() {
                    "(none — A to edit; verdicts show PENDING)".to_string()
                } else {
                    app.approver.clone()
                },
                base(),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "An ALLOWED verdict is the gate's answer on a presented approval. Execution is the",
            secondary(),
        )),
        Line::from(Span::styled(
            "server's alone: it verifies the approval token against its key before acting.",
            secondary(),
        )),
    ];
    frame.render_widget(
        Paragraph::new(compose)
            .block(bordered("compose"))
            .style(base()),
        rows[1],
    );
}

fn draw_intune(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(area);
    let items: Vec<ListItem> = app
        .intune_rows
        .iter()
        .map(|r| ListItem::new(Line::from(r.table_line())))
        .collect();
    let mut state = ListState::default();
    if !app.intune_rows.is_empty() {
        state.select(Some(app.intune_selected.min(app.intune_rows.len() - 1)));
    }
    let list = List::new(items)
        .block(bordered("intune devices"))
        .highlight_style(panel_style().add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, cols[0], &mut state);

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            "action palette — presentation only; execution is the server's, through the gate",
            secondary(),
        )),
        Line::from(Span::styled(app.intune_status.clone(), secondary())),
        Line::from(""),
    ];
    match app.selected_intune_row() {
        Some(row) => {
            lines.push(Line::from(Span::styled(
                format!("{} · {}", row.name, row.serial),
                base().add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(""));
            for entry in bacchetta_ui_core::intune::action_palette() {
                lines.push(Line::from(bacchetta_ui_core::intune::palette_line(
                    &entry, row,
                )));
            }
        }
        None => lines.push(Line::from("no intune devices")),
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(bordered("palette"))
            .style(base())
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(app.status.clone(), secondary()))).style(base()),
        rows[0],
    );
    let hints = if let Some(field) = app.editing {
        let name = match field {
            Editing::Package => "package",
            Editing::Approver => "approver",
        };
        format!(
            "editing {name}: {}▌  Enter commit · Esc cancel",
            app.edit_buffer
        )
    } else {
        match app.view {
            View::Inventory => {
                "Tab views · ↑/↓ select · Enter diagnostics · q quit".to_string()
            }
            View::Diagnostics => {
                "Tab views · ↑/↓ select · r diagnostics · l package list · q quit".to_string()
            }
            View::Approvals => {
                "Tab views · ↑/↓ queue · [ ] action · n queue action · p package · A approver · x remove · q quit"
                    .to_string()
            }
            View::Intune => "Tab views · ↑/↓ select · q quit".to_string(),
        }
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(hints, secondary()))).style(base()),
        rows[1],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bacchetta_ui_core::theme::agreement_errors;

    #[test]
    fn tui_effective_tokens_agree_with_the_canonical_set() {
        assert!(agreement_errors(&effective_tokens()).is_empty());
        assert_eq!(fg_color(), Color::Rgb(0x6E, 0xE7, 0xFF));
        assert_eq!(bg_color(), Color::Rgb(0x0A, 0x0E, 0x14));
    }
}
