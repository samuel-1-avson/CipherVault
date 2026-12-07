use super::app::{
    BoundaryKind, ConfirmAction, DiffLineLevel, StatusLevel, TuiApp, TuiTab, TuiTheme,
};
use chrono::{DateTime, NaiveDate, Utc};
use ciphervault_format::Suite;
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, HighlightSpacing, Paragraph, Row, Table, Wrap},
    Frame,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU8, Ordering};

/// One quiet palette: cool neutrals, a single cyan accent, and three
/// semantic colors. Widgets use these tokens instead of ad-hoc ANSI hues so
/// every tab reads as one product.
mod pal {
    use ratatui::style::Color;

    pub const BG: Color = Color::Rgb(9, 13, 18);
    pub const SURFACE: Color = Color::Rgb(17, 24, 32);
    pub const BORDER: Color = Color::Rgb(42, 52, 66);
    pub const TEXT: Color = Color::Rgb(226, 232, 240);
    pub const MUTED: Color = Color::Rgb(148, 163, 184);
    pub const FAINT: Color = Color::Rgb(71, 85, 105);
    pub const ACCENT: Color = Color::Rgb(103, 232, 249);
    pub const ACCENT_DIM: Color = Color::Rgb(34, 211, 238);
    pub const SUCCESS: Color = Color::Rgb(52, 211, 153);
    pub const WARNING: Color = Color::Rgb(251, 191, 36);
    pub const DANGER: Color = Color::Rgb(248, 113, 113);
    pub const VIOLET: Color = Color::Rgb(167, 139, 250);
}

struct Palette {
    bg: Color,
    surface: Color,
    border: Color,
    text: Color,
    muted: Color,
    faint: Color,
    accent: Color,
    accent_dim: Color,
    success: Color,
    warning: Color,
    danger: Color,
    violet: Color,
}

const QUIET: Palette = Palette {
    bg: pal::BG,
    surface: pal::SURFACE,
    border: pal::BORDER,
    text: pal::TEXT,
    muted: pal::MUTED,
    faint: pal::FAINT,
    accent: pal::ACCENT,
    accent_dim: pal::ACCENT_DIM,
    success: pal::SUCCESS,
    warning: pal::WARNING,
    danger: pal::DANGER,
    violet: pal::VIOLET,
};

const MIDNIGHT: Palette = Palette {
    bg: Color::Rgb(7, 9, 20),
    surface: Color::Rgb(17, 21, 39),
    border: Color::Rgb(43, 50, 78),
    text: Color::Rgb(224, 231, 255),
    muted: Color::Rgb(154, 164, 196),
    faint: Color::Rgb(75, 85, 115),
    accent: Color::Rgb(129, 140, 248),
    accent_dim: Color::Rgb(99, 102, 241),
    success: Color::Rgb(74, 222, 178),
    warning: Color::Rgb(250, 204, 21),
    danger: Color::Rgb(251, 113, 133),
    violet: Color::Rgb(196, 181, 253),
};

const PAPER: Palette = Palette {
    bg: Color::Rgb(247, 246, 242),
    surface: Color::Rgb(232, 231, 224),
    border: Color::Rgb(199, 198, 190),
    text: Color::Rgb(31, 36, 44),
    muted: Color::Rgb(82, 91, 104),
    faint: Color::Rgb(132, 139, 150),
    accent: Color::Rgb(14, 116, 144),
    accent_dim: Color::Rgb(8, 145, 178),
    success: Color::Rgb(21, 128, 61),
    warning: Color::Rgb(180, 83, 9),
    danger: Color::Rgb(190, 24, 50),
    violet: Color::Rgb(109, 40, 217),
};

const EMBER: Palette = Palette {
    bg: Color::Rgb(20, 12, 10),
    surface: Color::Rgb(34, 23, 19),
    border: Color::Rgb(64, 46, 37),
    text: Color::Rgb(245, 235, 225),
    muted: Color::Rgb(184, 164, 148),
    faint: Color::Rgb(111, 91, 78),
    accent: Color::Rgb(251, 146, 60),
    accent_dim: Color::Rgb(249, 115, 22),
    success: Color::Rgb(52, 211, 153),
    warning: Color::Rgb(251, 191, 36),
    danger: Color::Rgb(248, 113, 113),
    violet: Color::Rgb(196, 181, 253),
};

static ACTIVE_THEME: AtomicU8 = AtomicU8::new(0);

fn palette(theme: TuiTheme) -> &'static Palette {
    match theme {
        TuiTheme::Quiet => &QUIET,
        TuiTheme::Midnight => &MIDNIGHT,
        TuiTheme::Paper => &PAPER,
        TuiTheme::Ember => &EMBER,
    }
}

pub fn set_theme(theme: TuiTheme) {
    ACTIVE_THEME.store(theme as u8, Ordering::Relaxed);
}

fn current_palette() -> &'static Palette {
    palette(TuiTheme::from_index(
        ACTIVE_THEME.load(Ordering::Relaxed) as usize
    ))
}

/// Remaps a semantic token to the active theme. Non-token colors (for example
/// a selected row's inverse video) pass through untouched.
fn theme_color(color: Color) -> Color {
    let p = current_palette();
    if color == pal::BG {
        p.bg
    } else if color == pal::SURFACE {
        p.surface
    } else if color == pal::BORDER {
        p.border
    } else if color == pal::TEXT {
        p.text
    } else if color == pal::MUTED {
        p.muted
    } else if color == pal::FAINT {
        p.faint
    } else if color == pal::ACCENT {
        p.accent
    } else if color == pal::ACCENT_DIM {
        p.accent_dim
    } else if color == pal::SUCCESS {
        p.success
    } else if color == pal::WARNING {
        p.warning
    } else if color == pal::DANGER {
        p.danger
    } else if color == pal::VIOLET {
        p.violet
    } else {
        color
    }
}

pub fn draw(frame: &mut Frame, app: &mut TuiApp) {
    set_theme(app.theme);
    let size = frame.area();
    if use_color() {
        frame.render_widget(
            Block::default().style(Style::default().bg(theme_color(pal::BG))),
            size,
        );
    }

    // Degraded terminals cannot fit the 3-row header, the content, and the
    // 3-row footer. Say so instead of rendering zero-height tables.
    if size.height < MIN_TERM_HEIGHT || size.width < MIN_TERM_WIDTH {
        render_too_small(frame, app, size);
        return;
    }

    // Main layout: a quiet three-line chrome, a content stage inset by one
    // column on each side, and a two-line footer. The gutters are what make
    // the dashboard read as a designed surface rather than a table dump.
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(size);
    let content = Rect {
        x: chunks[1].x.saturating_add(1),
        y: chunks[1].y,
        width: chunks[1].width.saturating_sub(2),
        height: chunks[1].height,
    };

    render_header(frame, app, chunks[0]);

    if !app.is_initialized
        && app.load_attempted
        && app.active_tab == TuiTab::Overview
        && app.confirm_action.is_none()
        && !app.show_help
        && !app.show_search
        && !app.show_command_palette
        && !app.show_track_modal
        && !app.show_explorer_search_modal
        && !app.show_update_modal
        && !app.show_snapshot_modal
        && !app.show_diff_modal
    {
        render_onboarding(frame, app, content);
        render_footer(frame, app, chunks[2]);
        return;
    }

    match app.active_tab {
        TuiTab::Overview => render_overview_tab(frame, app, content),
        TuiTab::Files => render_files_tab(frame, app, content),
        TuiTab::Snapshots => render_snapshots_tab(frame, app, content),
        TuiTab::Operators => render_operators_tab(frame, app, content),
        TuiTab::FastCdc => render_fastcdc_tab(frame, app, content),
        TuiTab::HardwareToken => render_token_tab(frame, app, content),
        TuiTab::Explorer => render_explorer_tab(frame, app, content),
        TuiTab::Activity => render_activity_tab(frame, app, content),
    }

    render_footer(frame, app, chunks[2]);

    // Render modals if active. The confirm modal stages a destructive or
    // expensive action, so it wins over every other overlay.
    if app.confirm_action.is_some() {
        render_confirm_modal(frame, app);
    } else if app.show_track_modal {
        render_track_modal(frame, app);
    } else if app.show_explorer_search_modal {
        render_explorer_search_modal(frame, app);
    } else if app.show_chain_explorer {
        render_chain_explorer(frame, app);
    } else if app.show_update_modal {
        render_update_modal(frame, app);
    } else if app.show_help {
        render_help_modal(frame, app);
    } else if app.show_search {
        render_search_modal(frame, app);
    } else if app.show_command_palette {
        render_command_palette(frame, app);
    } else if app.show_snapshot_modal {
        render_snapshot_modal(frame, app);
    } else if app.show_diff_modal {
        render_diff_modal(frame, app);
    }
}

/// First-run panel shown when no vault exists in this directory. The
/// TUI cannot run `init` itself (it ends with an interactive
/// recovery-kit ritual that needs a plain terminal), so the panel is a
/// numbered runway out of the TUI and back in.
fn render_onboarding(frame: &mut Frame, _app: &TuiApp, area: Rect) {
    let lines = vec![
        Line::from(Span::styled(
            "No CipherVault in this directory yet",
            fg(pal::WARNING).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("Get started (in a normal terminal):"),
        Line::from("  1. Quit this TUI with [q]"),
        Line::from(
            "  2. Run:  ciphervault init        (records your recovery kit — keep it offline)",
        ),
        Line::from("  3. Run:  ciphervault track .env   (repeat for each secret file)"),
        Line::from("  4. Run:  ciphervault push --local (first encrypted snapshot)"),
        Line::from("  5. Run:  ciphervault run -- <your command>  (secrets injected in RAM)"),
        Line::from(""),
        Line::from("Then relaunch `ciphervault` and this panel becomes your vault dashboard."),
        Line::from("Press [?] for help, [q] to quit."),
    ];
    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .title(" Welcome to CipherVault "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, area);
}

fn render_header(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    // Line 1: a quiet wordmark on the left, live state on the right.
    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(34)])
        .split(rows[0]);
    let brand = Line::from(vec![
        Span::styled("◆ ", fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("CIPHERVAULT", fg(pal::TEXT).add_modifier(Modifier::BOLD)),
        Span::styled(concat!("  v", env!("CARGO_PKG_VERSION")), fg(pal::FAINT)),
        Span::styled(format!("   ·   {}", app.theme.name()), fg(pal::FAINT)),
    ]);
    frame.render_widget(Paragraph::new(brand), top[0]);

    let (label, color) = header_live_status(app);
    let polling = app.poll_in_flight || (app.polls_completed == 0 && !app.operators.is_empty());
    let glyph = if polling {
        spinner_frame(app.anim_tick)
    } else {
        "●"
    };
    let live = Paragraph::new(Line::from(vec![
        Span::styled(
            format!("{glyph} "),
            fg(pulse_color(color, app.anim_tick)).add_modifier(Modifier::BOLD),
        ),
        Span::styled(label, fg(color)),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(live, top[1]);

    // Line 2: flat tab rail. Active tab is accent text, not an inverted block.
    let tabs = Paragraph::new(Line::from(tab_strip_spans_at(
        app.active_tab as usize,
        rows[1].width as usize,
        app.anim_tick,
    )));
    frame.render_widget(tabs, rows[1]);

    // Line 3: hairline with a slow single-colour shimmer. This is the only
    // moving chrome element, so it stays quiet instead of competing with data.
    render_rule(frame, rows[2], app.anim_tick, true);
}

fn header_live_status(app: &TuiApp) -> (String, Color) {
    let total = app.operators.len();
    let online = app.operators.iter().filter(|op| op.online).count();
    if total == 0 {
        ("no operators configured".into(), pal::FAINT)
    } else if app.poll_in_flight || app.polls_completed == 0 {
        (
            format!(
                "POLLING  {total} operator{}",
                if total == 1 { "" } else { "s" }
            ),
            pal::WARNING,
        )
    } else if online == total {
        (format!("{online}/{total} responding"), pal::SUCCESS)
    } else if online > 0 {
        (format!("{online}/{total} responding"), pal::WARNING)
    } else {
        (format!("0/{total} responding"), pal::DANGER)
    }
}

fn spinner_frame(tick: u64) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[((tick / 3) as usize) % FRAMES.len()]
}

/// Slow breathing colour. 4 ticks per step keeps it at ~5 Hz at the 50 ms
/// event-loop cadence; the lower bound is never fully dark.
fn pulse_color(color: Color, tick: u64) -> Color {
    if !use_color() {
        return Color::Reset;
    }
    let Color::Rgb(r, g, b) = color else {
        return color;
    };
    let phase = ((tick / 4) % 16) as f32 / 15.0;
    let amplitude = (std::f32::consts::PI * phase).sin().abs();
    let t = 0.62 + amplitude * 0.38;
    Color::Rgb(
        (r as f32 * t) as u8,
        (g as f32 * t) as u8,
        (b as f32 * t) as u8,
    )
}

/// One-column rule. When `shimmer` is set, a short accent segment travels
/// across it; the rest stays a faint hairline.
fn render_rule(frame: &mut Frame, area: Rect, tick: u64, shimmer: bool) {
    let width = area.width as usize;
    if width == 0 {
        return;
    }
    let mut spans = Vec::with_capacity(3);
    if !shimmer {
        spans.push(Span::styled("─".repeat(width), fg(pal::BORDER)));
    } else {
        let len = 14.min(width);
        let start = ((tick as usize / 5) % width).min(width.saturating_sub(len));
        if start > 0 {
            spans.push(Span::styled("─".repeat(start), fg(pal::BORDER)));
        }
        spans.push(Span::styled(
            "─".repeat(len),
            fg(pulse_color(pal::ACCENT_DIM, tick)),
        ));
        let tail = width.saturating_sub(start + len);
        if tail > 0 {
            spans.push(Span::styled("─".repeat(tail), fg(pal::BORDER)));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_overview_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let (suite_label, suite_detail, suite_color) = match app.vault_suite {
        Some(Suite::Pq1) => ("CV-PQ-1", "CV-PQ-1 (hybrid)", pal::SUCCESS),
        Some(Suite::Legacy) => ("Legacy", "Legacy (not post-quantum)", pal::WARNING),
        None => ("Unknown", "Unknown (genesis unavailable)", pal::FAINT),
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(5),
            Constraint::Min(7),
        ])
        .split(area);

    // Hero: identity, provenance, inventory. One accent bar anchors it.
    let hero = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
        .split(layout[0]);
    let total_size: u64 = app.tracked_files.iter().map(|f| f.size_bytes).sum();
    let hero_lines = vec![
        Line::from(vec![
            Span::styled("▌ ", fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled("VAULT", fg(pal::MUTED).add_modifier(Modifier::BOLD)),
            Span::styled("  ", Style::default()),
            Span::styled(
                elide_hex(&app.vault_id_hex),
                fg(pal::TEXT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("   ", Style::default()),
            Span::styled(
                format!(
                    "epoch {}   ·   head {}",
                    app.active_epoch,
                    elide_hex(&app.head_cid_hex)
                ),
                fg(pal::MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("   ", Style::default()),
            Span::styled(
                format!(
                    "{} protected files   ·   {}   ·   {} snapshots",
                    app.tracked_files.len(),
                    format_bytes(total_size),
                    app.snapshots.len()
                ),
                fg(pal::MUTED),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(hero_lines).wrap(Wrap { trim: true }),
        hero[0],
    );

    let chip = vec![
        Line::from(Span::styled("VAULT SUITE", fg(pal::FAINT))),
        Line::from(vec![
            Span::styled(
                "● ",
                fg(pulse_color(suite_color, app.anim_tick)).add_modifier(Modifier::BOLD),
            ),
            Span::styled(suite_label, fg(suite_color).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(Span::styled(store_mode_label(), fg(pal::MUTED))),
    ];
    frame.render_widget(Paragraph::new(chip).alignment(Alignment::Right), hero[1]);

    // Four quiet stat columns, no cards. Labels are small; numbers carry the
    // hierarchy.
    let stats = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(layout[1]);
    let online_ops = app.operators.iter().filter(|o| o.online).count();
    let total_ops = app.operators.len();
    let (operator_value, operator_detail, operator_color) = if total_ops == 0 {
        (
            "—".to_string(),
            "No operators configured".to_string(),
            pal::FAINT,
        )
    } else if app.polls_completed == 0 {
        (
            format!("{total_ops}"),
            format!("Polling {total_ops} operators"),
            pal::WARNING,
        )
    } else {
        (
            format!("{online_ops}/{total_ops}"),
            "responding".to_string(),
            if online_ops == total_ops {
                pal::SUCCESS
            } else {
                pal::WARNING
            },
        )
    };
    let (token_value, token_detail, token_color) = if app.token_status.probing {
        ("…".to_string(), "probing".to_string(), pal::WARNING)
    } else if app.token_status.token_attached {
        (
            "PIV".to_string(),
            "hardware token".to_string(),
            pal::SUCCESS,
        )
    } else {
        ("—".to_string(), "No PIV token".to_string(), pal::FAINT)
    };
    render_stat(
        frame,
        stats[0],
        "FILES",
        &app.tracked_files.len().to_string(),
        "protected",
        pal::ACCENT,
    );
    render_stat(
        frame,
        stats[1],
        "SNAPSHOTS",
        &app.snapshots.len().to_string(),
        "in the DAG",
        pal::ACCENT,
    );
    render_stat(
        frame,
        stats[2],
        "OPERATORS",
        &operator_value,
        &operator_detail,
        operator_color,
    );
    render_stat(
        frame,
        stats[3],
        "HARDWARE",
        &token_value,
        &token_detail,
        token_color,
    );

    // Posture: the same facts as 1.0.40, with one clear next action.
    let online_operators: Vec<&super::app::OperatorHealthItem> =
        app.operators.iter().filter(|op| op.online).collect();
    let mut legacy = 0usize;
    let mut hybrid = 0usize;
    let mut unknown = 0usize;
    for op in &online_operators {
        match op.receipt_suite.as_deref() {
            Some("legacy") => legacy += 1,
            Some("hybrid") => hybrid += 1,
            _ => unknown += 1,
        }
    }
    let mut versions: BTreeMap<String, usize> = BTreeMap::new();
    for op in &online_operators {
        if let Some(version) = op.binary_version.as_deref() {
            *versions.entry(version.to_string()).or_default() += 1;
        }
    }
    let version_text = if versions.is_empty() {
        "not reported".to_string()
    } else {
        versions
            .iter()
            .map(|(version, count)| format!("{version} ×{count}"))
            .collect::<Vec<_>>()
            .join(" · ")
    };
    let mut warnings: Vec<String> = Vec::new();
    if online_operators.is_empty() {
        warnings.push("No operator has answered yet; suite/build checks are incomplete.".into());
    }
    if legacy > 0 && hybrid > 0 {
        warnings.push(
            "Mixed receipt suites: legacy and hybrid. A push verifies each replica against its own suite."
                .into(),
        );
    }
    if unknown > 0 && !online_operators.is_empty() {
        warnings.push(format!(
            "{unknown} online operator(s) do not report receipt_suite (pre-1.0.39)."
        ));
    }
    if versions.len() > 1 {
        warnings.push(format!(
            "Mixed operator versions: {}.",
            versions.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let consistent = warnings.is_empty();
    let suite_counts = if online_operators.is_empty() {
        "not polled yet".to_string()
    } else {
        format!("{legacy} legacy · {hybrid} hybrid · {unknown} unknown")
    };
    let now = chrono::Utc::now().timestamp();
    let (repl_state, repl_color) = if app.replication.failed > 0 {
        ("DEGRADED", pal::DANGER)
    } else if app.replication.pending > 0 {
        ("BEHIND", pal::WARNING)
    } else if app.replication.last_ok_at_utc.is_some() {
        ("CURRENT", pal::SUCCESS)
    } else {
        ("NEVER REPLICATED", pal::DANGER)
    };
    let last_repl = match (
        app.replication.last_ok_at_utc,
        app.replication.last_ok_kind.as_deref(),
    ) {
        (Some(at), Some(kind)) => format!("{kind} {}", age_label(now.saturating_sub(at))),
        (Some(at), None) => format!("{} ago", age_label(now.saturating_sub(at))),
        _ => "no confirmed remote snapshot".to_string(),
    };
    let backlog = match (
        app.replication.pending,
        app.replication.oldest_pending_at_utc,
    ) {
        (0, _) => "0 pending".to_string(),
        (pending, Some(oldest)) => format!(
            "{pending} pending · oldest {}",
            age_label(now.saturating_sub(oldest))
        ),
        (pending, None) => format!("{pending} pending"),
    };
    let repl_endpoints = if app.operators.is_empty() {
        "no endpoints".to_string()
    } else {
        format!(
            "{}/{} current",
            app.replication.current_endpoints.len(),
            app.operators.len()
        )
    };
    let mut posture = vec![
        Line::from(vec![
            Span::styled("▌ ", fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(
                "Post-Quantum Posture",
                fg(pal::MUTED).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   ", Style::default()),
            Span::styled(
                if consistent { "ALIGNED" } else { "ATTENTION" },
                fg(if consistent {
                    pal::SUCCESS
                } else {
                    pal::WARNING
                })
                .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Suite      ", fg(pal::FAINT)),
            Span::styled(suite_detail, fg(suite_color).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Receipts   ", fg(pal::FAINT)),
            Span::styled(
                suite_counts,
                fg(if unknown > 0 || (legacy > 0 && hybrid > 0) {
                    pal::WARNING
                } else {
                    pal::TEXT
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Builds     ", fg(pal::FAINT)),
            Span::styled(
                version_text,
                fg(if versions.len() > 1 {
                    pal::WARNING
                } else {
                    pal::TEXT
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Replication ", fg(pal::FAINT)),
            Span::styled(repl_state, fg(repl_color).add_modifier(Modifier::BOLD)),
            Span::styled("   ·   ", fg(pal::FAINT)),
            Span::styled(last_repl, fg(pal::MUTED)),
        ]),
        Line::from(vec![
            Span::styled("Backlog     ", fg(pal::FAINT)),
            Span::styled(backlog, fg(pal::TEXT)),
            Span::styled("   ·   ", fg(pal::FAINT)),
            Span::styled(repl_endpoints, fg(pal::MUTED)),
        ]),
    ];
    // Offsite replicas a quorum-first push still owes (WP5). Shown only
    // while something is owed; the lag is never hidden.
    if let Some(lag) = app.replication.offsite_lag_secs(now) {
        let color = if lag >= super::app::OFFSITE_LAG_ALARM_SECS {
            pal::DANGER
        } else if lag >= super::app::OFFSITE_LAG_WARN_SECS || app.replication.offsite_failed > 0 {
            pal::WARNING
        } else {
            pal::TEXT
        };
        let mut spans = vec![
            Span::styled("Offsite     ", fg(pal::FAINT)),
            Span::styled(
                format!(
                    "{} owed · oldest {}",
                    app.replication.offsite_owed,
                    age_label(lag)
                ),
                fg(color).add_modifier(Modifier::BOLD),
            ),
        ];
        if app.replication.offsite_failed > 0 {
            spans.push(Span::styled("   ·   ", fg(pal::FAINT)));
            spans.push(Span::styled(
                format!("{} retrying", app.replication.offsite_failed),
                fg(pal::WARNING),
            ));
        }
        posture.push(Line::from(spans));
    }
    if consistent {
        posture.push(Line::from(Span::styled(
            "✓  Fleet posture is consistent across responding operators.",
            fg(pal::SUCCESS),
        )));
    } else {
        for warning in &warnings {
            posture.push(Line::from(vec![
                Span::styled("!  ", fg(pal::WARNING).add_modifier(Modifier::BOLD)),
                Span::styled(warning.as_str(), fg(pal::WARNING)),
            ]));
        }
    }
    posture.push(Line::from(vec![
        Span::styled("NEXT  ", fg(pal::FAINT).add_modifier(Modifier::BOLD)),
        Span::styled(
            if app.vault_suite == Some(Suite::Legacy) {
                "upgrade operators to 1.0.39+ → preflight → migrate pq"
            } else if app.vault_suite == Some(Suite::Pq1) {
                "keep the v2 recovery kit offline and re-drill after operator changes"
            } else {
                "verify the vault genesis before planning a migration"
            },
            fg(pal::MUTED),
        ),
    ]));
    if area.width >= 110 {
        let lower = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(layout[2]);
        frame.render_widget(Paragraph::new(posture).wrap(Wrap { trim: true }), lower[0]);
        render_overview_fleet(frame, app, lower[1]);
    } else {
        frame.render_widget(Paragraph::new(posture).wrap(Wrap { trim: true }), layout[2]);
    }
}

fn render_overview_fleet(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let online = app.operators.iter().filter(|op| op.online).count();
    let hint = format!("{online}/{}", app.operators.len());
    let body = section_header(frame, area, "FLEET", Some(&hint), pal::SUCCESS);
    if app.operators.is_empty() {
        frame.render_widget(
            Paragraph::new("No operators configured")
                .style(fg(pal::FAINT))
                .alignment(Alignment::Center),
            body,
        );
        return;
    }
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("  {:<12}", "NODE"), fg(pal::FAINT)),
        Span::styled(format!("{:>7}", "LAT"), fg(pal::FAINT)),
        Span::styled(format!("  {:<8}", "RECEIPTS"), fg(pal::FAINT)),
    ])];
    for op in app.operators.iter().take(6) {
        let (suite, suite_color) = operator_suite_label(op.receipt_suite.as_deref());
        let dot = if op.online { "●" } else { "○" };
        let dot_color = if op.online { pal::SUCCESS } else { pal::DANGER };
        let latency = if op.online {
            format!("{}ms", op.latency_ms)
        } else {
            "--".to_string()
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{dot} "),
                fg(pulse_color(dot_color, app.anim_tick)).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:<12}", sanitize_cell(&op.operator_id)),
                fg(pal::TEXT),
            ),
            Span::styled(format!("{:>7}", latency), fg(pal::MUTED)),
            Span::styled(format!("  {:<8}", suite), fg(suite_color)),
        ]));
    }
    if app.operators.len() > 6 {
        lines.push(Line::from(Span::styled(
            format!("+{} more", app.operators.len() - 6),
            fg(pal::FAINT),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body);
}

fn render_stat(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    detail: &str,
    accent: Color,
) {
    let lines = vec![
        Line::from(Span::styled(label, fg(pal::FAINT))),
        Line::from(Span::styled(
            value.to_string(),
            fg(accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(detail.to_string(), fg(pal::MUTED))),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
}

fn render_activity_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let today = Utc::now().date_naive();
    // Fill the available width with one column per day (3 terminal cells per
    // day: two commit bars and one push bar). Cap the history at 90 days so a
    // very wide terminal still reads as a time series, not a texture.
    let days = ((area.width.saturating_sub(4)) / 3).clamp(14, 90);
    let start_day = today - chrono::Duration::days((days - 1) as i64);

    let mut all_commits_by_day: BTreeMap<NaiveDate, u32> = BTreeMap::new();
    let mut commits_by_day: BTreeMap<NaiveDate, u32> = BTreeMap::new();
    let mut pushes_by_day: BTreeMap<NaiveDate, u32> = BTreeMap::new();
    let mut commit_days: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut activity_days: BTreeSet<NaiveDate> = BTreeSet::new();

    for snapshot in &app.snapshots {
        if let Some(day) = snapshot_day(&snapshot.timestamp_rfc3339) {
            commit_days.insert(day);
            *all_commits_by_day.entry(day).or_default() += 1;
            if day >= start_day {
                *commits_by_day.entry(day).or_default() += 1;
            }
        }
    }
    for entry in &app.activity {
        if let Some(day) = activity_day(entry.created_at_utc) {
            activity_days.insert(day);
            if entry.event_type == "PUSH_OK" && day >= start_day {
                *pushes_by_day.entry(day).or_default() += 1;
            }
        }
    }

    let commits_total = app.snapshots.len();
    let pushes_total = count_activity(app, "PUSH_OK");
    let syncs_total = count_activity(app, "WATCH_SYNC_OK");
    let failures_total = count_activity(app, "WATCH_SYNC_FAILED")
        + count_activity(app, "WATCH_SYNC_TIMEOUT")
        + count_activity(app, "PUSH_FAILED");
    let active_days = commit_days.union(&activity_days).count();
    let push_pct = if commits_total == 0 {
        0.0
    } else {
        (pushes_total as f64 / commits_total as f64 * 100.0).min(100.0)
    };
    let avg_per_day = if commit_days.is_empty() {
        0.0
    } else {
        commits_total as f64 / commit_days.len() as f64
    };
    let last_push = app
        .activity
        .iter()
        .filter(|entry| entry.event_type == "PUSH_OK")
        .max_by_key(|entry| entry.created_at_utc);
    let best_streak = commit_days
        .iter()
        .copied()
        .fold((0usize, 0usize, None), |(best, run, previous), day| {
            let next_run = previous
                .filter(|prior| *prior + chrono::Duration::days(1) == day)
                .map(|_| run + 1)
                .unwrap_or(1);
            (best.max(next_run), next_run, Some(day))
        })
        .0;
    let last_commit = commit_days
        .iter()
        .next_back()
        .map(|day| day.format("%b %d").to_string())
        .unwrap_or_else(|| "never".into());
    let busiest = all_commits_by_day
        .iter()
        .max_by_key(|(_day, count)| **count)
        .map(|(day, count)| (*day, *count));
    let mut event_counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &app.activity {
        *event_counts.entry(entry.event_type.clone()).or_default() += 1;
    }
    let mut event_mix: Vec<(String, usize)> = event_counts.into_iter().collect();
    event_mix.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    event_mix.truncate(4);

    let kpi_height = if area.height >= 24 { 6 } else { 4 };
    let lower_height = if area.height >= 30 { 14 } else { 8 };
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(kpi_height),
            Constraint::Min(8),
            Constraint::Length(lower_height),
        ])
        .split(area);
    let kpi_body = section_header(
        frame,
        layout[0],
        "ACTIVITY",
        Some("local vault   ·   lifetime"),
        pal::ACCENT,
    );
    let first_row = [
        ("COMMITS", commits_total.to_string(), pal::ACCENT),
        ("PUSHES", pushes_total.to_string(), pal::SUCCESS),
        ("SYNCS", syncs_total.to_string(), pal::TEXT),
        ("EVENTS", app.activity.len().to_string(), pal::MUTED),
    ];
    let second_row = [
        ("ACTIVE DAYS", active_days.to_string(), pal::TEXT),
        ("BEST STREAK", format!("{best_streak}d"), pal::TEXT),
        ("LAST COMMIT", last_commit, pal::MUTED),
        (
            "LAST PUSH",
            last_push
                .map(|entry| relative_time(entry.created_at_utc))
                .unwrap_or_else(|| "never".into()),
            pal::MUTED,
        ),
    ];
    let kpi_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
        .split(kpi_body);
    for (row, group) in [first_row, second_row].iter().enumerate() {
        let cells = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Ratio(1, 4),
                Constraint::Ratio(1, 4),
                Constraint::Ratio(1, 4),
                Constraint::Ratio(1, 4),
            ])
            .split(kpi_rows[row]);
        for (cell, (label, value, color)) in cells.iter().zip(group.iter()) {
            let lines = vec![
                Line::from(Span::styled(*label, fg(pal::FAINT))),
                Line::from(Span::styled(
                    value.clone(),
                    fg(*color).add_modifier(Modifier::BOLD),
                )),
            ];
            frame.render_widget(Paragraph::new(lines), *cell);
        }
    }

    render_activity_chart(
        frame,
        layout[1],
        start_day,
        days,
        &commits_by_day,
        &pushes_by_day,
    );

    let lower = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(layout[2]);
    render_activity_report(
        frame,
        lower[0],
        avg_per_day,
        push_pct,
        busiest,
        last_push,
        syncs_total,
        failures_total,
        &event_mix,
    );
    render_activity_recent(frame, app, lower[1]);
}

fn render_activity_chart(
    frame: &mut Frame,
    area: Rect,
    start_day: NaiveDate,
    days: u16,
    commits: &BTreeMap<NaiveDate, u32>,
    pushes: &BTreeMap<NaiveDate, u32>,
) {
    let peak = commits
        .values()
        .chain(pushes.values())
        .copied()
        .max()
        .unwrap_or(0);
    let body = section_header(
        frame,
        area,
        "RHYTHM",
        Some(&format!("█ commits   ▓ pushes   ·   peak {peak}")),
        pal::ACCENT,
    );
    let bar_rows = body.height.saturating_sub(2).max(1);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(bar_rows),
            Constraint::Length(1),
            Constraint::Min(0),
        ])
        .split(body);
    let max = peak.max(1);
    if peak == 0 {
        frame.render_widget(
            Paragraph::new("No commits or pushes in this window.")
                .style(fg(pal::FAINT))
                .alignment(Alignment::Center),
            rows[0],
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(start_day.format("%b %d").to_string(), fg(pal::FAINT)),
                Span::styled(format!("      last {days} days      "), fg(pal::FAINT)),
                Span::styled("today", fg(pal::FAINT)),
            ])),
            rows[1],
        );
        return;
    }
    for level in (1..=bar_rows).rev() {
        let mut spans = vec![Span::raw(" ")];
        for day_index in 0..days {
            let day = start_day + chrono::Duration::days(day_index as i64);
            let commit_value = commits.get(&day).copied().unwrap_or(0);
            let push_value = pushes.get(&day).copied().unwrap_or(0);
            let commit_level = activity_level(commit_value, max, bar_rows);
            let push_level = activity_level(push_value, max, bar_rows);
            spans.push(Span::styled(
                if commit_level >= level { "█" } else { " " },
                fg(pal::ACCENT),
            ));
            spans.push(Span::styled(
                if commit_level >= level { "█" } else { " " },
                fg(pal::ACCENT),
            ));
            spans.push(Span::styled(
                if push_level >= level { "▓" } else { " " },
                fg(pal::SUCCESS),
            ));
        }
        let row = Rect {
            x: rows[0].x,
            y: rows[0].y + (bar_rows - level),
            width: rows[0].width,
            height: 1,
        };
        frame.render_widget(Paragraph::new(Line::from(spans)), row);
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(start_day.format("%b %d").to_string(), fg(pal::FAINT)),
            Span::styled(format!("      last {days} days      "), fg(pal::FAINT)),
            Span::styled("today", fg(pal::FAINT)),
        ])),
        rows[1],
    );
}

#[allow(clippy::too_many_arguments)]
fn render_activity_report(
    frame: &mut Frame,
    area: Rect,
    avg_per_day: f64,
    push_pct: f64,
    busiest: Option<(NaiveDate, u32)>,
    last_push: Option<&ciphervault_local_store::ActivityEntry>,
    syncs: usize,
    failures: usize,
    event_mix: &[(String, usize)],
) {
    let body = section_header(frame, area, "ANALYTICS REPORT", None, pal::MUTED);
    let bar_width = 14usize;
    let filled = ((push_pct / 100.0) * bar_width as f64).round() as usize;
    let mut lines = vec![
        Line::from(vec![
            Span::styled("CADENCE    ", fg(pal::FAINT)),
            Span::styled(
                format!("{avg_per_day:.1} commits / active day"),
                fg(pal::TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("PUSH RATIO ", fg(pal::FAINT)),
            Span::styled("█".repeat(filled), fg(pal::SUCCESS)),
            Span::styled("░".repeat(bar_width - filled), fg(pal::FAINT)),
            Span::styled(format!("  {push_pct:.0}%"), fg(pal::MUTED)),
        ]),
        Line::from(vec![
            Span::styled("BUSIEST    ", fg(pal::FAINT)),
            Span::styled(
                busiest
                    .map(|(day, count)| format!("{} · {count} commit(s)", day.format("%b %d")))
                    .unwrap_or_else(|| "no commits yet".into()),
                fg(pal::TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("LAST PUSH  ", fg(pal::FAINT)),
            Span::styled(
                last_push
                    .map(|entry| relative_time(entry.created_at_utc))
                    .unwrap_or_else(|| "never".into()),
                fg(pal::MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("SYNC HEALTH ", fg(pal::FAINT)),
            Span::styled(
                format!("{syncs} ok · {failures} failed"),
                fg(if failures == 0 {
                    pal::SUCCESS
                } else {
                    pal::WARNING
                }),
            ),
        ]),
    ];
    if avg_per_day == 0.0 && push_pct == 0.0 {
        lines.push(Line::from(Span::styled(
            "No activity recorded yet. Commit or push to start the report.",
            fg(pal::FAINT),
        )));
    }
    if !event_mix.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("EVENT MIX", fg(pal::FAINT))));
        let peak = event_mix.first().map(|(_, count)| *count).unwrap_or(1);
        let mix_width = 10usize;
        for (event, count) in event_mix {
            let filled = (count * mix_width).div_ceil(peak).max(1);
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<18}", truncate_text(event, 18)),
                    fg(activity_event_color(event)),
                ),
                Span::styled("█".repeat(filled), fg(activity_event_color(event))),
                Span::styled("░".repeat(mix_width - filled), fg(pal::FAINT)),
                Span::styled(format!("  {count}"), fg(pal::MUTED)),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body);
}

fn render_activity_recent(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = section_header(
        frame,
        area,
        "RECENT ACTIVITY",
        Some(&format!("{} local events", app.activity.len())),
        pal::VIOLET,
    );
    if app.activity.is_empty() {
        frame.render_widget(
            Paragraph::new("No activity events recorded yet.")
                .style(fg(pal::FAINT))
                .alignment(Alignment::Center),
            body,
        );
        return;
    }
    let max_summary = (body.width as usize).saturating_sub(35).max(8);
    let visible_rows = (body.height as usize).max(1);
    let lines: Vec<Line> = app
        .activity
        .iter()
        .take(visible_rows)
        .map(|entry| {
            let when = relative_time(entry.created_at_utc);
            let event = sanitize_cell(&entry.event_type);
            let summary = truncate_text(&sanitize_cell(&entry.summary), max_summary);
            Line::from(vec![
                Span::styled(format!("{when:<9}"), fg(pal::FAINT)),
                Span::styled(
                    format!("{:<18}  ", truncate_text(&event, 18)),
                    fg(activity_event_color(&event)),
                ),
                Span::styled(summary, fg(pal::MUTED)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body);
}

fn count_activity(app: &TuiApp, event_type: &str) -> usize {
    app.activity
        .iter()
        .filter(|entry| entry.event_type == event_type)
        .count()
}

fn snapshot_day(timestamp: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(timestamp.get(0..10)?, "%Y-%m-%d").ok()
}

fn activity_day(created_at_utc: i64) -> Option<NaiveDate> {
    DateTime::<Utc>::from_timestamp(created_at_utc, 0).map(|moment| moment.date_naive())
}

fn relative_time(created_at_utc: i64) -> String {
    let seconds = Utc::now().timestamp().saturating_sub(created_at_utc);
    if seconds < 0 {
        "now".into()
    } else if seconds < 60 {
        format!("{seconds}s ago")
    } else if seconds < 3_600 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h ago", seconds / 3_600)
    } else if seconds < 604_800 {
        format!("{}d ago", seconds / 86_400)
    } else {
        DateTime::<Utc>::from_timestamp(created_at_utc, 0)
            .map(|moment| moment.format("%b %d").to_string())
            .unwrap_or_else(|| "—".into())
    }
}

fn activity_level(value: u32, max: u32, rows: u16) -> u16 {
    if value == 0 || max == 0 {
        0
    } else {
        (value * rows as u32).div_ceil(max).min(rows as u32) as u16
    }
}

fn activity_event_color(event_type: &str) -> Color {
    match event_type {
        "PUSH_OK" | "WATCH_SYNC_OK" | "RECOVERY_TEST_OK" => pal::SUCCESS,
        "WATCH_SYNC_FAILED" | "WATCH_SYNC_TIMEOUT" | "PUSH_FAILED" => pal::DANGER,
        "KEYBACKUP_OK" => pal::VIOLET,
        "VAULT_SECRET_GENERATED" => pal::ACCENT_DIM,
        "VAULT_SECRET_UNSET" => pal::WARNING,
        "SNAPSHOT_RESTORE" => pal::WARNING,
        _ => pal::MUTED,
    }
}

fn truncate_text(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        let mut out = value
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect::<String>();
        out.push('…');
        out
    }
}

fn section_header(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    hint: Option<&str>,
    accent: Color,
) -> Rect {
    let mut spans = vec![
        Span::styled("▌ ", fg(accent).add_modifier(Modifier::BOLD)),
        Span::styled(
            title.to_string(),
            fg(pal::MUTED).add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(hint) = hint {
        spans.push(Span::styled(format!("   {hint}"), fg(pal::FAINT)));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)),
        Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: 1.min(area.height),
        },
    );
    Rect {
        x: area.x,
        y: area.y.saturating_add(2),
        width: area.width,
        height: area.height.saturating_sub(2),
    }
}

fn table_header_style() -> Style {
    fg(pal::MUTED)
}

fn render_files_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let visible = area.height.saturating_sub(4) as usize;
    let (start, end) = window_range(app.file_scroll, app.tracked_files.len(), visible);
    let hint = format!(
        "{} files{}   ·   [t] track new",
        app.tracked_files.len(),
        window_label(start, end, app.tracked_files.len())
    );
    let body = section_header(frame, area, "TRACKED FILES", Some(&hint), pal::ACCENT);
    if app.tracked_files.is_empty() {
        frame.render_widget(
            Paragraph::new(
                "No files tracked yet. Press [t] to track a file (e.g. .env or secrets/dev.key)",
            )
            .style(fg(pal::MUTED))
            .alignment(Alignment::Center),
            body,
        );
        return;
    }

    app.file_visible = visible;
    let rows: Vec<Row> = app
        .tracked_files
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
        .map(|(i, f)| {
            let status = if f.exists_on_disk {
                Span::styled("present", fg(pal::SUCCESS))
            } else {
                Span::styled("missing", fg(pal::DANGER))
            };
            Row::new(vec![
                Span::styled(format!("{:02}", i + 1), fg(pal::FAINT)),
                Span::styled(sanitize_cell(&f.path), fg(pal::TEXT)),
                Span::styled(format_bytes(f.size_bytes), fg(pal::MUTED)),
                Span::styled(&f.file_id_hex, fg(pal::ACCENT)),
                status,
            ])
            .style(if i == app.file_table_index {
                selection_style()
            } else {
                Style::default()
            })
        })
        .collect();
    let widths = [
        Constraint::Length(3),
        Constraint::Percentage(40),
        Constraint::Length(10),
        Constraint::Length(12),
        Constraint::Length(9),
    ];
    let table = Table::new(rows, widths)
        .header(
            Row::new(vec!["#", "PATH", "SIZE", "FILE ID", "STATE"])
                .style(table_header_style())
                .bottom_margin(1),
        )
        .highlight_spacing(HighlightSpacing::Never);
    frame.render_widget(table, body);
}

fn render_snapshots_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let visible = area.height.saturating_sub(4) as usize;
    let (start, end) = window_range(app.snapshot_scroll, app.snapshots.len(), visible);
    let hint = format!(
        "{} commits{}   ·   [Enter] inspect   ·   [F] diff",
        app.snapshots.len(),
        window_label(start, end, app.snapshots.len())
    );
    let body = section_header(frame, area, "HISTORY", Some(&hint), pal::ACCENT);
    if app.snapshots.is_empty() {
        frame.render_widget(
            Paragraph::new(
                "No snapshots yet. Press [p] to create and replicate your first snapshot.",
            )
            .style(fg(pal::MUTED))
            .alignment(Alignment::Center),
            body,
        );
        return;
    }

    app.snapshot_visible = visible;
    let rows: Vec<Row> = app
        .snapshots
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
        .map(|(i, s)| {
            let cid = format!("{}…", hex_head(&s.snapshot_id_hex, 8));
            let parent = if s.parent_id_hex == "Genesis" {
                "Genesis".to_string()
            } else {
                format!("{}…", hex_head(&s.parent_id_hex, 8))
            };
            let when = s.timestamp_rfc3339.clone();
            let state = if s.is_head {
                Span::styled("HEAD", fg(pal::SUCCESS).add_modifier(Modifier::BOLD))
            } else {
                Span::styled("commit", fg(pal::FAINT))
            };
            Row::new(vec![
                Span::styled(format!("{:02}", i + 1), fg(pal::FAINT)),
                Span::styled(cid, fg(pal::ACCENT)),
                Span::styled(parent, fg(pal::FAINT)),
                Span::styled(sanitize_cell(&s.message), fg(pal::TEXT)),
                Span::styled(when, fg(pal::MUTED)),
                Span::styled(
                    s.files_count
                        .map(|count| format!("{count}"))
                        .unwrap_or_else(|| "—".to_string()),
                    fg(pal::MUTED),
                ),
                state,
            ])
            .style(if i == app.snapshot_table_index {
                selection_style()
            } else {
                Style::default()
            })
        })
        .collect();
    let widths = [
        Constraint::Length(3),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Min(28),
        Constraint::Length(24),
        Constraint::Length(6),
        Constraint::Length(8),
    ];
    let table = Table::new(rows, widths)
        .header(
            Row::new(vec![
                "#", "CID", "PARENT", "MESSAGE", "WHEN", "FILES", "STATE",
            ])
            .style(table_header_style())
            .bottom_margin(1),
        )
        .highlight_spacing(HighlightSpacing::Never);
    frame.render_widget(table, body);
}

/// Public operators are reached over WAN, so a 200 ms round trip is healthy.
/// Reserve danger for genuinely slow or lossy paths; 50 ms was a local-only
/// threshold and made normal internet latency look like an outage.
fn operator_latency_color(latency_ms: u64) -> Color {
    if latency_ms < 100 {
        pal::SUCCESS
    } else if latency_ms < 350 {
        pal::WARNING
    } else {
        pal::DANGER
    }
}

fn operator_suite_label(suite: Option<&str>) -> (&'static str, Color) {
    match suite {
        Some("legacy") => ("legacy", pal::WARNING),
        Some("hybrid") => ("hybrid", pal::SUCCESS),
        Some("pq") => ("pq", pal::SUCCESS),
        Some(_) => ("other", pal::MUTED),
        None => ("unknown", pal::FAINT),
    }
}

fn render_operators_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let configured = app.operators.len();
    let hint = format!("{configured} nodes   ·   [j/k] select   ·   [r] re-poll");
    let body = section_header(frame, area, "FLEET", Some(&hint), pal::ACCENT);
    let preferred_index = app.preferred_operator_index();
    let table_height = (app.operators.len() as u16)
        .saturating_add(3)
        .clamp(6, 15)
        .min(body.height.saturating_sub(9).max(6));
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(table_height),
            Constraint::Length(12),
            Constraint::Min(0),
        ])
        .split(body);

    let rows: Vec<Row> = app
        .operators
        .iter()
        .enumerate()
        .map(|(i, op)| {
            let (suite_label, suite_color) = operator_suite_label(op.receipt_suite.as_deref());
            let version = op
                .binary_version
                .as_deref()
                .map(|value| {
                    if value.starts_with('v') {
                        value.to_string()
                    } else {
                        format!("v{value}")
                    }
                })
                .unwrap_or_else(|| "--".to_string());
            let (status_span, latency_span) = if op.online {
                let lat_color = if !use_color() {
                    Color::Reset
                } else {
                    operator_latency_color(op.latency_ms)
                };
                (
                    Span::styled("ONLINE", fg(pal::SUCCESS).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("{} ms", op.latency_ms), fg(lat_color)),
                )
            } else if app.polls_completed == 0 {
                (
                    Span::styled("PROBING", fg(pal::WARNING).add_modifier(Modifier::BOLD)),
                    Span::styled("…", fg(pal::FAINT)),
                )
            } else {
                (
                    Span::styled("OFFLINE", fg(pal::DANGER).add_modifier(Modifier::BOLD)),
                    Span::styled("--", fg(pal::FAINT)),
                )
            };
            let row_style = if i == app.operator_table_index && !app.operators.is_empty() {
                selection_style()
            } else {
                Style::default()
            };
            let marker = if preferred_index == Some(i) {
                "▸ "
            } else {
                "  "
            };
            Row::new(vec![
                Span::styled(format!("{:02}", i + 1), fg(pal::FAINT)),
                Span::styled(
                    format!("{marker}{}", sanitize_cell(&op.operator_id)),
                    fg(pal::TEXT),
                ),
                Span::styled(sanitize_cell(&op.endpoint), fg(pal::MUTED)),
                status_span,
                latency_span,
                Span::styled(version, fg(pal::MUTED)),
                Span::styled(suite_label, fg(suite_color)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Length(16),
        Constraint::Min(24),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(9),
    ];
    let table = Table::new(rows, widths)
        .header(
            Row::new(vec![
                "#", "OPERATOR", "ENDPOINT", "STATE", "LATENCY", "BUILD", "RECEIPTS",
            ])
            .style(table_header_style())
            .bottom_margin(1),
        )
        .highlight_spacing(HighlightSpacing::Never);
    frame.render_widget(table, panes[0]);
    render_operator_detail_flat(frame, app, panes[1]);
}

fn age_label(seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h", seconds / 3_600)
    } else {
        format!("{}d", seconds / 86_400)
    }
}

fn replication_peer_label(app: &TuiApp, endpoint: &str) -> (String, Color) {
    if app.replication.is_current(endpoint) {
        return ("✓ current".to_string(), pal::SUCCESS);
    }
    let now = chrono::Utc::now().timestamp();
    match app.replication.last_receipt_at(endpoint) {
        Some(at) => (
            format!("last receipt {} ago", age_label(now.saturating_sub(at))),
            pal::WARNING,
        ),
        None => ("no receipt".to_string(), pal::FAINT),
    }
}

fn render_operator_detail_flat(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = section_header(frame, area, "OPERATOR DETAIL", None, pal::MUTED);
    let detail: Vec<Line> = match app.operators.get(app.operator_table_index) {
        None => vec![Line::from(Span::styled(
            "No operators configured. Set CIPHERVAULT_OPERATORS or press [r] after configuring endpoints.",
            fg(pal::FAINT),
        ))],
        Some(op) => {
            let (suite_label, suite_color) = operator_suite_label(op.receipt_suite.as_deref());
            let build = match (op.binary_version.as_deref(), op.build_sha.as_deref()) {
                (Some(version), Some(sha)) => format!(
                    "v{} · {}",
                    version.trim_start_matches('v'),
                    sha.chars().take(12).collect::<String>()
                ),
                (Some(version), None) => {
                    format!("v{} · build not reported", version.trim_start_matches('v'))
                }
                (None, _) => "not reported".to_string(),
            };
            let samples = if op.latency_window.is_empty() {
                "no samples yet".to_string()
            } else {
                op.latency_window
                    .iter()
                    .map(|ms| format!("{ms}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let error_line = match (&op.online, &op.last_error) {
                (false, Some(error)) => format!("Last error: {}", sanitize_cell(error)),
                (false, None) if app.polls_completed == 0 => {
                    "Last error: none yet — first probe in flight.".to_string()
                }
                _ => "Last error: none.".to_string(),
            };
            let scope = app.operator_scope(op);
            let preferred = app.is_preferred_operator(app.operator_table_index);
            let server_line = match app.operator_server_ms.get(&op.endpoint) {
                Some(server_ms) if op.online => {
                    let network_ms = (op.latency_ms as f64 - server_ms).max(0.0);
                    format!(
                        "server {server_ms:.1} ms · network {network_ms:.0} ms"
                    )
                }
                _ => "not reported by this operator".to_string(),
            };
            let (repl_label, repl_color) = replication_peer_label(app, &op.endpoint);
            let scope_detail = if preferred {
                format!("{} · preferred read endpoint", scope.label())
            } else {
                format!("{} · read fallback", scope.label())
            };
            vec![
                Line::from(vec![
                    Span::styled("Endpoint  ", fg(pal::FAINT)),
                    Span::styled(sanitize_cell(&op.endpoint), fg(pal::ACCENT)),
                ]),
                Line::from(vec![
                    Span::styled("Operator  ", fg(pal::FAINT)),
                    Span::styled(
                        format!(
                            "{}   ·   retention {}",
                            sanitize_cell(&op.operator_id),
                            sanitize_cell(
                                op.retention_policy.as_deref().unwrap_or("not observed")
                            )
                        ),
                        fg(pal::TEXT),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Scope     ", fg(pal::FAINT)),
                    Span::styled(scope_detail, fg(pal::MUTED)),
                ]),
                Line::from(vec![
                    Span::styled("Build:    ", fg(pal::FAINT)),
                    Span::styled(build, fg(pal::TEXT)),
                ]),
                Line::from(vec![
                    Span::styled("Receipts: ", fg(pal::FAINT)),
                    Span::styled(suite_label, fg(suite_color)),
                    Span::styled("     Samples  ", fg(pal::FAINT)),
                    Span::styled(
                        format!("median {} ms from [{}]", op.latency_ms, samples),
                        fg(pal::MUTED),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Timing:   ", fg(pal::FAINT)),
                    Span::styled(server_line, fg(pal::MUTED)),
                ]),
                Line::from(vec![
                    Span::styled("Replicated ", fg(pal::FAINT)),
                    Span::styled(repl_label, fg(repl_color)),
                ]),
                Line::from(Span::styled(
                    "Latency: <100 ms excellent · <350 ms normal WAN · red >350 ms",
                    fg(pal::FAINT),
                )),
                Line::from(vec![
                    Span::styled("Status    ", fg(pal::FAINT)),
                    Span::styled(
                        error_line,
                        fg(if op.online { pal::SUCCESS } else { pal::WARNING }),
                    ),
                ]),
                Line::from(Span::styled(
                    "[j/k] select   ·   [r] re-poll now",
                    fg(pal::FAINT),
                )),
            ]
        }
    };
    frame.render_widget(Paragraph::new(detail).wrap(Wrap { trim: true }), body);
}

fn render_fastcdc_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let visible = area.height.saturating_sub(6) as usize;
    let (start, end) = window_range(app.chunk_scroll, app.fastcdc_chunks.len(), visible);
    let hint = app
        .fastcdc_metrics
        .as_ref()
        .map(|m| {
            format!(
                "{}   ·   {} profile   ·   {} chunks",
                m.source_name, m.profile, m.total_chunks
            )
        })
        .unwrap_or_else(|| "select a tracked file to inspect its chunk boundaries".to_string());
    let body = section_header(frame, area, "CHUNKING", Some(&hint), pal::VIOLET);

    if let Some(ref m) = app.fastcdc_metrics {
        let layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(6)])
            .split(body);
        let savings = format!(
            "{} saved  ·  {:.1}% deduplicated",
            format_bytes(m.saved_bytes as u64),
            m.dedup_savings_pct
        );
        let summary = vec![
            Line::from(vec![
                Span::styled("CHUNKS  ", fg(pal::FAINT)),
                Span::styled(
                    format!("{}", m.total_chunks),
                    fg(pal::ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled("   UNIQUE  ", fg(pal::FAINT)),
                Span::styled(format!("{}", m.unique_chunks), fg(pal::TEXT)),
                Span::styled("   DUPLICATE  ", fg(pal::FAINT)),
                Span::styled(format!("{}", m.duplicate_chunks), fg(pal::MUTED)),
            ]),
            Line::from(vec![
                Span::styled("DEDUP   ", fg(pal::FAINT)),
                Span::styled(savings, fg(pal::SUCCESS)),
            ]),
        ];
        frame.render_widget(Paragraph::new(summary), layout[0]);

        app.chunk_visible = visible;
        let rows: Vec<Row> = app
            .fastcdc_chunks
            .iter()
            .enumerate()
            .skip(start)
            .take(end - start)
            .map(|(i, c)| {
                let dedup = if c.is_duplicate {
                    Span::styled("duplicate", fg(pal::WARNING))
                } else {
                    Span::styled("unique", fg(pal::SUCCESS))
                };
                Row::new(vec![
                    Span::styled(format!("{:02}", c.index), fg(pal::FAINT)),
                    Span::styled(format!("{}", c.offset), fg(pal::MUTED)),
                    Span::styled(format_bytes(c.length as u64), fg(pal::ACCENT)),
                    Span::styled(&c.gear_fingerprint, fg(pal::VIOLET)),
                    Span::styled(c.boundary.label(), fg(boundary_color(c.boundary))),
                    Span::styled(format!("{:.2}", c.entropy), fg(pal::TEXT)),
                    dedup,
                ])
                .style(if i == app.chunk_table_index {
                    selection_style()
                } else {
                    Style::default()
                })
            })
            .collect();
        let widths = [
            Constraint::Length(3),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(18),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(9),
        ];
        let table = Table::new(rows, widths)
            .header(
                Row::new(vec![
                    "#",
                    "OFFSET",
                    "LENGTH",
                    "Boundary Hash",
                    "Cut",
                    "ENTROPY",
                    "DEDUP",
                ])
                .style(table_header_style())
                .bottom_margin(1),
            )
            .highlight_spacing(HighlightSpacing::Never);
        frame.render_widget(table, layout[1]);
    } else {
        let hint = app.fastcdc_notice.as_deref().unwrap_or_else(|| {
            if app.inspect_in_flight.is_some() {
                "Inspecting the selected file in the background…"
            } else if app.tracked_files.is_empty() {
                "No confidential files tracked or available to inspect. Press [t] to track a file."
            } else {
                "Preparing inspection for the selected file…"
            }
        });
        frame.render_widget(
            Paragraph::new(hint)
                .style(fg(pal::MUTED))
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: true }),
            body,
        );
    }
}

fn render_token_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let status = &app.token_status;
    let (status_label, status_color) = if status.token_attached {
        ("PIV attached", pal::SUCCESS)
    } else if status.probing {
        ("Probing PC/SC bus…", pal::WARNING)
    } else if status.last_error.is_some() {
        ("Token probe failed", pal::DANGER)
    } else {
        ("No PIV Token", pal::WARNING)
    };
    let body = section_header(
        frame,
        area,
        "HARDWARE TOKEN",
        Some(status_label),
        status_color,
    );
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(6)])
        .split(body);

    let readers = if status.readers.is_empty() {
        "none detected".to_string()
    } else {
        status
            .readers
            .iter()
            .map(|reader| sanitize_cell(reader))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let hardware = if status.token_attached {
        status
            .token_label
            .as_deref()
            .map(sanitize_cell)
            .unwrap_or_else(|| "PIV token attached".into())
    } else if status.probing {
        "probing readers for a responsive PIV applet…".into()
    } else if let Some(error) = status.last_error.as_deref() {
        format!("probe error: {}", sanitize_cell(error))
    } else if status.readers.is_empty() {
        "waiting for hardware insertion".into()
    } else {
        "readers present; no responsive PIV applet".into()
    };
    let slot = |ready: bool, detail: Option<&str>, purpose: &str| -> (String, Color) {
        match (ready, detail) {
            (true, Some(detail)) => (format!("ready ({})", sanitize_cell(detail)), pal::SUCCESS),
            (true, None) => ("ready".to_string(), pal::SUCCESS),
            (false, Some(detail)) => (
                format!("not ready ({})", sanitize_cell(detail)),
                pal::WARNING,
            ),
            (false, None) => (format!("{purpose} (not probed)"), pal::FAINT),
        }
    };
    let (slot_9c, slot_9c_color) = slot(
        status.slot_9c_ready,
        status.slot_9c_detail.as_deref(),
        "Digital Signature",
    );
    let (slot_9d, slot_9d_color) = slot(
        status.slot_9d_ready,
        status.slot_9d_detail.as_deref(),
        "ECDH Key Management",
    );
    let summary = vec![
        Line::from(vec![
            Span::styled("READERS  ", fg(pal::FAINT)),
            Span::styled(readers, fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("STATUS   ", fg(pal::FAINT)),
            Span::styled(hardware, fg(status_color)),
        ]),
        Line::from(vec![
            Span::styled("SLOT 9C  ", fg(pal::FAINT)),
            Span::styled(slot_9c, fg(slot_9c_color)),
            Span::styled("     SLOT 9D  ", fg(pal::FAINT)),
            Span::styled(slot_9d, fg(slot_9d_color)),
        ]),
        Line::from(vec![
            Span::styled("REFRESH  ", fg(pal::FAINT)),
            Span::styled(
                "probed on this tab and on every [r] refresh",
                fg(pal::MUTED),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(summary).wrap(Wrap { trim: true }), layout[0]);

    let guide_body = section_header(frame, layout[1], "TOUCH CEREMONY", None, pal::FAINT);
    let guide = vec![
        Line::from(vec![
            Span::styled("1  ", fg(pal::FAINT)),
            Span::styled("bind a device identity:  ", fg(pal::MUTED)),
            Span::styled("ciphervault init --hardware-token", fg(pal::ACCENT)),
        ]),
        Line::from(vec![
            Span::styled("2  ", fg(pal::FAINT)),
            Span::styled("require a touch on push:  ", fg(pal::MUTED)),
            Span::styled("ciphervault push --touch", fg(pal::ACCENT)),
        ]),
        Line::from(vec![
            Span::styled("3  ", fg(pal::FAINT)),
            Span::styled(
                "the token's touch indicator lights; execution pauses until the sensor is touched",
                fg(pal::MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("4  ", fg(pal::FAINT)),
            Span::styled("private keys never enter host RAM or swap", fg(pal::MUTED)),
        ]),
    ];
    frame.render_widget(Paragraph::new(guide).wrap(Wrap { trim: true }), guide_body);
}

fn render_explorer_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let compact = area.width < 100 || area.height < 25;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(if compact { 5 } else { 7 }),
            Constraint::Length(if compact { 5 } else { 11 }),
            Constraint::Min(6),
        ])
        .split(area);

    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);
    render_explorer_cluster_card(frame, app, cards[0]);
    render_explorer_feed_card(frame, app, cards[1]);

    render_explorer_object_panel(frame, app, rows[1]);

    let tables = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(rows[2]);
    render_explorer_operators_table(frame, app, tables[0]);
    render_explorer_checkpoints_table(frame, app, tables[1]);
}

fn render_chain_explorer(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(90, 86, frame.area());
    clear_modal(frame, area);
    let mut lines = vec![Line::from(
        "[/] Find   [Enter] Inspect   [Up/Down] Select   [r] Refresh   [Esc] Close",
    )];
    if app.chain_loading {
        lines.push(Line::from("Verifying local ledger..."));
    }
    match &app.chain_explorer {
        Some(Ok(view)) => {
            if view.state == "empty" {
                lines.push(Line::from(
                    "No local blocks yet. Anchor a snapshot to begin.",
                ));
            } else if view.state == "not_found" {
                lines.push(Line::from("No block or commitment matched that search."));
            } else if view.solo {
                lines.push(Line::from("Solo ledger. One validator per block."));
            } else {
                lines.push(Line::from(
                    "Ledger verified against its saved genesis validators.",
                ));
            }
            let visible = if area.height < 22 { 3 } else { 6 };
            let first = app.chain_index.saturating_sub(visible - 1);
            for (index, block) in view.blocks.iter().enumerate().skip(first).take(visible) {
                let style = if index == app.chain_index {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default()
                };
                let marker = if index == app.chain_index { ">" } else { " " };
                lines.push(Line::styled(
                    format!(
                        "{marker} #{:<6} {}  {} commitment(s)  {} signature(s)",
                        block.height,
                        elide_hex(&block.hash),
                        block.commitments,
                        block.signatures,
                    ),
                    style,
                ));
            }
            if let Some(detail) = &view.detail {
                let time =
                    chrono::DateTime::from_timestamp_millis(detail.block.timestamp_ms as i64)
                        .map(|time| time.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                        .unwrap_or_else(|| "Unknown".into());
                let time_auth = if detail.block.timestamp_signed {
                    "signed"
                } else {
                    "unsigned"
                };
                lines.push(Line::from(format!(
                    "Block #{}   {time} ({time_auth})",
                    detail.block.height
                )));
                if let Some(proof) = &detail.inclusion {
                    lines.push(Line::from(format!(
                        "Inclusion verified at index {} ({} proof steps)",
                        proof.index, proof.proof_steps,
                    )));
                } else if let Some(commitment) = detail.commitments.first() {
                    lines.push(Line::from(format!(
                        "First commitment  {}",
                        elide_hex(commitment)
                    )));
                }
                let hash = |value: &str| {
                    if area.width < 88 {
                        elide_hex(value)
                    } else {
                        value.to_string()
                    }
                };
                lines.push(Line::from(format!("Hash  {}", hash(&detail.block.hash))));
                lines.push(Line::from(format!("Parent  {}", hash(&detail.parent_hash))));
                lines.push(Line::from(format!(
                    "Transaction root  {}",
                    hash(&detail.transaction_root)
                )));
            }
        }
        Some(Err(error)) => lines.push(Line::from(sanitize_cell(error))),
        None if !app.chain_loading => lines.push(Line::from("Press R to load the local ledger.")),
        None => {}
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::bordered()
                .title(" Local CipherChain ")
                .border_type(BorderType::Rounded),
        ),
        area,
    );
}

fn render_explorer_cluster_card(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let total = app.explorer_operators.len();
    let reachable = app
        .explorer_operators
        .iter()
        .filter(|operator| operator.reachable)
        .count();
    // U-M: surface the first operator error in the card — previously the
    // table just read "offline" with the reason hidden in the inspector.
    let first_error = app
        .explorer_operators
        .iter()
        .filter(|operator| !operator.reachable)
        .filter_map(|operator| operator.last_error.as_ref())
        .next()
        .map(|error| match error.char_indices().nth(90) {
            Some((byte, _)) => format!("{}…", &error[..byte]),
            None => error.clone(),
        });
    let health_color = if total > 0 && reachable == total {
        pal::SUCCESS
    } else if reachable > 0 {
        pal::WARNING
    } else {
        pal::DANGER
    };
    let required = ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS;

    let mut text = vec![Line::from(vec![
        Span::styled("Operators:     ", fg(pal::MUTED)),
        Span::styled(
            format!("{reachable}/{total} reachable"),
            fg(health_color).add_modifier(Modifier::BOLD),
        ),
    ])];
    if let Some(error) = first_error {
        text.push(Line::from(vec![
            Span::styled("First error:   ", fg(pal::MUTED)),
            Span::styled(error, fg(pal::DANGER)),
        ]));
    }
    text.extend([
        Line::from(vec![
            Span::styled("Observed:      ", fg(pal::MUTED)),
            Span::styled(&app.explorer_observed_at, fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Quorum policy: ", fg(pal::MUTED)),
            Span::styled(
                format!("{required} replicas"),
                fg(pal::ACCENT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(
            "Presence-only lookups; bytes never leave operators.",
            fg(pal::FAINT),
        )),
    ]);

    let body = section_header(frame, area, "Cluster Health", None, pal::ACCENT);
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), body);
}

fn explorer_tx_snippet(tx_hash_hex: Option<&str>) -> String {
    match tx_hash_hex {
        Some(tx) if tx.len() > 18 => format!("{}...", &tx[..18]),
        Some(tx) => tx.to_string(),
        None => "not submitted".to_string(),
    }
}

fn explorer_finality_color(status: &str) -> Color {
    match status {
        "deeply_confirmed" | "publisher_signed" => pal::SUCCESS,
        "unverified" => pal::WARNING,
        "reorg_suspected" | "invalid" | "not_submitted" => pal::DANGER,
        _ => pal::MUTED,
    }
}

fn render_explorer_feed_card(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let mut lines = vec![Line::from(vec![
        Span::styled("Checkpoints: ", fg(pal::MUTED)),
        Span::styled(
            format!("{}", app.explorer_checkpoints.len()),
            fg(pal::TEXT).add_modifier(Modifier::BOLD),
        ),
    ])];

    if !app.explorer_feed_configured {
        lines.push(Line::from(Span::styled(
            "No signed checkpoint feed configured.",
            fg(pal::WARNING),
        )));
        lines.push(Line::from(Span::styled(
            "Set CIPHERVAULT_PUBLIC_CHECKPOINT_FEED.",
            fg(pal::FAINT),
        )));
    } else if let Some(head) = app.explorer_checkpoints.first() {
        lines.push(Line::from(vec![
            Span::styled("Head: ", fg(pal::MUTED)),
            Span::styled(head.network.clone(), fg(pal::ACCENT)),
            Span::styled(
                format!("  {}", explorer_tx_snippet(head.tx_hash_hex.as_deref())),
                fg(pal::WARNING),
            ),
        ]));
        let confirmations = head
            .confirmations
            .map(|count| format!(" ({count} conf)"))
            .unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled("Finality: ", fg(pal::MUTED)),
            Span::styled(
                format!("{}{}", head.finality_status, confirmations),
                fg(explorer_finality_color(&head.finality_status)).add_modifier(Modifier::BOLD),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "Feed configured; no checkpoints published yet.",
            fg(pal::MUTED),
        )));
    }

    let body = section_header(frame, area, "Anchor Feed Head", None, pal::VIOLET);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body);
}

fn render_explorer_object_panel(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = section_header(
        frame,
        area,
        "Object Quorum Lookup",
        Some("[/] Search   ·   [b] CipherChain   ·   [r] Refresh"),
        pal::SUCCESS,
    );

    let Some(result) = app.explorer_object.as_ref() else {
        let hint = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "Press [/] to look up a 64-hex content ID across every operator.",
                fg(pal::MUTED),
            )),
            Line::from(Span::styled(
                "Operators prove possession with a PoS challenge; object bytes are never fetched.",
                fg(pal::FAINT),
            )),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
        frame.render_widget(hint, body);
        return;
    };

    let (badge, badge_color) = if result.satisfied {
        (" SATISFIED ", pal::SUCCESS)
    } else {
        (" QUORUM MISSING ", pal::DANGER)
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled("CID: ", fg(pal::MUTED)),
            Span::styled(result.cid_hex.clone(), fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Quorum: ", fg(pal::MUTED)),
            Span::styled(
                format!(
                    "{}/{} present (required {}) ",
                    result.present, result.checked, result.required
                ),
                fg(pal::TEXT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                badge,
                fg(badge_text_color())
                    .bg(theme_color(badge_color))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    for replica in result.replicas.iter().take(6) {
        let (marker, marker_color) = match replica.status.as_str() {
            "present" => ("●", pal::SUCCESS),
            "absent" => ("○", pal::WARNING),
            _ => ("?", pal::DANGER),
        };
        let detail = match replica.status.as_str() {
            "present" => {
                let size = replica
                    .size_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "size unknown".to_string());
                format!("{} ms · {}", replica.latency_ms, size)
            }
            _ => replica
                .error
                .clone()
                .unwrap_or_else(|| format!("{} ms", replica.latency_ms)),
        };
        lines.push(Line::from(vec![
            Span::styled(marker, fg(marker_color).add_modifier(Modifier::BOLD)),
            Span::raw(" "),
            Span::styled(replica.endpoint.clone(), fg(pal::ACCENT)),
            Span::styled(
                format!(" → {} · {}", replica.status, detail),
                fg(pal::MUTED),
            ),
        ]));
    }
    if result.replicas.len() > 6 {
        lines.push(Line::from(Span::styled(
            format!("…and {} more replicas", result.replicas.len() - 6),
            fg(pal::FAINT),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), body);
}

fn render_explorer_operators_table(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = section_header(frame, area, "Cluster Operators", None, pal::SUCCESS);
    let rows: Vec<Row> = app
        .explorer_operators
        .iter()
        .map(|operator| {
            let (status_span, latency_span) = if operator.reachable {
                (
                    Span::styled("REACHABLE", fg(pal::SUCCESS).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        operator
                            .latency_ms
                            .map(|latency| format!("{latency} ms"))
                            .unwrap_or_else(|| "--".to_string()),
                        fg(pal::TEXT),
                    ),
                )
            } else {
                (
                    Span::styled("UNREACHABLE", fg(pal::DANGER).add_modifier(Modifier::BOLD)),
                    Span::styled("--", fg(pal::FAINT)),
                )
            };
            Row::new(vec![
                Span::styled(sanitize_cell(&operator.display_name), fg(pal::TEXT)),
                Span::styled(sanitize_cell(&operator.region), fg(pal::MUTED)),
                status_span,
                latency_span,
                Span::styled(sanitize_cell(&operator.identity), fg(pal::ACCENT)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Min(10),
    ];

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec!["Operator", "Region", "Status", "Latency", "Identity"])
                .style(table_header_style())
                .bottom_margin(1),
        )
        .highlight_spacing(HighlightSpacing::Never);
    frame.render_widget(table, body);
}

fn render_explorer_checkpoints_table(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let visible = area.height.saturating_sub(4) as usize;
    let (start, end) = window_range(
        app.explorer_checkpoint_scroll,
        app.explorer_checkpoints.len(),
        visible,
    );
    let hint = format!(
        "{} total{}",
        app.explorer_checkpoints.len(),
        window_label(start, end, app.explorer_checkpoints.len())
    );
    let body = section_header(
        frame,
        area,
        "Published Checkpoints",
        Some(&hint),
        pal::VIOLET,
    );
    if app.explorer_checkpoints.is_empty() {
        let message = if app.explorer_feed_configured {
            "Feed configured; no checkpoints published yet."
        } else {
            "No signed checkpoint feed (CIPHERVAULT_PUBLIC_CHECKPOINT_FEED)."
        };
        frame.render_widget(
            Paragraph::new(message)
                .style(fg(pal::MUTED))
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: true }),
            body,
        );
        return;
    }

    app.explorer_checkpoint_visible = visible;
    let rows: Vec<Row> = app
        .explorer_checkpoints
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
        .map(|(i, checkpoint)| {
            let row_style = if i == app.explorer_checkpoint_index {
                selection_style()
            } else {
                Style::default()
            };
            let published = if checkpoint.published_at_utc > 0 {
                chrono::DateTime::from_timestamp(checkpoint.published_at_utc as i64, 0)
                    .map(|moment| moment.format("%m-%d %H:%M").to_string())
                    .unwrap_or_else(|| "--".to_string())
            } else {
                "--".to_string()
            };
            Row::new(vec![
                Span::styled(
                    explorer_tx_snippet(checkpoint.tx_hash_hex.as_deref()),
                    fg(pal::WARNING),
                ),
                Span::styled(sanitize_cell(&checkpoint.network), fg(pal::ACCENT)),
                Span::styled(
                    sanitize_cell(&checkpoint.finality_status),
                    fg(explorer_finality_color(&checkpoint.finality_status)),
                ),
                Span::styled(
                    checkpoint
                        .confirmations
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "--".to_string()),
                    fg(pal::TEXT),
                ),
                Span::styled(published, fg(pal::MUTED)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(21),
        Constraint::Length(14),
        Constraint::Length(14),
        Constraint::Length(6),
        Constraint::Min(10),
    ];

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec!["Tx Hash", "Network", "Finality", "Conf", "Published"])
                .style(table_header_style())
                .bottom_margin(1),
        )
        .highlight_spacing(HighlightSpacing::Never);
    frame.render_widget(table, body);
}

fn render_explorer_search_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 24, frame.area());
    clear_modal(frame, area);

    let (title, prompt, help_text) = if app.show_chain_explorer {
        (
            " Search Local CipherChain ",
            "Enter a height, block hash, or commitment.",
            "[Enter] Search    [Esc] Cancel",
        )
    } else {
        (
            " Inspect Object by Content ID ",
            "Enter a 64-character hex content ID.",
            "[Enter] Probe Quorum    [Esc] Cancel",
        )
    };
    let modal_block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(fg(pal::SUCCESS));

    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .margin(1)
        .split(area);

    frame.render_widget(modal_block, area);

    let label = Paragraph::new(prompt);
    frame.render_widget(label, inner[0]);

    let input = Paragraph::new(Line::from(vec![
        Span::styled("> ", fg(pal::SUCCESS)),
        Span::styled(
            sanitize_cell(&app.explorer_search_buffer),
            fg(pal::TEXT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("█", fg(pal::SUCCESS)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(fg(pal::TEXT)),
    );
    frame.render_widget(input, inner[1]);

    let help = Paragraph::new(help_text)
        .alignment(Alignment::Center)
        .style(fg(pal::MUTED));
    frame.render_widget(help, inner[2]);
}

fn render_update_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(62, 28, frame.area());
    clear_modal(frame, area);

    let (title, border_color) = if app.update_in_progress {
        (" Installing Update… ", pal::WARNING)
    } else {
        (" Update Available ", pal::SUCCESS)
    };
    let modal_block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(fg(border_color));

    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Length(2)])
        .margin(1)
        .split(area);

    frame.render_widget(modal_block, area);

    let latest = app
        .update_pending
        .as_ref()
        .map(|pending| pending.tag.as_str())
        .unwrap_or("…");
    let info = if app.update_in_progress {
        vec![
            Line::from(Span::styled(
                "Downloading, verifying, and installing…",
                fg(pal::WARNING).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "Watch the status line for the result. The running TUI",
                fg(pal::MUTED),
            )),
            Line::from(Span::styled(
                "keeps the old version until you quit and relaunch.",
                fg(pal::MUTED),
            )),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::raw("A new CipherVault release is ready: "),
                Span::styled(
                    format!("v{} → {latest}", env!("CARGO_PKG_VERSION")),
                    fg(pal::TEXT).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(Span::styled(
                "The release archive is checksum-verified before install.",
                fg(pal::MUTED),
            )),
            Line::from(Span::styled(
                "Updating replaces this binary; relaunch afterwards to use it.",
                fg(pal::MUTED),
            )),
        ]
    };
    frame.render_widget(Paragraph::new(info), inner[0]);

    let keys = if app.update_in_progress {
        "Installing… please wait"
    } else {
        "[U]pdate Now    [L]ater"
    };
    let help = Paragraph::new(keys)
        .alignment(Alignment::Center)
        .style(fg(pal::MUTED));
    frame.render_widget(help, inner[1]);
}

fn render_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);
    render_rule(frame, rows[0], 0, false);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[1]);

    let level_color = if use_color() {
        match app.status_level {
            StatusLevel::Info => pal::ACCENT,
            StatusLevel::Success => pal::SUCCESS,
            StatusLevel::Warning => pal::WARNING,
            StatusLevel::Error => pal::DANGER,
        }
    } else {
        Color::Reset
    };
    let status = Paragraph::new(Line::from(vec![
        Span::styled("● ", fg(level_color).add_modifier(Modifier::BOLD)),
        Span::styled(sanitize_cell(&app.status_message), fg(level_color)),
    ]));
    frame.render_widget(status, cols[0]);

    // Narrow terminals get keys-only hints so Quit and Help stay visible
    // instead of being cut off.
    let roomy = cols[1].width as usize >= FOOTER_HINTS_FULL_WIDTH;
    let hints = Paragraph::new(Line::from(footer_hint_spans(roomy))).alignment(if roomy {
        Alignment::Right
    } else {
        Alignment::Center
    });
    frame.render_widget(hints, cols[1]);
}

/// Minimum-size fallback: names the required and actual geometry plus the
/// latest status, so a cramped terminal still explains itself.
fn render_too_small(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = vec![
        Line::from(Span::styled(
            "Terminal too small",
            fg(pal::DANGER)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "CipherVault TUI needs at least {MIN_TERM_WIDTH}x{MIN_TERM_HEIGHT} cells; this terminal is {}x{}.",
            area.width, area.height
        )),
        Line::from("Enlarge the window, or press [q] to quit."),
        Line::from(format!("Status: {}", sanitize_cell(&app.status_message))),
    ];
    frame.render_widget(
        Paragraph::new(body).alignment(Alignment::Center).block(
            Block::default()
                .title(" CipherVault ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(fg(pal::DANGER)),
        ),
        area,
    );
}

/// Confirmation for a staged destructive/expensive action (`[a]` anchor,
/// `[x]` untrack, `[D]` pull, `[o]` sign-out). Single-shot: any resolve
/// consumes the staged action, so a double-confirm cannot double-fire.
fn render_confirm_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 30, frame.area());
    clear_modal(frame, area);

    let Some(pending) = &app.confirm_action else {
        return;
    };
    let (title, detail) = match pending {
        ConfirmAction::Anchor => (
            " Confirm CipherChain Anchor ",
            vec![
                Line::from("Anchor the active head commitment to CipherChain?"),
                Line::from(Span::styled(
                    "Zero-gas sovereign ledger; quorum-signed and Merkle-proven.",
                    fg(pal::MUTED),
                )),
            ],
        ),
        ConfirmAction::Pull => (
            " Confirm Pull ",
            vec![
                Line::from("Download the latest operator snapshot into working files?"),
                Line::from(Span::styled(
                    "Tracked files are updated to match; local modifications abort the pull (use CLI `pull --force` to override).",
                    fg(pal::MUTED),
                )),
            ],
        ),
        ConfirmAction::Logout => (
            " Confirm Sign-Out ",
            vec![
                Line::from("Revoke the local account session on this device?"),
                Line::from(Span::styled(
                    "Vault data stays intact; sign back in with [l].",
                    fg(pal::MUTED),
                )),
            ],
        ),
        ConfirmAction::Untrack { path } => (
            " Confirm Untrack ",
            vec![
                Line::from(vec![
                    Span::raw("Stop tracking "),
                    Span::styled(
                        sanitize_cell(path),
                        fg(pal::WARNING)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" ?"),
                ]),
                Line::from(Span::styled(
                    "Existing snapshots keep their chunks; future snapshots skip it.",
                    fg(pal::MUTED),
                )),
            ],
        ),
        ConfirmAction::Restore { snapshot_id_hex } => (
            " Confirm Restore ",
            vec![
                Line::from(vec![
                    Span::raw("Restore snapshot "),
                    Span::styled(
                        hex_head(snapshot_id_hex, 12).to_string(),
                        fg(pal::WARNING)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" into the working directory?"),
                ]),
                Line::from(Span::styled(
                    "Tracked files that differ will be OVERWRITTEN.",
                    fg(pal::DANGER),
                )),
                Line::from(Span::styled(
                    "Push first to keep uncommitted work.",
                    fg(pal::MUTED),
                )),
            ],
        ),
    };

    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(2)])
        .margin(1)
        .split(area);

    frame.render_widget(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(fg(pal::WARNING)),
        area,
    );
    frame.render_widget(Paragraph::new(detail).wrap(Wrap { trim: true }), inner[0]);
    frame.render_widget(
        Paragraph::new("[y]/[Enter] Confirm    [n]/[Esc] Cancel")
            .alignment(Alignment::Center)
            .style(fg(pal::MUTED)),
        inner[1],
    );
}

fn render_track_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 20, frame.area());
    clear_modal(frame, area);

    let modal_block = Block::default()
        .title(" Track New Confidential File ")
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(fg(pal::WARNING));

    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .margin(1)
        .split(area);

    frame.render_widget(modal_block, area);

    let label = Paragraph::new("Enter relative or absolute path of file to add to vault tracking:");
    frame.render_widget(label, inner[0]);

    let input = Paragraph::new(Line::from(vec![
        Span::styled("> ", fg(pal::WARNING)),
        Span::styled(
            sanitize_cell(&app.track_input_buffer),
            fg(pal::TEXT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("█", fg(pal::WARNING)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(fg(pal::TEXT)),
    );
    frame.render_widget(input, inner[1]);

    let help = Paragraph::new("[Enter] Confirm Tracking    [Esc] Cancel")
        .alignment(Alignment::Center)
        .style(fg(pal::MUTED));
    frame.render_widget(help, inner[2]);
}

fn render_search_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(72, 72, frame.area());
    clear_modal(frame, area);
    frame.render_widget(
        Block::default()
            .title(" Search vault ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(fg(pal::ACCENT)),
        area,
    );
    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .margin(1)
        .split(area);
    let query = if app.search_buffer.is_empty() {
        Span::styled("type a path, snapshot, operator, or event…", fg(pal::FAINT))
    } else {
        Span::styled(
            sanitize_cell(&app.search_buffer),
            fg(pal::TEXT).add_modifier(Modifier::BOLD),
        )
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "Files, history, operators, and activity are searched together.",
                fg(pal::MUTED),
            )),
            Line::from(vec![
                Span::styled("› ", fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
                query,
                Span::styled("█", fg(pal::ACCENT)),
            ]),
        ]),
        inner[0],
    );
    frame.render_widget(
        Paragraph::new(if app.search_buffer.is_empty() {
            "Start typing to filter, or browse the list below."
        } else {
            "Results update as you type."
        })
        .style(fg(pal::FAINT)),
        inner[1],
    );

    if app.search_hits.is_empty() {
        frame.render_widget(
            Paragraph::new(
                "No matches. Try a shorter word, or press Esc and search a different tab.",
            )
            .style(fg(pal::FAINT))
            .wrap(Wrap { trim: true }),
            inner[2],
        );
    } else {
        let visible = inner[2].height as usize;
        let selected = app.search_index.min(app.search_hits.len() - 1);
        let start = selected.saturating_sub(visible.saturating_sub(1));
        for (offset, hit) in app.search_hits.iter().skip(start).take(visible).enumerate() {
            let index = start + offset;
            let is_selected = index == selected;
            let marker = if is_selected { "▸ " } else { "  " };
            let kind_color = match hit.kind {
                "FILE" => pal::ACCENT,
                "SNAPSHOT" => pal::VIOLET,
                "OPERATOR" => pal::SUCCESS,
                _ => pal::WARNING,
            };
            let title_width = 36_usize;
            let detail_width = (inner[2].width as usize)
                .saturating_sub(9 + title_width + 5)
                .max(12);
            let line = Line::from(vec![
                Span::styled(marker, fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{:<9}", hit.kind), fg(kind_color)),
                Span::styled(
                    format!(
                        "{:<width$}",
                        truncate_text(&sanitize_cell(&hit.title), title_width),
                        width = title_width
                    ),
                    fg(pal::TEXT),
                ),
                Span::styled(
                    truncate_text(&sanitize_cell(&hit.detail), detail_width),
                    fg(pal::MUTED),
                ),
            ]);
            let style = if is_selected {
                selection_style()
            } else {
                Style::default()
            };
            let row = Rect {
                x: inner[2].x,
                y: inner[2].y + offset as u16,
                width: inner[2].width,
                height: 1,
            };
            frame.render_widget(Paragraph::new(line).style(style), row);
        }
    }
    frame.render_widget(
        Paragraph::new("↑/↓ select · Enter open · Esc close")
            .alignment(Alignment::Right)
            .style(fg(pal::FAINT)),
        inner[3],
    );
}

fn render_command_palette(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(68, 72, frame.area());
    clear_modal(frame, area);
    frame.render_widget(
        Block::default()
            .title(" Commands ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(fg(pal::ACCENT)),
        area,
    );
    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .margin(1)
        .split(area);
    let query = if app.command_buffer.is_empty() {
        Span::styled("type to find an action…", fg(pal::FAINT))
    } else {
        Span::styled(
            sanitize_cell(&app.command_buffer),
            fg(pal::TEXT).add_modifier(Modifier::BOLD),
        )
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "Run a vault action without memorising a shortcut.",
                fg(pal::MUTED),
            )),
            Line::from(vec![
                Span::styled("› ", fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
                query,
                Span::styled("█", fg(pal::ACCENT)),
            ]),
        ]),
        inner[0],
    );
    frame.render_widget(
        Paragraph::new(
            "Enter runs the highlighted action. Destructive actions still ask for confirmation.",
        )
        .style(fg(pal::FAINT)),
        inner[1],
    );
    let commands = app.command_items();
    if commands.is_empty() {
        frame.render_widget(
            Paragraph::new("No matching command. Press Esc to close.").style(fg(pal::FAINT)),
            inner[2],
        );
    } else {
        let visible = inner[2].height as usize;
        let selected = app.command_index.min(commands.len() - 1);
        let start = selected.saturating_sub(visible.saturating_sub(1));
        for (offset, command) in commands.iter().skip(start).take(visible).enumerate() {
            let index = start + offset;
            let is_selected = index == selected;
            let marker = if is_selected { "▸ " } else { "  " };
            let line = Line::from(vec![
                Span::styled(marker, fg(pal::ACCENT).add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!("{:<32}", truncate_text(command.title, 32)),
                    fg(pal::TEXT).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{:<8}", command.shortcut), fg(pal::FAINT)),
                Span::styled(truncate_text(command.detail, 52), fg(pal::MUTED)),
            ]);
            let style = if is_selected {
                selection_style()
            } else {
                Style::default()
            };
            let row = Rect {
                x: inner[2].x,
                y: inner[2].y + offset as u16,
                width: inner[2].width,
                height: 1,
            };
            frame.render_widget(Paragraph::new(line).style(style), row);
        }
    }
    frame.render_widget(
        Paragraph::new("↑/↓ select · Enter run · Esc close")
            .alignment(Alignment::Right)
            .style(fg(pal::FAINT)),
        inner[3],
    );
}

fn render_help_modal(frame: &mut Frame, app: &TuiApp) {
    let wide = frame.area().width >= 130;
    let area = centered_rect(if wide { 65 } else { 94 }, 92, frame.area());
    clear_modal(frame, area);

    let help_text = vec![
        Line::from(Span::styled(
            "CipherVault TUI Keyboard Shortcuts",
            fg(pal::ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Start here: 1 Overview → 2 Files → [p] Push. [:] Commands, [/] Search, [r] Refresh. Destructive actions always ask [y].",
            fg(pal::MUTED),
        )),
        Line::from(Span::styled(
            "Tabs: 1 Overview (health) · 2 Files (protected) · 3 History (restore/diff) · 4 Operators (latency + replication) · 5 FastCDC (chunks) · 6 Token (hardware) · 7 Explorer (network) · 8 Activity (analytics)",
            fg(pal::MUTED),
        )),
        Line::from(Span::styled(
            "Green = healthy · amber = attention · red = blocked. Theme: [T] or [c] cycles Quiet → Midnight → Paper → Ember.",
            fg(pal::MUTED),
        )),
        Line::from(Span::styled(
            "Operators: LOCAL/REGIONAL/OFFSITE is the read preference; Overview and Operators show pending replication lag and per-node receipts.",
            fg(pal::MUTED),
        )),
        Line::from(Span::styled(
            "Scroll this reference with ↑/↓ or PgUp/PgDn; [?] or Esc closes it.",
            fg(pal::FAINT),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("1 - 8      ", fg(pal::WARNING)),
            Span::raw("Switch directly to tabs 1 through 8"),
        ]),
        Line::from(vec![
            Span::styled("Tab        ", fg(pal::WARNING)),
            Span::raw("Cycle to the next tab"),
        ]),
        Line::from(vec![
            Span::styled("BackTab    ", fg(pal::WARNING)),
            Span::raw("Cycle to the previous tab"),
        ]),
        Line::from(vec![
            Span::styled("p          ", fg(pal::WARNING)),
            Span::raw("Push new encrypted snapshot across storage operators"),
        ]),
        Line::from(vec![
            Span::styled("d / D      ", fg(pal::WARNING)),
            Span::raw("Pull dry-run check (safe) / stage real pull ([y] confirms, aborts on dirty files)"),
        ]),
        Line::from(vec![
            Span::styled("a          ", fg(pal::WARNING)),
            Span::raw("Stage CipherChain anchor confirmation (sovereign, zero-gas; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("y / Enter  ", fg(pal::WARNING)),
            Span::raw("Confirm the staged anchor / untrack / pull / restore / sign-out action"),
        ]),
        Line::from(vec![
            Span::styled("n          ", fg(pal::WARNING)),
            Span::raw("Cancel the staged action (Esc also cancels; never quits)"),
        ]),
        Line::from(vec![
            Span::styled("t          ", fg(pal::WARNING)),
            Span::raw("Open modal to track a new confidential file"),
        ]),
        Line::from(vec![
            Span::styled("r          ", fg(pal::WARNING)),
            Span::raw("Force immediate refresh of local state & operator pings"),
        ]),
        Line::from(vec![
            Span::styled("/          ", fg(pal::WARNING)),
            Span::raw("Search files, history, operators, and activity (Explorer: CID lookup)"),
        ]),
        Line::from(vec![
            Span::styled(": / Ctrl+K ", fg(pal::WARNING)),
            Span::raw("Open the command palette (run actions by name)"),
        ]),
        Line::from(vec![
            Span::styled("Ctrl+F     ", fg(pal::WARNING)),
            Span::raw("Open global search from any tab, including Explorer"),
        ]),
        Line::from(vec![
            Span::styled("u          ", fg(pal::WARNING)),
            Span::raw("Check for CipherVault updates (popup when one is ready)"),
        ]),
        Line::from(vec![
            Span::styled("l          ", fg(pal::WARNING)),
            Span::raw("Sign in to the local account with the OS-protected account key"),
        ]),
        Line::from(vec![
            Span::styled("o          ", fg(pal::WARNING)),
            Span::raw("Stage sign-out confirmation (revokes local session; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("Up / Down  ", fg(pal::WARNING)),
            Span::raw("Select previous / next row in tables (j / k work too)"),
        ]),
        Line::from(vec![
            Span::styled("PgUp/PgDn  ", fg(pal::WARNING)),
            Span::raw("Page tables up / down by one screen"),
        ]),
        Line::from(vec![
            Span::styled("Home/End   ", fg(pal::WARNING)),
            Span::raw("Jump to the first / last table row"),
        ]),
        Line::from(vec![
            Span::styled("Enter      ", fg(pal::WARNING)),
            Span::raw("Inspect snapshot · Files tab jumps to its chunks"),
        ]),
        Line::from(vec![
            Span::styled("R / F        ", fg(pal::WARNING)),
            Span::raw("Restore selected snapshot ([y] confirms; overwrites) / masked diff (vs head; head vs working tree)"),
        ]),
        Line::from(vec![
            Span::styled("x          ", fg(pal::WARNING)),
            Span::raw("Stage untrack confirmation (snapshots keep chunks; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("T / c      ", fg(pal::WARNING)),
            Span::raw("Cycle the colour theme (Quiet / Midnight / Paper / Ember)"),
        ]),
        Line::from(vec![
            Span::styled("?          ", fg(pal::WARNING)),
            Span::raw("Toggle this help overlay"),
        ]),
        Line::from(vec![
            Span::styled("q          ", fg(pal::DANGER)),
            Span::raw("Quit TUI and restore terminal cleanly (guarded while push/pull/restore/track/anchor/update runs; Esc never quits)"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Network, token, and inspection work runs in the background; input never blocks on it.\nHosted authenticator sign-in is available in the web dashboard; it does not unlock vault keys in the TUI.\nTrack, push, pull, restore, and diff run as background tasks; diff values stay masked and their results land on the status line.\nPress [Esc] or [?] to close this help overlay",
            fg(pal::MUTED),
        )),
    ];

    let viewport = area.height.saturating_sub(2) as usize;
    // `Paragraph::line_count` is unstable in this Ratatui release. Help lines
    // are prose-heavy and wrap, so reserve up to two rendered rows per line;
    // the paragraph clamps any excess at the bottom.
    let max_scroll = help_text.len().saturating_mul(2).saturating_sub(viewport);
    let scroll = app.help_scroll.min(max_scroll);
    let p = Paragraph::new(help_text)
        .wrap(Wrap { trim: true })
        .scroll((scroll as u16, 0))
        .block(
            Block::default()
                .title(" Help & Keyboard Reference ")
                .borders(Borders::ALL)
                .border_type(BorderType::Double)
                .border_style(fg(pal::ACCENT)),
        );
    frame.render_widget(p, area);
}

/// Read-only inspector for the selected snapshot. Everything shown comes
/// from the already-loaded snapshot list, so opening it never blocks on
/// disk or network.
fn render_snapshot_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(70, 60, frame.area());
    clear_modal(frame, area);

    let Some(snapshot) = app.snapshots.get(app.snapshot_table_index) else {
        let empty = Paragraph::new("No snapshot selected.").block(
            Block::default()
                .title(" Snapshot Inspector ")
                .borders(Borders::ALL)
                .border_type(BorderType::Double)
                .border_style(fg(pal::ACCENT)),
        );
        frame.render_widget(empty, area);
        return;
    };

    let detail = vec![
        Line::from(vec![
            Span::styled("Snapshot:  ", fg(pal::MUTED)),
            Span::styled(
                snapshot.snapshot_id_hex.clone(),
                fg(pal::ACCENT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Parent:    ", fg(pal::MUTED)),
            Span::styled(snapshot.parent_id_hex.clone(), fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Message:   ", fg(pal::MUTED)),
            Span::styled(snapshot.message.clone(), fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Timestamp: ", fg(pal::MUTED)),
            Span::styled(snapshot.timestamp_rfc3339.clone(), fg(pal::TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Files:     ", fg(pal::MUTED)),
            Span::styled(
                match snapshot.files_count {
                    Some(c) => format!("{c} sealed file{}", if c == 1 { "" } else { "s" }),
                    None => "sealed files (encrypted manifest)".to_string(),
                },
                fg(pal::TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("Head:      ", fg(pal::MUTED)),
            Span::styled(
                if snapshot.is_head {
                    "yes — this commit is the active vault head"
                } else {
                    "no"
                },
                fg(if snapshot.is_head {
                    pal::SUCCESS
                } else {
                    pal::MUTED
                }),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press [R] restore (confirm) · [F] diff vs head · [Esc]/[Enter] close",
            fg(pal::FAINT),
        )),
    ];

    let modal = Paragraph::new(detail).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Snapshot Inspector ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(fg(pal::ACCENT)),
    );
    frame.render_widget(modal, area);
}

/// Scrollable masked diff viewer. Lines arrive pre-flattened from
/// `diff_display_lines` (values already masked); paths and values are
/// sanitized again here so control bytes can never spoof the terminal.
fn render_diff_modal(frame: &mut Frame, app: &mut TuiApp) {
    let area = centered_rect(84, 82, frame.area());
    clear_modal(frame, area);

    app.diff_visible = table_page_height(area);
    let (start, end) = window_range(app.diff_scroll, app.diff_lines.len(), app.diff_visible);

    let rows: Vec<Line> = app
        .diff_lines
        .iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|line| {
            Line::from(vec![Span::styled(
                sanitize_cell(&line.text),
                diff_line_style(line.level),
            )])
        })
        .collect();

    let title = format!(
        " Diff: {} (masked){} ",
        sanitize_cell(&app.diff_title),
        window_label(start, end, app.diff_lines.len())
    );
    let modal = Paragraph::new(rows).block(
        Block::default()
            .title(title)
            .title_bottom("[↑↓/j/k] Scroll · [PgUp/PgDn] Page · [Home/End] Jump · [Esc] Close")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(fg(pal::ACCENT)),
    );
    frame.render_widget(modal, area);
}

fn diff_line_style(level: DiffLineLevel) -> Style {
    if !use_color() {
        return match level {
            DiffLineLevel::Header | DiffLineLevel::FileHeader | DiffLineLevel::Summary => {
                Style::default().add_modifier(Modifier::BOLD)
            }
            _ => Style::default(),
        };
    }
    match level {
        DiffLineLevel::Header => fg(pal::ACCENT).add_modifier(Modifier::BOLD),
        DiffLineLevel::FileHeader => fg(pal::VIOLET).add_modifier(Modifier::BOLD),
        DiffLineLevel::Added => fg(pal::SUCCESS),
        DiffLineLevel::Removed => fg(pal::DANGER),
        DiffLineLevel::Modified => fg(pal::WARNING),
        DiffLineLevel::Summary => fg(pal::TEXT).add_modifier(Modifier::BOLD),
        DiffLineLevel::Note => fg(pal::FAINT),
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

/// Inner columns the labeled footer hints need; narrower footers fall back
/// to keys-only hints so every action stays visible.
const FOOTER_HINTS_FULL_WIDTH: usize = 115;

fn footer_hint_spans(roomy: bool) -> Vec<Span<'static>> {
    let key = fg(pal::ACCENT).add_modifier(Modifier::BOLD);
    let quit = fg(pal::DANGER).add_modifier(Modifier::BOLD);
    let label = fg(pal::MUTED);
    let mut spans = Vec::new();
    // Bracketed keys stay readable without separators, so keys-only mode
    // omits them: at 80 columns the footer pane fits all eleven actions.
    // Roomy labels use single-space separators so all eleven hints fit a
    // 118-cell inner pane (half of a 240-column terminal).
    let push = |spans: &mut Vec<Span<'static>>, keys: &str, text: &str, style: Style| {
        spans.push(Span::styled(keys.to_string(), style));
        if roomy {
            spans.push(Span::styled(format!(" {text} "), label));
        }
    };
    push(&mut spans, "[1-8/Tab]", "Tabs", key);
    push(&mut spans, "[p]", "Push", key);
    push(&mut spans, "[d/D]", "Pull", key);
    push(&mut spans, "[a]", "Anchor", key);
    push(&mut spans, "[r]", "Refresh", key);
    push(&mut spans, "[t]", "Track", key);
    push(&mut spans, "[x]", "Untrk", key);
    // The 80-column footer has exactly 38 inner cells: with the [d/D] pull
    // hint added, the update hint only fits the roomy layout. Narrow
    // terminals still get pending updates via the boot auto-check, and [?]
    // documents [u].
    if roomy {
        push(&mut spans, "[u]", "Update", key);
    }
    push(&mut spans, "[/]", "Find", key);
    push(&mut spans, "[?]", "Help", key);
    spans.push(Span::styled("[q]".to_string(), quit));
    if roomy {
        spans.push(Span::styled(" Quit".to_string(), label));
    }
    spans
}

/// Builds the header tab strip for `inner_width` columns. When every title
/// fits, all eight render separated by │; on narrow terminals the strip
/// windows around the selected tab with ◀ ▶ overflow markers so the active
/// tab is never cut off. The active label breathes; the geometry does not.
#[allow(dead_code)]
fn tab_strip_spans(selected: usize, inner_width: usize) -> Vec<Span<'static>> {
    tab_strip_spans_at(selected, inner_width, 0)
}

fn tab_strip_spans_at(selected: usize, inner_width: usize, tick: u64) -> Vec<Span<'static>> {
    const SEP: &str = " · ";
    // Display columns, not bytes: │ and ◀ are multibyte but one column each,
    // while every title is ASCII so byte length equals column width.
    const SEP_COLS: usize = 3;
    const MARKER_COLS: usize = 2;
    let titles: Vec<&str> = TuiTab::ALL.iter().map(|t| t.title()).collect();
    let full: usize = titles.iter().map(|t| t.len()).sum::<usize>()
        + SEP_COLS * titles.len().saturating_sub(1)
        + 1;
    let selected = selected.min(titles.len() - 1);

    let (mut start, mut end) = (selected, selected + 1);
    if full <= inner_width {
        start = 0;
        end = titles.len();
    } else {
        // Grow the window around the selection, alternating sides so the
        // active tab keeps context on both ends when there is room. Each
        // addition reserves marker room so the ◀ ▶ indicators never push
        // the window itself out of bounds.
        let mut used = titles[selected].len() + 1;
        let mut take_left = true;
        loop {
            let mut grew = false;
            if take_left && start > 0 {
                let cost = SEP_COLS + titles[start - 1].len() + MARKER_COLS;
                if used + cost + MARKER_COLS <= inner_width {
                    start -= 1;
                    used += cost;
                    grew = true;
                }
            } else if !take_left && end < titles.len() {
                let cost = SEP_COLS + titles[end].len() + MARKER_COLS;
                if used + cost + MARKER_COLS <= inner_width {
                    end += 1;
                    used += cost;
                    grew = true;
                }
            }
            take_left = !take_left;
            if !grew {
                // Try the other side once before giving up.
                if take_left && start > 0 {
                    let cost = SEP_COLS + titles[start - 1].len() + MARKER_COLS;
                    if used + cost + MARKER_COLS <= inner_width {
                        start -= 1;
                        continue;
                    }
                } else if !take_left && end < titles.len() {
                    let cost = SEP_COLS + titles[end].len() + MARKER_COLS;
                    if used + cost + MARKER_COLS <= inner_width {
                        end += 1;
                        continue;
                    }
                }
                break;
            }
        }
    }

    let plain = fg(pal::MUTED);
    let active = fg(pulse_color(pal::ACCENT, tick)).add_modifier(Modifier::BOLD);
    let dim = fg(pal::FAINT);
    let mut spans = vec![Span::raw(" ")];
    if start > 0 {
        spans.push(Span::styled("◀ ", dim));
    }
    for (i, title) in titles.iter().enumerate().take(end).skip(start) {
        if i > start {
            spans.push(Span::styled(SEP, dim));
        }
        spans.push(Span::styled(
            title.to_string(),
            if i == selected { active } else { plain },
        ));
    }
    if end < titles.len() {
        spans.push(Span::styled(" ▶", dim));
    }
    spans
}

/// Data rows that fit in a bordered table with a one-line header row and a
/// one-line header margin.
fn table_page_height(area: Rect) -> usize {
    area.height.saturating_sub(4) as usize
}

/// Clamps a scroll offset into a renderable `[start, end)` window.
fn window_range(offset: usize, len: usize, visible: usize) -> (usize, usize) {
    if len == 0 {
        return (0, 0);
    }
    let start = offset.min(len - 1);
    let end = (start + visible.max(1)).min(len);
    (start, end)
}

/// Appends "rows a–b of N" to a table title only when scrolling hides rows.
fn window_label(start: usize, end: usize, len: usize) -> String {
    if len > end - start {
        format!(", rows {}–{} of {}", start + 1, end, len)
    } else {
        String::new()
    }
}

/// First `n` bytes of an ASCII hex string without panicking on short input.
/// Elides a long hex digest to head...tail. Non-hex display strings such
/// as "Not Initialized (Run 'ciphervault init')" pass through untouched so
/// status messages are never mangled into nonsense.
fn elide_hex(value: &str) -> String {
    let is_long_hex = value.len() > 16 && value.bytes().all(|b| b.is_ascii_hexdigit());
    if is_long_hex {
        format!("{}...{}", &value[..8], &value[value.len() - 8..])
    } else {
        value.to_string()
    }
}

fn hex_head(value: &str, n: usize) -> &str {
    value.get(..n.min(value.len())).unwrap_or(value)
}

fn boundary_color(boundary: BoundaryKind) -> Color {
    if !use_color() {
        return Color::Reset;
    }
    match boundary {
        BoundaryKind::MaskS => pal::ACCENT,
        BoundaryKind::MaskL => pal::ACCENT_DIM,
        BoundaryKind::ForcedMax => pal::WARNING,
        BoundaryKind::Tail => pal::FAINT,
    }
}

fn store_mode_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "SQLite WAL (DPAPI protected at rest)"
    }
    #[cfg(target_os = "macos")]
    {
        "SQLite WAL (Keychain protected at rest)"
    }
    #[cfg(target_os = "linux")]
    {
        "SQLite WAL (OS keyring protected at rest)"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        "SQLite WAL (OS keyring protected at rest)"
    }
}

/// Minimum terminal size: 3 header + 10 content + 3 footer rows, and enough
/// columns for the tab strip plus the durability badge.
const MIN_TERM_HEIGHT: u16 = 16;
const MIN_TERM_WIDTH: u16 = 62;

/// Strips terminal control sequences from untrusted strings (file paths,
/// endpoints, feed text, status lines) before rendering. A malicious
/// filename containing ESC/BEL/OSC bytes could otherwise spoof terminal
/// output through `Span::raw`.
pub fn sanitize_cell(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c == '\t' || !c.is_control())
        .collect()
}

/// Honors `NO_COLOR` (https://no-color.org) and dumb terminals: semantic
/// signals keep their text labels and fall back to uncolored styles.
pub fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

/// Foreground style that degrades to unstyled text when color is disabled.
fn fg(color: Color) -> Style {
    if use_color() {
        Style::default().fg(theme_color(color))
    } else {
        Style::default()
    }
}

/// Clears a modal area and paints the active theme's page colour. `Clear`
/// alone resets to the terminal's default background, which makes light
/// themes unreadable inside dialogs.
fn clear_modal(frame: &mut Frame, area: Rect) {
    frame.render_widget(Clear, area);
    if use_color() {
        frame.render_widget(
            Block::default().style(Style::default().bg(theme_color(pal::BG))),
            area,
        );
    }
}

/// Badge labels sit on a semantic accent fill. Dark text reads well on bright
/// accents; Paper's accents are deep enough to need white text instead.
fn badge_text_color() -> Color {
    if current_palette().bg == PAPER.bg {
        Color::White
    } else {
        Color::Black
    }
}

/// Selection highlight. Without color, inverse video + bold keeps the
/// selected row visible on monochrome terminals.
fn selection_style() -> Style {
    if use_color() {
        Style::default()
            .bg(theme_color(pal::SURFACE))
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;

    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.2} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::super::app::{
        BoundaryKind, ExplorerCheckpointRow, ExplorerObjectResult, ExplorerOperatorRow,
        ExplorerReplicaRow, FastCdcTuiChunk, FastCdcTuiMetrics, OperatorHealthItem, SnapshotItem,
        TrackedFileItem,
    };
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};
    use std::collections::VecDeque;

    fn drawn_text(app: &mut TuiApp, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    fn seeded_explorer_app() -> TuiApp {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Explorer);
        app.explorer_observed_at = "2026-09-19 12:00:00 UTC".into();
        app.explorer_operators = vec![
            ExplorerOperatorRow {
                display_name: "Operator 1".into(),
                operator_id: "op-1".into(),
                region: "us-central1".into(),
                reachable: true,
                latency_ms: Some(42),
                identity: "verified".into(),
                last_error: None,
            },
            ExplorerOperatorRow {
                display_name: "Operator 2".into(),
                reachable: false,
                ..Default::default()
            },
        ];
        app.explorer_feed_configured = true;
        app.explorer_checkpoints = vec![ExplorerCheckpointRow {
            network: "arbitrum-one".into(),
            commitment_hex: "ab12".into(),
            tx_hash_hex: Some("0x99".into()),
            finality_status: "deeply_confirmed".into(),
            confirmations: Some(20),
            published_at_utc: 1_757_000_000,
        }];
        app.explorer_object = Some(ExplorerObjectResult {
            cid_hex: "ab".repeat(32),
            present: 2,
            checked: 3,
            required: 2,
            satisfied: true,
            replicas: vec![ExplorerReplicaRow {
                endpoint: "https://op.example".into(),
                operator_id: Some("op-1".into()),
                status: "present".into(),
                latency_ms: 12,
                size_bytes: Some(128),
                error: None,
            }],
        });
        app
    }

    #[test]
    fn explorer_tab_renders_telemetry_quorum_and_checkpoints() {
        let mut app = seeded_explorer_app();
        let text = drawn_text(&mut app, 140, 44);
        for needle in [
            "7: Explorer",
            "Cluster Health",
            "1/2 reachable",
            "Anchor Feed Head",
            "arbitrum-one",
            "deeply_confirmed",
            "Object Quorum Lookup",
            "SATISFIED",
            "2/3 present",
            "Cluster Operators",
            "Operator 1",
            "Published Checkpoints",
            "0x99",
        ] {
            assert!(text.contains(needle), "missing {needle:?}");
        }
    }

    #[test]
    fn explorer_search_modal_renders_input() {
        let mut app = seeded_explorer_app();
        app.show_explorer_search_modal = true;
        app.explorer_search_buffer = "ab12".into();
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Inspect Object by Content ID"));
        assert!(text.contains("ab12"));
    }

    #[test]
    fn update_modal_renders_pending_release() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.update_pending = Some(crate::PendingUpdate {
            tag: "v9.9.9".into(),
            target: "x86_64-pc-windows-msvc",
            archive_suffix: "zip",
        });
        app.show_update_modal = true;
        let text = drawn_text(&mut app, 120, 40);
        assert!(text.contains("Update Available"));
        assert!(text.contains("v9.9.9"));
        assert!(text.contains("[U]pdate Now"));
    }

    #[test]
    fn update_modal_locks_while_installing() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.show_update_modal = true;
        app.update_in_progress = true;
        let text = drawn_text(&mut app, 120, 40);
        assert!(text.contains("Installing Update"));
        assert!(text.contains("please wait"));
    }

    #[test]
    fn files_table_scrolls_window_to_selection() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Files);
        app.tracked_files = (0..30)
            .map(|i| TrackedFileItem {
                path: format!("tracked-file-{i:02}"),
                size_bytes: 100,
                file_id_hex: "aa".into(),
                exists_on_disk: true,
            })
            .collect();
        app.file_table_index = 25;
        app.file_scroll = 20;
        let text = drawn_text(&mut app, 120, 16);
        assert!(text.contains("tracked-file-25"), "selected row visible");
        assert!(text.contains("rows 21–27 of 30"), "window label shown");
        assert!(!text.contains("tracked-file-00"), "off-window rows hidden");
        assert!(!text.contains("tracked-file-29"), "trailing rows hidden");
    }

    #[test]
    fn token_tab_reports_absent_token_honestly() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::HardwareToken);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("No PIV Token"));
        assert!(text.contains("not probed") || text.contains("no token"));
        app.token_status.probing = true;
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Probing PC/SC bus"));
    }

    #[test]
    fn fastcdc_tab_renders_boundary_cut_column() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::FastCdc);
        app.fastcdc_metrics = Some(FastCdcTuiMetrics {
            source_name: "demo.bin".into(),
            profile: "default".into(),
            total_bytes: 5000,
            total_chunks: 1,
            unique_chunks: 1,
            duplicate_chunks: 0,
            saved_bytes: 0,
            dedup_savings_pct: 0.0,
        });
        app.fastcdc_chunks = vec![FastCdcTuiChunk {
            index: 0,
            offset: 0,
            length: 5000,
            cid_hex: "ab".repeat(32),
            gear_fingerprint: "0x0123456789abcdef".into(),
            boundary: BoundaryKind::MaskS,
            entropy: 7.99,
            is_duplicate: false,
        }];
        let text = drawn_text(&mut app, 140, 44);
        for needle in [
            "Boundary Hash",
            "Cut",
            "0x0123456789abcdef",
            "default profile",
        ] {
            assert!(text.contains(needle), "missing {needle:?}");
        }
    }

    #[test]
    fn fastcdc_tab_explains_inspector_cap_skip() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::FastCdc);
        app.fastcdc_notice = Some("Selected file is big (inspector cap 64): not loaded.".into());
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("inspector cap"));
    }

    #[test]
    fn activity_tab_renders_counts_graph_and_report() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Activity);
        let today = Utc::now();
        let timestamp = today.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        app.snapshots = (0..3)
            .map(|index| SnapshotItem {
                snapshot_id_hex: format!("{:064x}", index + 1),
                parent_id_hex: "Genesis".into(),
                message: format!("Epoch #{index}"),
                timestamp_rfc3339: timestamp.clone(),
                files_count: None,
                is_head: index == 2,
            })
            .collect();
        app.activity = vec![
            ciphervault_local_store::ActivityEntry {
                id: 1,
                event_type: "PUSH_OK".into(),
                summary: "Push replicated snapshot 0001".into(),
                details_json: "{}".into(),
                created_at_utc: today.timestamp() - 120,
            },
            ciphervault_local_store::ActivityEntry {
                id: 2,
                event_type: "WATCH_SYNC_OK".into(),
                summary: "Watcher synced snapshot 0002".into(),
                details_json: "{}".into(),
                created_at_utc: today.timestamp() - 60,
            },
        ];

        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("ACTIVITY"), "activity header missing");
        assert!(text.contains("COMMITS"), "commit count missing");
        assert!(text.contains("PUSHES"), "push count missing");
        assert!(text.contains("RHYTHM"), "rhythm chart missing");
        assert!(
            text.contains("ANALYTICS REPORT"),
            "analytics report missing"
        );
        assert!(text.contains("RECENT ACTIVITY"), "recent activity missing");
        assert!(text.contains("PUSH_OK"), "push event missing");
        assert!(text.contains("WATCH_SYNC_OK"), "sync event missing");
        assert!(text.contains('█'), "graphical commit bar missing");
        assert!(text.contains('▓'), "graphical push bar missing");
    }

    #[test]
    fn activity_tab_survives_compact_terminal() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.switch_tab(TuiTab::Activity);
        let text = drawn_text(&mut app, 80, 24);
        assert!(text.contains("ACTIVITY"));
    }

    #[test]
    fn search_modal_renders_global_results() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.tracked_files = vec![TrackedFileItem {
            path: ".env".into(),
            size_bytes: 128,
            file_id_hex: "ab".repeat(32),
            exists_on_disk: true,
        }];
        app.open_search();
        for character in "env".chars() {
            app.search_input(character);
        }
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Search vault"), "search modal missing");
        assert!(text.contains("Files, history"), "search scope missing");
        assert!(text.contains("FILE"), "file result missing");
        assert!(text.contains(".env"), "file path missing");
    }

    #[test]
    fn command_palette_renders_filtered_actions() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.open_command_palette();
        for character in "push".chars() {
            app.command_input(character);
        }
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Commands"), "command palette missing");
        assert!(text.contains("Push snapshot"), "push command missing");
        assert!(text.contains("Enter runs"), "command help missing");
    }

    #[test]
    fn overview_reports_operator_health_honestly() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true; // simulate a loaded vault (else onboarding shows)
        app.switch_tab(TuiTab::Overview);
        app.operators.clear();
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("No operators configured"));
        assert!(text.contains("No PIV token"));
    }

    fn strip_text(selected: usize, inner_width: usize) -> String {
        tab_strip_spans(selected, inner_width)
            .iter()
            .map(|span| span.content.clone().into_owned())
            .collect()
    }

    #[test]
    fn tab_strip_shows_everything_when_it_fits() {
        let strip = strip_text(0, 200);
        for title in TuiTab::ALL.iter().map(|tab| tab.title()) {
            assert!(strip.contains(title), "missing {title} in {strip}");
        }
        assert!(!strip.contains('◀'));
        assert!(!strip.contains('▶'));
    }

    #[test]
    fn tab_strip_keeps_selected_visible_on_narrow_terminals() {
        let strip = strip_text(TuiTab::Explorer as usize, 38);
        assert!(
            strip.contains("7: Explorer"),
            "selected tab cut off: {strip}"
        );
        assert!(strip.contains('◀'), "missing left marker: {strip}");

        let strip = strip_text(TuiTab::Overview as usize, 38);
        assert!(strip.contains("1: Overview"), "missing start: {strip}");
        assert!(!strip.contains('◀'));
        assert!(strip.contains('▶'), "missing right marker: {strip}");
    }

    #[test]
    fn footer_hints_fall_back_to_keys_only_on_narrow_terminals() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        let narrow = drawn_text(&mut app, 80, 24);
        assert!(narrow.contains("[q]"), "quit hint cut off");
        assert!(narrow.contains("[1-8/Tab]"), "tab hint cut off");
        assert!(narrow.contains("[d/D]"), "pull hint cut off");

        let mut wide = TuiApp::new(std::time::Duration::from_secs(30));
        let text = drawn_text(&mut wide, 240, 40);
        assert!(text.contains("Quit"), "full hints missing wide labels");
        assert!(text.contains("Pull"), "wide hints missing pull label");
    }

    #[test]
    fn confirm_modal_names_pull_and_sign_out() {
        use super::super::app::ConfirmAction;

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.confirm_action = Some(ConfirmAction::Pull);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Confirm Pull"));
        assert!(text.contains("working files"));

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.confirm_action = Some(ConfirmAction::Logout);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Confirm Sign-Out"));
        assert!(text.contains("sign back in"));
    }

    #[test]
    fn confirm_modal_warns_restore_overwrites() {
        use super::super::app::ConfirmAction;

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.confirm_action = Some(ConfirmAction::Restore {
            snapshot_id_hex: "ab".repeat(32),
        });
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Confirm Restore"));
        assert!(text.contains("OVERWRITTEN"));
        assert!(text.contains("Push first"));
    }

    #[test]
    fn diff_modal_renders_masked_lines_with_window_label() {
        use super::super::app::{DiffLineLevel, TuiDiffLine};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.show_diff_modal = true;
        app.diff_title = "snapshot:abcd1234 vs head".into();
        app.diff_lines = vec![
            TuiDiffLine {
                text: "snapshot:abcd1234 → head".into(),
                level: DiffLineLevel::Header,
            },
            TuiDiffLine {
                text: ".env (+1 ~0 -0)".into(),
                level: DiffLineLevel::FileHeader,
            },
            TuiDiffLine {
                text: "+ ADDED = tok***999".into(),
                level: DiffLineLevel::Added,
            },
            TuiDiffLine {
                text: "Secret values are masked.".into(),
                level: DiffLineLevel::Note,
            },
        ];
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("snapshot:abcd1234 vs head"));
        assert!(text.contains("(masked)"));
        assert!(text.contains("+ ADDED = tok***999"));
        assert!(text.contains("Secret values are masked"));
        assert!(text.contains("Scroll"));
    }

    #[test]
    fn unpolled_operators_report_probing_instead_of_offline() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Operators);
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://op1.example".into(),
            operator_id: "op1".into(),
            online: false,
            latency_ms: 0,
            latency_window: VecDeque::new(),
            last_error: None,
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
        }];
        assert_eq!(app.polls_completed, 0);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("PROBING"), "unpolled shown as: {text}");
        assert!(!text.contains("OFFLINE"));
        assert!(
            text.contains("POLLING"),
            "header badge must not claim 0/1 responding"
        );
    }

    #[test]
    fn overview_shows_replication_backlog_and_last_sync() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.load_attempted = true;
        let now = chrono::Utc::now().timestamp();
        app.replication.pending = 2;
        app.replication.oldest_pending_at_utc = Some(now - 90);
        app.replication.last_ok_at_utc = Some(now - 360);
        app.replication.last_ok_kind = Some("PUSH_OK".into());
        app.replication.current_endpoints = vec!["https://op1.example".into()];
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://op1.example".into(),
            online: true,
            latency_ms: 42,
            latency_window: VecDeque::from([42]),
            operator_id: "op1".into(),
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
            last_error: None,
        }];
        app.polls_completed = 1;
        let text = drawn_text(&mut app, 140, 44);
        assert!(
            text.contains("Replication"),
            "replication section missing: {text}"
        );
        assert!(text.contains("BEHIND"), "backlog state missing: {text}");
        assert!(text.contains("2 pending"), "pending count missing: {text}");
        assert!(text.contains("PUSH_OK"), "last sync kind missing: {text}");
        assert!(
            !text.contains("Offsite"),
            "no offsite line while nothing is owed: {text}"
        );
    }

    #[test]
    fn overview_shows_offsite_outbox_lag() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.load_attempted = true;
        let now = chrono::Utc::now().timestamp();
        app.replication.last_ok_at_utc = Some(now - 60);
        app.replication.last_ok_kind = Some("PUSH_OK".into());
        app.replication.offsite_owed = 3;
        app.replication.offsite_failed = 1;
        app.replication.offsite_oldest_at_utc = Some(now - 20 * 60);
        assert_eq!(
            app.replication.offsite_lag_secs(now),
            Some(20 * 60),
            "lag counts from the oldest queued row"
        );
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Offsite"), "offsite line missing: {text}");
        assert!(text.contains("3 owed"), "owed count missing: {text}");
        assert!(text.contains("1 retrying"), "failed rows missing: {text}");
    }

    #[test]
    fn operator_detail_shows_scope_timing_and_replication() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.polls_completed = 1;
        app.operators = vec![OperatorHealthItem {
            endpoint: "http://127.0.0.1:8201".into(),
            online: true,
            latency_ms: 238,
            latency_window: VecDeque::from([238]),
            operator_id: "op-local".into(),
            retention_policy: None,
            binary_version: Some("1.0.41".into()),
            build_sha: Some("abc123".into()),
            receipt_suite: Some("legacy".into()),
            last_error: None,
        }];
        app.operator_server_ms
            .insert("http://127.0.0.1:8201".into(), 12.5);
        app.replication.current_endpoints = vec!["http://127.0.0.1:8201".into()];
        app.switch_tab(TuiTab::Operators);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("LOCAL"), "scope missing: {text}");
        assert!(text.contains("preferred read endpoint"));
        assert!(
            text.contains("server 12.5 ms"),
            "server timing missing: {text}"
        );
        assert!(
            text.contains("current"),
            "replication state missing: {text}"
        );
    }

    #[test]
    fn operator_detail_shows_error_and_latency_samples() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Operators);
        app.polls_completed = 2;
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://op1.example".into(),
            operator_id: "op1".into(),
            online: false,
            latency_ms: 0,
            latency_window: VecDeque::from([41, 43, 1200]),
            last_error: Some("connection refused".into()),
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
        }];
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("OFFLINE"));
        assert!(text.contains("connection refused"));
        assert!(text.contains("41 43 1200"));
    }

    #[test]
    fn snapshot_modal_shows_selected_details() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Snapshots);
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "e63584c0".into(),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #1".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            files_count: Some(3),
            is_head: true,
        }];
        app.show_snapshot_modal = true;
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Snapshot Inspector"));
        assert!(text.contains("e63584c0"));
        assert!(text.contains("Epoch #1"));
        assert!(text.contains("active vault head"));
    }

    #[test]
    fn overview_does_not_mangle_status_messages() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Overview);
        app.vault_id_hex = "Not Initialized (Run 'ciphervault init')".into();
        let text = drawn_text(&mut app, 140, 44);
        // Uninitialized apps now get the onboarding runway, which must
        // still point at init in plain language.
        assert!(
            text.contains("No CipherVault in this directory yet"),
            "{text}"
        );
        assert!(text.contains("ciphervault init"), "{text}");
    }

    #[test]
    fn overview_shows_vault_suite_and_fleet_posture() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.vault_suite = Some(Suite::Legacy);
        app.polls_completed = 1;
        app.operators = ["op1", "op2"]
            .iter()
            .map(|id| OperatorHealthItem {
                endpoint: format!("https://{id}.example"),
                operator_id: id.to_string(),
                online: true,
                latency_ms: 12,
                latency_window: VecDeque::from([12]),
                last_error: None,
                retention_policy: None,
                binary_version: Some("1.0.38".into()),
                build_sha: Some("fa94580".into()),
                receipt_suite: None,
            })
            .collect();
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Legacy (not post-quantum)"), "{text}");
        assert!(text.contains("Post-Quantum Posture"), "{text}");
        assert!(text.contains("0 legacy · 0 hybrid · 2 unknown"), "{text}");
        assert!(text.contains("1.0.38 ×2"), "{text}");
        assert!(text.contains("do not report receipt_suite"), "{text}");
    }

    #[test]
    fn overview_warns_on_mixed_receipt_suites() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true;
        app.vault_suite = Some(Suite::Legacy);
        app.polls_completed = 1;
        app.operators = ["legacy", "hybrid"]
            .iter()
            .map(|suite| OperatorHealthItem {
                endpoint: format!("https://{suite}.example"),
                operator_id: suite.to_string(),
                online: true,
                latency_ms: 12,
                latency_window: VecDeque::from([12]),
                last_error: None,
                retention_policy: None,
                binary_version: Some("1.0.40".into()),
                build_sha: Some("aa1dc3bff0e1".into()),
                receipt_suite: Some((*suite).into()),
            })
            .collect();
        let text = drawn_text(&mut app, 120, 32);
        assert!(text.contains("Mixed receipt suites"), "{text}");
        assert!(text.contains("1 legacy · 1 hybrid"), "{text}");
    }

    #[test]
    fn latency_colors_are_wan_aware() {
        assert_eq!(operator_latency_color(42), pal::SUCCESS);
        assert_eq!(operator_latency_color(238), pal::WARNING);
        assert_eq!(operator_latency_color(900), pal::DANGER);
    }

    #[test]
    fn operator_table_reports_build_and_receipt_suite() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Operators);
        app.polls_completed = 1;
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://op1.example".into(),
            operator_id: "op1".into(),
            online: true,
            latency_ms: 12,
            latency_window: VecDeque::from([12]),
            last_error: None,
            retention_policy: None,
            binary_version: Some("1.0.40".into()),
            build_sha: Some("aa1dc3bff0e1".into()),
            receipt_suite: Some("hybrid".into()),
        }];
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("v1.0.40"), "{text}");
        assert!(text.contains("hybrid"), "{text}");
        assert!(text.contains("Build:"), "{text}");
        assert!(text.contains("Receipts:"), "{text}");
        assert!(text.contains("aa1dc3bff0e1"), "{text}");
    }

    #[test]
    fn overview_reports_unpolled_operators_as_polling() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.is_initialized = true; // simulate a loaded vault (else onboarding shows)
        app.switch_tab(TuiTab::Overview);
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://op1.example".into(),
            operator_id: "op1".into(),
            online: false,
            latency_ms: 0,
            latency_window: VecDeque::new(),
            last_error: None,
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
        }];
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Polling 1 operators"));
    }

    #[test]
    fn fastcdc_reports_inspection_progress_honestly() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::FastCdc);
        app.tracked_files = vec![TrackedFileItem {
            path: "secrets.env".into(),
            size_bytes: 170,
            file_id_hex: "b9300ccc".into(),
            exists_on_disk: true,
        }];
        app.inspect_in_flight = Some(0);
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("Inspecting the selected file"));
    }

    #[test]
    fn help_modal_lists_new_bindings() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.show_help = true;
        let text = drawn_text(&mut app, 140, 44);
        for key in ["Start here", "Theme:", "PgUp/PgDn", "Home/End"] {
            assert!(text.contains(key), "missing top help entry {key}");
        }
        app.help_scroll = 6;
        let bottom = drawn_text(&mut app, 140, 44);
        for key in [
            "untrack confirmation",
            "Confirm the staged",
            "Esc never quits",
            "y / Enter",
        ] {
            assert!(bottom.contains(key), "missing scrolled help entry {key}");
        }
    }

    #[test]
    fn snapshot_timestamps_render_in_full() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Snapshots);
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "e63584c0".into(),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #1".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            files_count: Some(1),
            is_head: true,
        }];
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("2026-09-28 12:00:00 UTC"));
    }

    #[test]
    fn snapshot_modal_reports_unknown_file_count_honestly() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Snapshots);
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "e63584c0".into(),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #1".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            // Manifests are encrypted: the count is unknown, never today's
            // tracked-file total.
            files_count: None,
            is_head: true,
        }];
        app.show_snapshot_modal = true;
        let text = drawn_text(&mut app, 140, 44);
        assert!(text.contains("encrypted manifest"));
    }

    #[test]
    fn tiny_terminal_explains_minimum_size() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        let text = drawn_text(&mut app, 50, 10);
        assert!(text.contains("Terminal too small"));
        assert!(text.contains("62x16"));
    }

    #[test]
    fn sanitize_cell_strips_terminal_escapes() {
        assert_eq!(sanitize_cell("secrets.env"), "secrets.env");
        assert_eq!(sanitize_cell("a\x1bb]0;pwned\x07c"), "ab]0;pwnedc");
        assert_eq!(sanitize_cell("ok\tfine"), "ok\tfine");
        assert_eq!(sanitize_cell("line\nbreak"), "linebreak");
    }

    #[test]
    fn no_color_strips_semantic_styles() {
        let prev_no_color = std::env::var_os("NO_COLOR");
        let prev_term = std::env::var_os("TERM");
        std::env::set_var("NO_COLOR", "1");
        assert!(!use_color());
        assert_eq!(
            selection_style(),
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        );
        assert_eq!(boundary_color(BoundaryKind::MaskS), Color::Reset);
        for span in footer_hint_spans(true) {
            assert_eq!(span.style.fg, None);
        }
        match prev_no_color {
            Some(v) => std::env::set_var("NO_COLOR", v),
            None => std::env::remove_var("NO_COLOR"),
        }
        match prev_term {
            Some(v) => std::env::set_var("TERM", v),
            None => std::env::remove_var("TERM"),
        }
        assert!(use_color());
    }
}
