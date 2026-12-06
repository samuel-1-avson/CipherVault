use super::app::{BoundaryKind, ConfirmAction, DiffLineLevel, StatusLevel, TuiApp, TuiTab};
use ciphervault_format::Suite;
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, HighlightSpacing, Paragraph, Row, Table, Wrap},
    Frame,
};
use std::collections::BTreeMap;

pub fn draw(frame: &mut Frame, app: &mut TuiApp) {
    let size = frame.area();

    // Degraded terminals cannot fit the 3-row header, the content, and the
    // 3-row footer. Say so instead of rendering zero-height tables.
    if size.height < MIN_TERM_HEIGHT || size.width < MIN_TERM_WIDTH {
        render_too_small(frame, app, size);
        return;
    }

    // Main layout: Header (3 rows), Content (flex), Footer (3 rows)
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(size);

    render_header(frame, app, chunks[0]);

    if !app.is_initialized
        && app.load_attempted
        && app.active_tab == TuiTab::Overview
        && app.confirm_action.is_none()
        && !app.show_help
        && !app.show_track_modal
        && !app.show_explorer_search_modal
        && !app.show_update_modal
        && !app.show_snapshot_modal
        && !app.show_diff_modal
    {
        render_onboarding(frame, app, chunks[1]);
        render_footer(frame, app, chunks[2]);
        return;
    }

    match app.active_tab {
        TuiTab::Overview => render_overview_tab(frame, app, chunks[1]),
        TuiTab::Files => render_files_tab(frame, app, chunks[1]),
        TuiTab::Snapshots => render_snapshots_tab(frame, app, chunks[1]),
        TuiTab::Operators => render_operators_tab(frame, app, chunks[1]),
        TuiTab::FastCdc => render_fastcdc_tab(frame, app, chunks[1]),
        TuiTab::HardwareToken => render_token_tab(frame, app, chunks[1]),
        TuiTab::Explorer => render_explorer_tab(frame, app, chunks[1]),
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
        render_help_modal(frame);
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
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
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
    let header_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(22),
            Constraint::Min(40),
            Constraint::Length(26),
        ])
        .split(area);

    // 1. Logo / Title
    let logo = Paragraph::new(Line::from(vec![
        Span::styled(
            "CIPHER",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "VAULT ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            concat!("v", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(logo, header_layout[0]);

    // 2. Tab Navigation. The strip windows itself on narrow terminals so
    // the selected tab is always visible instead of being cut off.
    let tab_inner = header_layout[1].width.saturating_sub(2) as usize;
    let tabs = Paragraph::new(Line::from(tab_strip_spans(
        app.active_tab as usize,
        tab_inner,
    )))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(tabs, header_layout[1]);

    // 3. Durability / Status Badge
    let online_count = app.operators.iter().filter(|o| o.online).count();
    let total_count = app.operators.len();

    let (badge_text, badge_color) = if total_count > 0 && app.polls_completed == 0 {
        (" POLLING… ".to_string(), Color::Yellow)
    } else if online_count == total_count && total_count > 0 {
        (
            format!(" {online_count}/{total_count} RESPONDING "),
            Color::Green,
        )
    } else if online_count > 0 {
        (
            format!(" {online_count}/{total_count} RESPONDING "),
            Color::Yellow,
        )
    } else {
        (
            format!(" {online_count}/{total_count} RESPONDING "),
            Color::Red,
        )
    };

    // Without color the badge keeps its text label and renders as bold
    // text instead of an inverted color block.
    let badge_style = if use_color() {
        Style::default()
            .fg(Color::Black)
            .bg(badge_color)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::BOLD)
    };
    let badge_border = if use_color() {
        badge_color
    } else {
        Color::Reset
    };
    let badge = Paragraph::new(Line::from(vec![Span::styled(badge_text, badge_style)]))
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(badge_border)),
        );
    frame.render_widget(badge, header_layout[2]);
}

fn render_overview_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let (suite_label, suite_detail, suite_color) = match app.vault_suite {
        Some(Suite::Pq1) => ("CV-PQ-1", "CV-PQ-1 (hybrid)", Color::Green),
        Some(Suite::Legacy) => ("Legacy", "Legacy (not post-quantum)", Color::Yellow),
        None => ("Unknown", "Unknown (genesis unavailable)", Color::DarkGray),
    };
    let main_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(10), Constraint::Min(8)])
        .split(area);

    let top_cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(main_layout[0]);

    // Left Card: Vault Identity & Cryptographic Roots
    let vid_snippet = elide_hex(&app.vault_id_hex);
    let head_snippet = elide_hex(&app.head_cid_hex);
    let locator_snippet = elide_hex(&app.recovery_locator_hex);

    let mut info_text = vec![
        Line::from(vec![
            Span::styled("Vault ID:        ", Style::default().fg(Color::Gray)),
            Span::styled(
                vid_snippet,
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Active Epoch:    ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("Epoch #{}", app.active_epoch),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Latest Head:     ", Style::default().fg(Color::Gray)),
            Span::styled(head_snippet, Style::default().fg(Color::Green)),
        ]),
        Line::from(vec![
            Span::styled("Public Locator:  ", Style::default().fg(Color::Gray)),
            Span::styled(locator_snippet, Style::default().fg(Color::Magenta)),
        ]),
        Line::from(vec![
            Span::styled("Store Mode:      ", Style::default().fg(Color::Gray)),
            Span::styled(store_mode_label(), Style::default().fg(Color::LightGreen)),
        ]),
        Line::from(vec![
            Span::styled("Vault Suite:     ", Style::default().fg(Color::Gray)),
            Span::styled(
                suite_label,
                Style::default()
                    .fg(suite_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];
    let (backup_label, drill_label) = app
        .backup_status
        .as_ref()
        .map(|status| (status.replication_label(), status.drill_label()))
        .unwrap_or(("Unavailable", "Unavailable"));
    info_text.extend([
        Line::from(vec![
            Span::styled("Backup:          ", Style::default().fg(Color::Gray)),
            Span::raw(backup_label),
        ]),
        Line::from(vec![
            Span::styled("Recovery drill:  ", Style::default().fg(Color::Gray)),
            Span::raw(drill_label),
        ]),
    ]);

    let info_block = Paragraph::new(info_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Vault Cryptographic Identity ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(info_block, top_cards[0]);

    // Right Card: Quick Health & Capacity
    let total_size: u64 = app.tracked_files.iter().map(|f| f.size_bytes).sum();
    let online_ops = app.operators.iter().filter(|o| o.online).count();
    let total_ops = app.operators.len();
    let (operator_text, operator_color) = if total_ops == 0 {
        ("No operators configured".to_string(), Color::DarkGray)
    } else if app.polls_completed == 0 {
        (format!("Polling {total_ops} operators…"), Color::Yellow)
    } else if online_ops == total_ops {
        (format!("All {total_ops} responding"), Color::Green)
    } else if online_ops == 0 {
        (
            format!("0 of {total_ops} responding (unreachable)"),
            Color::Red,
        )
    } else {
        (
            format!("{online_ops} of {total_ops} responding (degraded)"),
            Color::Yellow,
        )
    };
    let (token_text, token_color) = if app.token_status.probing {
        ("Probing…".to_string(), Color::Yellow)
    } else if app.token_status.token_attached {
        ("PIV token attached".to_string(), Color::Green)
    } else {
        ("No PIV token".to_string(), Color::DarkGray)
    };

    let health_text = vec![
        Line::from(vec![
            Span::styled("Tracked Files:    ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{} confidential files", app.tracked_files.len()),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Protected Volume: ", Style::default().fg(Color::Gray)),
            Span::styled(format_bytes(total_size), Style::default().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::styled("Total Snapshots:  ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{} commits in DAG", app.snapshots.len()),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Operator Responses:", Style::default().fg(Color::Gray)),
            Span::styled(operator_text, Style::default().fg(operator_color)),
        ]),
        Line::from(vec![
            Span::styled("Hardware Token:   ", Style::default().fg(Color::Gray)),
            Span::styled(token_text, Style::default().fg(token_color)),
        ]),
        Line::from(vec![
            Span::styled("Account Session:  ", Style::default().fg(Color::Gray)),
            Span::styled(
                if !app.account_configured {
                    "Not configured"
                } else if app.account_authenticated {
                    if app.account_session_device_id.is_some() {
                        "Authenticated (device-bound)"
                    } else {
                        "Authenticated (account-only)"
                    }
                } else {
                    "Signed out"
                },
                Style::default().fg(if app.account_authenticated {
                    Color::Green
                } else if app.account_configured {
                    Color::Yellow
                } else {
                    Color::DarkGray
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Keys:           ", Style::default().fg(Color::Gray)),
            Span::raw("[l] sign-in · [o] sign-out · [u] update · [/] object lookup"),
        ]),
    ];

    let health_block = Paragraph::new(health_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Federation & Storage Metrics ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Green)),
    );
    frame.render_widget(health_block, top_cards[1]);

    // Bottom Section: live post-quantum posture, not static slogans. This is
    // where the 1.0.40 suite and operator build metadata become actionable.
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
    let mut posture = vec![
        Line::from(vec![
            Span::styled("Vault suite:     ", Style::default().fg(Color::Gray)),
            Span::styled(suite_detail, fg(suite_color).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Operator suites: ", Style::default().fg(Color::Gray)),
            Span::styled(
                suite_counts,
                fg(if unknown > 0 || (legacy > 0 && hybrid > 0) {
                    Color::Yellow
                } else {
                    Color::White
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Operator builds: ", Style::default().fg(Color::Gray)),
            Span::styled(
                version_text,
                fg(if versions.len() > 1 {
                    Color::Yellow
                } else {
                    Color::White
                }),
            ),
        ]),
    ];
    if consistent {
        posture.push(Line::from(Span::styled(
            "Fleet posture consistent: one suite and one build across responding operators.",
            fg(Color::Green),
        )));
    } else {
        for warning in &warnings {
            posture.push(Line::from(vec![
                Span::styled("⚠ ", fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled(warning.as_str(), fg(Color::Yellow)),
            ]));
        }
    }
    posture.push(Line::from(Span::styled(
        if app.vault_suite == Some(Suite::Legacy) {
            "PQ path: upgrade every operator to 1.0.39+, run ciphervault_pq_preflight, then migrate pq with the offline kit."
        } else if app.vault_suite == Some(Suite::Pq1) {
            "PQ path: CV-PQ-1 is active; keep the v2 recovery kit offline and re-drill after operator changes."
        } else {
            "PQ path: suite unavailable; verify the vault genesis before planning a migration."
        },
        fg(Color::DarkGray),
    )));
    let posture_block = Paragraph::new(posture).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Post-Quantum Posture ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(fg(if app.vault_suite == Some(Suite::Pq1) && consistent {
                Color::Green
            } else {
                Color::Cyan
            })),
    );
    frame.render_widget(posture_block, main_layout[1]);
}

fn render_files_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    if app.tracked_files.is_empty() {
        let p = Paragraph::new(
            "No files tracked yet. Press [t] to track a file (e.g. .env or secrets/dev.key)",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .title(" Tracked Files ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        frame.render_widget(p, area);
        return;
    }

    app.file_visible = table_page_height(area);
    let (start, end) = window_range(app.file_scroll, app.tracked_files.len(), app.file_visible);

    let rows: Vec<Row> = app
        .tracked_files
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
        .map(|(i, f)| {
            let status_span = if f.exists_on_disk {
                Span::styled("✓ Present", Style::default().fg(Color::Green))
            } else {
                Span::styled("✗ Missing", Style::default().fg(Color::Red))
            };

            let row_style = if i == app.file_table_index {
                selection_style()
            } else {
                Style::default()
            };

            Row::new(vec![
                Span::raw(format!("{}", i + 1)),
                Span::styled(sanitize_cell(&f.path), Style::default().fg(Color::White)),
                Span::styled(format_bytes(f.size_bytes), Style::default().fg(Color::Cyan)),
                Span::styled(&f.file_id_hex, Style::default().fg(Color::Yellow)),
                status_span,
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Percentage(45),
        Constraint::Length(14),
        Constraint::Length(12),
        Constraint::Length(14),
    ];

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec!["#", "File Path", "Size", "File ID", "Disk Status"])
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )
                .bottom_margin(1),
        )
        .block(
            Block::default()
                .title(format!(
                    " Tracked Confidential Files ({} files{}) - [t] track new ",
                    app.tracked_files.len(),
                    window_label(start, end, app.tracked_files.len())
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .highlight_spacing(HighlightSpacing::Always);

    frame.render_widget(table, area);
}

fn render_snapshots_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    if app.snapshots.is_empty() {
        let p = Paragraph::new(
            "No snapshots committed yet. Press [p] to create and replicate your first snapshot!",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .title(" Snapshot History DAG ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        frame.render_widget(p, area);
        return;
    }

    app.snapshot_visible = table_page_height(area);
    let (start, end) = window_range(
        app.snapshot_scroll,
        app.snapshots.len(),
        app.snapshot_visible,
    );

    let rows: Vec<Row> = app
        .snapshots
        .iter()
        .enumerate()
        .skip(start)
        .take(end - start)
        .map(|(i, s)| {
            let cid_snippet = format!("{}...", hex_head(&s.snapshot_id_hex, 8));
            let parent_snippet = if s.parent_id_hex == "Genesis" {
                "Genesis".into()
            } else {
                format!("{}...", hex_head(&s.parent_id_hex, 8))
            };

            let head_badge = if s.is_head {
                Span::styled(
                    " [HEAD] ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(" commit ", Style::default().fg(Color::DarkGray))
            };

            let row_style = if i == app.snapshot_table_index {
                selection_style()
            } else {
                Style::default()
            };

            Row::new(vec![
                Span::raw(format!("{}", i + 1)),
                Span::styled(cid_snippet, Style::default().fg(Color::Cyan)),
                Span::styled(parent_snippet, Style::default().fg(Color::Gray)),
                Span::styled(&s.message, Style::default().fg(Color::White)),
                Span::styled(&s.timestamp_rfc3339, Style::default().fg(Color::Yellow)),
                Span::styled(
                    s.files_count
                        .map(|c| format!("{c} files"))
                        .unwrap_or_else(|| "unknown".to_string()),
                    Style::default().fg(Color::White),
                ),
                head_badge,
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Percentage(35),
        Constraint::Length(23),
        Constraint::Length(10),
        Constraint::Length(10),
    ];

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec![
                "#",
                "CID",
                "Parent",
                "Commit Message",
                "Timestamp",
                "Files",
                "Status",
            ])
            .style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .bottom_margin(1),
        )
        .block(
            Block::default()
                .title(format!(
                    " Immutable Snapshot History DAG ({} commits{}) ",
                    app.snapshots.len(),
                    window_label(start, end, app.snapshots.len())
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Cyan)),
        );

    frame.render_widget(table, area);
}

fn operator_suite_label(suite: Option<&str>) -> (&'static str, Color) {
    match suite {
        Some("legacy") => ("legacy", Color::Yellow),
        Some("hybrid") => ("hybrid", Color::Green),
        Some("pq") => ("pq", Color::Green),
        Some(_) => ("other", Color::Gray),
        None => ("unknown", Color::DarkGray),
    }
}

fn render_operators_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(9)])
        .split(area);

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
                // Latency tiers keep their millisecond text without color;
                // the number itself is the signal, color is decoration.
                let lat_color = if !use_color() {
                    Color::Reset
                } else if op.latency_ms < 50 {
                    Color::Green
                } else if op.latency_ms < 200 {
                    Color::Yellow
                } else {
                    Color::Red
                };
                (
                    Span::styled("ONLINE", fg(Color::Green).add_modifier(Modifier::BOLD)),
                    Span::styled(format!("{} ms", op.latency_ms), fg(lat_color)),
                )
            } else if app.polls_completed == 0 {
                (
                    Span::styled(
                        "PROBING",
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("…", Style::default().fg(Color::DarkGray)),
                )
            } else {
                (
                    Span::styled(
                        "OFFLINE",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        sanitize_cell(op.last_error.as_deref().unwrap_or("Unavailable")),
                        Style::default().fg(Color::DarkGray),
                    ),
                )
            };

            let row_style = if i == app.operator_table_index && !app.operators.is_empty() {
                selection_style()
            } else {
                Style::default()
            };

            Row::new(vec![
                Span::raw(format!("{}", i + 1)),
                Span::styled(
                    sanitize_cell(&op.operator_id),
                    Style::default().fg(Color::White),
                ),
                Span::styled(
                    sanitize_cell(&op.endpoint),
                    Style::default().fg(Color::Cyan),
                ),
                status_span,
                latency_span,
                Span::styled(version, Style::default().fg(Color::Gray)),
                Span::styled(suite_label, fg(suite_color)),
                Span::styled(
                    sanitize_cell(op.retention_policy.as_deref().unwrap_or("Not observed")),
                    Style::default().fg(Color::Gray),
                ),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Length(12),
        Constraint::Length(24),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Min(14),
    ];

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec![
                "#",
                "Operator ID",
                "Endpoint URI",
                "Status",
                "Latency",
                "Version",
                "Suite",
                "Retention Policy",
            ])
            .style(
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )
            .bottom_margin(1),
        )
        .block(
            Block::default()
                .title(" Storage Operator Responses & Live Latency ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Green)),
        );

    frame.render_widget(table, panes[0]);
    render_operator_detail(frame, app, panes[1]);
}

/// Selected-operator inspector: endpoint, rolling latency samples behind
/// the displayed median, and the retained probe error when unreachable.
fn render_operator_detail(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let detail: Vec<Line> = match app.operators.get(app.operator_table_index) {
        None => vec![Line::from(Span::styled(
            "No operators configured. Set CIPHERVAULT_OPERATORS or press [r] after configuring endpoints.",
            Style::default().fg(Color::DarkGray),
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
            vec![
                Line::from(vec![
                    Span::styled("Endpoint:  ", Style::default().fg(Color::Gray)),
                    Span::styled(sanitize_cell(&op.endpoint), Style::default().fg(Color::Cyan)),
                ]),
                Line::from(vec![
                    Span::styled("Operator:  ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        format!(
                            "{} | retention {}",
                            sanitize_cell(&op.operator_id),
                            sanitize_cell(
                                op.retention_policy.as_deref().unwrap_or("not observed")
                            )
                        ),
                        Style::default().fg(Color::White),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Build:     ", Style::default().fg(Color::Gray)),
                    Span::styled(build, Style::default().fg(Color::White)),
                ]),
                Line::from(vec![
                    Span::styled("Receipts:  ", Style::default().fg(Color::Gray)),
                    Span::styled(suite_label, fg(suite_color)),
                ]),
                Line::from(vec![
                    Span::styled("Samples:   ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        format!("median {} ms from [{samples}]", op.latency_ms),
                        Style::default().fg(Color::White),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Status:    ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        error_line,
                        Style::default().fg(if op.online {
                            Color::Green
                        } else {
                            Color::Yellow
                        }),
                    ),
                ]),
                Line::from(Span::styled(
                    "[j/k] select operator · [r] re-poll now",
                    Style::default().fg(Color::DarkGray),
                )),
            ]
        }
    };

    let pane = Paragraph::new(detail).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Operator Detail ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(pane, area);
}

fn render_fastcdc_tab(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(8)])
        .split(area);

    app.chunk_visible = table_page_height(chunks[1]);
    let (start, end) = window_range(
        app.chunk_scroll,
        app.fastcdc_chunks.len(),
        app.chunk_visible,
    );

    if let Some(ref m) = app.fastcdc_metrics {
        let metrics_text = vec![
            Line::from(vec![
                Span::styled("Analyzing File: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    &m.source_name,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "  ({} total · {} profile)",
                        format_bytes(m.total_bytes as u64),
                        m.profile
                    ),
                    Style::default().fg(Color::Gray),
                ),
            ]),
            Line::from(vec![
                Span::styled("Chunks Produced: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("{}", m.total_chunks),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        " ({} unique, {} duplicate)",
                        m.unique_chunks, m.duplicate_chunks
                    ),
                    Style::default().fg(Color::White),
                ),
                Span::styled(
                    "  |  Deduplication Savings: ",
                    Style::default().fg(Color::Gray),
                ),
                Span::styled(
                    format!(
                        "{:.1}% ({} pruned)",
                        m.dedup_savings_pct,
                        format_bytes(m.saved_bytes as u64)
                    ),
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
        ];

        let p = Paragraph::new(metrics_text).block(
            Block::default()
                .title(" FastCDC Dual-Mask Normalization Metrics ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        frame.render_widget(p, chunks[0]);

        // Table of chunks (scrollable window into the full chunk list)
        let rows: Vec<Row> = app
            .fastcdc_chunks
            .iter()
            .enumerate()
            .skip(start)
            .take(end - start)
            .map(|(i, c)| {
                let dup_span = if c.is_duplicate {
                    Span::styled("Duplicate", Style::default().fg(Color::Yellow))
                } else {
                    Span::styled("Unique", Style::default().fg(Color::Green))
                };

                let row_style = if i == app.chunk_table_index {
                    selection_style()
                } else {
                    Style::default()
                };

                Row::new(vec![
                    Span::raw(format!("{}", c.index)),
                    Span::styled(format!("{}", c.offset), Style::default().fg(Color::Gray)),
                    Span::styled(
                        format_bytes(c.length as u64),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(&c.gear_fingerprint, Style::default().fg(Color::Magenta)),
                    Span::styled(
                        c.boundary.label(),
                        Style::default().fg(boundary_color(c.boundary)),
                    ),
                    Span::styled(
                        format!("{:.2}", c.entropy),
                        Style::default().fg(Color::White),
                    ),
                    dup_span,
                    Span::styled("Masked", Style::default().fg(Color::DarkGray)),
                ])
                .style(row_style)
            })
            .collect();

        let widths = [
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(18),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Length(8),
        ];

        let table = Table::new(rows, widths)
            .header(
                Row::new(vec![
                    "#",
                    "Offset",
                    "Length",
                    "Boundary Hash",
                    "Cut",
                    "Entropy",
                    "Dedup",
                    "Content",
                ])
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )
                .bottom_margin(1),
            )
            .block(
                Block::default()
                    .title(format!(
                        " Content-Defined Chunk Slices (Gear SplitMix64{}) ",
                        window_label(start, end, app.fastcdc_chunks.len())
                    ))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
        frame.render_widget(table, chunks[1]);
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
        let p = Paragraph::new(hint).alignment(Alignment::Center).block(
            Block::default()
                .title(" FastCDC Inspector ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        frame.render_widget(p, area);
    }
}

fn render_token_tab(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let main_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(8)])
        .split(area);

    let status = &app.token_status;
    let (token_title, token_color) = if status.token_attached {
        (
            " PIV Hardware Token Attached (slots probed live) ",
            Color::Green,
        )
    } else if status.probing {
        (" Probing PC/SC bus… ", Color::Yellow)
    } else if status.last_error.is_some() {
        (" Token Probe Failed ", Color::Red)
    } else {
        (" No PIV Token Detected ", Color::Yellow)
    };

    let readers_str = if status.readers.is_empty() {
        "None detected".to_string()
    } else {
        status
            .readers
            .iter()
            .map(|reader| sanitize_cell(reader))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let hardware_line: String = if status.token_attached {
        status
            .token_label
            .as_deref()
            .map(sanitize_cell)
            .unwrap_or_else(|| "PIV token attached".into())
    } else if status.probing {
        "Probing readers for a responsive PIV applet…".into()
    } else if let Some(error) = status.last_error.as_deref() {
        format!("Probe error: {}", sanitize_cell(error))
    } else if status.readers.is_empty() {
        "Waiting for hardware insertion".into()
    } else {
        "Readers present; no responsive PIV applet".into()
    };
    let hardware_color = if status.token_attached {
        Color::Green
    } else if status.last_error.is_some() {
        Color::Red
    } else {
        Color::Yellow
    };

    let slot_line = |ready: bool, detail: Option<&str>, purpose: &str| -> (String, Color) {
        match (ready, detail) {
            (true, Some(detail)) => (format!("✓ Ready ({})", sanitize_cell(detail)), Color::Green),
            (true, None) => ("✓ Ready".to_string(), Color::Green),
            (false, Some(detail)) => (
                format!("✗ Not ready ({})", sanitize_cell(detail)),
                Color::Yellow,
            ),
            (false, None) => (format!("· {purpose} (not probed)"), Color::DarkGray),
        }
    };
    let (slot_9c_text, slot_9c_color) = if status.token_attached || status.slot_9c_detail.is_some()
    {
        slot_line(
            status.slot_9c_ready,
            status.slot_9c_detail.as_deref(),
            "Digital Signature",
        )
    } else {
        (
            "· Digital Signature (no token)".to_string(),
            Color::DarkGray,
        )
    };
    let (slot_9d_text, slot_9d_color) = if status.token_attached || status.slot_9d_detail.is_some()
    {
        slot_line(
            status.slot_9d_ready,
            status.slot_9d_detail.as_deref(),
            "ECDH Key Management",
        )
    } else {
        (
            "· ECDH Key Management (no token)".to_string(),
            Color::DarkGray,
        )
    };

    let token_text = vec![
        Line::from(vec![
            Span::styled("PC/SC Readers:    ", Style::default().fg(Color::Gray)),
            Span::styled(readers_str, Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Hardware Status:  ", Style::default().fg(Color::Gray)),
            Span::styled(
                hardware_line,
                Style::default()
                    .fg(hardware_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Slot 9C (Sign):   ", Style::default().fg(Color::Gray)),
            Span::styled(slot_9c_text, Style::default().fg(slot_9c_color)),
        ]),
        Line::from(vec![
            Span::styled("Slot 9D (KeyMgmt):", Style::default().fg(Color::Gray)),
            Span::styled(slot_9d_text, Style::default().fg(slot_9d_color)),
        ]),
        Line::from(vec![
            Span::styled("Refresh:          ", Style::default().fg(Color::Gray)),
            Span::styled(
                "probed on this tab + every [r] refresh",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
    ];

    let p = Paragraph::new(token_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(token_title)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(token_color)),
    );
    frame.render_widget(p, main_layout[0]);

    // Instructions Box
    let guide_text = vec![
        Line::from(vec![
            Span::styled("PIV Touch Ceremony Instructions:", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        ]),
        Line::from("1. To bind your device identity to physical hardware, run:"),
        Line::from(Span::styled("   ciphervault init --hardware-token", Style::default().fg(Color::Yellow))),
        Line::from("2. To require touch confirmation before replicating a snapshot commit:"),
        Line::from(Span::styled("   ciphervault push --touch", Style::default().fg(Color::Yellow))),
        Line::from("3. The token's touch indicator lights up; host execution pauses until the sensor is physically touched."),
        Line::from("4. Private keys never touch host RAM or swap memory."),
    ];

    let guide = Paragraph::new(guide_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Hardware Security Guide ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(guide, main_layout[1]);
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
    frame.render_widget(Clear, area);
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
        Color::Green
    } else if reachable > 0 {
        Color::Yellow
    } else {
        Color::Red
    };
    let required = ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS;

    let mut text = vec![Line::from(vec![
        Span::styled("Operators:     ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{reachable}/{total} reachable"),
            Style::default()
                .fg(health_color)
                .add_modifier(Modifier::BOLD),
        ),
    ])];
    if let Some(error) = first_error {
        text.push(Line::from(vec![
            Span::styled("First error:   ", Style::default().fg(Color::Gray)),
            Span::styled(error, Style::default().fg(Color::Red)),
        ]));
    }
    text.extend([
        Line::from(vec![
            Span::styled("Observed:      ", Style::default().fg(Color::Gray)),
            Span::styled(&app.explorer_observed_at, Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Quorum policy: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{required} replicas"),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(
            "Presence-only lookups; bytes never leave operators.",
            Style::default().fg(Color::DarkGray),
        )),
    ]);

    let card = Paragraph::new(text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Cluster Health ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(card, area);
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
        "deeply_confirmed" | "publisher_signed" => Color::Green,
        "unverified" => Color::Yellow,
        "reorg_suspected" | "invalid" | "not_submitted" => Color::Red,
        _ => Color::Gray,
    }
}

fn render_explorer_feed_card(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let mut lines = vec![Line::from(vec![
        Span::styled("Checkpoints: ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{}", app.explorer_checkpoints.len()),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ])];

    if !app.explorer_feed_configured {
        lines.push(Line::from(Span::styled(
            "No signed checkpoint feed configured.",
            Style::default().fg(Color::Yellow),
        )));
        lines.push(Line::from(Span::styled(
            "Set CIPHERVAULT_PUBLIC_CHECKPOINT_FEED.",
            Style::default().fg(Color::DarkGray),
        )));
    } else if let Some(head) = app.explorer_checkpoints.first() {
        lines.push(Line::from(vec![
            Span::styled("Head: ", Style::default().fg(Color::Gray)),
            Span::styled(head.network.clone(), Style::default().fg(Color::Cyan)),
            Span::styled(
                format!("  {}", explorer_tx_snippet(head.tx_hash_hex.as_deref())),
                Style::default().fg(Color::Yellow),
            ),
        ]));
        let confirmations = head
            .confirmations
            .map(|count| format!(" ({count} conf)"))
            .unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled("Finality: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{}{}", head.finality_status, confirmations),
                Style::default()
                    .fg(explorer_finality_color(&head.finality_status))
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "Feed configured; no checkpoints published yet.",
            Style::default().fg(Color::Gray),
        )));
    }

    let card = Paragraph::new(lines).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Anchor Feed Head ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::Magenta)),
    );
    frame.render_widget(card, area);
}

fn render_explorer_object_panel(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let block = Block::default()
        .title(" Object Quorum Lookup  [/] Search  [b] CipherChain  [r] Refresh ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Green));

    let Some(result) = app.explorer_object.as_ref() else {
        let hint = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "Press [/] to look up a 64-hex content ID across every operator.",
                Style::default().fg(Color::Gray),
            )),
            Line::from(Span::styled(
                "Operators prove possession with a PoS challenge; object bytes are never fetched.",
                Style::default().fg(Color::DarkGray),
            )),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true })
        .block(block);
        frame.render_widget(hint, area);
        return;
    };

    let (badge, badge_color) = if result.satisfied {
        (" SATISFIED ", Color::Green)
    } else {
        (" QUORUM MISSING ", Color::Red)
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled("CID: ", Style::default().fg(Color::Gray)),
            Span::styled(result.cid_hex.clone(), Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Quorum: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!(
                    "{}/{} present (required {}) ",
                    result.present, result.checked, result.required
                ),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                badge,
                Style::default()
                    .fg(Color::Black)
                    .bg(badge_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    for replica in result.replicas.iter().take(6) {
        let (marker, marker_color) = match replica.status.as_str() {
            "present" => ("●", Color::Green),
            "absent" => ("○", Color::Yellow),
            _ => ("?", Color::Red),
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
            Span::styled(
                marker,
                Style::default()
                    .fg(marker_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(replica.endpoint.clone(), Style::default().fg(Color::Cyan)),
            Span::styled(
                format!(" → {} · {}", replica.status, detail),
                Style::default().fg(Color::Gray),
            ),
        ]));
    }
    if result.replicas.len() > 6 {
        lines.push(Line::from(Span::styled(
            format!("…and {} more replicas", result.replicas.len() - 6),
            Style::default().fg(Color::DarkGray),
        )));
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_explorer_operators_table(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let rows: Vec<Row> = app
        .explorer_operators
        .iter()
        .map(|operator| {
            let (status_span, latency_span) = if operator.reachable {
                (
                    Span::styled(
                        "REACHABLE",
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        operator
                            .latency_ms
                            .map(|latency| format!("{latency} ms"))
                            .unwrap_or_else(|| "--".to_string()),
                        Style::default().fg(Color::White),
                    ),
                )
            } else {
                (
                    Span::styled(
                        "UNREACHABLE",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("--", Style::default().fg(Color::DarkGray)),
                )
            };
            Row::new(vec![
                Span::styled(
                    sanitize_cell(&operator.display_name),
                    Style::default().fg(Color::White),
                ),
                Span::styled(
                    sanitize_cell(&operator.region),
                    Style::default().fg(Color::Gray),
                ),
                status_span,
                latency_span,
                Span::styled(
                    sanitize_cell(&operator.identity),
                    Style::default().fg(Color::Cyan),
                ),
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
                .style(
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
                .bottom_margin(1),
        )
        .block(
            Block::default()
                .title(" Cluster Operators ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Green)),
        );
    frame.render_widget(table, area);
}

fn render_explorer_checkpoints_table(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    if app.explorer_checkpoints.is_empty() {
        let message = if app.explorer_feed_configured {
            "Feed configured; no checkpoints published yet."
        } else {
            "No signed checkpoint feed (CIPHERVAULT_PUBLIC_CHECKPOINT_FEED)."
        };
        let hint = Paragraph::new(message).alignment(Alignment::Center).block(
            Block::default()
                .title(" Published Checkpoints ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        frame.render_widget(hint, area);
        return;
    }

    app.explorer_checkpoint_visible = table_page_height(area);
    let (start, end) = window_range(
        app.explorer_checkpoint_scroll,
        app.explorer_checkpoints.len(),
        app.explorer_checkpoint_visible,
    );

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
                    Style::default().fg(Color::Yellow),
                ),
                Span::styled(
                    sanitize_cell(&checkpoint.network),
                    Style::default().fg(Color::Cyan),
                ),
                Span::styled(
                    sanitize_cell(&checkpoint.finality_status),
                    Style::default().fg(explorer_finality_color(&checkpoint.finality_status)),
                ),
                Span::styled(
                    checkpoint
                        .confirmations
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "--".to_string()),
                    Style::default().fg(Color::White),
                ),
                Span::styled(published, Style::default().fg(Color::Gray)),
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
                .style(
                    Style::default()
                        .fg(Color::Magenta)
                        .add_modifier(Modifier::BOLD),
                )
                .bottom_margin(1),
        )
        .block(
            Block::default()
                .title(format!(
                    " Published Checkpoints ({} total{}) ",
                    app.explorer_checkpoints.len(),
                    window_label(start, end, app.explorer_checkpoints.len())
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Magenta)),
        )
        .highlight_spacing(HighlightSpacing::Always);
    frame.render_widget(table, area);
}

fn render_explorer_search_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 24, frame.area());
    frame.render_widget(Clear, area);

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
        .border_style(Style::default().fg(Color::Green));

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
        Span::styled("> ", Style::default().fg(Color::Green)),
        Span::styled(
            sanitize_cell(&app.explorer_search_buffer),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("█", Style::default().fg(Color::Green)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::White)),
    );
    frame.render_widget(input, inner[1]);

    let help = Paragraph::new(help_text)
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Gray));
    frame.render_widget(help, inner[2]);
}

fn render_update_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(62, 28, frame.area());
    frame.render_widget(Clear, area);

    let (title, border_color) = if app.update_in_progress {
        (" Installing Update… ", Color::Yellow)
    } else {
        (" Update Available ", Color::Green)
    };
    let modal_block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color));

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
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "Watch the status line for the result. The running TUI",
                Style::default().fg(Color::Gray),
            )),
            Line::from(Span::styled(
                "keeps the old version until you quit and relaunch.",
                Style::default().fg(Color::Gray),
            )),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::raw("A new CipherVault release is ready: "),
                Span::styled(
                    format!("v{} → {latest}", env!("CARGO_PKG_VERSION")),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(Span::styled(
                "The release archive is checksum-verified before install.",
                Style::default().fg(Color::Gray),
            )),
            Line::from(Span::styled(
                "Updating replaces this binary; relaunch afterwards to use it.",
                Style::default().fg(Color::Gray),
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
        .style(Style::default().fg(Color::Gray));
    frame.render_widget(help, inner[1]);
}

fn render_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let footer_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let level_color = if use_color() {
        match app.status_level {
            StatusLevel::Info => Color::Cyan,
            StatusLevel::Success => Color::Green,
            StatusLevel::Warning => Color::Yellow,
            StatusLevel::Error => Color::Red,
        }
    } else {
        Color::Reset
    };

    let status_p = Paragraph::new(Line::from(vec![
        Span::styled(" Status: ", fg(Color::DarkGray)),
        Span::styled(sanitize_cell(&app.status_message), fg(level_color)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(status_p, footer_layout[0]);

    // Narrow terminals get keys-only hints so Quit and Help stay visible
    // instead of being cut off.
    let roomy = footer_layout[1].width.saturating_sub(2) as usize >= FOOTER_HINTS_FULL_WIDTH;
    let hints = Paragraph::new(Line::from(footer_hint_spans(roomy)))
        .alignment(if roomy {
            Alignment::Right
        } else {
            Alignment::Center
        })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
    frame.render_widget(hints, footer_layout[1]);
}

/// Minimum-size fallback: names the required and actual geometry plus the
/// latest status, so a cramped terminal still explains itself.
fn render_too_small(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let body = vec![
        Line::from(Span::styled(
            "Terminal too small",
            Style::default()
                .fg(Color::Red)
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
                .border_style(Style::default().fg(Color::Red)),
        ),
        area,
    );
}

/// Confirmation for a staged destructive/expensive action (`[a]` anchor,
/// `[x]` untrack, `[D]` pull, `[o]` sign-out). Single-shot: any resolve
/// consumes the staged action, so a double-confirm cannot double-fire.
fn render_confirm_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 30, frame.area());
    frame.render_widget(Clear, area);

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
                    Style::default().fg(Color::Gray),
                )),
            ],
        ),
        ConfirmAction::Pull => (
            " Confirm Pull ",
            vec![
                Line::from("Download the latest operator snapshot into working files?"),
                Line::from(Span::styled(
                    "Tracked files are updated to match; local modifications abort the pull (use CLI `pull --force` to override).",
                    Style::default().fg(Color::Gray),
                )),
            ],
        ),
        ConfirmAction::Logout => (
            " Confirm Sign-Out ",
            vec![
                Line::from("Revoke the local account session on this device?"),
                Line::from(Span::styled(
                    "Vault data stays intact; sign back in with [l].",
                    Style::default().fg(Color::Gray),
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
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" ?"),
                ]),
                Line::from(Span::styled(
                    "Existing snapshots keep their chunks; future snapshots skip it.",
                    Style::default().fg(Color::Gray),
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
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" into the working directory?"),
                ]),
                Line::from(Span::styled(
                    "Tracked files that differ will be OVERWRITTEN.",
                    Style::default().fg(Color::Red),
                )),
                Line::from(Span::styled(
                    "Push first to keep uncommitted work.",
                    Style::default().fg(Color::Gray),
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
            .border_style(Style::default().fg(Color::Yellow)),
        area,
    );
    frame.render_widget(Paragraph::new(detail).wrap(Wrap { trim: true }), inner[0]);
    frame.render_widget(
        Paragraph::new("[y]/[Enter] Confirm    [n]/[Esc] Cancel")
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Gray)),
        inner[1],
    );
}

fn render_track_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(60, 20, frame.area());
    frame.render_widget(Clear, area);

    let modal_block = Block::default()
        .title(" Track New Confidential File ")
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(Color::Yellow));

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
        Span::styled("> ", Style::default().fg(Color::Yellow)),
        Span::styled(
            sanitize_cell(&app.track_input_buffer),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("█", Style::default().fg(Color::Yellow)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::White)),
    );
    frame.render_widget(input, inner[1]);

    let help = Paragraph::new("[Enter] Confirm Tracking    [Esc] Cancel")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Gray));
    frame.render_widget(help, inner[2]);
}

fn render_help_modal(frame: &mut Frame) {
    let wide = frame.area().width >= 130;
    let area = centered_rect(if wide { 65 } else { 94 }, 92, frame.area());
    frame.render_widget(Clear, area);

    let help_text = vec![
        Line::from(Span::styled(
            "CipherVault TUI Keyboard Shortcuts",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("1 - 7      ", Style::default().fg(Color::Yellow)),
            Span::raw("Switch directly to tabs 1 through 7"),
        ]),
        Line::from(vec![
            Span::styled("Tab        ", Style::default().fg(Color::Yellow)),
            Span::raw("Cycle to the next tab"),
        ]),
        Line::from(vec![
            Span::styled("BackTab    ", Style::default().fg(Color::Yellow)),
            Span::raw("Cycle to the previous tab"),
        ]),
        Line::from(vec![
            Span::styled("p          ", Style::default().fg(Color::Yellow)),
            Span::raw("Push new encrypted snapshot across storage operators"),
        ]),
        Line::from(vec![
            Span::styled("d / D      ", Style::default().fg(Color::Yellow)),
            Span::raw("Pull dry-run check (safe) / stage real pull ([y] confirms, aborts on dirty files)"),
        ]),
        Line::from(vec![
            Span::styled("a          ", Style::default().fg(Color::Yellow)),
            Span::raw("Stage CipherChain anchor confirmation (sovereign, zero-gas; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("y / Enter  ", Style::default().fg(Color::Yellow)),
            Span::raw("Confirm the staged anchor / untrack / pull / restore / sign-out action"),
        ]),
        Line::from(vec![
            Span::styled("n          ", Style::default().fg(Color::Yellow)),
            Span::raw("Cancel the staged action (Esc also cancels; never quits)"),
        ]),
        Line::from(vec![
            Span::styled("t          ", Style::default().fg(Color::Yellow)),
            Span::raw("Open modal to track a new confidential file"),
        ]),
        Line::from(vec![
            Span::styled("r          ", Style::default().fg(Color::Yellow)),
            Span::raw("Force immediate refresh of local state & operator pings"),
        ]),
        Line::from(vec![
            Span::styled("/          ", Style::default().fg(Color::Yellow)),
            Span::raw("Open the explorer object lookup (64-hex CID, presence-only)"),
        ]),
        Line::from(vec![
            Span::styled("u          ", Style::default().fg(Color::Yellow)),
            Span::raw("Check for CipherVault updates (popup when one is ready)"),
        ]),
        Line::from(vec![
            Span::styled("l          ", Style::default().fg(Color::Yellow)),
            Span::raw("Sign in to the local account with the OS-protected account key"),
        ]),
        Line::from(vec![
            Span::styled("o          ", Style::default().fg(Color::Yellow)),
            Span::raw("Stage sign-out confirmation (revokes local session; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("Up / Down  ", Style::default().fg(Color::Yellow)),
            Span::raw("Select previous / next row in tables (j / k work too)"),
        ]),
        Line::from(vec![
            Span::styled("PgUp/PgDn  ", Style::default().fg(Color::Yellow)),
            Span::raw("Page tables up / down by one screen"),
        ]),
        Line::from(vec![
            Span::styled("Home/End   ", Style::default().fg(Color::Yellow)),
            Span::raw("Jump to the first / last table row"),
        ]),
        Line::from(vec![
            Span::styled("Enter      ", Style::default().fg(Color::Yellow)),
            Span::raw("Inspect snapshot · Files tab jumps to its chunks"),
        ]),
        Line::from(vec![
            Span::styled("R / F        ", Style::default().fg(Color::Yellow)),
            Span::raw("Restore selected snapshot ([y] confirms; overwrites) / masked diff (vs head; head vs working tree)"),
        ]),
        Line::from(vec![
            Span::styled("x          ", Style::default().fg(Color::Yellow)),
            Span::raw("Stage untrack confirmation (snapshots keep chunks; [y] confirms)"),
        ]),
        Line::from(vec![
            Span::styled("?          ", Style::default().fg(Color::Yellow)),
            Span::raw("Toggle this help overlay"),
        ]),
        Line::from(vec![
            Span::styled("q          ", Style::default().fg(Color::Red)),
            Span::raw("Quit TUI and restore terminal cleanly (guarded while push/pull/restore/track/anchor/update runs; Esc never quits)"),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Network, token, and inspection work runs in the background; input never blocks on it.\nHosted authenticator sign-in is available in the web dashboard; it does not unlock vault keys in the TUI.\nTrack, push, pull, restore, and diff run as background tasks; diff values stay masked and their results land on the status line.\nPress [Esc] or [?] to close this help overlay",
            Style::default().fg(Color::Gray),
        )),
    ];

    let p = Paragraph::new(help_text).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Help & Keyboard Reference ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(p, area);
}

/// Read-only inspector for the selected snapshot. Everything shown comes
/// from the already-loaded snapshot list, so opening it never blocks on
/// disk or network.
fn render_snapshot_modal(frame: &mut Frame, app: &TuiApp) {
    let area = centered_rect(70, 60, frame.area());
    frame.render_widget(Clear, area);

    let Some(snapshot) = app.snapshots.get(app.snapshot_table_index) else {
        let empty = Paragraph::new("No snapshot selected.").block(
            Block::default()
                .title(" Snapshot Inspector ")
                .borders(Borders::ALL)
                .border_type(BorderType::Double)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        frame.render_widget(empty, area);
        return;
    };

    let detail = vec![
        Line::from(vec![
            Span::styled("Snapshot:  ", Style::default().fg(Color::Gray)),
            Span::styled(
                snapshot.snapshot_id_hex.clone(),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Parent:    ", Style::default().fg(Color::Gray)),
            Span::styled(
                snapshot.parent_id_hex.clone(),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Message:   ", Style::default().fg(Color::Gray)),
            Span::styled(snapshot.message.clone(), Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Timestamp: ", Style::default().fg(Color::Gray)),
            Span::styled(
                snapshot.timestamp_rfc3339.clone(),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Files:     ", Style::default().fg(Color::Gray)),
            Span::styled(
                match snapshot.files_count {
                    Some(c) => format!("{c} sealed file{}", if c == 1 { "" } else { "s" }),
                    None => "sealed files (encrypted manifest)".to_string(),
                },
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Head:      ", Style::default().fg(Color::Gray)),
            Span::styled(
                if snapshot.is_head {
                    "yes — this commit is the active vault head"
                } else {
                    "no"
                },
                Style::default().fg(if snapshot.is_head {
                    Color::Green
                } else {
                    Color::Gray
                }),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press [R] restore (confirm) · [F] diff vs head · [Esc]/[Enter] close",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let modal = Paragraph::new(detail).wrap(Wrap { trim: true }).block(
        Block::default()
            .title(" Snapshot Inspector ")
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(modal, area);
}

/// Scrollable masked diff viewer. Lines arrive pre-flattened from
/// `diff_display_lines` (values already masked); paths and values are
/// sanitized again here so control bytes can never spoof the terminal.
fn render_diff_modal(frame: &mut Frame, app: &mut TuiApp) {
    let area = centered_rect(84, 82, frame.area());
    frame.render_widget(Clear, area);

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
            .border_style(Style::default().fg(Color::Cyan)),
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
        DiffLineLevel::Header => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        DiffLineLevel::FileHeader => Style::default()
            .fg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        DiffLineLevel::Added => Style::default().fg(Color::Green),
        DiffLineLevel::Removed => Style::default().fg(Color::Red),
        DiffLineLevel::Modified => Style::default().fg(Color::Yellow),
        DiffLineLevel::Summary => Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
        DiffLineLevel::Note => Style::default().fg(Color::DarkGray),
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
    let key = fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let quit = fg(Color::Red).add_modifier(Modifier::BOLD);
    let label = fg(Color::Gray);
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
    push(&mut spans, "[1-7/Tab]", "Tabs", key);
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
/// fits, all seven render separated by │ exactly like before; on narrow
/// terminals the strip windows around the selected tab with ◀ ▶ overflow
/// markers so the active tab is never cut off.
fn tab_strip_spans(selected: usize, inner_width: usize) -> Vec<Span<'static>> {
    const SEP: &str = " │ ";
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

    let plain = fg(Color::Gray);
    let active = if use_color() {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
    };
    let dim = fg(Color::DarkGray);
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
        BoundaryKind::MaskS => Color::Cyan,
        BoundaryKind::MaskL => Color::Blue,
        BoundaryKind::ForcedMax => Color::Yellow,
        BoundaryKind::Tail => Color::DarkGray,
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
        Style::default().fg(color)
    } else {
        Style::default()
    }
}

/// Selection highlight. Without color, inverse video + bold keeps the
/// selected row visible on monochrome terminals.
fn selection_style() -> Style {
    if use_color() {
        Style::default()
            .bg(Color::Rgb(30, 58, 138))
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
        assert!(text.contains("rows 21–26 of 30"), "window label shown");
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
        assert!(narrow.contains("[1-7/Tab]"), "tab hint cut off");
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
        for key in [
            "PgUp/PgDn",
            "Home/End",
            "Enter",
            "untrack confirmation",
            "Confirm the staged",
            "Esc never quits",
            "y / Enter",
        ] {
            assert!(text.contains(key), "missing help entry {key}");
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
