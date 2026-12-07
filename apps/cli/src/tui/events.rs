use super::app::{StatusLevel, TuiApp, TuiTab, TuiTable};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

pub async fn handle_key_event(app: &mut TuiApp, key: KeyEvent) {
    // Windows consoles report every physical key twice: a Press and then a
    // Release (crossterm forwards both; Unix terminals send Press only).
    // Acting on the Release made toggles fire twice — [b] opened Local
    // CipherChain on press and its own release closed it again. Only
    // presses (and auto-repeats while held) are commands.
    if key.kind == KeyEventKind::Release {
        return;
    }
    // If Help modal is open, Esc / ? / Enter closes it; scroll keys move the
    // reference so every shortcut remains reachable on short terminals.
    if app.show_help {
        match key.code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter => {
                app.show_help = false;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.help_scroll = app.help_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.help_scroll = app.help_scroll.saturating_add(1);
            }
            KeyCode::PageUp => {
                app.help_scroll = app.help_scroll.saturating_sub(8);
            }
            KeyCode::PageDown => {
                app.help_scroll = app.help_scroll.saturating_add(8);
            }
            _ => {}
        }
        return;
    }

    // Global finder: searches files, history, operators, and activity.
    if app.show_search {
        match key.code {
            KeyCode::Esc => app.close_search(),
            KeyCode::Enter => app.apply_search_hit(),
            KeyCode::Up | KeyCode::Char('k') => app.search_step(false),
            KeyCode::Down | KeyCode::Char('j') => app.search_step(true),
            KeyCode::PageUp => {
                for _ in 0..8 {
                    app.search_step(false);
                }
            }
            KeyCode::PageDown => {
                for _ in 0..8 {
                    app.search_step(true);
                }
            }
            KeyCode::Backspace => app.search_backspace(),
            KeyCode::Char(character) => app.search_input(character),
            _ => {}
        }
        return;
    }

    // Command palette: descriptions first, shortcuts second.
    if app.show_command_palette {
        match key.code {
            KeyCode::Esc => app.close_command_palette(),
            KeyCode::Enter => app.run_selected_command(),
            KeyCode::Up | KeyCode::Char('k') => app.command_step(false),
            KeyCode::Down | KeyCode::Char('j') => app.command_step(true),
            KeyCode::Backspace => app.command_backspace(),
            KeyCode::Char(character) => app.command_input(character),
            _ => {}
        }
        return;
    }

    // Snapshot inspector is display-only, except for its action shortcuts:
    // [R] stages a restore confirmation, [F] diffs the selected snapshot.
    if app.show_snapshot_modal {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                app.show_snapshot_modal = false;
            }
            KeyCode::Char('R') => {
                app.show_snapshot_modal = false;
                app.request_restore_confirm();
            }
            KeyCode::Char('F') => {
                app.show_snapshot_modal = false;
                app.spawn_diff_for_context();
            }
            _ => {}
        }
        return;
    }

    // Diff viewer: scroll the masked report, any dismiss key closes it.
    // It sits below the confirm modal so a staged [y]/[Enter] still resolves
    // even with a diff open underneath.
    if app.show_diff_modal && app.confirm_action.is_none() {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                app.show_diff_modal = false;
            }
            KeyCode::Down | KeyCode::Char('j') => app.select_next(TuiTable::DiffLines),
            KeyCode::Up | KeyCode::Char('k') => app.select_prev(TuiTable::DiffLines),
            KeyCode::PageDown => app.select_page(TuiTable::DiffLines, true),
            KeyCode::PageUp => app.select_page(TuiTable::DiffLines, false),
            KeyCode::Home => app.select_edge(TuiTable::DiffLines, true),
            KeyCode::End => app.select_edge(TuiTable::DiffLines, false),
            _ => {}
        }
        return;
    }

    // Confirm modal owns its keys: [y]/[Enter] executes the staged action
    // exactly once, [n]/[Esc] drops it. No other binding runs while staged.
    if app.confirm_action.is_some() {
        match key.code {
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                app.cancel_confirm();
            }
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                app.confirm_pending();
            }
            _ => {}
        }
        return;
    }

    // If Track modal is open, handle text input
    if app.show_track_modal {
        match key.code {
            KeyCode::Esc => {
                app.show_track_modal = false;
                app.track_input_buffer.clear();
            }
            KeyCode::Enter => {
                let path_str = app.track_input_buffer.trim().to_string();
                app.show_track_modal = false;
                app.track_input_buffer.clear();
                // Store I/O runs in a background task; the status line and
                // the file table update when it completes.
                if !path_str.is_empty() {
                    app.spawn_track(path_str);
                }
            }
            KeyCode::Backspace => {
                app.track_input_buffer.pop();
            }
            KeyCode::Char(c) => {
                app.track_input_buffer.push(c);
            }
            _ => {}
        }
        return;
    }

    // If the explorer search modal is open, handle CID input
    if app.show_explorer_search_modal {
        match key.code {
            KeyCode::Esc => {
                app.show_explorer_search_modal = false;
                app.explorer_search_buffer.clear();
            }
            KeyCode::Enter => {
                app.show_explorer_search_modal = false;
                // The probe runs in a background task; the status line and the
                // object panel update when it completes.
                if app.show_chain_explorer {
                    let query = app.explorer_search_buffer.trim().to_string();
                    app.explorer_search_buffer.clear();
                    if !query.is_empty() {
                        app.spawn_chain_explorer(Some(query));
                    }
                } else {
                    app.spawn_object_probe();
                    app.explorer_search_buffer.clear();
                }
            }
            KeyCode::Backspace => {
                app.explorer_search_buffer.pop();
            }
            KeyCode::Char(c) if app.explorer_search_buffer.len() < 70 => {
                app.explorer_search_buffer.push(c);
            }
            _ => {}
        }
        return;
    }

    if app.show_chain_explorer {
        match key.code {
            KeyCode::Esc | KeyCode::Char('b' | 'q') => app.show_chain_explorer = false,
            KeyCode::Char('/') if !app.chain_loading => {
                app.explorer_search_buffer.clear();
                app.show_explorer_search_modal = true;
            }
            KeyCode::Char('r') => app.spawn_chain_explorer(None),
            KeyCode::Down | KeyCode::Char('j') => {
                app.chain_index =
                    (app.chain_index + 1).min(app.chain_rows().len().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => app.chain_index = app.chain_index.saturating_sub(1),
            KeyCode::Enter => {
                if let Some(block) = app.chain_rows().get(app.chain_index) {
                    app.spawn_chain_explorer(Some(block.height.to_string()));
                }
            }
            _ => {}
        }
        return;
    }

    // If the update modal is open, apply or dismiss it. Locked to read-only
    // while an install is in flight.
    if app.show_update_modal {
        if !app.update_in_progress {
            match key.code {
                KeyCode::Esc | KeyCode::Char('l') | KeyCode::Char('L') => {
                    app.show_update_modal = false;
                }
                KeyCode::Enter | KeyCode::Char('u') | KeyCode::Char('U') => {
                    app.spawn_update_apply();
                }
                _ => {}
            }
        }
        return;
    }

    // Global Keybindings
    match key.code {
        // Quit. Bare Esc never quits: it only dismisses modals (handled
        // above), so mashing Esc on a table cannot exit the TUI. While a
        // mutating task runs, the first [q] arms a two-stroke guard.
        KeyCode::Char('q') => {
            app.request_quit();
        }
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            app.should_quit = true;
        }

        // Help
        KeyCode::Char('?') => {
            app.help_scroll = 0;
            app.show_help = true;
        }

        // Palette cycling: [T] is deliberately Shift+t so it never collides
        // with [t] Track. The choice is visual only and never touches vault
        // data or security decisions.
        KeyCode::Char('T') => app.cycle_theme(),
        KeyCode::Char('c') => app.cycle_theme(),

        // Global finder and command palette. Ctrl+F works from every tab
        // (Explorer's [/] keeps its CID lookup); [:] is a familiar terminal
        // entry point for non-technical users.
        KeyCode::Char('f') if key.modifiers.contains(KeyModifiers::CONTROL) => app.open_search(),
        KeyCode::Char('k') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            app.open_command_palette()
        }
        KeyCode::Char(':') => app.open_command_palette(),

        // Tabs direct jump
        KeyCode::Char('1') => app.switch_tab(TuiTab::Overview),
        KeyCode::Char('2') => app.switch_tab(TuiTab::Files),
        KeyCode::Char('3') => app.switch_tab(TuiTab::Snapshots),
        KeyCode::Char('4') => app.switch_tab(TuiTab::Operators),
        KeyCode::Char('5') => app.switch_tab(TuiTab::FastCdc),
        KeyCode::Char('6') => {
            app.switch_tab(TuiTab::HardwareToken);
            app.spawn_token_probe();
        }
        KeyCode::Char('7') => {
            app.switch_tab(TuiTab::Explorer);
            app.spawn_explorer_refresh();
        }
        KeyCode::Char('8') => app.switch_tab(TuiTab::Activity),
        KeyCode::Char('b') if app.active_tab == TuiTab::Explorer => {
            app.show_chain_explorer = true;
            app.spawn_chain_explorer(None);
        }

        // Slash is context-sensitive: on Explorer it keeps the CID lookup;
        // everywhere else it opens the global finder.
        KeyCode::Char('/') => {
            if app.active_tab == TuiTab::Explorer {
                app.switch_tab(TuiTab::Explorer);
                app.spawn_explorer_refresh();
                app.show_explorer_search_modal = true;
                app.explorer_search_buffer.clear();
            } else {
                app.open_search();
            }
        }

        // Tab cycling
        KeyCode::Tab | KeyCode::Right => app.next_tab(),
        KeyCode::BackTab | KeyCode::Left => app.previous_tab(),

        // Table / List Navigation
        KeyCode::Down | KeyCode::Char('j') => match app.active_tab {
            TuiTab::Files => app.select_next(TuiTable::Files),
            TuiTab::Snapshots => app.select_next(TuiTable::Snapshots),
            TuiTab::FastCdc => app.select_next(TuiTable::Chunks),
            TuiTab::Explorer => app.select_next(TuiTable::Checkpoints),
            TuiTab::Operators => app.select_next(TuiTable::Operators),
            _ => {}
        },

        KeyCode::Up | KeyCode::Char('k') => match app.active_tab {
            TuiTab::Files => app.select_prev(TuiTable::Files),
            TuiTab::Snapshots => app.select_prev(TuiTable::Snapshots),
            TuiTab::FastCdc => app.select_prev(TuiTable::Chunks),
            TuiTab::Explorer => app.select_prev(TuiTable::Checkpoints),
            TuiTab::Operators => app.select_prev(TuiTable::Operators),
            _ => {}
        },

        // Page and edge jumps follow the active table's visible window.
        KeyCode::PageDown => match app.active_tab {
            TuiTab::Files => app.select_page(TuiTable::Files, true),
            TuiTab::Snapshots => app.select_page(TuiTable::Snapshots, true),
            TuiTab::FastCdc => app.select_page(TuiTable::Chunks, true),
            TuiTab::Explorer => app.select_page(TuiTable::Checkpoints, true),
            TuiTab::Operators => app.select_page(TuiTable::Operators, true),
            _ => {}
        },

        KeyCode::PageUp => match app.active_tab {
            TuiTab::Files => app.select_page(TuiTable::Files, false),
            TuiTab::Snapshots => app.select_page(TuiTable::Snapshots, false),
            TuiTab::FastCdc => app.select_page(TuiTable::Chunks, false),
            TuiTab::Explorer => app.select_page(TuiTable::Checkpoints, false),
            TuiTab::Operators => app.select_page(TuiTable::Operators, false),
            _ => {}
        },

        KeyCode::Home => match app.active_tab {
            TuiTab::Files => app.select_edge(TuiTable::Files, true),
            TuiTab::Snapshots => app.select_edge(TuiTable::Snapshots, true),
            TuiTab::FastCdc => app.select_edge(TuiTable::Chunks, true),
            TuiTab::Explorer => app.select_edge(TuiTable::Checkpoints, true),
            TuiTab::Operators => app.select_edge(TuiTable::Operators, true),
            _ => {}
        },

        KeyCode::End => match app.active_tab {
            TuiTab::Files => app.select_edge(TuiTable::Files, false),
            TuiTab::Snapshots => app.select_edge(TuiTable::Snapshots, false),
            TuiTab::FastCdc => app.select_edge(TuiTable::Chunks, false),
            TuiTab::Explorer => app.select_edge(TuiTable::Checkpoints, false),
            TuiTab::Operators => app.select_edge(TuiTable::Operators, false),
            _ => {}
        },

        // Row actions: inspect a snapshot, or jump from a file to its chunks.
        KeyCode::Enter => match app.active_tab {
            TuiTab::Snapshots => {
                if app.snapshots.is_empty() {
                    app.set_status("No snapshots to inspect.", StatusLevel::Warning);
                } else {
                    app.show_snapshot_modal = true;
                }
            }
            TuiTab::Files => {
                if app.tracked_files.is_empty() {
                    app.set_status("No tracked files to inspect.", StatusLevel::Warning);
                } else {
                    app.switch_tab(TuiTab::FastCdc);
                    app.request_inspection();
                }
            }
            _ => {}
        },

        // Action: Force Refresh
        KeyCode::Char('r') => {
            app.set_status("Refreshing local state and operators...", StatusLevel::Info);
            app.refresh_local_state();
            app.spawn_operator_poll();
            app.spawn_explorer_refresh();
            app.refresh_echo = app.poll_in_flight;
            if !app.poll_in_flight && app.operators.is_empty() {
                app.set_status(
                    "Local state refreshed; no operators configured to poll.",
                    StatusLevel::Warning,
                );
            }
        }

        // Account session actions. Hosted TOTP login remains a browser
        // ceremony; the TUI uses the local OS-protected account key so it can
        // never require users to paste vault secrets into the terminal.
        // Sign-out is confirm-gated ([y]/[Enter] confirms) so a typo on the
        // key next to push ([p]) cannot revoke the session mid-shift.
        KeyCode::Char('l') => app.login_local_account(),
        KeyCode::Char('o') => app.request_logout_confirm(),

        // Action: Track Modal
        KeyCode::Char('t') => {
            app.show_track_modal = true;
            app.track_input_buffer.clear();
        }

        // Action: stage untrack confirmation (Files tab only; the modal
        // executes on [y]/[Enter] so a stray [x] cannot drop tracking).
        KeyCode::Char('x') => {
            app.untrack_selected_file();
        }

        // Action: Push snapshot (background task; completion lands on the
        // status line without freezing input).
        KeyCode::Char('p') => app.spawn_push(),

        // Action: stage restore confirmation (Snapshots tab or inspector;
        // the modal executes on [y]/[Enter] because restore overwrites
        // uncommitted working-tree changes).
        KeyCode::Char('R') => {
            app.request_restore_confirm();
        }

        // Action: masked diff (Snapshots tab: selected vs head, head vs
        // working tree; Files tab: selected file, head vs working tree).
        // Read-only, so no confirmation is staged.
        KeyCode::Char('F') => app.spawn_diff_for_context(),

        // Pull: [d] runs the read-only dry-run check (no confirm needed —
        // it writes nothing); [D] stages the real pull behind the confirm
        // modal (applies the remote snapshot with force=false, so dirty
        // files abort instead of being overwritten).
        KeyCode::Char('d') => app.spawn_pull(true),
        KeyCode::Char('D') => app.request_pull_confirm(),

        // Action: Check for updates
        KeyCode::Char('u') => app.spawn_update_check(true),

        // Action: stage anchor confirmation (Arbitrum L2 cost).
        KeyCode::Char('a') => app.request_anchor_confirm(),

        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::app::TuiApp;
    use std::time::Duration;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[tokio::test]
    async fn slash_opens_global_search_and_typing_stays_in_its_buffer() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        handle_key_event(&mut app, key(KeyCode::Char('/'))).await;
        assert!(app.show_search);
        for character in "env".chars() {
            handle_key_event(&mut app, key(KeyCode::Char(character))).await;
        }
        assert_eq!(app.search_buffer, "env");
        assert!(app.show_search, "typing must not fall through to actions");
    }

    #[tokio::test]
    async fn colon_opens_command_palette_and_filters_actions() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        handle_key_event(&mut app, key(KeyCode::Char(':'))).await;
        assert!(app.show_command_palette);
        for character in "push".chars() {
            handle_key_event(&mut app, key(KeyCode::Char(character))).await;
        }
        assert_eq!(app.command_buffer, "push");
        assert!(app
            .command_items()
            .iter()
            .any(|item| item.title == "Push snapshot"));
    }
}
