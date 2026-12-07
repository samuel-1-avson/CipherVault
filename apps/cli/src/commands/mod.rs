//! CLI command implementations.

pub(crate) mod activation_v5;
pub(crate) mod agent_bridge;
pub(crate) mod agent_hooks;
pub(crate) mod agent_log;
pub(crate) mod anchor;
pub(crate) mod approvals;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod backup_status;
pub(crate) mod chain_explorer;
pub(crate) mod chain_init;
pub(crate) mod context;
pub(crate) mod dpop;
pub(crate) mod feed;
pub(crate) mod fleet_cli;
pub(crate) mod genesis;
pub(crate) mod genesis_v5;
pub(crate) mod hook;
pub(crate) mod init;
pub(crate) mod inspect;
pub(crate) mod legacy_inventory;
pub(crate) mod mcp;
pub(crate) mod migrate;
pub(crate) mod node;
pub(crate) mod pq_migrate;
pub(crate) mod project;
pub(crate) mod push;
pub(crate) mod recover;
pub(crate) mod recovery_audit;
pub(crate) mod recovery_compact;
pub(crate) mod recovery_expire;
pub(crate) mod recovery_key;
pub(crate) mod recovery_kit;
pub(crate) mod release;
pub(crate) mod repo;
pub(crate) mod restore;
pub(crate) mod retention;
pub(crate) mod run;
pub(crate) mod run_proxy;
pub(crate) mod scope;
pub(crate) mod secret;
pub(crate) mod token;
pub(crate) mod track;
pub(crate) mod update;
pub(crate) mod vault_secret;

pub(crate) use activation_v5::*;
pub(crate) use agent_bridge::*;
pub(crate) use agent_hooks::*;
pub(crate) use agent_log::*;
pub(crate) use anchor::*;
pub(crate) use approvals::*;
pub(crate) use audit::*;
pub(crate) use auth::*;
pub(crate) use chain_init::*;
pub(crate) use context::*;
pub(crate) use feed::*;
pub(crate) use fleet_cli::*;
pub(crate) use genesis_v5::*;
pub(crate) use hook::*;
pub(crate) use init::*;
pub(crate) use inspect::*;
pub(crate) use mcp::*;
pub(crate) use migrate::*;
pub(crate) use node::*;
pub(crate) use project::*;
pub(crate) use push::*;
pub(crate) use recover::*;
pub(crate) use recovery_key::*;
pub(crate) use recovery_kit::*;
pub(crate) use release::*;
pub(crate) use repo::*;
pub(crate) use restore::*;
pub(crate) use retention::*;
pub(crate) use run::*;
pub(crate) use secret::*;
pub(crate) use token::*;
pub(crate) use track::*;
pub(crate) use update::*;
pub(crate) use vault_secret::*;

/// Routes a parsed top-level command to its implementation. Lives here —
/// not in `main.rs` — so the binary entry point stays thin wiring (parse,
/// dispatch, report) while every command implementation lives beside its
/// module. Subcommand enums stay defined next to `Cli` in the crate root
/// and are imported below.
pub(crate) async fn run_command(command: crate::Commands) -> anyhow::Result<()> {
    use crate::{
        ApproveSubcommand, AuthSubcommand, DeviceSubcommand, GenesisSubcommand, HookSubcommand,
        InviteSubcommand, LeaseSubcommand, NodeSubcommand, PolicySubcommand, RecoverySubcommand,
        ReleaseSubcommand, VaultSubcommand, VoucherSubcommand,
    };
    use colored::Colorize;

    match command {
        crate::Commands::Policy { sub } => match sub {
            PolicySubcommand::Init {
                sealed,
                force,
                json,
            } => cmd_policy_init(sealed, force, json),
            PolicySubcommand::Check { json } => cmd_policy_check(json),
        },
        crate::Commands::Redact { json, stdio } => cmd_redact(json, stdio),
        crate::Commands::Mcp => cmd_mcp(),
        crate::Commands::ExportEnv {
            env_file,
            snapshot,
            allow_working_copy,
            force_tty,
        } => cmd_export_env(env_file, snapshot, allow_working_copy, force_tty).await,
        crate::Commands::Update { check, reinstall } => cmd_update(check, reinstall).await,
        crate::Commands::Release { sub } => match sub {
            ReleaseSubcommand::Sign {
                tag,
                sums,
                out,
                key_file,
            } => cmd_release_sign(tag, sums, out, key_file),
            ReleaseSubcommand::Verify { tag, sums, sig } => cmd_release_verify(tag, sums, sig),
        },
        crate::Commands::Auth { sub } => match sub {
            AuthSubcommand::Init { name } => cmd_auth_init(name),
            AuthSubcommand::Connect {
                endpoint,
                label,
                vault_alias,
            } => cmd_auth_connect(&endpoint, &label, &vault_alias).await,
            AuthSubcommand::Login => cmd_auth_login(),
            AuthSubcommand::Logout => cmd_auth_logout(),
            AuthSubcommand::Status => cmd_auth_status(),
        },
        crate::Commands::Device { sub } => match sub {
            DeviceSubcommand::List => cmd_device_list(),
            DeviceSubcommand::Revoke { device_id } => cmd_device_revoke(&device_id).await,
            DeviceSubcommand::ExportKey { out } => cmd_device_export_key(out),
            DeviceSubcommand::ImportKeys { bundle } => cmd_device_import_keys(bundle),
        },
        crate::Commands::Vault { sub } => match sub {
            VaultSubcommand::Link { alias } => cmd_vault_link(&alias),
            VaultSubcommand::Unlink => cmd_vault_unlink(),
            VaultSubcommand::Set {
                name,
                stdin,
                env_file,
                seal,
                json,
            } => cmd_vault_set(name, stdin, env_file, seal, json).await,
            VaultSubcommand::Generate {
                name,
                format,
                bytes,
                env_file,
                seal,
                overwrite,
                json,
            } => cmd_vault_generate(name, format, bytes, env_file, seal, overwrite, json).await,
            VaultSubcommand::Unset {
                name,
                env_file,
                seal,
                json,
            } => cmd_vault_unset(name, env_file, seal, json).await,
        },
        crate::Commands::Repo { sub } => cmd_repo(sub).await,
        crate::Commands::Context { sub } => cmd_context(sub).await,
        crate::Commands::Project { sub } => cmd_project(sub).await,
        crate::Commands::Secret { sub } => cmd_secret(sub).await,
        crate::Commands::Migrate { sub } => cmd_migrate(sub).await,
        crate::Commands::Init {
            force,
            operators,
            save_kit,
            hardware_token,
            suite,
            import_gitignore,
            reader,
            pin,
        } => {
            cmd_init(
                force,
                operators,
                save_kit,
                hardware_token,
                suite,
                import_gitignore,
                reader,
                pin,
            )
            .await
        }
        crate::Commands::Track {
            paths,
            from_gitignore,
            no_gitignore,
            allow_planned,
        } => cmd_track(paths, from_gitignore, no_gitignore, allow_planned),
        crate::Commands::Untrack { paths } => cmd_untrack(paths),
        crate::Commands::Status {
            json,
            overview,
            watcher,
        } => cmd_status(json, overview, watcher),
        crate::Commands::EnvDoctor {
            env_file,
            sync_env_example,
            json,
        } => cmd_env_doctor(env_file, sync_env_example, json),
        crate::Commands::Push {
            message,
            touch,
            local,
            anchor,
            reader,
            pin,
            concurrency,
            replicas,
            ack,
            shred,
        } => {
            cmd_push_with_ack(
                message,
                touch,
                local,
                anchor,
                reader,
                pin,
                concurrency,
                replicas,
                shred,
                ack,
            )
            .await
        }
        crate::Commands::History { json, limit } => {
            if json {
                cmd_history_json(limit.map(usize::from))
            } else {
                cmd_history()
            }
        }
        crate::Commands::Prune {
            keep_last,
            keep_days,
            dry_run,
        } => cmd_prune(keep_last, keep_days, dry_run),
        crate::Commands::Rekey { check, warn_days } => cmd_rekey(check, warn_days),
        crate::Commands::Restore {
            snapshot,
            to,
            dry_run,
            hardware_token,
            reader,
            pin,
            force,
            json,
        } => {
            if json {
                cmd_restore_preview_json(snapshot, to, hardware_token, reader, pin)
            } else {
                cmd_restore(snapshot, to, hardware_token, reader, pin, dry_run, force)
            }
        }
        crate::Commands::Recover {
            kit,
            shares,
            to,
            require_approval,
            approver_key,
            force,
            via,
            expect_record_cid,
        } => {
            cmd_recover(RecoveryRequest {
                kit,
                shares,
                to,
                require_approval,
                approver_keys: approver_key,
                force,
                via,
                expect_record_cid,
            })
            .await
        }
        crate::Commands::Recovery { sub } => match sub {
            RecoverySubcommand::ShowDescriptors => cmd_recovery_export(),
            RecoverySubcommand::Split {
                threshold,
                shares,
                kit,
                out_dir,
                stdout,
            } => cmd_recovery_split(threshold, shares, kit, out_dir, stdout).await,
            RecoverySubcommand::Test {
                kit,
                to,
                via,
                expect_record_cid,
            } => cmd_recovery_test(kit, to, via, expect_record_cid).await,
            RecoverySubcommand::KeyBackup {
                kit,
                share,
                replicas,
            } => cmd_recovery_key_backup(kit, share, replicas).await,
            RecoverySubcommand::KeyRestore {
                locator,
                operator,
                output,
            } => cmd_recovery_key_restore(locator, operator, output).await,
            RecoverySubcommand::Compact {
                kit,
                keep,
                operator,
            } => recovery_compact::cmd_recovery_compact(kit, keep, operator).await,
            RecoverySubcommand::Expire {
                kit,
                keep,
                operator,
                dry_run,
                purge_legacy,
            } => {
                recovery_expire::cmd_recovery_expire(kit, keep, operator, dry_run, purge_legacy)
                    .await
            }
            RecoverySubcommand::Audit { operator } => {
                recovery_audit::cmd_recovery_audit(operator).await
            }
        },
        crate::Commands::AgentLog { sub } => cmd_agent_log(sub).await,
        crate::Commands::Token { sub } => cmd_token(sub).await,
        crate::Commands::Anchor {
            head,
            daemon,
            interval,
            rotate_to,
        } => {
            if daemon {
                println!(
                    "{}",
                    "=======================================================".cyan()
                );
                println!(
                    "{}",
                    "  CipherChain Sovereign Periodic Anchoring Daemon"
                        .bold()
                        .green()
                );
                println!("  Check Interval:  {}s", interval);
                println!("  Target Network:  CipherChain (sovereign PoA ledger)");
                println!(
                    "{}",
                    "=======================================================".cyan()
                );

                // Run initial anchor check immediately
                println!(
                    "[{}] Executing initial CipherChain anchor check...",
                    chrono::Utc::now().to_rfc3339()
                );
                if let Err(e) = cmd_anchor(head.clone(), rotate_to.clone()).await {
                    eprintln!("Notice: Initial anchor check: {}", e);
                }

                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            println!("\nShutdown signal received. Exiting anchoring daemon gracefully.");
                            break;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(interval)) => {
                            println!(
                                "[{}] Executing periodic CipherChain anchor check...",
                                chrono::Utc::now().to_rfc3339()
                            );
                            // Rotation is one-shot (initial check only): every
                            // later tick anchors without a rotation payload.
                            if let Err(e) = cmd_anchor(head.clone(), None).await {
                                eprintln!("Notice: Periodic anchor check: {}", e);
                            }
                        }
                    }
                }
                Ok(())
            } else {
                cmd_anchor(head, rotate_to).await
            }
        }
        crate::Commands::AnchorPq { head } => cmd_anchor_pq(head).await,
        crate::Commands::VerifyAnchor { head } => cmd_verify_anchor(head).await,
        crate::Commands::ChainExplorer { query, suite } => {
            if matches!(suite.to_ascii_lowercase().as_str(), "pq" | "v5" | "hybrid") {
                let view = chain_explorer::read_chain_explorer_v5(query.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                let view = chain_explorer::read_chain_explorer(query.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&view)?);
            }
            Ok(())
        }
        crate::Commands::Chain { sub } => match sub {
            crate::ChainSubcommand::Init {
                suite,
                chain_dir,
                chain_id,
                timestamp,
            } => cmd_chain_init(&suite, chain_dir.as_deref(), &chain_id, timestamp),
            crate::ChainSubcommand::KeyExport { suite, out } => {
                cmd_chain_key_export(&suite, out.as_deref())
            }
            crate::ChainSubcommand::ActivatePq {
                v4_chain_dir,
                v5_chain_dir,
                chain_id,
                timestamp,
            } => cmd_chain_activate_pq(&v4_chain_dir, &v5_chain_dir, &chain_id, timestamp),
            crate::ChainSubcommand::ActivatePropose {
                v4_chain_dir,
                validator_key_files,
                proposer,
                timestamp,
                chain_id,
                out,
            } => cmd_chain_activate_propose(
                &v4_chain_dir,
                &validator_key_files,
                proposer.as_deref(),
                timestamp,
                &chain_id,
                &out,
            ),
            crate::ChainSubcommand::ActivateAssemble {
                proposal,
                signatures,
                v4_chain_dir,
                chain_dir,
                chain_id,
            } => cmd_chain_activate_assemble(
                &proposal,
                &signatures,
                &v4_chain_dir,
                &chain_dir,
                &chain_id,
            ),
        },
        crate::Commands::Genesis { sub } => match sub {
            GenesisSubcommand::Propose {
                validators,
                timestamp,
                chain_id,
                out,
            } => genesis::cmd_genesis_propose(&validators, timestamp, &chain_id, &out),
            GenesisSubcommand::Sign { proposal, out } => genesis::cmd_genesis_sign(&proposal, &out),
            GenesisSubcommand::Assemble {
                proposal,
                signatures,
                chain_dir,
            } => genesis::cmd_genesis_assemble(&proposal, &signatures, &chain_dir),
            GenesisSubcommand::ProposePq {
                validators,
                timestamp,
                chain_id,
                out,
            } => cmd_genesis_propose_pq(&validators, timestamp, &chain_id, &out),
            GenesisSubcommand::SignPq { proposal, out } => cmd_genesis_sign_pq(&proposal, &out),
            GenesisSubcommand::AssemblePq {
                proposal,
                signatures,
                chain_dir,
            } => cmd_genesis_assemble_pq(&proposal, &signatures, &chain_dir),
        },
        crate::Commands::PublishPublicFeed { output, network } => {
            crate::cmd_publish_public_feed(output, network)
        }
        crate::Commands::Hook { sub } => match sub {
            HookSubcommand::Install { force } => cmd_hook_install(force),
            HookSubcommand::Check { deep, fix, json } => cmd_hook_check(deep, fix, json),
            HookSubcommand::AgentPre { json_decision } => cmd_hook_agent_pre(json_decision),
            HookSubcommand::AgentPost => cmd_hook_agent_post(),
        },
        crate::Commands::Audit {
            operators,
            export_inventory,
            operator_pin,
            recovery_drill,
        } => cmd_audit(operators, export_inventory, operator_pin, recovery_drill).await,
        crate::Commands::Repair {
            operators,
            replicas,
        } => cmd_repair(operators, replicas).await,
        crate::Commands::Ui {
            host,
            port,
            no_browser,
            local,
            serve,
            url,
        } => crate::cmd_ui(host, port, no_browser, local, serve, url).await,
        crate::Commands::Tui { poll_ms } => crate::tui::run_tui(poll_ms).await,
        crate::Commands::Watch {
            debounce,
            sync,
            dry_run,
        } => crate::cmd_watch(debounce, sync, dry_run).await,
        crate::Commands::Run {
            snapshot,
            env_file,
            project,
            env,
            endpoint,
            token,
            legacy,
            revision,
            no_inherit,
            dry_run,
            quiet,
            json,
            set,
            allow_keys,
            no_net,
            proxy,
            proxy_upstream,
            profile,
            command,
        } => {
            cmd_run(
                snapshot,
                env_file,
                project,
                env,
                endpoint,
                token,
                legacy,
                revision,
                no_inherit,
                dry_run,
                quiet,
                json,
                set,
                allow_keys,
                no_net,
                proxy,
                proxy_upstream,
                profile,
                command,
            )
            .await
        }
        crate::Commands::Diff {
            snapshot_a,
            snapshot_b,
            file,
            reveal,
            json,
        } => crate::cmd_diff(snapshot_a, snapshot_b, file, reveal, json),
        crate::Commands::Pull { dry_run, force } => cmd_pull(dry_run, force).await,
        crate::Commands::Completions { shell } => {
            crate::cmd_completions(shell);
            Ok(())
        }
        crate::Commands::Peers { discover, mesh } => cmd_peers(discover, mesh).await,
        crate::Commands::Lease { sub } => match sub {
            LeaseSubcommand::Create {
                closure,
                bytes,
                term_days,
                operator,
            } => crate::cmd_lease_create(closure, bytes, term_days, operator).await,
            LeaseSubcommand::Renew {
                lease_id,
                days,
                bytes,
                operator,
            } => crate::cmd_lease_renew(lease_id, days, bytes, operator).await,
            LeaseSubcommand::List { limit, operator } => {
                crate::cmd_lease_list(limit, operator).await
            }
        },
        crate::Commands::Voucher { sub } => match sub {
            VoucherSubcommand::Issue {
                holder_pk,
                quota,
                ttl,
                operator,
            } => crate::cmd_voucher_issue(holder_pk, quota, ttl, operator).await,
        },
        crate::Commands::Invite { sub } => match sub {
            InviteSubcommand::Pubkey { fleet_key_file } => cmd_invite_pubkey(fleet_key_file),
            InviteSubcommand::Issue {
                node_pk,
                keys_file,
                ttl,
                fleet_key_file,
                out,
            } => cmd_invite_issue(node_pk, keys_file, ttl, fleet_key_file, out),
            InviteSubcommand::Join { ticket, node, via } => {
                cmd_invite_join(ticket, node, via).await
            }
            InviteSubcommand::Refresh { node, via } => cmd_invite_refresh(node, via).await,
            InviteSubcommand::Request { node_pk, ttl, out } => {
                cmd_invite_request(node_pk, ttl, out)
            }
            InviteSubcommand::Approve {
                request,
                fleet_key_file,
                out,
            } => cmd_invite_approve(request, fleet_key_file, out),
            InviteSubcommand::Combine {
                request,
                approval,
                out,
            } => cmd_invite_combine(request, approval, out),
            InviteSubcommand::Verify {
                ticket,
                fleet_keys,
                quorum_k,
            } => cmd_invite_verify(ticket, fleet_keys, quorum_k),
            InviteSubcommand::Requests { via } => cmd_invite_requests(via).await,
            InviteSubcommand::Decide {
                request_id,
                decision,
                via,
            } => cmd_invite_decide(request_id, decision, via).await,
            InviteSubcommand::Apply { node, contact, via } => {
                cmd_invite_apply(node, contact, via).await
            }
        },
        crate::Commands::Node { sub } => match sub {
            NodeSubcommand::Setup {
                name,
                data_dir,
                port,
                yes,
                join_ticket,
                no_start,
                p2p,
                p2p_bootstrap,
                p2p_tcp_port,
                p2p_quic_port,
            } => {
                cmd_node_setup(
                    name,
                    data_dir,
                    port,
                    yes,
                    join_ticket,
                    no_start,
                    NodeP2pOptions {
                        enabled: p2p,
                        bootstrap: p2p_bootstrap,
                        tcp_port: p2p_tcp_port,
                        quic_port: p2p_quic_port,
                    },
                )
                .await
            }
            NodeSubcommand::Start { data_dir } => cmd_node_start(data_dir).await,
            NodeSubcommand::Status { data_dir } => cmd_node_status(data_dir).await,
            NodeSubcommand::Stop { data_dir } => cmd_node_stop(data_dir).await,
            NodeSubcommand::Backup { data_dir, to } => cmd_node_backup(data_dir, to),
            NodeSubcommand::Standing { data_dir } => cmd_node_standing(data_dir).await,
            NodeSubcommand::P2pInfo { data_dir } => cmd_node_p2p_info(data_dir).await,
        },
        crate::Commands::Approve { sub } => match sub {
            ApproveSubcommand::List => cmd_approve_list().await,
            ApproveSubcommand::Sign { challenge_id, name } => {
                cmd_approve_sign(challenge_id, name).await
            }
            ApproveSubcommand::Status { challenge_id } => cmd_approve_status(challenge_id).await,
        },
        crate::Commands::Doctor { json } => cmd_doctor(json).await,
    }
}
