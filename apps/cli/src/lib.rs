use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use colored::*;
use rand::RngCore;
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

use ciphervault_local_store::LocalVaultStore;
use ciphervault_storage::OperatorClient;

mod commands;
mod dashboard;
pub mod diff;
pub mod dotenv;
pub mod tui;
mod util;

pub(crate) use commands::*;
pub(crate) use dashboard::*;
pub(crate) use diff::{cmd_diff, generate_diff_report};
pub(crate) use util::*;

/// Top-level help, grouped by role so developers and node runners
/// each see their own path. Rendered via [`help_template_for`], which
/// substitutes the invoked binary name into [`HELP_TEMPLATE`]; the
/// `help_lists_every_subcommand` test fails if a subcommand or its
/// description is missing here.
const HELP_TEMPLATE: &str = "{about}

Usage: {usage}

Two roles, one binary. Pick your path:
  Developers (day-to-day secrets): init, track, push, pull, run, ...
  Node runners (contribute storage): `@@BIN@@ node setup`

Short alias: `cv` and `ciphervault` are the same tool; help shows the name you invoked.

Developer: vault & secrets:
  init                 Initialize a new CipherVault in the current directory
  track                Add confidential files to vault tracking (e.g. .env, keys)
  untrack              Remove confidential files from vault tracking
  status               Display current vault status and tracked files
  env-doctor           Zero-knowledge environment & schema diagnostics (code refs vs .env.example vs vault)
  push                 Create, encrypt, and replicate a snapshot across independent operators
  pull                 Pull the latest snapshot from independent operators and update local files
  history              Display snapshot history DAG
  prune                Prune old snapshots per the retention policy (keeps head + unreplicated)
  rekey                Rotate the vault epoch key (reports ages with --check)
  restore              Restore confidential files from a snapshot
  recover              Recover a vault from an offline recovery kit or threshold guardian shares on a clean machine
  recovery             Emergency offline recovery commands
  diff                 Compare changes in confidential files across snapshots or against working tree
  hook                 Manage Git pre-commit hooks and secret leak prevention
  repo                 Bind VCS repositories to a project by immutable provider id
  context              Inspect and edit the local scope context file
  project              List and resolve scoped-secret projects
  secret               Manage scoped secrets (set, get, list, find, update, delete, rotate)
  migrate              Migrate a legacy vault into scoped secrets (ledgered: plan, apply, verify, resolve, shred)
  audit                Audit ciphertext replica health across independent operators
  repair               Detect and repair degraded replicas across operators
  lease                Create, renew, and list storage leases on an operator

Developer: run & automate:
  run                  Run a command with decrypted secrets injected into its environment (zero-disk exposure)
  policy               Initialize and validate .ciphervault/policy.toml workspace execution policies
  redact               Filter stdin through secret redaction (vault values + credential shapes); for agent/CI pipelines, never prints a secret value
  mcp                  Run a stdio Model Context Protocol (MCP) server for Claude Code, Codex, and Cursor
  agent-log            Tamper-evident log of what agent tools did around this vault's secrets
  export-env           Print decrypted env vars as JSON for secret-manager integrations (PRINTS SECRET VALUES; refuses a terminal without --force-tty)
  watch                Watch tracked confidential files and automatically create snapshots on save
  anchor               Anchor a snapshot head commitment to CipherChain (sovereign PoA ledger)
  anchor-pq            Anchor a snapshot head commitment to the CVSP v5 CipherChain (local solo chain)
  verify-anchor        Verify a CipherChain sovereign commitment and Merkle inclusion proof
  chain-explorer       Read verified local CipherChain blocks as JSON without opening private keys
  chain                Initialize a local chain or export this node's validator key
  approve             Out-of-band cryptographic approval and multi-party authorization
  token                Manage physical hardware security tokens (YubiKey PIV / PC/SC)

Node operator:
  node                 Run a storage node: guided setup, start, stop, status, backup, standing, p2p-info
  peers                Inspect discovered peer operators and dynamic P2P gossip cluster

Fleet administration:
  invite               Fleet-signed join invites for new operator nodes
  voucher              Issue write vouchers (operator-local administration, service token)
  publish-public-feed  Publish a signed public checkpoint feed from local vault evidence
  genesis              Multi-party genesis ceremony for the sovereign CipherChain

Account & devices:
  auth                 Manage the optional CipherVault control-plane account on this device
  device               Manage devices enrolled in the local CipherVault account
  vault                Manage local vault secrets (set, generate, unset) and optional account link

App:
  update               Check for and install the latest signed GitHub release for this platform
  release              Sign and verify release checksum signatures (release engineering)
  ui                   Open the production cloud dashboard or launch an offline local inspector
  tui                  Launch interactive terminal user interface (TUI)
  doctor               Run local self-checks (vault, keyring, operators, quorum, anchors)
  completions          Generate shell autocompletion script for your shell
  help                 Print this message or the help of the given subcommand(s)

{options}
";

/// Canonical binary name: stable across releases for scripts, docs, and installers.
const CANONICAL_BIN_NAME: &str = "ciphervault";
/// Short alias binary name; the `cv` shim under src/bin/ calls the same
/// library entry point as the canonical `ciphervault` shim.
const ALIAS_BIN_NAME: &str = "cv";

/// Display name for an argv[0] path: the alias when invoked as `cv` (any
/// directory, any case, with or without `.exe`), else the canonical name.
/// Unknown names (renamed copies, `cargo run` shims) fall back to canonical
/// so help and completions never show a misleading path.
pub(crate) fn bin_name_for_argv0(argv0: &std::ffi::OsStr) -> &'static str {
    let stem = std::path::Path::new(argv0)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    if stem.eq_ignore_ascii_case(ALIAS_BIN_NAME) {
        ALIAS_BIN_NAME
    } else {
        CANONICAL_BIN_NAME
    }
}

/// Display name of this invocation, from the real argv[0].
pub(crate) fn invoked_bin_name() -> &'static str {
    std::env::args_os()
        .next()
        .map(|argv0| bin_name_for_argv0(&argv0))
        .unwrap_or(CANONICAL_BIN_NAME)
}

/// Top-level help template with the binary name filled in. Clap's own
/// `{bin}` tag follows the static command name rather than the runtime
/// `bin_name`/`display_name`, so substitute a private placeholder first;
/// clap still expands its remaining tags (`{about}`, `{usage}`, `{options}`).
fn help_template_for(bin: &str) -> String {
    HELP_TEMPLATE.replace("@@BIN@@", bin)
}

#[derive(Parser)]
#[command(name = "ciphervault")]
#[command(author = "CipherVault Team")]
#[command(version)]
#[command(about = "Decentralized, encrypted version control for confidential files")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new CipherVault in the current directory
    Init {
        #[arg(short, long, help = "Overwrite existing vault if present")]
        force: bool,

        #[arg(short, long, num_args = 1.., help = "Custom operator endpoints (default: public fleet; checked for reachability)")]
        operators: Option<Vec<String>>,

        #[arg(
            long,
            help = "Optional path to export emergency recovery kit backup text file"
        )]
        save_kit: Option<PathBuf>,

        #[arg(
            long,
            help = "Bind device signing identity to physical hardware token (YubiKey Slot 9C)"
        )]
        hardware_token: bool,

        #[arg(
            long,
            value_parser = ["pq", "legacy"],
            help = "Vault suite: pq (CV-PQ-1 hybrid Ed25519+ML-DSA-65 / X25519+ML-KEM-768; default for software keys) or legacy (Ed25519/X25519 only; NOT post-quantum; implied by --hardware-token)"
        )]
        suite: Option<String>,

        #[arg(
            short = 'i',
            long,
            help = "Automatically import and track secret files discovered in .gitignore"
        )]
        import_gitignore: bool,

        #[arg(long, help = "Specify PC/SC smartcard reader name or substring filter")]
        reader: Option<String>,

        #[arg(
            long,
            help = "Hardware token user PIN (visible in shell history/ps — prefer CIPHERVAULT_PIN env var or interactive prompt)"
        )]
        pin: Option<String>,
    },

    /// Add confidential files to vault tracking (e.g. .env, keys)
    Track {
        #[arg(help = "Files to track")]
        paths: Vec<PathBuf>,

        #[arg(
            long,
            help = "Scan .gitignore for confidential secret files (.env, keys, certs) and track them"
        )]
        from_gitignore: bool,

        #[arg(
            long,
            help = "Do not automatically append newly tracked files to .gitignore"
        )]
        no_gitignore: bool,

        #[arg(
            long,
            help = "Register paths that don't exist yet (otherwise a missing path is an error)"
        )]
        allow_planned: bool,
    },

    /// Remove confidential files from vault tracking
    Untrack {
        #[arg(required = true, help = "Files to untrack")]
        paths: Vec<PathBuf>,
    },

    /// Display current vault status and tracked files
    Status {
        #[arg(
            long,
            help = "Emit machine-readable JSON for editor gutter feeds and CI"
        )]
        json: bool,

        #[arg(
            long,
            help = "Show the full My Data overview: snapshots, files, leases, anchors, recent activity"
        )]
        overview: bool,

        #[arg(
            long,
            requires = "json",
            conflicts_with = "overview",
            help = "With --json, add watcher_health: watcher liveness, last detected change and capture, sync backlog, and the newest snapshot with a recorded remote verification (read-only; no operator is contacted)"
        )]
        watcher: bool,
    },

    /// Zero-knowledge environment & schema diagnostics (code refs vs .env.example vs vault)
    EnvDoctor {
        #[arg(long, help = "Optional specific .env file relative to workspace")]
        env_file: Option<String>,

        #[arg(
            long,
            help = "Create/update .env.example with safe KEY= # [required] placeholders"
        )]
        sync_env_example: bool,

        #[arg(long, help = "Emit machine-readable JSON")]
        json: bool,
    },

    /// Create, encrypt, and replicate a snapshot across independent operators
    Push {
        #[arg(short, long, help = "Optional commit message describing this snapshot")]
        message: Option<String>,

        #[arg(
            long,
            help = "Require physical hardware touch confirmation before signing snapshot commit"
        )]
        touch: bool,

        #[arg(
            long,
            help = "Create and commit snapshot locally without replicating to remote operators"
        )]
        local: bool,

        #[arg(
            long,
            help = "Automatically anchor newly created snapshot head commitment to the CipherChain sovereign ledger"
        )]
        anchor: bool,

        #[arg(long, help = "Specify PC/SC smartcard reader name or substring filter")]
        reader: Option<String>,

        #[arg(
            long,
            help = "Hardware token user PIN (visible in shell history/ps — prefer CIPHERVAULT_PIN env var or interactive prompt)"
        )]
        pin: Option<String>,

        #[arg(
            long,
            help = "Per-operator object concurrency for replication (1-32, default 4)"
        )]
        concurrency: Option<usize>,

        #[arg(long, help = "Replicas required for quorum (default 3, must be >= 1)")]
        replicas: Option<usize>,

        #[arg(
            long,
            value_enum,
            default_value_t = PushAck::All,
            help = "When to report durable: 'all' waits for every operator; 'quorum' returns once --replicas copies sit in distinct off-host failure domains of CIPHERVAULT_OPERATOR_REGIONS and queues the rest for the watcher agent"
        )]
        ack: PushAck,

        #[arg(
            long,
            visible_alias = "seal",
            help = "Overwrite and remove tracked plaintext files from the working directory after sealing the snapshot in the vault"
        )]
        shred: bool,
    },

    /// Pull the latest snapshot from independent operators and update local files
    Pull {
        #[arg(
            short,
            long,
            help = "Check for remote updates without modifying local working files"
        )]
        dry_run: bool,

        #[arg(
            short,
            long,
            help = "Overwrite modified local files with remote snapshot contents"
        )]
        force: bool,
    },

    /// Display snapshot history DAG
    History {
        #[arg(
            long,
            help = "Emit machine-readable JSON, newest first, with IDs accepted by restore and diff"
        )]
        json: bool,

        #[arg(
            long,
            requires = "json",
            value_parser = clap::value_parser!(u16).range(1..=100),
            help = "With --json, list at most N snapshots (1-100, default 20)"
        )]
        limit: Option<u16>,
    },

    /// Prune old snapshots per the retention policy (keeps head + unreplicated)
    Prune {
        #[arg(long, help = "Keep at least the N newest snapshots (default 10)")]
        keep_last: Option<usize>,

        #[arg(long, help = "Keep snapshots newer than D days (default 30)")]
        keep_days: Option<u64>,

        #[arg(long, help = "Show what would be pruned without deleting anything")]
        dry_run: bool,
    },

    /// Rotate the vault epoch key (reports ages with --check)
    Rekey {
        #[arg(long, help = "Only report key ages without rotating")]
        check: bool,

        #[arg(
            long,
            help = "Warn when the active epoch key is older than D days (default 90)"
        )]
        warn_days: Option<u64>,
    },

    /// Restore confidential files from a snapshot
    Restore {
        #[arg(
            short,
            long,
            help = "Snapshot ID (hex) to restore (defaults to latest head)"
        )]
        snapshot: Option<String>,

        #[arg(
            short,
            long,
            help = "Directory to restore files into (relative to the selected workspace)"
        )]
        to: Option<PathBuf>,

        #[arg(
            long,
            help = "Verify all snapshot content and preview file changes without writing"
        )]
        dry_run: bool,

        #[arg(
            long,
            help = "Validate snapshot signature or authenticate against physical hardware token"
        )]
        hardware_token: bool,

        #[arg(long, help = "Specify PC/SC smartcard reader name or substring filter")]
        reader: Option<String>,

        #[arg(
            long,
            help = "Hardware token user PIN (visible in shell history/ps — prefer CIPHERVAULT_PIN env var or interactive prompt)"
        )]
        pin: Option<String>,

        #[arg(
            long,
            help = "Overwrite uncommitted working-file changes when restoring into the workspace"
        )]
        force: bool,

        #[arg(
            long,
            requires = "dry_run",
            help = "With --dry-run, print the verified preview as JSON (exit status 3 when the preview is refused)"
        )]
        json: bool,
    },

    /// Recover a vault from an offline recovery kit or threshold guardian shares on a clean machine
    Recover {
        #[arg(
            short,
            long,
            help = "Path to the emergency offline recovery kit text file"
        )]
        kit: Option<PathBuf>,

        #[arg(
            long,
            num_args = 1..,
            help = "Paths to M-of-N threshold guardian share files (e.g. --shares g1.txt g2.txt)"
        )]
        shares: Option<Vec<PathBuf>>,

        #[arg(short, long, help = "Directory to restore files into")]
        to: PathBuf,

        #[arg(long, value_name = "CID", value_parser = crate::commands::parse_recovery_checkpoint, help = "Require the recovery checkpoint saved from a RemoteDurable push")]
        expect_record_cid: Option<[u8; 32]>,

        #[arg(
            long,
            help = "Require out-of-band cryptographic approval receipt from team lead or guardian before restoring"
        )]
        require_approval: bool,

        #[arg(
            long,
            num_args = 1..,
            help = "Authorized approver public keys (hex, 0x prefix optional; repeatable). Required with --require-approval: only receipts signed by a pinned key are accepted"
        )]
        approver_key: Vec<String>,

        #[arg(
            long,
            help = "Rebuild the local store even when one already exists in the target directory"
        )]
        force: bool,

        #[arg(
            long,
            num_args = 1..,
            value_name = "URL",
            help = "Query these operators instead of the endpoints printed in the kit (repeatable; use when the vault moved fleets after the kit was made). Records stay authenticated by the kit's recovery key"
        )]
        via: Vec<String>,
    },

    /// Emergency offline recovery commands
    Recovery {
        #[command(subcommand)]
        sub: RecoverySubcommand,
    },

    /// Tamper-evident log of what agent tools did around this vault's secrets
    AgentLog {
        #[command(subcommand)]
        sub: AgentLogSubcommand,
    },

    /// Compare changes in confidential files across snapshots or against working tree
    Diff {
        #[arg(
            help = "Old snapshot ID to compare (or compare working directory against latest head)"
        )]
        snapshot_a: Option<String>,

        #[arg(help = "New snapshot ID to compare against snapshot_a")]
        snapshot_b: Option<String>,

        #[arg(short, long, help = "Limit diff to a specific relative file path")]
        file: Option<String>,

        #[arg(long, help = "Reveal full unmasked secret values in diff output")]
        reveal: bool,

        #[arg(long, help = "Output diff report in structured JSON format")]
        json: bool,
    },

    /// Manage Git pre-commit hooks and secret leak prevention
    Hook {
        #[command(subcommand)]
        sub: HookSubcommand,
    },

    /// Audit ciphertext replica health across independent operators
    Audit {
        #[arg(short, long, num_args = 1.., help = "Custom operator endpoints to audit")]
        operators: Option<Vec<String>>,

        #[arg(
            long,
            help = "Export authenticated public inventory for unattended maintenance"
        )]
        export_inventory: Option<PathBuf>,

        #[arg(
            long,
            help = "Independently trusted endpoint=64hex signing key (repeatable)"
        )]
        operator_pin: Vec<String>,

        #[arg(
            long,
            conflicts_with = "export_inventory",
            help = "Fetch and decrypt the current certified snapshot in memory using independently pinned operators; write no plaintext"
        )]
        recovery_drill: bool,
    },

    /// Detect and repair degraded replicas across operators
    Repair {
        #[arg(short, long, num_args = 1.., help = "Custom operator endpoints to repair")]
        operators: Option<Vec<String>>,

        #[arg(long, help = "Replicas required for quorum (default 3, must be >= 1)")]
        replicas: Option<usize>,
    },

    /// Create, renew, and list storage leases on an operator
    Lease {
        #[command(subcommand)]
        sub: LeaseSubcommand,
    },

    /// Run a command with decrypted secrets injected into its environment (zero-disk exposure)
    Run {
        #[arg(
            short,
            long,
            help = "Snapshot ID (hex) to source secrets from (defaults to latest head)"
        )]
        snapshot: Option<String>,

        #[arg(
            short,
            long,
            help = "Specific secret file to load (e.g. .env.production)"
        )]
        env_file: Option<String>,

        #[arg(
            long,
            help = "Scoped mode: project slug or ID (fetches secrets from the account service instead of a snapshot)"
        )]
        project: Option<String>,

        #[arg(long, help = "Scoped mode: environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,

        #[arg(
            long,
            help = "Acknowledge legacy snapshot mode (suppresses the LEGACY_PATH_DEPRECATED warning)"
        )]
        legacy: bool,

        #[arg(
            long,
            help = "Scoped mode: require the atomic materialization revision (64 hex characters)"
        )]
        revision: Option<String>,

        #[arg(
            long,
            help = "Do not inherit host process environment variables (except essential OS paths)"
        )]
        no_inherit: bool,

        #[arg(
            long,
            help = "Display decrypted variable keys without executing command or exposing values"
        )]
        dry_run: bool,

        #[arg(short, long, help = "Suppress CipherVault informational output banner")]
        quiet: bool,

        #[arg(
            long,
            help = "Emit machine-readable JSON output with automatically redacted secret values (for AI coding agents)"
        )]
        json: bool,

        #[arg(
            long,
            num_args = 1..,
            help = "Additional KEY=VALUE overrides to inject"
        )]
        set: Option<Vec<String>>,

        #[arg(
            long,
            value_delimiter = ',',
            help = "Only inject these comma-separated secret variable names from the vault (least-privilege scoping)"
        )]
        allow_keys: Option<Vec<String>>,

        #[arg(
            long,
            help = "Block outbound/inbound network access for the child process (Linux unshare / macOS sandbox-exec; fails closed when unsupported)"
        )]
        no_net: bool,

        #[arg(
            long,
            conflicts_with = "no_net",
            help = "Run a loopback credential-injecting HTTP proxy in the parent process so real API keys never enter the child environment"
        )]
        proxy: bool,

        #[arg(
            long = "proxy-upstream",
            conflicts_with = "no_net",
            help = "Pin a variable to an HTTPS upstream URL for --proxy: VAR=https://host[@HeaderName] (repeatable)"
        )]
        proxy_upstream: Vec<String>,

        #[arg(
            long,
            value_name = "NAME",
            help = "Apply a named execution profile from .ciphervault/policy.toml (command allowlist, allow_keys, no_net, proxy/upstreams)"
        )]
        profile: Option<String>,

        #[arg(
            trailing_var_arg = true,
            required = false,
            help = "Command and arguments to execute (omit with --dry-run to only list secret keys)"
        )]
        command: Vec<String>,
    },

    /// Initialize and validate .ciphervault/policy.toml workspace execution policies
    Policy {
        #[command(subcommand)]
        sub: PolicySubcommand,
    },

    /// Filter stdin through secret redaction (vault values + credential shapes); for agent/CI pipelines, never prints a secret value
    Redact {
        #[arg(
            long,
            help = "Emit {\"text\", \"redactions\", \"exact_values_loaded\", \"vault\"} JSON instead of raw text"
        )]
        json: bool,

        #[arg(
            long,
            help = "Run a persistent JSON-lines bridge over stdin/stdout (redact + agent-log) to avoid per-call process spawn overhead"
        )]
        stdio: bool,
    },

    /// Run a stdio Model Context Protocol (MCP) server for Claude Code, Codex, and Cursor
    Mcp,

    /// Print decrypted env vars as JSON for secret-manager integrations (PRINTS SECRET VALUES; refuses a terminal without --force-tty)
    ExportEnv {
        #[arg(
            long,
            help = "Only export this tracked secret file (e.g. .env.production)"
        )]
        env_file: Option<String>,

        #[arg(
            long,
            help = "Snapshot ID (hex) to source from (defaults to latest head)"
        )]
        snapshot: Option<String>,

        #[arg(long, help = "Allow reading working copies instead of a snapshot")]
        allow_working_copy: bool,

        #[arg(long, help = "Allow printing secret values to a terminal (dangerous)")]
        force_tty: bool,
    },

    /// Watch tracked confidential files and automatically create snapshots on save
    Watch {
        #[arg(
            short,
            long,
            default_value = "2",
            help = "Debounce window in seconds before capturing snapshot"
        )]
        debounce: u64,

        #[arg(
            short,
            long,
            help = "Enable automatic remote replication to operators on snapshot"
        )]
        sync: bool,

        #[arg(
            long,
            help = "Inspector mode: report captures without persisting or replicating"
        )]
        dry_run: bool,
    },

    /// Anchor a snapshot head commitment to CipherChain (sovereign PoA ledger)
    Anchor {
        #[arg(
            long,
            help = "Snapshot head CID (hex) to anchor (defaults to active head)"
        )]
        head: Option<String>,

        #[arg(
            long,
            help = "Run in continuous daemon mode, periodically anchoring to the sovereign ledger"
        )]
        daemon: bool,

        #[arg(
            long,
            help = "Propose a validator-set rotation on this block: comma-separated hex pubkeys taking effect next height (quorum-certified by the current set)"
        )]
        rotate_to: Option<String>,

        #[arg(
            long,
            default_value = "3600",
            help = "Interval in seconds between periodic anchor checks in daemon mode (default: 3600)"
        )]
        interval: u64,
    },

    /// Anchor a snapshot head commitment to the CVSP v5 CipherChain (local solo chain)
    AnchorPq {
        #[arg(
            long,
            help = "Snapshot head CID (hex) to anchor (defaults to active head)"
        )]
        head: Option<String>,
    },

    /// Verify a CipherChain sovereign commitment and Merkle inclusion proof
    VerifyAnchor {
        #[arg(
            long,
            help = "Snapshot head CID (hex) to verify (defaults to active head)"
        )]
        head: Option<String>,
    },

    /// Read verified local CipherChain blocks as JSON without opening private keys
    ChainExplorer {
        #[arg(long, help = "Block height, block hash, or opaque commitment")]
        query: Option<String>,
        #[arg(long, default_value = "v4", help = "Chain suite: v4 or pq (v5)")]
        suite: String,
    },

    /// Initialize a local chain or export this node's validator key
    Chain {
        #[command(subcommand)]
        sub: ChainSubcommand,
    },

    /// Multi-party genesis ceremony for the sovereign CipherChain
    Genesis {
        #[command(subcommand)]
        sub: GenesisSubcommand,
    },

    /// Out-of-band cryptographic approval and multi-party authorization
    Approve {
        #[command(subcommand)]
        sub: ApproveSubcommand,
    },

    /// Manage physical hardware security tokens (YubiKey PIV / PC/SC)
    Token {
        #[command(subcommand)]
        sub: TokenSubcommand,
    },

    /// Run a storage node: guided setup, start, stop, status, backup, standing, p2p-info
    Node {
        #[command(subcommand)]
        sub: NodeSubcommand,
    },

    /// Inspect discovered peer operators and dynamic P2P gossip cluster
    Peers {
        #[arg(
            short,
            long,
            help = "Query operators to dynamically discover new peer nodes"
        )]
        discover: bool,

        #[arg(
            long,
            help = "Mesh routing tables: fetch each operator's self descriptor and announce it to all others"
        )]
        mesh: bool,
    },

    /// Fleet-signed join invites for new operator nodes
    Invite {
        #[command(subcommand)]
        sub: InviteSubcommand,
    },

    /// Issue write vouchers (operator-local administration, service token)
    Voucher {
        #[command(subcommand)]
        sub: VoucherSubcommand,
    },

    /// Publish a signed public checkpoint feed from local vault evidence
    PublishPublicFeed {
        #[arg(short, long, help = "Output JSON path consumed by the public explorer")]
        output: PathBuf,

        #[arg(
            long,
            default_value = "CipherChain",
            help = "Human-readable network label included in each checkpoint"
        )]
        network: String,
    },

    /// Manage the optional CipherVault control-plane account on this device
    Auth {
        #[command(subcommand)]
        sub: AuthSubcommand,
    },

    /// Manage devices enrolled in the local CipherVault account
    Device {
        #[command(subcommand)]
        sub: DeviceSubcommand,
    },

    /// Manage local vault secrets (set, generate, unset) and optional account link
    Vault {
        #[command(subcommand)]
        sub: VaultSubcommand,
    },

    /// Bind VCS repositories to a project by immutable provider id
    Repo {
        #[command(subcommand)]
        sub: RepoSubcommand,
    },

    /// Inspect and edit the local scope context file
    Context {
        #[command(subcommand)]
        sub: ContextSubcommand,
    },

    /// List and resolve scoped-secret projects
    Project {
        #[command(subcommand)]
        sub: ProjectSubcommand,
    },

    /// Manage scoped secrets (set, get, list, find, update, delete, rotate)
    Secret {
        #[command(subcommand)]
        sub: SecretSubcommand,
    },

    /// Migrate a legacy vault into scoped secrets (ledgered: plan, apply, verify, resolve, shred)
    Migrate {
        #[command(subcommand)]
        sub: MigrateSubcommand,
    },

    /// Check for and install the latest signed GitHub release for this platform
    Update {
        #[arg(long, help = "Only check the latest release; do not install it")]
        check: bool,

        #[arg(
            long,
            help = "Reinstall the latest release even when already on it (verified repair)"
        )]
        reinstall: bool,
    },

    /// Sign and verify release checksum signatures (release engineering)
    Release {
        #[command(subcommand)]
        sub: ReleaseSubcommand,
    },

    /// Open the production cloud dashboard or launch an offline local inspector
    Ui {
        #[arg(
            long,
            default_value = "127.0.0.1",
            help = "Host address to bind when serving (a loopback address is required with --local)"
        )]
        host: String,

        #[arg(
            short,
            long,
            help = "Port to serve web dashboard on in local mode (passing --port implies --local)"
        )]
        port: Option<u16>,

        #[arg(long, help = "Do not automatically open default web browser")]
        no_browser: bool,

        #[arg(
            long,
            conflicts_with = "serve",
            help = "Run an isolated local offline server instead of opening the production cloud dashboard"
        )]
        local: bool,

        #[arg(
            long,
            conflicts_with = "local",
            help = "Start the public read-only explorer HTTP server (private vault APIs remain disabled)"
        )]
        serve: bool,

        #[arg(
            long,
            default_value = "https://vault.cipherv.online",
            help = "Production cloud dashboard URL"
        )]
        url: String,
    },

    /// Launch interactive terminal user interface (TUI)
    Tui {
        #[arg(
            long,
            default_value = "3000",
            help = "Operator telemetry polling interval in milliseconds"
        )]
        poll_ms: u64,
    },

    /// Run local self-checks (vault, keyring, operators, quorum, anchors)
    Doctor {
        #[arg(long, help = "Output the report in structured JSON format")]
        json: bool,
    },

    /// Generate shell autocompletion script for your shell
    #[command(
        long_about = "Generate shell autocompletion script for the name you invoked (`cv` or `ciphervault`). Install the script for each name you type daily."
    )]
    Completions {
        #[arg(
            value_enum,
            help = "Target shell (bash, elvish, fish, powershell, zsh)"
        )]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum NodeSubcommand {
    /// Guided first run: answers three questions, then starts the node
    Setup {
        #[arg(long, help = "Node nickname (default: asked, or login-based)")]
        name: Option<String>,
        #[arg(long, help = "Data folder (default: asked, or app config dir)")]
        data_dir: Option<PathBuf>,
        #[arg(long, help = "Listen port (default: asked, or 8101)")]
        port: Option<u16>,
        #[arg(long, help = "Accept every default without asking")]
        yes: bool,
        #[arg(long, help = "Fleet invite ticket to join immediately")]
        join_ticket: Option<PathBuf>,
        #[arg(long, help = "Set up without starting the node")]
        no_start: bool,
        #[arg(long, help = "Enable P2P mesh mode (dual HTTP + libp2p)")]
        p2p: bool,
        #[arg(long, help = "Bootstrap peer multiaddr, repeatable (implies --p2p)")]
        p2p_bootstrap: Vec<String>,
        #[arg(long, help = "P2P TCP listen port (default: auto-picked free port)")]
        p2p_tcp_port: Option<u16>,
        #[arg(long, help = "P2P QUIC listen port (default: auto-picked free port)")]
        p2p_quic_port: Option<u16>,
    },

    /// Start the background node
    Start {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
    },

    /// Plain-language health report (exits nonzero when down)
    Status {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
    },

    /// Stop the background node
    Stop {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
    },

    /// Back up the node identity files (key, token, config)
    Backup {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
        #[arg(long, help = "Folder to copy the identity files into")]
        to: PathBuf,
    },

    /// Fleet standing in plain language (probation/full/not-joined)
    Standing {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
    },

    /// P2P identity for peering (addresses to share with partners)
    P2pInfo {
        #[arg(long, help = "Node data folder from setup")]
        data_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AuthSubcommand {
    /// Create a local account identity; no vault keys leave this device
    Init {
        #[arg(long, help = "Human-readable account display name")]
        name: Option<String>,
    },

    /// Register this account and the current vault device with the hosted
    /// production account service. Private keys never leave this machine.
    Connect {
        #[arg(
            long,
            default_value = "https://vault.cipherv.online/api/account",
            help = "Hosted account endpoint (the production dashboard proxy by default)"
        )]
        endpoint: String,

        #[arg(
            long,
            default_value = "CipherVault device",
            help = "Label for the enrolled device"
        )]
        label: String,

        #[arg(
            long,
            default_value = "Production vault",
            help = "Alias for the current vault in the hosted account"
        )]
        vault_alias: String,
    },

    /// Unlock the local account key and create a short-lived device-bound session
    Login,

    /// Revoke the local account session
    Logout,

    /// Show account, device, vault-link, and session state
    Status,
}

#[derive(Subcommand)]
enum DeviceSubcommand {
    /// List devices registered to the local account
    List,

    /// Revoke a device by its 32-byte hex device ID
    Revoke { device_id: String },

    /// Export device identity + epoch keys to a passphrase-sealed bundle
    ExportKey {
        #[arg(help = "Output bundle path (refuses to overwrite)")]
        out: PathBuf,
    },

    /// Import epoch keys from an export-key bundle into this vault
    ImportKeys {
        #[arg(help = "Bundle path from `device export-key`")]
        bundle: PathBuf,
    },
}

#[derive(Subcommand)]
enum VaultSubcommand {
    /// Link the current local vault and its device identity to the account
    Link {
        #[arg(
            long,
            default_value = "Local vault",
            help = "Display alias for the vault"
        )]
        alias: String,
    },

    /// Remove the current local vault from the account registry
    Unlink,

    /// Store or update a single secret key inside the local vault snapshot (zero-disk when sealed)
    Set {
        #[arg(help = "Environment variable name (e.g. API_KEY)")]
        name: String,

        #[arg(
            long,
            help = "Read the secret value from stdin (never echoes; prompts securely on a TTY if omitted)"
        )]
        stdin: bool,

        #[arg(
            long,
            default_value = ".env",
            help = "Target tracked .env file relative to workspace root"
        )]
        env_file: String,

        #[arg(
            long,
            help = "Seal working tree (0 plaintext bytes on disk; also honors [vault].sealed_mode = true)"
        )]
        seal: bool,

        #[arg(
            long,
            help = "Emit machine-readable JSON metadata (never prints the secret value)"
        )]
        json: bool,
    },

    /// Generate a CSPRNG secret directly into the local vault snapshot (refuses overwrite without --overwrite)
    Generate {
        #[arg(help = "Environment variable name (e.g. JWT_SECRET)")]
        name: String,

        #[arg(
            long,
            default_value = "base64url",
            help = "Secret format: base64url, hex, uuid, or alphanumeric"
        )]
        format: String,

        #[arg(
            long,
            default_value = "32",
            help = "Entropy bytes (16..=64; character count for alphanumeric)"
        )]
        bytes: usize,

        #[arg(
            long,
            default_value = ".env",
            help = "Target tracked .env file relative to workspace root"
        )]
        env_file: String,

        #[arg(
            long,
            help = "Seal working tree (0 plaintext bytes on disk; also honors [vault].sealed_mode = true)"
        )]
        seal: bool,

        #[arg(
            long,
            help = "Replace an existing key if already defined in the target env file"
        )]
        overwrite: bool,

        #[arg(
            long,
            help = "Emit machine-readable JSON metadata (never prints the secret value)"
        )]
        json: bool,
    },

    /// Remove a single secret key from the local vault snapshot while preserving all other keys
    Unset {
        #[arg(help = "Environment variable name to remove")]
        name: String,

        #[arg(
            long,
            default_value = ".env",
            help = "Target tracked .env file relative to workspace root"
        )]
        env_file: String,

        #[arg(
            long,
            help = "Seal working tree (0 plaintext bytes on disk; also honors [vault].sealed_mode = true)"
        )]
        seal: bool,

        #[arg(long, help = "Emit machine-readable JSON metadata")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicySubcommand {
    /// Create a starter .ciphervault/policy.toml with test and llm_eval profiles
    Init {
        #[arg(long, help = "Set [vault].sealed_mode = true in the generated policy")]
        sealed: bool,

        #[arg(long, help = "Overwrite an existing .ciphervault/policy.toml")]
        force: bool,

        #[arg(long, help = "Emit machine-readable JSON")]
        json: bool,
    },

    /// Validate .ciphervault/policy.toml syntax, profiles, upstreams, and sandbox paths
    Check {
        #[arg(long, help = "Emit machine-readable JSON validation report")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RepoSubcommand {
    /// Bind a VCS repository to a project by immutable provider id
    Bind {
        #[arg(long, help = "Project slug or ID")]
        project: String,

        #[arg(long, help = "VCS provider: github, gitlab, bitbucket, self-hosted")]
        provider: String,

        #[arg(
            long,
            help = "Immutable provider repository id (numeric for GitHub/GitLab)"
        )]
        repo_id: String,

        #[arg(
            long,
            help = "Display name (org/repo); updated automatically on rename"
        )]
        name: String,

        #[arg(long, help = "Repository URL")]
        url: String,

        #[arg(long, help = "Provider installation id (used for ownership proof)")]
        installation_id: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// List a project's repository bindings
    List {
        #[arg(long, help = "Project slug or ID")]
        project: String,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Suspend (default) or revoke a binding; secrets are kept
    Unbind {
        #[arg(long, help = "Project slug or ID")]
        project: String,

        #[arg(long, help = "Binding id (or resolve via --provider + --repo-id)")]
        binding: Option<String>,

        #[arg(long, help = "VCS provider (with --repo-id, resolves the binding id)")]
        provider: Option<String>,

        #[arg(long, help = "Provider repository id (with --provider)")]
        repo_id: Option<String>,

        #[arg(long, help = "Revoke terminally instead of suspending")]
        revoke: bool,

        #[arg(long, help = "Audit reason")]
        reason: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum ContextSubcommand {
    /// Show the current context file
    Show,

    /// Set context fields (merges with existing)
    Set {
        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,
    },

    /// Remove the context file
    Clear,
}

#[derive(Subcommand)]
enum ProjectSubcommand {
    /// List your project memberships
    List {
        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Show one project (slug or ID) with its environments
    Show {
        #[arg(help = "Project slug or ID")]
        project: String,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Pin the context file to a project (clears the environment)
    Use {
        #[arg(help = "Project slug or ID")]
        project: String,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum SecretSubcommand {
    /// Create a secret and its first version
    Set {
        #[arg(help = "Secret name")]
        name: String,

        #[arg(
            long,
            conflicts_with = "value_stdin",
            help = "Secret value (prompts securely when absent; prefer --value-stdin for scripts)"
        )]
        value: Option<String>,

        #[arg(
            long,
            help = "Read the exact UTF-8 secret value from stdin (maximum 64 KiB)"
        )]
        value_stdin: bool,

        #[arg(long = "type", help = "Secret type label")]
        secret_type: Option<String>,

        #[arg(long, help = "Description")]
        description: Option<String>,

        #[arg(long, help = "Tag (repeatable)")]
        tag: Vec<String>,

        #[arg(long, help = "Confine to a repository binding id")]
        repo_binding: Option<String>,

        #[arg(long, help = "Confine to a service id")]
        service: Option<String>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Print a secret value (bare, for piping)
    Get {
        #[arg(help = "Secret name")]
        name: String,

        #[arg(long, help = "Print metadata JSON instead of the value")]
        meta: bool,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// List secrets in scope
    List {
        #[arg(long, help = "Filter by tag (repeatable)")]
        tag: Vec<String>,

        #[arg(long, help = "Filter by status")]
        status: Option<String>,

        #[arg(long, help = "Maximum rows (default 100)")]
        limit: Option<i64>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Search secrets by name substring (metadata only, never values)
    Find {
        #[arg(help = "Case-insensitive name substring (max 128 chars)")]
        query: String,

        #[arg(long, help = "Maximum rows (default 100)")]
        limit: Option<i64>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Update secret metadata (values rotate, never patch)
    Update {
        #[arg(help = "Secret name (or pass --id)")]
        name: Option<String>,

        #[arg(long, help = "Secret id (skips name resolution)")]
        id: Option<String>,

        #[arg(long, help = "Description")]
        description: Option<String>,

        #[arg(long, help = "Tags, full replacement (repeatable)")]
        tag: Option<Vec<String>>,

        #[arg(long, help = "Status")]
        status: Option<String>,

        #[arg(long, help = "Expiry as RFC 3339 timestamp")]
        expires_at: Option<String>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Schedule a secret for deletion
    Delete {
        #[arg(help = "Secret name (or pass --id)")]
        name: Option<String>,

        #[arg(long, help = "Secret id (skips name resolution)")]
        id: Option<String>,

        #[arg(long, help = "Audit reason")]
        reason: Option<String>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Rotate a secret to a new value
    Rotate {
        #[arg(help = "Secret name (or pass --id)")]
        name: Option<String>,

        #[arg(long, help = "Secret id (skips name resolution)")]
        id: Option<String>,

        #[arg(
            long,
            conflicts_with = "value_stdin",
            help = "New value (prompts securely when absent; prefer --value-stdin for scripts)"
        )]
        value: Option<String>,

        #[arg(
            long,
            help = "Read the exact UTF-8 replacement value from stdin (maximum 64 KiB)"
        )]
        value_stdin: bool,

        #[arg(long, help = "Audit reason")]
        reason: Option<String>,

        #[arg(long, help = "Idempotency key (random when absent)")]
        idempotency_key: Option<String>,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum MigrateSubcommand {
    /// Classify a legacy vault and submit a ledgered migration plan
    Plan {
        #[arg(long, default_value = ".", help = "Legacy vault directory")]
        vault: String,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(
            long,
            help = "Default environment for .env and non-env files (default: development)"
        )]
        default_env: Option<String>,

        #[arg(long, help = "Allow auto-assigning production scope")]
        ack_production: bool,

        #[arg(long, help = "Print the JSON diff without writing anything")]
        dry_run: bool,

        #[arg(long, help = "Snapshot ID (default: head)")]
        snapshot: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Write VALIDATED entries through the secret API (resumable)
    Apply {
        #[arg(long, default_value = ".", help = "Legacy vault directory")]
        vault: String,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Migration ID from plan")]
        migration_id: String,

        #[arg(long, help = "Snapshot ID (default: head)")]
        snapshot: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Readback-verify applied values and flip cutover pointers
    Verify {
        #[arg(long, default_value = ".", help = "Legacy vault directory")]
        vault: String,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Migration ID from plan")]
        migration_id: String,

        #[arg(long, help = "Snapshot ID (default: head)")]
        snapshot: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Resolve a quarantined entry (rename and/or re-target)
    Resolve {
        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Migration ID from plan")]
        migration_id: String,

        #[arg(long, help = "Ledger entry ID")]
        entry: String,

        #[arg(long, help = "New secret name")]
        rename: Option<String>,

        #[arg(long, help = "New environment slug or ID")]
        env: Option<String>,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Shred the legacy vault after every ledgered secret is disabled
    ShredLegacy {
        #[arg(long, default_value = ".", help = "Legacy vault directory")]
        vault: String,

        #[arg(long, help = "Project slug or ID")]
        project: Option<String>,

        #[arg(long, help = "Type the project slug to confirm destruction")]
        confirm: String,

        #[arg(
            long,
            help = "Account server endpoint (or CIPHERVAULT_ACCOUNT_ENDPOINT)"
        )]
        endpoint: Option<String>,

        #[arg(long, help = "Scope token (or CIPHERVAULT_SCOPE_TOKEN)")]
        token: Option<String>,
    },

    /// Re-root a legacy vault to CV-PQ-1 and re-encrypt all locally retained snapshots
    Pq {
        #[arg(long, default_value = ".", help = "Vault workspace directory")]
        vault: String,

        #[arg(long, help = "Offline recovery kit that holds the root material")]
        kit: PathBuf,

        #[arg(
            long,
            help = "Refused: the backup may only be deleted by 'recovery expire --purge-legacy' after every operator receipts the legacy ciphertext as deleted"
        )]
        purge_legacy: bool,
    },
}

#[derive(Subcommand)]
enum ApproveSubcommand {
    /// List pending out-of-band authorization challenges across the cluster
    List,

    /// Cryptographically sign and approve a pending authorization challenge
    Sign {
        #[arg(help = "The 32-character hex ID of the challenge to approve")]
        challenge_id: String,

        #[arg(short, long, help = "Name or role of the approving guardian/lead")]
        name: Option<String>,
    },

    /// Inspect approval status and collected signatures for a challenge
    Status {
        #[arg(help = "The 32-character hex ID of the challenge")]
        challenge_id: String,
    },
}

#[derive(Subcommand)]
enum ChainSubcommand {
    /// Initialize a local CipherChain (defaults to the CVSP v5 suite)
    Init {
        #[arg(long, default_value = "pq", help = "Chain suite: pq (v5) or v4")]
        suite: String,
        #[arg(long, help = "Chain directory (defaults to <vault>/chain)")]
        chain_dir: Option<String>,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
        #[arg(long, help = "Genesis timestamp in millis since epoch")]
        timestamp: Option<u64>,
    },

    /// Export this node's validator public key
    KeyExport {
        #[arg(long, default_value = "pq", help = "Chain suite: pq (CVSP) or v4")]
        suite: String,
        #[arg(long, help = "Output file (prints to stdout when omitted)")]
        out: Option<String>,
    },

    /// Activate a v5 chain from a completed v4 chain (single-validator path)
    ActivatePq {
        #[arg(long, help = "Existing v4 chain directory")]
        v4_chain_dir: String,
        #[arg(long, help = "New v5 chain directory")]
        v5_chain_dir: String,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
        #[arg(long, help = "Activation timestamp in millis since epoch")]
        timestamp: u64,
    },

    /// Propose a multi-party v5 activation from a v4 chain (ADR-020); the
    /// members sign it with `ciphervault-operator sign-chain-activation-v5`
    ActivatePropose {
        #[arg(long, help = "Complete v4 chain directory the activation extends")]
        v4_chain_dir: String,
        #[arg(
            long = "validator-key-file",
            help = "File holding CVSP validator key hex, e.g. from `ciphervault-operator chain-v5-key` (repeatable)"
        )]
        validator_key_files: Vec<String>,
        #[arg(
            long,
            help = "Proposer validator id (hex); defaults to the first member in canonical order"
        )]
        proposer: Option<String>,
        #[arg(
            long,
            help = "Activation timestamp in millis since epoch (explicit so all parties agree)"
        )]
        timestamp: u64,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
        #[arg(
            long,
            default_value = "activation_proposal_v5.json",
            help = "Output proposal file"
        )]
        out: String,
    },

    /// Assemble a multi-party v5 activation from the members' signatures
    /// (ADR-020), checked against this machine's own copy of the v4 chain
    ActivateAssemble {
        #[arg(help = "Proposal file from chain activate-propose")]
        proposal: String,
        #[arg(help = "Signature files from the members", required = true)]
        signatures: Vec<String>,
        #[arg(long, help = "Complete v4 chain directory the activation extends")]
        v4_chain_dir: String,
        #[arg(long, help = "New, empty v5 chain directory")]
        chain_dir: String,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum GenesisSubcommand {
    /// Build the deterministic unsigned genesis proposal (share out-of-band)
    Propose {
        #[arg(help = "Comma-separated hex validator pubkeys (sorted automatically)")]
        validators: String,
        #[arg(
            long,
            help = "Genesis timestamp in millis since epoch (explicit so all parties agree)"
        )]
        timestamp: u64,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
        #[arg(
            long,
            default_value = "genesis_proposal.json",
            help = "Output proposal file"
        )]
        out: String,
    },

    /// Sign the proposal with this member's device key
    Sign {
        #[arg(help = "Proposal file from genesis propose")]
        proposal: String,
        #[arg(
            long,
            default_value = "genesis_signature.json",
            help = "Output signature file"
        )]
        out: String,
    },

    /// Combine quorum signatures into a chain dir (founder)
    Assemble {
        #[arg(help = "Proposal file from genesis propose")]
        proposal: String,
        #[arg(help = "Signature files from members (quorum required)")]
        signatures: Vec<String>,
        #[arg(long, help = "Empty chain dir to write blocks + genesis record into")]
        chain_dir: String,
    },

    /// Build a CVSP (v5) genesis proposal
    ProposePq {
        #[arg(help = "Comma-separated hex CVSP validator public keys")]
        validators: String,
        #[arg(long, help = "Genesis timestamp in millis since epoch")]
        timestamp: u64,
        #[arg(
            long,
            default_value = "ciphervault-sovereign-1",
            help = "Sovereign chain ID"
        )]
        chain_id: String,
        #[arg(
            long,
            default_value = "genesis_proposal_v5.json",
            help = "Output proposal file"
        )]
        out: String,
    },

    /// Sign a CVSP (v5) genesis proposal with this member's v5 device key
    SignPq {
        #[arg(help = "Proposal file from genesis propose-pq")]
        proposal: String,
        #[arg(
            long,
            default_value = "genesis_signature_v5.json",
            help = "Output signature file"
        )]
        out: String,
    },

    /// Combine CVSP (v5) signatures into a chain dir
    AssemblePq {
        #[arg(help = "Proposal file from genesis propose-pq")]
        proposal: String,
        #[arg(help = "Signature files from members (quorum required)")]
        signatures: Vec<String>,
        #[arg(long, help = "Empty chain dir to write v5 blocks into")]
        chain_dir: String,
    },
}

#[derive(Subcommand)]
enum TokenSubcommand {
    /// Display connection status of attached PC/SC smartcard readers and tokens
    Status {
        #[arg(short, long, help = "Optional reader name filter")]
        reader: Option<String>,
    },

    /// Probe physical token and inspect PIV Slot 9C (Signing) and Slot 9D (Key Management)
    Probe {
        #[arg(short, long, help = "Optional reader name filter")]
        reader: Option<String>,
    },

    /// Enumerate all detected PC/SC smartcard readers and card presence status
    List,

    /// Inspect detailed cryptographic configuration across all PIV slots (9A, 9C, 9D, 9E)
    Slots {
        #[arg(short, long, help = "Optional reader name filter")]
        reader: Option<String>,
    },

    /// Test or securely cache a hardware token PIN in memory / session
    Pin {
        #[arg(short, long, help = "PIN value to verify and cache")]
        pin: Option<String>,

        #[arg(long, help = "Test PIN against attached hardware token")]
        test: bool,

        #[arg(long, help = "Clear cached PIN from memory session")]
        clear: bool,
    },

    /// Select and persist default active hardware token reader for this vault
    Select {
        #[arg(short, long, help = "Reader name or substring to select")]
        reader: Option<String>,
    },
}

#[derive(Subcommand)]
enum LeaseSubcommand {
    /// Commit a storage lease for a closure digest on one operator
    Create {
        #[arg(help = "64-char hex closure digest to lease")]
        closure: String,

        #[arg(help = "Bytes covered by the lease")]
        bytes: u64,

        #[arg(long, default_value = "90", help = "Lease term in days")]
        term_days: u32,

        #[arg(
            short,
            long,
            help = "Target operator endpoint (default: first configured)"
        )]
        operator: Option<String>,
    },

    /// Renew an existing lease for additional days
    Renew {
        #[arg(help = "Lease ID to renew")]
        lease_id: String,

        #[arg(help = "Additional days to extend the lease")]
        days: u32,

        #[arg(help = "Bytes covered by the lease")]
        bytes: u64,

        #[arg(
            short,
            long,
            help = "Target operator endpoint (default: first configured)"
        )]
        operator: Option<String>,
    },

    /// List this vault's leases on one operator (merges them into the local receipt log)
    List {
        #[arg(long, default_value = "100", help = "Max leases to fetch (1-1000)")]
        limit: u32,

        #[arg(
            short,
            long,
            help = "Target operator endpoint (default: first configured)"
        )]
        operator: Option<String>,
    },
}

#[derive(Subcommand)]
enum VoucherSubcommand {
    /// Issue a write voucher from an operator (needs CIPHERVAULT_OPERATOR_SERVICE_TOKEN)
    Issue {
        #[arg(help = "64-char hex holder public key the voucher is issued to")]
        holder_pk: String,

        #[arg(help = "Byte quota granted by the voucher")]
        quota: u64,

        #[arg(long, default_value = "3600", help = "Voucher TTL in seconds")]
        ttl: u64,

        #[arg(
            short,
            long,
            help = "Issuing operator endpoint (default: first configured)"
        )]
        operator: Option<String>,
    },
}

#[derive(Subcommand)]
enum ReleaseSubcommand {
    /// Sign SHA256SUMS.txt for a release tag (seed from env or key file)
    Sign {
        #[arg(long, help = "Release tag the signature binds to (e.g. v1.0.18)")]
        tag: String,

        #[arg(long, help = "Checksum file to sign")]
        sums: PathBuf,

        #[arg(long, help = "Write the detached signature here (default: stdout)")]
        out: Option<PathBuf>,

        #[arg(
            long,
            help = "Hex seed file for an offline ceremony (default: CIPHERVAULT_RELEASE_SIGNING_KEY env)"
        )]
        key_file: Option<PathBuf>,
    },

    /// Verify a detached release signature against the pinned trust roots
    Verify {
        #[arg(long, help = "Expected release tag")]
        tag: String,

        #[arg(long, help = "Checksum file the signature covers")]
        sums: PathBuf,

        #[arg(long, help = "Detached signature file")]
        sig: PathBuf,
    },
}

#[derive(Subcommand)]
enum InviteSubcommand {
    /// Print the fleet public key for a seed file (pin as CIPHERVAULT_FLEET_KEY)
    Pubkey {
        #[arg(long, help = "Path to the 32-byte fleet signing seed file")]
        fleet_key_file: PathBuf,
    },

    /// Issue a fleet-signed join invite for a node key (fully offline)
    Issue {
        #[arg(help = "64-char hex node public key the invite is issued to")]
        node_pk: Option<String>,

        #[arg(
            long,
            help = "File with one 64-hex node key per line (batch: prints a JSON array)"
        )]
        keys_file: Option<PathBuf>,

        #[arg(long, default_value = "86400", help = "Invite TTL in seconds")]
        ttl: u64,

        #[arg(long, help = "Path to the 32-byte fleet signing seed file")]
        fleet_key_file: PathBuf,

        #[arg(
            long,
            help = "Write the ticket JSON to this file (UTF-8) instead of stdout; preferred on Windows where shell redirection writes UTF-16"
        )]
        out: Option<PathBuf>,
    },

    /// Present a join ticket to fleet nodes (admits this node into probation)
    Join {
        #[arg(help = "Path to the JSON invite ticket file")]
        ticket: PathBuf,

        #[arg(long, help = "Own node endpoint (fetches our fresh descriptor)")]
        node: String,

        #[arg(
            long,
            num_args = 1..,
            help = "Fleet endpoints to join via (default: configured operators)"
        )]
        via: Option<Vec<String>>,
    },

    /// Re-present our descriptor to fleet nodes (liveness for graduation)
    Refresh {
        #[arg(long, help = "Own node endpoint (fetches our fresh descriptor)")]
        node: String,

        #[arg(
            long,
            num_args = 1..,
            help = "Fleet endpoints to refresh via (default: configured operators)"
        )]
        via: Option<Vec<String>>,
    },

    /// Create a quorum ticket request for a node key (fully offline; anyone may create it)
    Request {
        #[arg(help = "64-char hex node public key the ticket is requested for")]
        node_pk: String,

        #[arg(long, default_value = "86400", help = "Invite TTL in seconds")]
        ttl: u64,

        #[arg(
            long,
            help = "Write the request JSON to this file (UTF-8) instead of stdout; preferred on Windows where shell redirection writes UTF-16"
        )]
        out: Option<PathBuf>,
    },

    /// Sign a quorum ticket request with one keyholder seed (fully offline)
    Approve {
        #[arg(long, help = "Path to the JSON request file from `invite request`")]
        request: PathBuf,

        #[arg(long, help = "Path to the 32-byte keyholder signing seed file")]
        fleet_key_file: PathBuf,

        #[arg(
            long,
            help = "Write the approval JSON to this file (UTF-8) instead of stdout; preferred on Windows where shell redirection writes UTF-16"
        )]
        out: Option<PathBuf>,
    },

    /// Combine a request plus keyholder approvals into a v2 quorum ticket (fully offline)
    Combine {
        #[arg(long, help = "Path to the JSON request file from `invite request`")]
        request: PathBuf,

        #[arg(
            long,
            num_args = 1..,
            help = "Approval JSON files from `invite approve` (repeatable)"
        )]
        approval: Vec<PathBuf>,

        #[arg(
            long,
            help = "Write the ticket JSON to this file (UTF-8) instead of stdout; preferred on Windows where shell redirection writes UTF-16"
        )]
        out: Option<PathBuf>,
    },

    /// Verify a ticket against a fleet key set without joining (fully offline)
    Verify {
        #[arg(help = "Path to the JSON invite ticket file")]
        ticket: PathBuf,

        #[arg(
            long,
            help = "Comma-separated fleet key-set hex pubkeys to verify against"
        )]
        fleet_keys: String,

        #[arg(
            long,
            help = "Required distinct approvals (default: strict majority of the key set)"
        )]
        quorum_k: Option<usize>,
    },

    /// List inbound fleet-join requests (control-plane; needs service token)
    Requests {
        #[arg(
            long,
            num_args = 1..,
            help = "Fleet endpoints to query (default: configured operators)"
        )]
        via: Option<Vec<String>>,
    },

    /// Apply to join the fleet (joiner side): submit our descriptor, print the request id
    Apply {
        #[arg(long, help = "Own node endpoint (fetches our fresh descriptor)")]
        node: String,

        #[arg(
            long,
            default_value = "",
            help = "Contact string for the fleet operator (≤140 chars)"
        )]
        contact: String,

        #[arg(
            long,
            num_args = 1..,
            help = "Fleet endpoints to apply to (default: configured operators)"
        )]
        via: Option<Vec<String>>,
    },

    /// Approve or reject one join request; approving prints the node key for `invite issue`
    Decide {
        #[arg(help = "Join request id from `invite requests`")]
        request_id: String,

        #[arg(help = "\"approved\" or \"rejected\"")]
        decision: String,

        #[arg(
            long,
            num_args = 1..,
            help = "Fleet endpoints to decide on (default: configured operators)"
        )]
        via: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum HookSubcommand {
    /// Install Git pre-commit hook into .git/hooks/pre-commit
    Install {
        #[arg(
            long,
            help = "Replace an existing non-CipherVault pre-commit hook (it is backed up first)"
        )]
        force: bool,
    },

    /// Check for staged confidential files, secret sprawl, and unbacked modifications
    Check {
        #[arg(
            short,
            long,
            help = "Deep scan: inspect staged content diffs for secrets and detect workspace secret sprawl"
        )]
        deep: bool,

        #[arg(
            short,
            long,
            help = "Automatically append discovered secret files to .gitignore"
        )]
        fix: bool,

        #[arg(
            long,
            help = "Emit machine-readable JSON output for AI coding agents and CI scanners"
        )]
        json: bool,
    },

    /// Cross-agent PreToolUse guardrail (blocks secret file reads, export-env, secret args, and unguarded git commits)
    AgentPre {
        #[arg(
            long,
            help = "Emit Claude Code PreToolUse JSON permissionDecision and exit 0 instead of exiting 2 on deny"
        )]
        json_decision: bool,
    },

    /// Cross-agent PostToolUse guardrail (scrubs exact vault values & secret shapes from tool results and audits)
    AgentPost,
}

#[derive(Subcommand)]
enum AgentLogSubcommand {
    /// Append one audit entry (used by agent plugins/hooks)
    Record {
        #[arg(long, help = "Tool that acted, e.g. terminal")]
        tool: String,
        #[arg(
            long,
            help = "Decision, e.g. blocked / approval_requested / scrubbed_result"
        )]
        decision: String,
        #[arg(long, default_value = "", help = "File path involved (never contents)")]
        path: String,
        #[arg(long, default_value = "{}", help = "JSON detail (counts/reasons only)")]
        detail: String,
        #[arg(
            long,
            help = "Optional HMAC-SHA256 hex tag authenticating parent-process caller"
        )]
        hmac: Option<String>,
    },
    /// List audit entries, newest first
    Show {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Verify the hash chain and device signatures
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Check whether a scrubbed-output hash is in the chain
    Check {
        #[arg(long, help = "SHA-256 (hex) of the exact output text to look up")]
        output_sha256: String,
        #[arg(long)]
        json: bool,
    },
    /// Anchor the audit head to the operator fleet (signed checkpoint)
    Anchor {
        #[arg(long)]
        json: bool,
    },
    /// Verify the chain locally and against the fleet-anchored checkpoint
    VerifyRemote {
        #[arg(long)]
        json: bool,
    },
    /// Export the whole chain as JSON lines
    Export {
        #[arg(long, help = "Output file (default: stdout)")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RecoverySubcommand {
    /// Show public recovery descriptors (vault ID, keys, locator) — this is NOT the secret kit
    #[command(visible_alias = "export")]
    ShowDescriptors,

    /// Split the master recovery secret into M-of-N threshold guardian shares
    Split {
        #[arg(
            short,
            long,
            default_value = "2",
            help = "Threshold (M): minimum guardian shares required to reconstruct"
        )]
        threshold: u8,

        #[arg(
            short,
            long,
            default_value = "3",
            help = "Total shares (N): total number of guardian shares to generate"
        )]
        shares: u8,

        #[arg(
            short,
            long,
            help = "Path to the emergency recovery kit text file (if not reading from terminal prompt)"
        )]
        kit: Option<PathBuf>,

        #[arg(
            short,
            long,
            help = "Directory to save generated guardian share sheets (e.g. ./guardians)"
        )]
        out_dir: Option<PathBuf>,

        #[arg(
            long,
            help = "Print all guardian shares to stdout (defeats M-of-N separation; prefer --out-dir)"
        )]
        stdout: bool,
    },

    /// Test clean restore from recovery kit into an isolated folder
    Test {
        #[arg(
            short,
            long,
            help = "Path to emergency recovery kit text file (defaults to legacy backup file if present)"
        )]
        kit: Option<PathBuf>,

        #[arg(short, long, help = "Test directory to restore into")]
        to: PathBuf,

        #[arg(long, value_name = "CID", value_parser = crate::commands::parse_recovery_checkpoint, help = "Require the recovery checkpoint saved from a RemoteDurable push")]
        expect_record_cid: Option<[u8; 32]>,

        #[arg(
            long,
            num_args = 1..,
            value_name = "URL",
            help = "Query these operators instead of the endpoints printed in the kit (repeatable; use when the vault moved fleets after the kit was made)"
        )]
        via: Vec<String>,
    },

    /// Seal the recovery kit with a passphrase and store it on operators
    KeyBackup {
        #[arg(short, long, help = "Path to the emergency recovery kit text file")]
        kit: Option<PathBuf>,

        #[arg(
            short,
            long,
            help = "Guardian share sheet (repeatable; threshold shares combine into the kit)"
        )]
        share: Vec<PathBuf>,

        #[arg(long, help = "Required confirming replicas (defaults to fleet quorum)")]
        replicas: Option<usize>,
    },

    /// Fetch a passphrase-sealed kit backup from operators
    KeyRestore {
        #[arg(short, long, help = "64-hex locator printed at backup time")]
        locator: String,

        #[arg(long, help = "Operator endpoint to fetch from (repeatable)")]
        operator: Vec<String>,

        #[arg(short, long, help = "Output kit file (must not exist)")]
        output: PathBuf,
    },

    /// Compact the operator recovery log to a signed retained window
    Compact {
        #[arg(short, long, help = "Path to the emergency recovery kit text file")]
        kit: Option<PathBuf>,

        #[arg(
            long,
            default_value = "256",
            help = "Number of recent pushes to retain (each push keeps its head and envelope)"
        )]
        keep: usize,

        #[arg(
            long,
            num_args = 1..,
            value_name = "URL",
            help = "Operator endpoints to compact (default: configured fleet)"
        )]
        operator: Vec<String>,
    },

    /// Retire old snapshots, envelopes and object ciphertext from operators
    Expire {
        #[arg(short, long, help = "Path to the emergency recovery kit text file")]
        kit: Option<PathBuf>,

        #[arg(
            long,
            default_value = "1",
            help = "Number of newest snapshots to retain (the active head is always retained)"
        )]
        keep: usize,

        #[arg(
            long,
            num_args = 1..,
            value_name = "URL",
            help = "Operator endpoints to expire from (default: configured fleet)"
        )]
        operator: Vec<String>,

        #[arg(
            long,
            help = "Print the retirement set without sending any deletion (operator logs are still read)"
        )]
        dry_run: bool,

        #[arg(
            long,
            help = "After a migration: delete the pre-migration database backup only when every operator returned a receipt verified against its operator_pins.json and operator_hybrid_pins.json entries and no operator still serves a legacy envelope"
        )]
        purge_legacy: bool,
    },

    /// Report legacy (pre-PQ) recovery exposure on this machine and every operator (read-only; no kit needed)
    Audit {
        #[arg(
            long,
            num_args = 1..,
            value_name = "URL",
            help = "Operator endpoints to audit (default: configured fleet)"
        )]
        operator: Vec<String>,
    },
}

/// Library entry point shared by the `ciphervault` and `cv` binary shims.
/// Runs on a roomy thread: the 40+-subcommand clap tree overflows small
/// stacks during construction (immediate stack overflow on the 1 MiB
/// Windows main thread), so parse and dispatch off-main. Same hazard as
/// the help/completions renderers below.
pub fn run_cli() {
    std::thread::Builder::new()
        .name("ciphervault-main".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_on_roomy_thread)
        .expect("spawn main thread")
        .join()
        .expect("main thread");
}

fn run_on_roomy_thread() {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build async runtime")
        .block_on(async {
            // bin_name drives Usage lines; display_name drives `{bin}` and
            // `--version`. Both must follow the invoked name.
            let bin = invoked_bin_name();
            let matches = match Cli::command()
                .bin_name(bin)
                .display_name(bin)
                .help_template(help_template_for(bin))
                .try_get_matches()
            {
                Ok(matches) => matches,
                Err(err) => err.exit(),
            };
            let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit());

            if let Err(err) = run(cli).await {
                // U-H6: never flatten the chain — the outer message alone
                // ("connect failed") is undebuggable without the causes.
                // A per-failure trace id gives fleet operators something
                // greppable when users paste this block.
                let mut trace = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut trace);
                eprintln!("{} {}", "Error:".bold().red(), err);
                for cause in err.chain().skip(1) {
                    eprintln!("  caused by: {cause}");
                }
                eprintln!(
                    "{}",
                    format!(
                        "Trace ID: {} (include this when asking for help)",
                        hex::encode(trace)
                    )
                    .dimmed()
                );
                std::process::exit(1);
            }
        });
}

/// Poll interval used when the TUI is launched implicitly (bare invocation).
const DEFAULT_TUI_POLL_MS: u64 = 3000;

/// Entry point when no subcommand is given: open the interactive TUI on a
/// terminal (covers double-clicked release binaries), otherwise print help.
async fn default_no_subcommand() -> Result<()> {
    if std::io::stdin().is_terminal() {
        tui::run_tui(DEFAULT_TUI_POLL_MS).await
    } else {
        // Same giant-tree hazard as cmd_completions: rendering full help
        // overflows small stacks, so render on a roomy thread.
        std::thread::Builder::new()
            .name("help".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let bin = invoked_bin_name();
                Cli::command()
                    .bin_name(bin)
                    .display_name(bin)
                    .help_template(help_template_for(bin))
                    .print_help()
                    .expect("print help");
                println!();
            })
            .expect("spawn help thread")
            .join()
            .expect("help thread");
        Ok(())
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        None => default_no_subcommand().await,
        Some(command) => commands::run_command(command).await,
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct WorkspaceVaultInfo {
    pub name: String,
    pub path: String,
    pub db_path: String,
    pub vault_id: String,
    pub active_head_cid: Option<String>,
    pub snapshot_count: usize,
    pub tracked_files_count: usize,
    pub is_active: bool,
    pub last_modified: String,
}

pub fn discover_workspace_vaults() -> Vec<WorkspaceVaultInfo> {
    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut discovered = Vec::new();
    let mut searched_paths = std::collections::HashSet::new();

    let default_db = current_dir.join(VAULT_DIR).join(DB_FILE);
    if default_db.exists() {
        searched_paths.insert(default_db.clone());
    }

    for entry in walkdir::WalkDir::new(&current_dir)
        .max_depth(3)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() && entry.file_name() == DB_FILE {
            let p = entry.into_path();
            if let Some(parent) = p.parent() {
                if parent.file_name().and_then(|n| n.to_str()) == Some(VAULT_DIR) {
                    searched_paths.insert(p);
                }
            }
        }
    }

    let active_path = get_active_vault_path();
    if active_path.exists() {
        searched_paths.insert(
            active_path
                .canonicalize()
                .unwrap_or_else(|_| active_path.clone()),
        );
    }

    for db_path in searched_paths {
        if let Ok(store) = LocalVaultStore::open(&db_path) {
            let vault_id = store.get_vault_id().unwrap_or_default();
            let vault_id_hex = hex::encode(vault_id);
            let head = store.get_active_head().ok().flatten();
            let head_cid = head.as_ref().map(|h| hex::encode(&h.snapshot_id));
            let snaps = store.list_snapshots().unwrap_or_default();
            let tracked = store.list_tracked_files().unwrap_or_default();

            let parent_folder = db_path
                .parent()
                .and_then(|p| p.parent())
                .unwrap_or(&current_dir);
            let raw_name = parent_folder
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Vault")
                .to_string();

            let is_active = db_path == active_path
                || (active_path.is_relative() && current_dir.join(&active_path) == db_path);

            let last_modified = fs::metadata(&db_path)
                .and_then(|m| m.modified())
                .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339())
                .unwrap_or_else(|_| Utc::now().to_rfc3339());

            discovered.push(WorkspaceVaultInfo {
                name: if is_active {
                    format!("{} (Active)", raw_name)
                } else {
                    raw_name
                },
                path: parent_folder.display().to_string(),
                db_path: db_path.display().to_string(),
                vault_id: vault_id_hex,
                active_head_cid: head_cid,
                snapshot_count: snaps.len(),
                tracked_files_count: tracked.len(),
                is_active,
                last_modified,
            });
        }
    }

    discovered.sort_by(|a, b| {
        b.is_active
            .cmp(&a.is_active)
            .then_with(|| a.name.cmp(&b.name))
    });
    discovered
}

async fn cmd_watch(debounce_secs: u64, sync: bool, dry_run: bool) -> Result<()> {
    let root_dir = crate::util::get_workspace_root()?;
    let vault_db = root_dir.join(VAULT_DIR).join(DB_FILE);
    if !vault_db.exists() {
        bail!(
            "No CipherVault found in current directory ({}). Run '{}' first.",
            root_dir.display(),
            "ciphervault init".cyan()
        );
    }

    let operators = if sync {
        get_configured_operators()
    } else {
        Vec::new()
    };

    println!(
        "{}",
        "================================================================================".cyan()
    );
    println!(
        "{}",
        "        CIPHERVAULT AUTONOMOUS FILE WATCHER DAEMON (EVENT-DRIVEN)"
            .bold()
            .green()
    );
    println!(
        "{}",
        "================================================================================".cyan()
    );
    println!(
        "  Vault Root:    {}",
        root_dir.display().to_string().yellow()
    );
    println!(
        "  Debounce:      {} second(s)",
        debounce_secs.to_string().cyan()
    );
    println!(
        "  Remote Sync:   {}",
        if sync {
            format!("Enabled ({} operators)", operators.len())
                .green()
                .bold()
        } else {
            "Disabled (local snapshots only; use --sync to push)".yellow()
        }
    );
    if sync {
        for op in &operators {
            println!("    - {}", op.dimmed());
        }
    }
    if dry_run {
        println!(
            "  Dry Run:       {}",
            "Enabled (inspector only; nothing will be captured or replicated)".yellow()
        );
    }
    println!();
    println!(
        "{}",
        "Listening for save events on tracked confidential files... (Press Ctrl+C to stop)"
            .dimmed()
    );
    println!();

    let config = ciphervault_agent::WatcherConfig {
        root_dir,
        debounce: std::time::Duration::from_secs(debounce_secs),
        replicate_remote: sync,
        operators,
        dry_run,
    };

    let watcher = ciphervault_agent::VaultWatcher::new(config)?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);

    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!(
                "\n{}",
                "Received interrupt signal (Ctrl+C). Shutting down watcher...".yellow()
            );
            let _ = shutdown_tx.send(());
        }
    });

    watcher.run_loop(shutdown_rx).await
}

fn cmd_completions(shell: clap_complete::Shell) {
    // clap_complete renders the whole command tree recursively; with 40+
    // subcommands the debug-build frames exceed the 8 MiB main-thread
    // stack (immediate stack overflow). Generate on a roomy thread.
    // The script targets the invoked name, so `cv` and `ciphervault`
    // each get completions that complete their own name.
    let bin = invoked_bin_name();
    std::thread::Builder::new()
        .name("completions".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let mut cmd = Cli::command().bin_name(bin).display_name(bin);
            clap_complete::generate(shell, &mut cmd, bin, &mut std::io::stdout());
        })
        .expect("spawn completions thread")
        .join()
        .expect("completions thread");
}

/// Resolves `--operator` to a target endpoint, defaulting to the first
/// configured operator.
fn resolve_target_operator(operator: Option<String>) -> Result<String> {
    if let Some(endpoint) = operator {
        return Ok(endpoint);
    }
    get_configured_operators()
        .into_iter()
        .next()
        .context("No operators configured. Run 'ciphervault init' first.")
}

async fn cmd_lease_create(
    closure: String,
    bytes: u64,
    term_days: u32,
    operator: Option<String>,
) -> Result<()> {
    let endpoint = resolve_target_operator(operator)?;
    let digest = hex::decode(closure.trim()).context("closure digest must be hex")?;
    if digest.len() != 32 {
        bail!("closure digest must be 64 hex chars (32 bytes)");
    }
    let mut closure_digest = [0u8; 32];
    closure_digest.copy_from_slice(&digest);
    let store = get_vault_store()?;
    let vault_id = store.get_vault_id()?;
    let (_, device_sk, _, _) = store.get_device_state()?;
    let client = OperatorClient::new(endpoint.clone());
    let token = client
        .authenticate(&vault_id, &device_sk)
        .await
        .context("device session authentication failed")?;
    let receipt = client
        .commit_lease(&token, &closure_digest, bytes, term_days)
        .await
        .context("lease commit failed")?;
    store
        .record_lease_receipt(
            &receipt.lease_id,
            &endpoint,
            &receipt.closure_digest_hex,
            receipt.term_days,
            receipt.bytes,
            receipt.issued_at_utc,
            receipt.expires_at_utc,
            &receipt.signature_hex,
        )
        .context("lease receipt log failed")?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

async fn cmd_lease_renew(
    lease_id: String,
    days: u32,
    bytes: u64,
    operator: Option<String>,
) -> Result<()> {
    let endpoint = resolve_target_operator(operator)?;
    let store = get_vault_store()?;
    let vault_id = store.get_vault_id()?;
    let (_, device_sk, _, _) = store.get_device_state()?;
    let client = OperatorClient::new(endpoint.clone());
    let token = client
        .authenticate(&vault_id, &device_sk)
        .await
        .context("device session authentication failed")?;
    let receipt = client
        .renew_lease(&token, &lease_id, days, bytes)
        .await
        .context("lease renew failed")?;
    store
        .record_lease_receipt(
            &receipt.lease_id,
            &endpoint,
            &receipt.closure_digest_hex,
            receipt.term_days,
            receipt.bytes,
            receipt.issued_at_utc,
            receipt.expires_at_utc,
            &receipt.signature_hex,
        )
        .context("lease receipt log failed")?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

async fn cmd_lease_list(limit: u32, operator: Option<String>) -> Result<()> {
    let endpoint = resolve_target_operator(operator)?;
    let store = get_vault_store()?;
    let vault_id = store.get_vault_id()?;
    let (_, device_sk, _, _) = store.get_device_state()?;
    let client = OperatorClient::new(endpoint.clone());
    let token = client
        .authenticate(&vault_id, &device_sk)
        .await
        .context("device session authentication failed")?;
    let listing = client
        .list_leases(&token, limit)
        .await
        .context("lease list failed")?;
    for receipt in &listing.leases {
        store
            .record_lease_receipt(
                &receipt.lease_id,
                &endpoint,
                &receipt.closure_digest_hex,
                receipt.term_days,
                receipt.bytes,
                receipt.issued_at_utc,
                receipt.expires_at_utc,
                &receipt.signature_hex,
            )
            .context("lease receipt log failed")?;
    }
    println!("{}", serde_json::to_string_pretty(&listing)?);
    Ok(())
}

async fn cmd_voucher_issue(
    holder_pk: String,
    quota: u64,
    ttl: u64,
    operator: Option<String>,
) -> Result<()> {
    let endpoint = resolve_target_operator(operator)?;
    if std::env::var("CIPHERVAULT_OPERATOR_SERVICE_TOKEN")
        .ok()
        .is_none_or(|value| value.is_empty())
    {
        bail!("CIPHERVAULT_OPERATOR_SERVICE_TOKEN is not set; voucher issuance needs the operator service token");
    }
    let holder = holder_pk.trim();
    if hex::decode(holder).map(|bytes| bytes.len()) != Ok(32) {
        bail!("holder public key must be 64 hex chars (32 bytes)");
    }
    let client = OperatorClient::new(endpoint);
    let voucher = client
        .issue_voucher(holder, quota, ttl)
        .await
        .context("voucher issuance failed")?;
    println!("{}", serde_json::to_string_pretty(&voucher)?);
    Ok(())
}

const UI_INDEX_HTML: &str = include_str!("../../ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../../ui/styles.css");
const UI_APP_JS: &str = include_str!("../../ui/app.js");

#[cfg(test)]
mod ui_router_tests {
    use super::*;

    #[test]
    fn local_ui_bind_addresses_are_distinguished_from_public_ones() {
        assert!(parse_ui_host("127.0.0.1").unwrap().is_loopback());
        assert!(parse_ui_host("localhost").unwrap().is_loopback());
        assert!(parse_ui_host("::1").unwrap().is_loopback());
        assert!(!parse_ui_host("0.0.0.0").unwrap().is_loopback());
    }

    #[test]
    fn private_session_rotation_covers_expiry_and_preserves_workspace_tabs() {
        let mut expired = new_private_ui_session(Some("vault-a".to_string()));
        expired.issued_at = std::time::Instant::now()
            .checked_sub(PRIVATE_UI_SESSION_TTL + std::time::Duration::from_secs(1))
            .expect("test instant should be representable");
        assert!(private_ui_session_should_rotate(
            &expired,
            &Some("vault-a".to_string())
        ));

        let active = new_private_ui_session(Some("vault-a".to_string()));
        assert!(!private_ui_session_should_rotate(
            &active,
            &Some("vault-a".to_string())
        ));
        assert!(!private_ui_session_should_rotate(
            &active,
            &Some("vault-b".to_string())
        ));
    }

    #[test]
    fn lease_voucher_peers_mesh_args_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "ciphervault",
            "lease",
            "create",
            &"ab".repeat(32),
            "4096",
            "--term-days",
            "30",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Lease {
                sub: LeaseSubcommand::Create {
                    bytes: 4096,
                    term_days: 30,
                    ..
                }
            })
        ));
        let cli =
            Cli::try_parse_from(["ciphervault", "lease", "renew", "lease-1", "7", "4096"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Lease {
                sub: LeaseSubcommand::Renew { days: 7, .. }
            })
        ));
        let cli = Cli::try_parse_from(["ciphervault", "lease", "list", "--limit", "25"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Lease {
                sub: LeaseSubcommand::List { limit: 25, .. }
            })
        ));
        let cli =
            Cli::try_parse_from(["ciphervault", "voucher", "issue", &"cd".repeat(32), "8192"])
                .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Voucher {
                sub: VoucherSubcommand::Issue {
                    quota: 8192,
                    ttl: 3600,
                    ..
                }
            })
        ));
        let cli = Cli::try_parse_from(["ciphervault", "peers", "--mesh"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Peers { mesh: true, .. })
        ));
        let cli = Cli::try_parse_from([
            "ciphervault",
            "invite",
            "pubkey",
            "--fleet-key-file",
            "fleet.seed",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Invite {
                sub: InviteSubcommand::Pubkey { .. }
            })
        ));
        let cli = Cli::try_parse_from([
            "ciphervault",
            "invite",
            "issue",
            &"ef".repeat(32),
            "--fleet-key-file",
            "fleet.seed",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Invite {
                sub: InviteSubcommand::Issue { ttl: 86400, .. }
            })
        ));
        let cli = Cli::try_parse_from([
            "ciphervault",
            "invite",
            "join",
            "ticket.json",
            "--node",
            "http://127.0.0.1:8301",
            "--via",
            "http://127.0.0.1:8201",
            "http://127.0.0.1:8202",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Invite {
                sub: InviteSubcommand::Join { .. }
            })
        ));
        let cli = Cli::try_parse_from([
            "ciphervault",
            "invite",
            "refresh",
            "--node",
            "http://127.0.0.1:8301",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Invite {
                sub: InviteSubcommand::Refresh { .. }
            })
        ));
    }
}

#[cfg(test)]
mod entry_tests {
    use super::*;

    #[test]
    fn bare_invocation_parses_to_no_subcommand() {
        // Regression: a bare `ciphervault` (e.g. double-clicked release
        // binary) used to be a clap error and the window vanished. It must
        // parse so the entry point can open the TUI or print help.
        let cli = Cli::try_parse_from(["ciphervault"]).expect("bare invocation must parse");
        assert!(cli.command.is_none());
    }

    #[test]
    fn explicit_subcommand_still_parses() {
        let cli = Cli::try_parse_from(["ciphervault", "tui"]).expect("tui must parse");
        assert!(matches!(cli.command, Some(Commands::Tui { .. })));
    }

    #[test]
    fn vault_secret_and_policy_subcommands_parse() {
        let cli = Cli::try_parse_from([
            "ciphervault",
            "vault",
            "set",
            "API_KEY",
            "--stdin",
            "--env-file",
            ".env.prod",
            "--seal",
            "--json",
        ])
        .expect("vault set must parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Vault {
                sub: VaultSubcommand::Set {
                    ref name,
                    stdin: true,
                    ref env_file,
                    seal: true,
                    json: true,
                }
            }) if name == "API_KEY" && env_file == ".env.prod"
        ));

        let cli = Cli::try_parse_from([
            "ciphervault",
            "vault",
            "generate",
            "JWT_SECRET",
            "--format",
            "hex",
            "--bytes",
            "48",
            "--seal",
            "--overwrite",
            "--json",
        ])
        .expect("vault generate must parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Vault {
                sub: VaultSubcommand::Generate {
                    ref name,
                    ref format,
                    bytes: 48,
                    ref env_file,
                    seal: true,
                    overwrite: true,
                    json: true,
                }
            }) if name == "JWT_SECRET" && format == "hex" && env_file == ".env"
        ));

        let cli = Cli::try_parse_from([
            "ciphervault",
            "vault",
            "unset",
            "OLD_KEY",
            "--seal",
            "--json",
        ])
        .expect("vault unset must parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Vault {
                sub: VaultSubcommand::Unset {
                    ref name,
                    seal: true,
                    json: true,
                    ..
                }
            }) if name == "OLD_KEY"
        ));

        let cli = Cli::try_parse_from([
            "ciphervault",
            "policy",
            "init",
            "--sealed",
            "--force",
            "--json",
        ])
        .expect("policy init must parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Policy {
                sub: PolicySubcommand::Init {
                    sealed: true,
                    force: true,
                    json: true,
                }
            })
        ));

        let cli = Cli::try_parse_from(["ciphervault", "policy", "check", "--json"])
            .expect("policy check must parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Policy {
                sub: PolicySubcommand::Check { json: true }
            })
        ));
    }
}

#[cfg(test)]
mod help_template_tests {
    use super::*;

    /// Renders top-level help on a roomy thread (same giant-tree stack
    /// hazard as the entry point) and returns it with the subcommand
    /// inventory, so assertions below run on the test thread with clear
    /// failure messages.
    fn rendered_help() -> (String, Vec<(String, Option<String>)>) {
        std::thread::Builder::new()
            .name("help-template-test".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let mut cmd = Cli::command().help_template(help_template_for("ciphervault"));
                let mut buf = Vec::new();
                cmd.write_long_help(&mut buf).expect("render help");
                let subs: Vec<(String, Option<String>)> = cmd
                    .get_subcommands()
                    .map(|sub| {
                        (
                            sub.get_name().to_string(),
                            sub.get_about().map(|about| about.to_string()),
                        )
                    })
                    .collect();
                (String::from_utf8(buf).expect("help is utf-8"), subs)
            })
            .expect("spawn help thread")
            .join()
            .expect("help thread")
    }

    #[test]
    fn help_lists_every_subcommand_with_its_description() {
        // The role-grouped template is handwritten; this test fails if a
        // new subcommand (or a reworded description) is not mirrored there.
        let (help, subs) = rendered_help();
        assert!(!subs.is_empty());
        for (name, about) in &subs {
            assert!(
                help.contains(name),
                "top-level help is missing subcommand `{name}`"
            );
            if let Some(about) = about {
                assert!(
                    help.contains(about),
                    "top-level help is missing the description of `{name}`"
                );
            }
        }
    }

    #[test]
    fn full_command_tree_passes_clap_debug_asserts() {
        // Top-level help rendering never builds nested subcommands, so a
        // short-flag collision (e.g. recovery key-restore) would slip past
        // every other test and panic only at real use. Build the whole tree.
        std::thread::Builder::new()
            .name("clap-debug-assert-test".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                Cli::command().debug_assert();
            })
            .expect("spawn assert thread")
            .join()
            .expect("assert thread");
    }

    #[test]
    fn help_shows_every_role_section() {
        let (help, _) = rendered_help();
        for heading in [
            "Developer: vault & secrets:",
            "Developer: run & automate:",
            "Node operator:",
            "Fleet administration:",
            "Account & devices:",
            "App:",
        ] {
            assert!(
                help.contains(heading),
                "top-level help is missing the `{heading}` section"
            );
        }
    }

    #[test]
    fn templated_parse_path_matches_derive_parse() {
        // The entry point parses via `try_get_matches` (to attach the
        // template) instead of `Cli::parse`; both paths must agree.
        let via_template = std::thread::Builder::new()
            .name("parse-path-test".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let matches = Cli::command()
                    .help_template(help_template_for("ciphervault"))
                    .try_get_matches_from(["ciphervault", "tui"])
                    .expect("tui must parse via template path");
                Cli::from_arg_matches(&matches).expect("tui must convert")
            })
            .expect("spawn parse thread")
            .join()
            .expect("parse thread");
        assert!(matches!(via_template.command, Some(Commands::Tui { .. })));
    }
}

#[cfg(test)]
mod bin_name_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn argv0_detection_covers_alias_forms() {
        for argv0 in [
            "cv",
            "cv.exe",
            "CV.EXE",
            "/usr/local/bin/cv",
            "C:\\tools\\cv.exe",
            "./target/debug/cv",
        ] {
            assert_eq!(
                bin_name_for_argv0(OsStr::new(argv0)),
                "cv",
                "argv0 `{argv0}` must resolve to the alias"
            );
        }
    }

    #[test]
    fn argv0_detection_falls_back_to_canonical() {
        for argv0 in [
            "ciphervault",
            "ciphervault.exe",
            "/usr/local/bin/ciphervault",
            "cargo",
            "ciphervault-old",
            "",
        ] {
            assert_eq!(
                bin_name_for_argv0(OsStr::new(argv0)),
                "ciphervault",
                "argv0 `{argv0}` must resolve to the canonical name"
            );
        }
    }

    #[test]
    fn help_template_uses_invoked_bin_name() {
        fn render(bin: &'static str) -> String {
            // Same giant-tree stack hazard as the entry point: render help
            // on a roomy thread.
            std::thread::Builder::new()
                .name("bin-name-help-test".into())
                .stack_size(64 * 1024 * 1024)
                .spawn(move || {
                    let mut cmd = Cli::command()
                        .bin_name(bin)
                        .display_name(bin)
                        .help_template(help_template_for(bin));
                    let mut buf = Vec::new();
                    cmd.write_long_help(&mut buf).expect("render help");
                    String::from_utf8(buf).expect("help is utf-8")
                })
                .expect("spawn help thread")
                .join()
                .expect("help thread")
        }
        let short = render("cv");
        assert!(
            short.contains("`cv node setup`"),
            "alias help must show the alias:\n{short}"
        );
        assert!(
            !short.contains("`ciphervault node setup`"),
            "alias help must not show the canonical example:\n{short}"
        );
        assert!(
            short.contains("`cv` and `ciphervault` are the same tool"),
            "alias help must mention both names:\n{short}"
        );
        let long = render("ciphervault");
        assert!(
            long.contains("`ciphervault node setup`"),
            "canonical help must show the canonical name:\n{long}"
        );
    }
}
