use crate::commands::backup_status::BackupStatus;
use crate::commands::chain_explorer::ChainExplorer;
use crate::diff::{ChangeType, DiffReport};
use ciphervault_crypto::hsm::{
    list_pcsc_readers, probe_all as probe_hw_tokens, HardwareSecurityModule, HsmSlot,
    PcscHardwareToken,
};
use ciphervault_format::Suite;
use ciphervault_local_store::{AccountStore, ActivityEntry};
use ciphervault_snapshot::fastcdc::{config_from_env, fastcdc_chunk, FastCdcConfig, GEAR_MATRIX};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tokio::task::JoinSet;

/// Upper bound for the FastCDC inspector. Files above this are not read into
/// memory; the tab reports the cap instead of freezing the UI on a huge read.
pub const MAX_INSPECT_BYTES: u64 = 64 * 1024 * 1024;

/// True when called inside a Tokio runtime. Background spawns no-op without
/// one so unit tests can construct `TuiApp` on a plain thread.
fn have_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTheme {
    #[default]
    Quiet,
    Midnight,
    Paper,
    Ember,
}

impl TuiTheme {
    pub const ALL: [TuiTheme; 4] = [
        TuiTheme::Quiet,
        TuiTheme::Midnight,
        TuiTheme::Paper,
        TuiTheme::Ember,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TuiTheme::Quiet => "Quiet",
            TuiTheme::Midnight => "Midnight",
            TuiTheme::Paper => "Paper",
            TuiTheme::Ember => "Ember",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            TuiTheme::Quiet => "cool slate · cyan",
            TuiTheme::Midnight => "navy · indigo",
            TuiTheme::Paper => "light · ink",
            TuiTheme::Ember => "warm · amber",
        }
    }

    pub fn from_index(index: usize) -> Self {
        match index % Self::ALL.len() {
            0 => TuiTheme::Quiet,
            1 => TuiTheme::Midnight,
            2 => TuiTheme::Paper,
            _ => TuiTheme::Ember,
        }
    }

    pub fn next(self) -> Self {
        Self::from_index(self as usize + 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchTarget {
    File(usize),
    Snapshot(usize),
    Operator(usize),
    Activity,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub target: SearchTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandAction {
    Push,
    PullDryRun,
    Pull,
    Anchor,
    Track,
    Untrack,
    Refresh,
    Search,
    Theme,
    Help,
    Diff,
    Restore,
    SignIn,
    SignOut,
    Update,
    Tab(TuiTab),
}

#[derive(Debug, Clone, Copy)]
pub struct CommandItem {
    pub action: CommandAction,
    pub title: &'static str,
    pub detail: &'static str,
    pub shortcut: &'static str,
}

const COMMANDS: &[CommandItem] = &[
    CommandItem {
        action: CommandAction::Push,
        title: "Push snapshot",
        detail: "Encrypt tracked files and replicate them to operators",
        shortcut: "p",
    },
    CommandItem {
        action: CommandAction::PullDryRun,
        title: "Check for remote changes",
        detail: "Read-only pull check; writes nothing",
        shortcut: "d",
    },
    CommandItem {
        action: CommandAction::Pull,
        title: "Pull latest snapshot",
        detail: "Apply remote files after confirmation",
        shortcut: "D",
    },
    CommandItem {
        action: CommandAction::Track,
        title: "Track a confidential file",
        detail: "Add a file such as .env or secrets/dev.key",
        shortcut: "t",
    },
    CommandItem {
        action: CommandAction::Refresh,
        title: "Refresh vault and operators",
        detail: "Reload local state and ping every operator",
        shortcut: "r",
    },
    CommandItem {
        action: CommandAction::Search,
        title: "Search the vault",
        detail: "Files, history, operators, and activity",
        shortcut: "/",
    },
    CommandItem {
        action: CommandAction::Theme,
        title: "Change theme",
        detail: "Cycle Quiet, Midnight, Paper, and Ember",
        shortcut: "T / c",
    },
    CommandItem {
        action: CommandAction::Diff,
        title: "Show masked diff",
        detail: "Compare the selected item with head or working tree",
        shortcut: "F",
    },
    CommandItem {
        action: CommandAction::Restore,
        title: "Restore selected snapshot",
        detail: "Overwrite working files after confirmation",
        shortcut: "R",
    },
    CommandItem {
        action: CommandAction::SignIn,
        title: "Sign in to local account",
        detail: "Use the OS-protected account key",
        shortcut: "l",
    },
    CommandItem {
        action: CommandAction::SignOut,
        title: "Sign out",
        detail: "Revoke the local account session after confirmation",
        shortcut: "o",
    },
    CommandItem {
        action: CommandAction::Update,
        title: "Check for updates",
        detail: "Look for a newer CipherVault release",
        shortcut: "u",
    },
    CommandItem {
        action: CommandAction::Anchor,
        title: "Anchor head to CipherChain",
        detail: "Publish a quorum-signed checkpoint after confirmation",
        shortcut: "a",
    },
    CommandItem {
        action: CommandAction::Untrack,
        title: "Untrack selected file",
        detail: "Future snapshots skip it; existing snapshots remain",
        shortcut: "x",
    },
    CommandItem {
        action: CommandAction::Help,
        title: "Open help",
        detail: "Start here, tab guide, colours, and every shortcut",
        shortcut: "?",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Overview),
        title: "Go to Overview",
        detail: "Vault health, suite, fleet, and posture",
        shortcut: "1",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Files),
        title: "Go to Files",
        detail: "What is protected and where it lives",
        shortcut: "2",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Snapshots),
        title: "Go to History",
        detail: "Snapshots, commits, restore, and diff",
        shortcut: "3",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Operators),
        title: "Go to Operators",
        detail: "Storage nodes, latency, builds, and receipts",
        shortcut: "4",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::FastCdc),
        title: "Go to FastCDC",
        detail: "Chunk distribution and deduplication inspector",
        shortcut: "5",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::HardwareToken),
        title: "Go to Token",
        detail: "Hardware key and PIV slot readiness",
        shortcut: "6",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Explorer),
        title: "Go to Explorer",
        detail: "CipherChain telemetry, checkpoints, and object lookup",
        shortcut: "7",
    },
    CommandItem {
        action: CommandAction::Tab(TuiTab::Activity),
        title: "Go to Activity",
        detail: "Commit/push rhythm and local analytics",
        shortcut: "8",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Overview = 0,
    Files = 1,
    Snapshots = 2,
    Operators = 3,
    FastCdc = 4,
    HardwareToken = 5,
    Explorer = 6,
    Activity = 7,
}

impl TuiTab {
    pub const ALL: [TuiTab; 8] = [
        TuiTab::Overview,
        TuiTab::Files,
        TuiTab::Snapshots,
        TuiTab::Operators,
        TuiTab::FastCdc,
        TuiTab::HardwareToken,
        TuiTab::Explorer,
        TuiTab::Activity,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            TuiTab::Overview => "1: Overview",
            TuiTab::Files => "2: Files",
            TuiTab::Snapshots => "3: History",
            TuiTab::Operators => "4: Operators",
            TuiTab::FastCdc => "5: FastCDC",
            TuiTab::HardwareToken => "6: Token",
            TuiTab::Explorer => "7: Explorer",
            TuiTab::Activity => "8: Activity",
        }
    }

    pub fn from_index(idx: usize) -> Self {
        match idx % 8 {
            0 => TuiTab::Overview,
            1 => TuiTab::Files,
            2 => TuiTab::Snapshots,
            3 => TuiTab::Operators,
            4 => TuiTab::FastCdc,
            5 => TuiTab::HardwareToken,
            6 => TuiTab::Explorer,
            _ => TuiTab::Activity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct TrackedFileItem {
    pub path: String,
    pub size_bytes: u64,
    pub file_id_hex: String,
    pub exists_on_disk: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotItem {
    pub snapshot_id_hex: String,
    pub parent_id_hex: String,
    pub message: String,
    pub timestamp_rfc3339: String,
    /// Per-snapshot file count. Snapshot manifests are encrypted at rest,
    /// so the TUI cannot count a historical snapshot's files without
    /// decrypting its manifest. `None` renders as "unknown" instead of
    /// misleadingly repeating today's tracked-file count.
    pub files_count: Option<usize>,
    pub is_head: bool,
}

/// How many recent successful probes feed the displayed operator
/// latency. Raw per-poll samples on long/lossy paths swing several
/// hundred milliseconds poll to poll (retransmits, TLS re-handshakes);
/// the median of this window is what the table shows.
pub const LATENCY_WINDOW: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorScope {
    Local,
    Regional,
    Offsite,
    Unknown,
}

impl OperatorScope {
    pub fn label(self) -> &'static str {
        match self {
            OperatorScope::Local => "LOCAL",
            OperatorScope::Regional => "REGIONAL",
            OperatorScope::Offsite => "OFFSITE",
            OperatorScope::Unknown => "UNKNOWN",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            OperatorScope::Local => 0,
            OperatorScope::Regional => 1,
            OperatorScope::Offsite => 2,
            OperatorScope::Unknown => 3,
        }
    }
}

/// Local replication health loaded from the same pending-upload and activity
/// records the CLI status command uses. This is displayed as a lag/backlog
/// signal; it never changes a push or recovery decision.
#[derive(Debug, Clone, Default)]
pub struct ReplicationHealth {
    pub pending: u64,
    pub failed: u64,
    pub oldest_pending_at_utc: Option<i64>,
    pub last_ok_at_utc: Option<i64>,
    pub last_ok_kind: Option<String>,
    pub last_ok_snapshot_hex: Option<String>,
    pub last_error: Option<String>,
    /// Endpoints that verified the current replicated snapshot, when the
    /// activity record carries the endpoint list.
    pub current_endpoints: Vec<String>,
    /// Closure digest of the current replicated snapshot, used to match the
    /// per-operator lease receipts.
    pub current_closure_digest_hex: Option<String>,
    /// Last local receipt time per operator endpoint.
    pub last_receipt_at_by_endpoint: BTreeMap<String, i64>,
    /// Offsite outbox (WP5): (snapshot, endpoint) replicas that quorum-first
    /// pushes still owe, rows whose last drain attempt failed, and when the
    /// oldest row was queued.
    pub offsite_owed: u64,
    pub offsite_failed: u64,
    pub offsite_oldest_at_utc: Option<i64>,
}

/// Offsite lag that turns the TUI line amber (decision-record SLO: warn at
/// 15 minutes).
pub const OFFSITE_LAG_WARN_SECS: i64 = 15 * 60;
/// Offsite lag that turns it red (alarm at 1 hour).
pub const OFFSITE_LAG_ALARM_SECS: i64 = 60 * 60;

impl ReplicationHealth {
    /// Seconds the oldest owed offsite replica has waited, or `None` when
    /// nothing is owed.
    pub fn offsite_lag_secs(&self, now_utc: i64) -> Option<i64> {
        (self.offsite_owed > 0).then(|| {
            self.offsite_oldest_at_utc
                .map(|at| now_utc.saturating_sub(at).max(0))
                .unwrap_or(0)
        })
    }

    pub fn is_current(&self, endpoint: &str) -> bool {
        self.current_endpoints
            .iter()
            .any(|candidate| candidate.trim_end_matches('/') == endpoint.trim_end_matches('/'))
    }

    pub fn last_receipt_at(&self, endpoint: &str) -> Option<i64> {
        self.last_receipt_at_by_endpoint
            .get(endpoint)
            .copied()
            .or_else(|| {
                self.last_receipt_at_by_endpoint
                    .iter()
                    .find(|(candidate, _)| {
                        candidate.trim_end_matches('/') == endpoint.trim_end_matches('/')
                    })
                    .map(|(_, at)| *at)
            })
    }
}

#[derive(Debug, Clone)]
pub struct OperatorHealthItem {
    pub endpoint: String,
    pub online: bool,
    pub latency_ms: u64,
    /// Recent successful probe samples; `latency_ms` is their median.
    /// Cleared on probe failure so recovery starts from a fresh baseline.
    pub latency_window: VecDeque<u64>,
    pub operator_id: String,
    pub retention_policy: Option<String>,
    /// Build metadata reported by the operator's public `/v1/info`.
    pub binary_version: Option<String>,
    pub build_sha: Option<String>,
    /// Operator receipt suite (`legacy` or `hybrid`); absent on pre-1.0.39.
    pub receipt_suite: Option<String>,
    /// Short diagnostic retained for the operator table when a probe fails.
    /// Keeping this separate from `online` prevents a timeout from looking
    /// like a generic/offline state with no actionable explanation.
    pub last_error: Option<String>,
}

/// How a FastCDC chunk boundary was decided by the real chunker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryKind {
    /// Cut inside the avg_size window: the boundary hash satisfies mask_s.
    MaskS,
    /// Cut past avg_size: the boundary hash satisfies mask_l.
    MaskL,
    /// No mask matched: forced cut at max_chunk (the size cap, or the end of
    /// input when fewer than max_size bytes remain).
    ForcedMax,
    /// Final remainder chunk (at most min_size bytes): no boundary decision.
    Tail,
}

impl BoundaryKind {
    pub fn label(self) -> &'static str {
        match self {
            BoundaryKind::MaskS => "S",
            BoundaryKind::MaskL => "L",
            BoundaryKind::ForcedMax => "max",
            BoundaryKind::Tail => "tail",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FastCdcTuiChunk {
    pub index: usize,
    pub offset: usize,
    pub length: usize,
    pub cid_hex: String,
    /// The actual Gear rolling-hash state at the cut point (replicated from
    /// the chunker recurrence), or "—" for tail chunks where no boundary
    /// decision was made.
    pub gear_fingerprint: String,
    pub boundary: BoundaryKind,
    pub entropy: f64,
    pub is_duplicate: bool,
}

#[derive(Debug, Clone)]
pub struct FastCdcTuiMetrics {
    pub source_name: String,
    pub profile: String,
    pub total_bytes: usize,
    pub total_chunks: usize,
    pub unique_chunks: usize,
    pub duplicate_chunks: usize,
    pub saved_bytes: usize,
    pub dedup_savings_pct: f64,
}

#[derive(Debug, Clone)]
pub struct SlotReadiness {
    pub ready: bool,
    pub detail: String,
}

impl SlotReadiness {
    fn missing() -> Self {
        Self {
            ready: false,
            detail: "no token".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HardwareTokenTuiStatus {
    pub readers: Vec<String>,
    pub token_attached: bool,
    pub probing: bool,
    pub token_label: Option<String>,
    pub slot_9c_ready: bool,
    pub slot_9d_ready: bool,
    pub slot_9c_detail: Option<String>,
    pub slot_9d_detail: Option<String>,
    pub last_error: Option<String>,
}

/// Outcome of a blocking PC/SC probe: responsive PIV token plus per-slot
/// metadata reads. Slots report ready only when the token answers a metadata
/// query with a non-empty public key.
#[derive(Debug, Clone)]
pub struct TokenProbeOutcome {
    pub readers: Vec<String>,
    pub attached: bool,
    pub token_label: Option<String>,
    pub slot_9c: SlotReadiness,
    pub slot_9d: SlotReadiness,
    pub error: Option<String>,
}

/// Point-in-time explorer fetch: cluster telemetry plus the signed checkpoint
/// feed, collected off the UI loop.
#[derive(Debug, Clone)]
pub struct ExplorerSnapshot {
    pub observed_at: String,
    pub operators: Vec<ExplorerOperatorRow>,
    pub feed_configured: bool,
    pub checkpoints: Vec<ExplorerCheckpointRow>,
    pub feed_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ObjectProbeOutcome {
    pub result: Option<ExplorerObjectResult>,
    pub status: String,
    pub level: StatusLevel,
}

#[derive(Debug, Clone)]
pub struct UpdateCheckOutcome {
    pub manual: bool,
    pub pending: Option<crate::PendingUpdate>,
    pub current: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum UpdateApplyOutcome {
    Installed,
    PendingRestart,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct InspectionOutput {
    pub metrics: FastCdcTuiMetrics,
    pub chunks: Vec<FastCdcTuiChunk>,
}

#[derive(Debug, Clone)]
pub enum InspectError {
    TooLarge(u64),
    Unreadable(String),
}

/// Completion values for background tasks. Every network call, blocking PC/SC
/// probe, and file inspection runs inside `TuiApp::tasks`; the event loop
/// drains these each tick and applies them via `apply_task_out`, so input and
/// rendering never stall on I/O.
pub(crate) enum TuiTaskOut {
    ChainExplored(Result<ChainExplorer, String>),
    OperatorsPolled {
        endpoints: Vec<String>,
        probes: Vec<OperatorProbeResult>,
    },
    ExplorerRefreshed(ExplorerSnapshot),
    ObjectProbed(ObjectProbeOutcome),
    TokenProbed(TokenProbeOutcome),
    PushFinished(Result<String, String>),
    AnchorFinished(Result<String, String>),
    TrackFinished(Result<String, String>),
    PullFinished(Result<String, String>),
    RestoreFinished(Result<String, String>),
    DiffFinished(Result<TuiDiffOutput, String>),
    UpdateChecked(UpdateCheckOutcome),
    UpdateApplied {
        tag: String,
        pending: Option<crate::PendingUpdate>,
        outcome: UpdateApplyOutcome,
    },
    Inspected {
        index: usize,
        result: Result<InspectionOutput, InspectError>,
    },
}

/// Tables with keyboard navigation and scroll windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTable {
    Files,
    Snapshots,
    Chunks,
    Checkpoints,
    Operators,
    DiffLines,
}

/// Destructive or expensive action awaiting explicit confirmation. Single-key
/// presses for `anchor` (CipherChain commitment), `untrack` (stops
/// future snapshots), `pull` (rewrites working files), `restore` (rewrites
/// working files), and `logout` (revokes the local session) stage a
/// `ConfirmAction` instead of executing; the confirm modal resolves it with
/// `[y]/[Enter]` or drops it with `[n]/[Esc]`.
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    /// Anchor the active head commitment to CipherChain (sovereign, zero-gas).
    Anchor,
    /// Untrack a file: future snapshots skip it, existing snapshots keep it.
    Untrack { path: String },
    /// Pull the latest operator snapshot into the working files.
    /// Runs with `force=false`, so local modifications abort instead of
    /// being overwritten (CLI `--force` remains the explicit override).
    Pull,
    /// Restore a snapshot's confidential files into the working directory.
    /// Overwrites tracked files that differ, so it never fires on a bare key.
    Restore { snapshot_id_hex: String },
    /// Revoke the local account session.
    Logout,
}

/// Cache key for the FastCDC inspector: same path, size, and mtime means the
/// same bytes were already chunked, so navigation back is free.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InspectCacheKey {
    path: PathBuf,
    size: u64,
    mtime: Option<SystemTime>,
}

#[derive(Debug, Clone, Default)]
pub struct ExplorerOperatorRow {
    pub display_name: String,
    pub operator_id: String,
    pub region: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub identity: String,
    /// Short probe diagnostic for the cluster card when unreachable.
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExplorerCheckpointRow {
    pub network: String,
    pub commitment_hex: String,
    pub tx_hash_hex: Option<String>,
    pub finality_status: String,
    pub confirmations: Option<u64>,
    pub published_at_utc: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExplorerReplicaRow {
    pub endpoint: String,
    pub operator_id: Option<String>,
    pub status: String,
    pub latency_ms: u64,
    pub size_bytes: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExplorerObjectResult {
    pub cid_hex: String,
    pub present: usize,
    pub checked: usize,
    pub required: usize,
    pub satisfied: bool,
    pub replicas: Vec<ExplorerReplicaRow>,
}

/// One rendered diff line plus its severity for color mapping.
#[derive(Debug, Clone)]
pub struct TuiDiffLine {
    pub text: String,
    pub level: DiffLineLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLineLevel {
    Header,
    FileHeader,
    Added,
    Removed,
    Modified,
    Summary,
    Note,
}

/// Rendered diff output: title (`old → new`) plus scrollable lines.
#[derive(Debug, Clone)]
pub struct TuiDiffOutput {
    pub title: String,
    pub lines: Vec<TuiDiffLine>,
}

/// Upper bound for the diff modal: a pathological file could otherwise
/// flood the scroll buffer. The excess is reported, never silently dropped.
pub const MAX_DIFF_LINES: usize = 1500;

/// Flattens a masked [`DiffReport`] into scrollable display lines. Values
/// arrive already masked (`reveal=false`), so the TUI never handles raw
/// secrets here; file paths are sanitized at render time (`ui.rs`).
pub fn diff_display_lines(report: &DiffReport) -> Vec<TuiDiffLine> {
    let mut lines = vec![TuiDiffLine {
        text: format!("{} → {}", report.old_source, report.new_source),
        level: DiffLineLevel::Header,
    }];
    if !report.has_changes() {
        lines.push(TuiDiffLine {
            text: "No changes detected. Files are identical.".into(),
            level: DiffLineLevel::Note,
        });
        return lines;
    }
    for file in &report.files {
        if file.added_count == 0 && file.removed_count == 0 && file.modified_count == 0 {
            continue;
        }
        lines.push(TuiDiffLine {
            text: format!(
                "{} (+{} ~{} -{})",
                file.file_path, file.added_count, file.modified_count, file.removed_count
            ),
            level: DiffLineLevel::FileHeader,
        });
        for entry in &file.entries {
            let line = match &entry.change {
                ChangeType::Added { value } => {
                    let body = if file.is_dotenv {
                        format!("{} = {}", entry.key, value)
                    } else {
                        value.clone()
                    };
                    Some((format!("+ {body}"), DiffLineLevel::Added))
                }
                ChangeType::Removed { value } => {
                    let body = if file.is_dotenv {
                        format!("{} = {}", entry.key, value)
                    } else {
                        value.clone()
                    };
                    Some((format!("- {body}"), DiffLineLevel::Removed))
                }
                ChangeType::Modified {
                    old_value,
                    new_value,
                } => {
                    let body = if file.is_dotenv {
                        format!("{}: {} -> {}", entry.key, old_value, new_value)
                    } else {
                        format!("{} -> {}", old_value, new_value)
                    };
                    Some((format!("~ {body}"), DiffLineLevel::Modified))
                }
                ChangeType::Unchanged { .. } => None,
            };
            if let Some((text, level)) = line {
                lines.push(TuiDiffLine { text, level });
            }
        }
    }
    lines.push(TuiDiffLine {
        text: format!(
            "Summary: {} addition(s), {} modification(s), {} removal(s)",
            report.total_added, report.total_modified, report.total_removed
        ),
        level: DiffLineLevel::Summary,
    });
    lines.push(TuiDiffLine {
        text: "Secret values are masked. Full values never leave the vault manifest.".into(),
        level: DiffLineLevel::Note,
    });
    if lines.len() > MAX_DIFF_LINES {
        let total = lines.len();
        lines.truncate(MAX_DIFF_LINES);
        lines.push(TuiDiffLine {
            text: format!(
                "… and {} more line(s). Diff a single file from the Files tab to narrow it.",
                total - MAX_DIFF_LINES
            ),
            level: DiffLineLevel::Note,
        });
    }
    lines
}

pub struct TuiApp {
    pub active_tab: TuiTab,
    /// Selected visual palette. The renderer reads this on every frame; the
    /// choice lasts for the session and never changes security behavior.
    pub theme: TuiTheme,
    pub should_quit: bool,
    pub status_message: String,
    pub status_level: StatusLevel,
    pub last_status_update: Instant,
    /// 50 ms UI tick. Renderers derive restrained motion (live pulse, tab
    /// underline, header shimmer) from this; no layout depends on it.
    pub anim_tick: u64,

    // Vault metadata
    pub is_initialized: bool,
    /// True once a vault load has actually been attempted (distinguishes
    /// "no vault here" from a freshly constructed, never-refreshed app).
    pub load_attempted: bool,
    pub vault_id_hex: String,
    /// Suite selected by the vault genesis; None when the vault is absent or unreadable.
    pub vault_suite: Option<Suite>,
    pub active_epoch: u64,
    pub head_cid_hex: String,
    pub(crate) backup_status: Option<BackupStatus>,
    pub recovery_signing_pk_hex: String,
    pub recovery_locator_hex: String,

    // Optional account/session identity. The TUI never handles hosted vault
    // plaintext; it only reports and controls the local OS-protected account
    // session used by device-bound vault operations.
    pub account_configured: bool,
    pub account_id: String,
    pub account_authenticated: bool,
    pub account_session_device_id: Option<String>,
    pub account_session_expires_at_utc: Option<u64>,

    // Collections
    pub tracked_files: Vec<TrackedFileItem>,
    pub file_table_index: usize,
    pub file_scroll: usize,
    pub file_visible: usize,

    pub snapshots: Vec<SnapshotItem>,
    pub snapshot_table_index: usize,
    pub snapshot_scroll: usize,
    pub snapshot_visible: usize,

    /// Local activity log (PUSH_OK, WATCH_SYNC_OK, recovery drills, ...).
    /// Read-only analytics input; never contains secret values.
    pub activity: Vec<ActivityEntry>,

    pub operators: Vec<OperatorHealthItem>,
    /// Region labels from `CIPHERVAULT_OPERATOR_REGIONS` (endpoint -> region).
    pub operator_regions: BTreeMap<String, String>,
    /// The storage pool's own placement model, so the scope column shows the
    /// read preference the client actually applies.
    pub operator_topology: ciphervault_storage::OperatorTopology,
    /// Latest server-reported processing time (`Server-Timing: app;dur=...`).
    pub operator_server_ms: BTreeMap<String, f64>,
    /// Local pending-upload backlog and last confirmed replication.
    pub replication: ReplicationHealth,
    pub operator_table_index: usize,
    operator_http: reqwest::Client,
    /// Completed operator polls. Zero means no probe result has landed yet,
    /// so the UI reports "probing" instead of mislabeling operators offline.
    pub polls_completed: u64,

    // FastCDC inspector
    pub fastcdc_metrics: Option<FastCdcTuiMetrics>,
    pub fastcdc_chunks: Vec<FastCdcTuiChunk>,
    pub chunk_table_index: usize,
    pub chunk_scroll: usize,
    pub chunk_visible: usize,
    /// Explains an empty inspector (file too large, unreadable) so the tab
    /// never blames "no tracked files" for a cap skip.
    pub fastcdc_notice: Option<String>,
    inspect_cache_key: Option<InspectCacheKey>,

    // Token
    pub token_status: HardwareTokenTuiStatus,

    // Network explorer (mirrors the public web explorer: cluster telemetry,
    // checkpoint feed, and presence-only object quorum lookup)
    pub explorer_observed_at: String,
    pub explorer_operators: Vec<ExplorerOperatorRow>,
    pub explorer_checkpoints: Vec<ExplorerCheckpointRow>,
    pub explorer_checkpoint_index: usize,
    pub explorer_checkpoint_scroll: usize,
    pub explorer_checkpoint_visible: usize,
    pub explorer_feed_configured: bool,
    pub explorer_object: Option<ExplorerObjectResult>,

    // Background tasks plus one in-flight guard per task kind so keypresses
    // and poll ticks never stack duplicate work.
    tasks: JoinSet<TuiTaskOut>,
    pub poll_in_flight: bool,
    pub explorer_in_flight: bool,
    pub token_in_flight: bool,
    pub object_probe_in_flight: bool,
    pub push_in_flight: bool,
    pub anchor_in_flight: bool,
    /// Set while a track-file request runs off the event loop, so rapid
    /// `[t]` submits never stack duplicate store writes.
    pub track_in_flight: bool,
    pub update_in_flight: bool,
    pub inspect_in_flight: Option<usize>,

    // Self-update (shared engine with `ciphervault update`)
    pub update_check_done: bool,
    pub update_pending: Option<crate::PendingUpdate>,
    pub show_update_modal: bool,
    pub update_in_progress: bool,

    // Modal dialogs
    pub show_track_modal: bool,
    pub track_input_buffer: String,
    pub show_explorer_search_modal: bool,
    pub explorer_search_buffer: String,
    pub(crate) show_chain_explorer: bool,
    pub(crate) chain_explorer: Option<Result<ChainExplorer, String>>,
    pub(crate) chain_index: usize,
    pub(crate) chain_loading: bool,
    pub show_help: bool,
    /// Vertical scroll offset for the keyboard reference. The help overlay is
    /// taller than a small terminal, so it must never trap later shortcuts.
    pub help_scroll: usize,
    /// Global finder over files, history, operators, and activity.
    pub show_search: bool,
    pub search_buffer: String,
    pub search_hits: Vec<SearchHit>,
    pub search_index: usize,
    /// Searchable action menu (`:` or Ctrl+K). Commands are descriptions
    /// first, shortcuts second, so they remain usable without memorisation.
    pub show_command_palette: bool,
    pub command_buffer: String,
    pub command_index: usize,
    pub show_snapshot_modal: bool,
    /// Pending destructive/expensive action staged by `[a]`/`[x]`.
    /// While `Some`, the confirm modal owns `[y]/[Enter]/[n]/[Esc]`
    /// and no other action key executes.
    pub confirm_action: Option<ConfirmAction>,

    // Background polling
    pub last_poll: Instant,
    pub poll_interval: Duration,
    /// Set by manual refresh ([r]): the next operator-poll completion reports
    /// its result on the status line instead of staying silent.
    pub refresh_echo: bool,
    /// Set while a remote pull runs off the event loop, so rapid `[d]`/`[D]`
    /// presses never stack duplicate pull work.
    pub pull_in_flight: bool,
    /// Set while a snapshot restore runs off the event loop (`cmd_restore`
    /// is synchronous file I/O, so it must never run on the input thread).
    pub restore_in_flight: bool,
    /// Set while a diff computation runs off the event loop (manifest
    /// decryption plus working-tree reads).
    pub diff_in_flight: bool,
    /// Scrollable masked diff viewer state.
    pub show_diff_modal: bool,
    pub diff_title: String,
    pub diff_lines: Vec<TuiDiffLine>,
    pub diff_scroll: usize,
    pub diff_visible: usize,
    /// First `[q]` while a mutation is in flight arms this instead of
    /// quitting; a second `[q]` within the window confirms. Cleared when the
    /// in-flight mutations complete (see `apply_task_out`).
    pub quit_armed_at: Option<Instant>,
}

impl TuiApp {
    pub fn new(poll_interval: Duration) -> Self {
        let mut app = Self {
            active_tab: TuiTab::Overview,
            theme: TuiTheme::Quiet,
            should_quit: false,
            status_message: "Ready. [?] Help · [:] Commands · [T] Theme · [Tab/1-8] Tabs".into(),
            status_level: StatusLevel::Info,
            last_status_update: Instant::now(),
            anim_tick: 0,

            is_initialized: false,
            load_attempted: false,
            vault_id_hex: "Not Initialized".into(),
            vault_suite: None,
            active_epoch: 0,
            head_cid_hex: "None".into(),
            backup_status: None,
            recovery_signing_pk_hex: "None".into(),
            recovery_locator_hex: "None".into(),

            account_configured: false,
            account_id: "Not configured".into(),
            account_authenticated: false,
            account_session_device_id: None,
            account_session_expires_at_utc: None,

            tracked_files: Vec::new(),
            file_table_index: 0,
            file_scroll: 0,
            file_visible: 10,

            snapshots: Vec::new(),
            snapshot_table_index: 0,
            snapshot_scroll: 0,
            snapshot_visible: 10,

            activity: Vec::new(),

            operators: Vec::new(),
            operator_regions: BTreeMap::new(),
            operator_topology: ciphervault_storage::OperatorTopology::default(),
            operator_server_ms: BTreeMap::new(),
            replication: ReplicationHealth::default(),
            operator_table_index: 0,
            operator_http: build_operator_http_client(),
            polls_completed: 0,

            fastcdc_metrics: None,
            fastcdc_chunks: Vec::new(),
            chunk_table_index: 0,
            chunk_scroll: 0,
            chunk_visible: 10,
            fastcdc_notice: None,
            inspect_cache_key: None,

            token_status: HardwareTokenTuiStatus {
                readers: Vec::new(),
                token_attached: false,
                probing: false,
                token_label: None,
                slot_9c_ready: false,
                slot_9d_ready: false,
                slot_9c_detail: None,
                slot_9d_detail: None,
                last_error: None,
            },

            explorer_observed_at: "Never".into(),
            explorer_operators: Vec::new(),
            explorer_checkpoints: Vec::new(),
            explorer_checkpoint_index: 0,
            explorer_checkpoint_scroll: 0,
            explorer_checkpoint_visible: 10,
            explorer_feed_configured: false,
            explorer_object: None,

            tasks: JoinSet::new(),
            poll_in_flight: false,
            explorer_in_flight: false,
            token_in_flight: false,
            object_probe_in_flight: false,
            push_in_flight: false,
            anchor_in_flight: false,
            track_in_flight: false,
            update_in_flight: false,
            inspect_in_flight: None,

            update_check_done: false,
            update_pending: None,
            show_update_modal: false,
            update_in_progress: false,

            show_track_modal: false,
            track_input_buffer: String::new(),
            show_explorer_search_modal: false,
            explorer_search_buffer: String::new(),
            show_chain_explorer: false,
            chain_explorer: None,
            chain_index: 0,
            chain_loading: false,
            show_help: false,
            help_scroll: 0,
            show_search: false,
            search_buffer: String::new(),
            search_hits: Vec::new(),
            search_index: 0,
            show_command_palette: false,
            command_buffer: String::new(),
            command_index: 0,
            show_snapshot_modal: false,
            confirm_action: None,

            last_poll: Instant::now() - poll_interval, // trigger immediate poll
            poll_interval,
            refresh_echo: false,
            pull_in_flight: false,
            restore_in_flight: false,
            diff_in_flight: false,
            show_diff_modal: false,
            diff_title: "No diff computed yet.".into(),
            diff_lines: Vec::new(),
            diff_scroll: 0,
            diff_visible: 10,
            quit_armed_at: None,
        };

        app.refresh_local_state();
        app
    }

    pub fn set_status(&mut self, message: impl Into<String>, level: StatusLevel) {
        self.status_message = message.into();
        self.status_level = level;
        self.last_status_update = Instant::now();
    }

    pub fn next_tab(&mut self) {
        let current_idx = self.active_tab as usize;
        self.active_tab = TuiTab::from_index(current_idx + 1);
    }

    pub fn previous_tab(&mut self) {
        let current_idx = self.active_tab as usize;
        let next_idx = if current_idx == 0 { 7 } else { current_idx - 1 };
        self.active_tab = TuiTab::from_index(next_idx);
    }

    pub fn switch_tab(&mut self, tab: TuiTab) {
        self.active_tab = tab;
    }

    pub fn cycle_theme(&mut self) {
        self.theme = self.theme.next();
        self.set_status(
            format!(
                "Theme: {} · {}",
                self.theme.name(),
                self.theme.description()
            ),
            StatusLevel::Info,
        );
    }

    /// Opens the global finder. Empty queries deliberately show every object
    /// so a non-technical user can browse without knowing a search term.
    pub fn open_search(&mut self) {
        self.show_search = true;
        self.search_buffer.clear();
        self.search_index = 0;
        self.refresh_search_hits();
    }

    pub fn close_search(&mut self) {
        self.show_search = false;
        self.search_buffer.clear();
        self.search_hits.clear();
        self.search_index = 0;
    }

    pub fn search_input(&mut self, character: char) {
        if self.search_buffer.chars().count() < 80 {
            self.search_buffer.push(character);
            self.search_index = 0;
            self.refresh_search_hits();
        }
    }

    pub fn search_backspace(&mut self) {
        self.search_buffer.pop();
        self.search_index = 0;
        self.refresh_search_hits();
    }

    pub fn search_step(&mut self, forward: bool) {
        let len = self.search_hits.len();
        if len == 0 {
            self.search_index = 0;
            return;
        }
        self.search_index = if forward {
            (self.search_index + 1) % len
        } else if self.search_index == 0 {
            len - 1
        } else {
            self.search_index - 1
        };
    }

    pub fn refresh_search_hits(&mut self) {
        let query = self.search_buffer.trim().to_lowercase();
        let mut hits = Vec::new();
        let matches = |value: &str| query.is_empty() || value.to_lowercase().contains(&query);

        for (index, file) in self.tracked_files.iter().enumerate() {
            let state = if file.exists_on_disk {
                "present"
            } else {
                "missing"
            };
            let haystack = format!(
                "{} {} {} {state}",
                file.path, file.file_id_hex, file.size_bytes
            );
            if matches(&haystack) {
                hits.push(SearchHit {
                    kind: "FILE",
                    title: file.path.clone(),
                    detail: format!("{} bytes · {} · {state}", file.size_bytes, file.file_id_hex),
                    target: SearchTarget::File(index),
                });
            }
        }
        for (index, snapshot) in self.snapshots.iter().enumerate() {
            let state = if snapshot.is_head { "HEAD" } else { "commit" };
            let haystack = format!(
                "{} {} {} {} {state}",
                snapshot.snapshot_id_hex,
                snapshot.parent_id_hex,
                snapshot.message,
                snapshot.timestamp_rfc3339
            );
            if matches(&haystack) {
                hits.push(SearchHit {
                    kind: "SNAPSHOT",
                    title: snapshot.snapshot_id_hex.clone(),
                    detail: format!("{} · {}", snapshot.timestamp_rfc3339, snapshot.message),
                    target: SearchTarget::Snapshot(index),
                });
            }
        }
        for (index, operator) in self.operators.iter().enumerate() {
            let status = if operator.online { "online" } else { "offline" };
            let suite = operator.receipt_suite.as_deref().unwrap_or("unknown");
            let haystack = format!(
                "{} {} {} {status} {suite} {}",
                operator.operator_id,
                operator.endpoint,
                operator.binary_version.as_deref().unwrap_or(""),
                operator.build_sha.as_deref().unwrap_or("")
            );
            if matches(&haystack) {
                hits.push(SearchHit {
                    kind: "OPERATOR",
                    title: operator.operator_id.clone(),
                    detail: format!(
                        "{} · {status} · {}ms · {suite}",
                        operator.endpoint, operator.latency_ms
                    ),
                    target: SearchTarget::Operator(index),
                });
            }
        }
        for entry in &self.activity {
            let haystack = format!("{} {}", entry.event_type, entry.summary);
            if matches(&haystack) {
                hits.push(SearchHit {
                    kind: "ACTIVITY",
                    title: entry.event_type.clone(),
                    detail: entry.summary.clone(),
                    target: SearchTarget::Activity,
                });
            }
        }
        hits.truncate(60);
        self.search_hits = hits;
        if self.search_index >= self.search_hits.len() {
            self.search_index = self.search_hits.len().saturating_sub(1);
        }
    }

    pub fn apply_search_hit(&mut self) {
        let Some(hit) = self.search_hits.get(self.search_index) else {
            return;
        };
        let target = hit.target;
        let title = hit.title.clone();
        self.close_search();
        match target {
            SearchTarget::File(index) => {
                self.active_tab = TuiTab::Files;
                self.file_table_index = index;
                self.file_scroll = scroll_offset_for(
                    self.file_scroll,
                    self.file_table_index,
                    self.tracked_files.len(),
                    self.file_visible,
                );
                self.set_status(format!("File: {title}"), StatusLevel::Info);
            }
            SearchTarget::Snapshot(index) => {
                self.active_tab = TuiTab::Snapshots;
                self.snapshot_table_index = index;
                self.snapshot_scroll = scroll_offset_for(
                    self.snapshot_scroll,
                    self.snapshot_table_index,
                    self.snapshots.len(),
                    self.snapshot_visible,
                );
                self.set_status(format!("Snapshot: {title}"), StatusLevel::Info);
            }
            SearchTarget::Operator(index) => {
                self.active_tab = TuiTab::Operators;
                self.operator_table_index = index;
                self.set_status(format!("Operator: {title}"), StatusLevel::Info);
            }
            SearchTarget::Activity => {
                self.active_tab = TuiTab::Activity;
                self.set_status("Opened Activity analytics.", StatusLevel::Info);
            }
        }
    }

    pub fn open_command_palette(&mut self) {
        self.show_command_palette = true;
        self.command_buffer.clear();
        self.command_index = 0;
    }

    pub fn close_command_palette(&mut self) {
        self.show_command_palette = false;
        self.command_buffer.clear();
        self.command_index = 0;
    }

    pub fn command_items(&self) -> Vec<CommandItem> {
        let query = self.command_buffer.trim().to_lowercase();
        COMMANDS
            .iter()
            .copied()
            .filter(|item| {
                query.is_empty()
                    || format!("{} {} {}", item.title, item.detail, item.shortcut)
                        .to_lowercase()
                        .contains(&query)
            })
            .collect()
    }

    pub fn command_input(&mut self, character: char) {
        if self.command_buffer.chars().count() < 60 {
            self.command_buffer.push(character);
            self.command_index = 0;
        }
    }

    pub fn command_backspace(&mut self) {
        self.command_buffer.pop();
        self.command_index = 0;
    }

    pub fn command_step(&mut self, forward: bool) {
        let len = self.command_items().len();
        if len == 0 {
            self.command_index = 0;
            return;
        }
        self.command_index = if forward {
            (self.command_index + 1) % len
        } else if self.command_index == 0 {
            len - 1
        } else {
            self.command_index - 1
        };
    }

    pub fn run_selected_command(&mut self) {
        let items = self.command_items();
        let Some(item) = items.get(self.command_index).copied() else {
            self.close_command_palette();
            self.set_status("No matching command.", StatusLevel::Warning);
            return;
        };
        self.close_command_palette();
        match item.action {
            CommandAction::Push => self.spawn_push(),
            CommandAction::PullDryRun => self.spawn_pull(true),
            CommandAction::Pull => self.request_pull_confirm(),
            CommandAction::Anchor => self.request_anchor_confirm(),
            CommandAction::Track => {
                self.show_track_modal = true;
                self.track_input_buffer.clear();
            }
            CommandAction::Untrack => self.untrack_selected_file(),
            CommandAction::Refresh => {
                self.set_status("Refreshing local state and operators...", StatusLevel::Info);
                self.refresh_local_state();
                self.spawn_operator_poll();
                self.spawn_explorer_refresh();
            }
            CommandAction::Search => self.open_search(),
            CommandAction::Theme => self.cycle_theme(),
            CommandAction::Help => {
                self.help_scroll = 0;
                self.show_help = true;
            }
            CommandAction::Diff => self.spawn_diff_for_context(),
            CommandAction::Restore => self.request_restore_confirm(),
            CommandAction::SignIn => self.login_local_account(),
            CommandAction::SignOut => self.request_logout_confirm(),
            CommandAction::Update => self.spawn_update_check(true),
            CommandAction::Tab(tab) => {
                self.switch_tab(tab);
                match tab {
                    TuiTab::HardwareToken => self.spawn_token_probe(),
                    TuiTab::Explorer => self.spawn_explorer_refresh(),
                    _ => {}
                }
            }
        }
    }

    pub fn refresh_local_state(&mut self) {
        self.load_attempted = true;
        self.backup_status = None;
        self.refresh_account_state();
        let store_result = crate::get_vault_store();
        match store_result {
            Ok(store) => {
                self.is_initialized = true;
                self.vault_suite = store.suite().ok();
                if let Ok(id) = store.get_vault_id() {
                    self.vault_id_hex = hex::encode(id);
                }
                if let Ok((_dev_id, _, _counter, epoch)) = store.get_device_state() {
                    self.active_epoch = epoch;
                }
                if let Ok(head_opt) = store.get_active_head() {
                    let head_cid = head_opt
                        .as_ref()
                        .and_then(|head| <&[u8; 32]>::try_from(head.snapshot_id.as_slice()).ok());
                    self.backup_status = BackupStatus::load(&store, head_cid).ok();
                    self.head_cid_hex = head_cid
                        .map(hex::encode)
                        .unwrap_or_else(|| "Genesis (No commits)".into());
                }
                if let Ok(desc) = store.get_recovery_descriptors() {
                    self.recovery_signing_pk_hex = hex::encode(desc.0);
                    self.recovery_locator_hex = hex::encode(desc.2);
                }

                // Tracked files
                if let Ok(files) = store.list_tracked_files() {
                    self.tracked_files = files
                        .into_iter()
                        .map(|(p, file_id)| {
                            let exists = p.exists();
                            let size = if exists {
                                fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                            } else {
                                0
                            };
                            TrackedFileItem {
                                path: p.to_string_lossy().replace('\\', "/"),
                                size_bytes: size,
                                file_id_hex: hex::encode(&file_id[..4]),
                                exists_on_disk: exists,
                            }
                        })
                        .collect();
                }

                // Snapshots DAG
                if let Ok(snaps) = store.list_snapshots() {
                    let head_cid_hex = self.head_cid_hex.clone();
                    self.snapshots = snaps
                        .into_iter()
                        .map(|s| {
                            let id_hex = hex::encode(&s.snapshot_id);
                            let parent_hex = if s.parent_snapshot_ids.is_empty() {
                                "Genesis".to_string()
                            } else {
                                s.parent_snapshot_ids
                                    .iter()
                                    .map(|p| hex::encode(&p[..p.len().min(4)]))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            let dt = chrono::DateTime::from_timestamp(
                                s.advisory_timestamp_utc as i64,
                                0,
                            )
                            .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                            .unwrap_or_else(|| "Unknown".into());
                            let is_h = id_hex == head_cid_hex;
                            SnapshotItem {
                                snapshot_id_hex: id_hex,
                                parent_id_hex: parent_hex,
                                message: format!(
                                    "Epoch #{} (Counter: {}, Manifest: {} B)",
                                    s.epoch, s.device_counter, s.encrypted_manifest_len
                                ),
                                timestamp_rfc3339: dt,
                                // Encrypted manifest: per-snapshot file count is
                                // unknown without decrypting (see SnapshotItem).
                                files_count: None,
                                is_head: is_h,
                            }
                        })
                        .collect();
                }

                // Local activity is the analytics source of truth for pushes,
                // watcher syncs, recovery drills, and key backups. It is local,
                // bounded, and contains only summaries and snapshot IDs.
                self.activity.clear();
                if let Ok(entries) = store.list_activity(5000) {
                    self.activity = entries;
                }
                self.replication = load_replication_health(&store);
            }
            Err(_) => {
                self.is_initialized = false;
                self.vault_suite = None;
                self.activity.clear();
                self.replication = ReplicationHealth::default();
                self.vault_id_hex = "Not Initialized (Run 'ciphervault init')".into();
            }
        }

        // Reuse the CLI's canonical operator resolution so the TUI honors
        // CIPHERVAULT_OPERATORS, the vault-local config, and the production
        // defaults in exactly the same order as push/audit/repair commands.
        let configured_ops = crate::get_configured_operators();
        self.operator_regions = crate::get_configured_operator_regions()
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        self.operator_topology = ciphervault_storage::OperatorTopology::from_env();
        let endpoints_changed = self.operators.len() != configured_ops.len()
            || self
                .operators
                .iter()
                .zip(configured_ops.iter())
                .any(|(current, configured)| current.endpoint != *configured);
        if endpoints_changed {
            self.operators = configured_ops
                .into_iter()
                .map(|endpoint| OperatorHealthItem {
                    endpoint,
                    online: false,
                    latency_ms: 0,
                    latency_window: VecDeque::new(),
                    operator_id: "--".into(),
                    retention_policy: None,
                    binary_version: None,
                    build_sha: None,
                    receipt_suite: None,
                    last_error: None,
                })
                .collect();
            self.operator_server_ms.clear();
        }
        if self.operator_table_index >= self.operators.len() {
            self.operator_table_index = 0;
        }

        // Hardware token state refreshes in a background task: PC/SC calls
        // block and must never run on the event loop.
        self.spawn_token_probe();
        self.clamp_table_indices();

        // Inspect the selected tracked file for FastCDC (cache-aware; the
        // chunking itself runs in a background task).
        self.request_inspection();
    }

    /// Classifies an operator for read-preference display with the storage
    /// pool's own [`ciphervault_storage::OperatorTopology`]: declared labels
    /// win, otherwise loopback/private endpoints are local. A fast public
    /// path is not promoted to regional here, because the pool would not
    /// prefer it either; declare it `regional=` to make it so.
    pub fn operator_scope(&self, op: &OperatorHealthItem) -> OperatorScope {
        use ciphervault_storage::OperatorTier;
        match self.operator_topology.tier(&op.endpoint) {
            OperatorTier::Local | OperatorTier::Lan => OperatorScope::Local,
            OperatorTier::Regional => OperatorScope::Regional,
            OperatorTier::Offsite if op.online => OperatorScope::Offsite,
            OperatorTier::Offsite => OperatorScope::Unknown,
        }
    }

    /// Lowest-ranked healthy endpoint: local, then regional, then offsite.
    /// Ties use the pooled median latency, then configured order.
    pub fn preferred_operator_index(&self) -> Option<usize> {
        self.operators
            .iter()
            .enumerate()
            .filter(|(_, op)| op.online)
            .min_by_key(|(index, op)| (self.operator_scope(op).rank(), op.latency_ms, *index))
            .map(|(index, _)| index)
    }

    pub fn is_preferred_operator(&self, index: usize) -> bool {
        self.preferred_operator_index() == Some(index)
    }

    /// Clamps every navigable table index and scroll offset after the
    /// underlying collections change size.
    pub fn clamp_table_indices(&mut self) {
        if self.file_table_index >= self.tracked_files.len() {
            self.file_table_index = 0;
        }
        if self.snapshot_table_index >= self.snapshots.len() {
            self.snapshot_table_index = 0;
        }
        if self.chunk_table_index >= self.fastcdc_chunks.len() {
            self.chunk_table_index = 0;
        }
        if self.explorer_checkpoint_index >= self.explorer_checkpoints.len() {
            self.explorer_checkpoint_index = 0;
        }
        if self.operator_table_index >= self.operators.len() {
            self.operator_table_index = 0;
        }
        self.file_scroll = scroll_offset_for(
            self.file_scroll,
            self.file_table_index,
            self.tracked_files.len(),
            self.file_visible,
        );
        self.snapshot_scroll = scroll_offset_for(
            self.snapshot_scroll,
            self.snapshot_table_index,
            self.snapshots.len(),
            self.snapshot_visible,
        );
        self.chunk_scroll = scroll_offset_for(
            self.chunk_scroll,
            self.chunk_table_index,
            self.fastcdc_chunks.len(),
            self.chunk_visible,
        );
        self.explorer_checkpoint_scroll = scroll_offset_for(
            self.explorer_checkpoint_scroll,
            self.explorer_checkpoint_index,
            self.explorer_checkpoints.len(),
            self.explorer_checkpoint_visible,
        );
        self.diff_scroll = self.diff_scroll.min(self.diff_max_scroll());
    }

    fn refresh_account_state(&mut self) {
        let Ok(account) = AccountStore::open(None) else {
            self.account_configured = false;
            self.account_id = "Not configured".into();
            self.account_authenticated = false;
            self.account_session_device_id = None;
            self.account_session_expires_at_utc = None;
            return;
        };
        let session = account.session_status();
        self.account_configured = true;
        self.account_id = account.account_id().to_string();
        self.account_authenticated = session.authenticated;
        self.account_session_device_id = session.device_id_hex;
        self.account_session_expires_at_utc = session.expires_at_utc;
    }

    /// Unlock the local account key and establish a short-lived session. A
    /// linked vault binds the session to its current device identity; an
    /// unlinked account remains account-only until the vault is linked.
    pub fn login_local_account(&mut self) {
        let result = AccountStore::open(None).and_then(|account| {
            let device = crate::current_device_identity().ok();
            let device_id = device
                .as_ref()
                .and_then(|(vault_id, device_id, device_pk)| {
                    (account.is_vault_linked(vault_id)
                        && account.is_device_active(device_id, device_pk))
                    .then_some(device_id.as_str())
                });
            account.login(device_id)
        });
        match result {
            Ok(session) => {
                self.refresh_account_state();
                let binding = if session.device_id_hex.is_some() {
                    "device-bound"
                } else {
                    "account-only"
                };
                self.set_status(
                    format!("✓ Local account session established ({binding})."),
                    StatusLevel::Success,
                );
            }
            Err(error) => self.set_status(
                format!("Account sign-in failed: {error}"),
                StatusLevel::Error,
            ),
        }
    }

    pub fn logout_local_account(&mut self) {
        match AccountStore::open(None).and_then(|account| account.logout()) {
            Ok(()) => {
                self.refresh_account_state();
                self.set_status("✓ Local account session revoked.", StatusLevel::Success);
            }
            Err(error) => self.set_status(
                format!("Account sign-out failed: {error}"),
                StatusLevel::Error,
            ),
        }
    }

    /// Stages removal of the selected file behind a confirmation modal.
    /// A bare `[x]` press is too easy to hit while navigating; the modal
    /// states that existing snapshots keep their chunks. Confirm with
    /// `[y]/[Enter]`, cancel with `[n]/[Esc]`.
    pub fn untrack_selected_file(&mut self) {
        self.request_untrack_confirm();
    }

    /// Stages an untrack confirmation for the current Files selection.
    pub fn request_untrack_confirm(&mut self) {
        if self.tracked_files.is_empty() || self.file_table_index >= self.tracked_files.len() {
            self.set_status("No tracked file selected.", StatusLevel::Warning);
            return;
        }
        if self.active_tab != TuiTab::Files {
            self.set_status(
                "Switch to the Files tab to untrack a file.",
                StatusLevel::Info,
            );
            return;
        }
        let path = self.tracked_files[self.file_table_index].path.clone();
        self.confirm_action = Some(ConfirmAction::Untrack { path });
    }

    /// Stages an anchor confirmation. Anchoring submits an Arbitrum L2
    /// commitment (relayer/on-chain cost), so it never fires on a bare key.
    /// A repeated `[a]` while a confirm is pending just re-stages the same
    /// single action; an in-flight anchor reports instead of stacking.
    pub fn request_anchor_confirm(&mut self) {
        if self.anchor_in_flight {
            self.set_status("L2 anchor already running...", StatusLevel::Info);
            return;
        }
        self.confirm_action = Some(ConfirmAction::Anchor);
    }

    /// Resolves the staged confirmation. Single-shot: the staged action is
    /// always consumed, so a double-confirm cannot double-fire.
    pub fn confirm_pending(&mut self) {
        match self.confirm_action.take() {
            Some(ConfirmAction::Anchor) => self.spawn_anchor(),
            Some(ConfirmAction::Untrack { path }) => self.untrack_path(&path),
            Some(ConfirmAction::Pull) => self.spawn_pull(false),
            Some(ConfirmAction::Restore { snapshot_id_hex }) => self.spawn_restore(snapshot_id_hex),
            Some(ConfirmAction::Logout) => self.logout_local_account(),
            None => {}
        }
    }

    /// True while any local-state-mutating background task runs. Read-only
    /// probes (operator poll, token, explorer, object lookup, inspection,
    /// diff) never block quitting; only mutations arm the quit guard.
    pub fn any_mutation_in_flight(&self) -> bool {
        self.push_in_flight
            || self.anchor_in_flight
            || self.track_in_flight
            || self.pull_in_flight
            || self.restore_in_flight
            || self.update_in_progress
    }

    /// Quit request from `[q]`. Immediate when nothing mutating runs;
    /// otherwise the first press arms a 5 s two-stroke guard so a stray `[q]`
    /// cannot abandon a push/pull/track/anchor/update mid-flight.
    /// `Ctrl-C` stays an unconditional quit (see `events.rs`).
    pub fn request_quit(&mut self) {
        if !self.any_mutation_in_flight() {
            self.should_quit = true;
            return;
        }
        const QUIT_WINDOW: Duration = Duration::from_secs(5);
        match self.quit_armed_at {
            Some(armed) if armed.elapsed() < QUIT_WINDOW => {
                self.should_quit = true;
            }
            _ => {
                self.quit_armed_at = Some(Instant::now());
                self.set_status(
                    "Background task running — press [q] again within 5 s to force quit.",
                    StatusLevel::Warning,
                );
            }
        }
    }

    /// Stages a sign-out confirmation. A bare `[o]` sits next to `[p]` push
    /// on the keyboard; revoking the session behind `[y]/[Enter]` keeps a
    /// typo from signing the operator out mid-shift.
    pub fn request_logout_confirm(&mut self) {
        if !self.account_authenticated {
            self.set_status(
                "No active local account session to sign out.",
                StatusLevel::Info,
            );
            return;
        }
        self.confirm_action = Some(ConfirmAction::Logout);
    }

    /// Stages a pull confirmation. The pull itself runs with `force=false`,
    /// so dirty working files abort with guidance instead of being
    /// overwritten; an in-flight pull reports instead of stacking.
    pub fn request_pull_confirm(&mut self) {
        if self.pull_in_flight {
            self.set_status("Pull already running...", StatusLevel::Info);
            return;
        }
        self.confirm_action = Some(ConfirmAction::Pull);
    }

    /// Stages a restore confirmation for the selected snapshot. Restoring
    /// rewrites working files (unlike pull there is no dirty-file abort —
    /// uncommitted changes are lost), so it never fires on a bare key.
    pub fn request_restore_confirm(&mut self) {
        if self.restore_in_flight {
            self.set_status("Restore already running...", StatusLevel::Info);
            return;
        }
        if self.snapshots.is_empty() || self.snapshot_table_index >= self.snapshots.len() {
            self.set_status("No snapshots to restore.", StatusLevel::Warning);
            return;
        }
        if self.active_tab != TuiTab::Snapshots || self.snapshot_table_index >= self.snapshots.len()
        {
            self.set_status(
                "Switch to the Snapshots tab to restore a snapshot.",
                StatusLevel::Info,
            );
            return;
        }
        let snapshot_id_hex = self.snapshots[self.snapshot_table_index]
            .snapshot_id_hex
            .clone();
        self.confirm_action = Some(ConfirmAction::Restore { snapshot_id_hex });
    }

    /// Runs a snapshot restore in a background task. `cmd_restore` is
    /// synchronous file I/O, so it runs on a blocking thread; the status
    /// line and the file table update when it completes.
    pub fn spawn_restore(&mut self, snapshot_id_hex: String) {
        if self.restore_in_flight {
            self.set_status("Restore already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.restore_in_flight = true;
        let short = snapshot_id_hex.chars().take(12).collect::<String>();
        self.set_status(
            format!("Restoring snapshot {short}... into working directory..."),
            StatusLevel::Info,
        );
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                execute_quick_restore(snapshot_id_hex).map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|error| Err(error.to_string()));
            TuiTaskOut::RestoreFinished(result)
        });
    }

    /// Diffs the current context: on the Snapshots tab the selected snapshot
    /// against the active head (head itself diffs against the working tree
    /// to surface uncommitted changes); on the Files tab the selected file,
    /// head against the working tree. Anywhere else it explains itself.
    pub fn spawn_diff_for_context(&mut self) {
        if self.diff_in_flight {
            self.set_status("Diff already running...", StatusLevel::Info);
            return;
        }
        let (a, b, filter, title) = match self.active_tab {
            TuiTab::Snapshots => {
                if self.snapshots.is_empty() || self.snapshot_table_index >= self.snapshots.len() {
                    self.set_status("No snapshots to diff.", StatusLevel::Warning);
                    return;
                }
                let selected = &self.snapshots[self.snapshot_table_index];
                if selected.is_head {
                    (
                        Some("head".to_string()),
                        Some("working".to_string()),
                        None,
                        "head vs working tree".to_string(),
                    )
                } else {
                    (
                        Some(selected.snapshot_id_hex.clone()),
                        Some("head".to_string()),
                        None,
                        format!(
                            "snapshot {} vs head",
                            selected
                                .snapshot_id_hex
                                .chars()
                                .take(12)
                                .collect::<String>()
                        ),
                    )
                }
            }
            TuiTab::Files => {
                if self.tracked_files.is_empty()
                    || self.file_table_index >= self.tracked_files.len()
                {
                    self.set_status("No tracked file selected.", StatusLevel::Warning);
                    return;
                }
                let path = self.tracked_files[self.file_table_index].path.clone();
                (
                    Some("head".to_string()),
                    Some("working".to_string()),
                    Some(path.clone()),
                    format!("head vs working tree ({path})"),
                )
            }
            _ => {
                self.set_status(
                    "Switch to the Snapshots or Files tab to diff.",
                    StatusLevel::Info,
                );
                return;
            }
        };
        self.spawn_diff(a, b, filter, title);
    }

    /// Computes a masked diff in a background task and opens the scrollable
    /// diff modal when it lands. Values stay masked (`reveal=false`).
    pub fn spawn_diff(
        &mut self,
        a: Option<String>,
        b: Option<String>,
        filter: Option<String>,
        title: String,
    ) {
        if self.diff_in_flight {
            self.set_status("Diff already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.diff_in_flight = true;
        self.set_status(format!("Computing diff ({title})..."), StatusLevel::Info);
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                crate::generate_diff_report(a, b, filter, false)
            })
            .await
            .unwrap_or_else(|error| Err(anyhow::anyhow!(error.to_string())));
            TuiTaskOut::DiffFinished(
                result
                    .map(|report| TuiDiffOutput {
                        title,
                        lines: diff_display_lines(&report),
                    })
                    .map_err(|e| e.to_string()),
            )
        });
    }

    /// Last visible first-line offset for the diff scroll window.
    pub fn diff_max_scroll(&self) -> usize {
        self.diff_lines
            .len()
            .saturating_sub(self.diff_visible.max(1))
    }

    /// Drops the staged confirmation without executing it.
    pub fn cancel_confirm(&mut self) {
        if self.confirm_action.is_some() {
            self.confirm_action = None;
            self.set_status("Cancelled.", StatusLevel::Info);
        }
    }

    /// Removes one file from vault tracking. Metadata-only SQLite delete,
    /// cheap enough to run on the confirm keypress; snapshots already taken
    /// keep their chunks.
    pub fn untrack_path(&mut self, path: &str) {
        match crate::get_vault_store().and_then(|store| {
            store
                .untrack_file(path)
                .map_err(|error| anyhow::anyhow!(error.to_string()))
        }) {
            Ok(true) => {
                self.set_status(
                    format!("✓ Untracked '{path}' (existing snapshots keep their chunks)"),
                    StatusLevel::Success,
                );
                self.refresh_local_state();
            }
            Ok(false) => {
                self.set_status(
                    format!("'{path}' is no longer tracked; refreshing."),
                    StatusLevel::Warning,
                );
                self.refresh_local_state();
            }
            Err(error) => self.set_status(
                format!("Failed to untrack '{path}': {error:#}"),
                StatusLevel::Error,
            ),
        }
    }

    /// Tracks a new file in a background task. Store writes can stall on a
    /// busy SQLite handle and must never run on the input thread; the
    /// outcome lands via `TuiTaskOut::TrackFinished` on the next tick.
    pub fn spawn_track(&mut self, path_str: String) {
        let path_str = path_str.trim().to_string();
        if path_str.is_empty() {
            return;
        }
        if self.track_in_flight {
            self.set_status("Track already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.track_in_flight = true;
        self.set_status(format!("Tracking '{path_str}'..."), StatusLevel::Info);
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                if !std::path::Path::new(&path_str).exists() {
                    return Err(format!("File not found: '{path_str}'"));
                }
                match crate::get_vault_store() {
                    Ok(store) => match store.track_file(&path_str) {
                        Ok(_) => Ok(format!("✓ Tracked '{path_str}' into vault database")),
                        Err(error) => Err(format!("Error tracking file: {error}")),
                    },
                    Err(error) => Err(format!("Failed to open vault store: {error}")),
                }
            })
            .await
            .unwrap_or_else(|error| Err(error.to_string()));
            TuiTaskOut::TrackFinished(result)
        });
    }

    /// Moves the selection one row down with wraparound, keeping the
    /// selected row inside the visible scroll window.
    pub fn select_next(&mut self, table: TuiTable) {
        match table {
            TuiTable::Files => {
                if self.tracked_files.is_empty() {
                    return;
                }
                self.file_table_index = (self.file_table_index + 1) % self.tracked_files.len();
                self.file_scroll = scroll_offset_for(
                    self.file_scroll,
                    self.file_table_index,
                    self.tracked_files.len(),
                    self.file_visible,
                );
                self.request_inspection();
            }
            TuiTable::Snapshots => {
                if self.snapshots.is_empty() {
                    return;
                }
                self.snapshot_table_index = (self.snapshot_table_index + 1) % self.snapshots.len();
                self.snapshot_scroll = scroll_offset_for(
                    self.snapshot_scroll,
                    self.snapshot_table_index,
                    self.snapshots.len(),
                    self.snapshot_visible,
                );
            }
            TuiTable::Chunks => {
                if self.fastcdc_chunks.is_empty() {
                    return;
                }
                self.chunk_table_index = (self.chunk_table_index + 1) % self.fastcdc_chunks.len();
                self.chunk_scroll = scroll_offset_for(
                    self.chunk_scroll,
                    self.chunk_table_index,
                    self.fastcdc_chunks.len(),
                    self.chunk_visible,
                );
            }
            TuiTable::Checkpoints => {
                if self.explorer_checkpoints.is_empty() {
                    return;
                }
                self.explorer_checkpoint_index =
                    (self.explorer_checkpoint_index + 1) % self.explorer_checkpoints.len();
                self.explorer_checkpoint_scroll = scroll_offset_for(
                    self.explorer_checkpoint_scroll,
                    self.explorer_checkpoint_index,
                    self.explorer_checkpoints.len(),
                    self.explorer_checkpoint_visible,
                );
            }
            TuiTable::Operators => {
                if self.operators.is_empty() {
                    return;
                }
                self.operator_table_index = (self.operator_table_index + 1) % self.operators.len();
            }
            TuiTable::DiffLines => {
                if self.diff_lines.is_empty() {
                    return;
                }
                self.diff_scroll = (self.diff_scroll + 1).min(self.diff_max_scroll());
            }
        }
    }

    /// Moves the selection one row up with wraparound, keeping the selected
    /// row inside the visible scroll window.
    pub fn select_prev(&mut self, table: TuiTable) {
        match table {
            TuiTable::Files => {
                if self.tracked_files.is_empty() {
                    return;
                }
                self.file_table_index = if self.file_table_index == 0 {
                    self.tracked_files.len() - 1
                } else {
                    self.file_table_index - 1
                };
                self.file_scroll = scroll_offset_for(
                    self.file_scroll,
                    self.file_table_index,
                    self.tracked_files.len(),
                    self.file_visible,
                );
                self.request_inspection();
            }
            TuiTable::Snapshots => {
                if self.snapshots.is_empty() {
                    return;
                }
                self.snapshot_table_index = if self.snapshot_table_index == 0 {
                    self.snapshots.len() - 1
                } else {
                    self.snapshot_table_index - 1
                };
                self.snapshot_scroll = scroll_offset_for(
                    self.snapshot_scroll,
                    self.snapshot_table_index,
                    self.snapshots.len(),
                    self.snapshot_visible,
                );
            }
            TuiTable::Chunks => {
                if self.fastcdc_chunks.is_empty() {
                    return;
                }
                self.chunk_table_index = if self.chunk_table_index == 0 {
                    self.fastcdc_chunks.len() - 1
                } else {
                    self.chunk_table_index - 1
                };
                self.chunk_scroll = scroll_offset_for(
                    self.chunk_scroll,
                    self.chunk_table_index,
                    self.fastcdc_chunks.len(),
                    self.chunk_visible,
                );
            }
            TuiTable::Checkpoints => {
                if self.explorer_checkpoints.is_empty() {
                    return;
                }
                self.explorer_checkpoint_index = if self.explorer_checkpoint_index == 0 {
                    self.explorer_checkpoints.len() - 1
                } else {
                    self.explorer_checkpoint_index - 1
                };
                self.explorer_checkpoint_scroll = scroll_offset_for(
                    self.explorer_checkpoint_scroll,
                    self.explorer_checkpoint_index,
                    self.explorer_checkpoints.len(),
                    self.explorer_checkpoint_visible,
                );
            }
            TuiTable::Operators => {
                if self.operators.is_empty() {
                    return;
                }
                self.operator_table_index = if self.operator_table_index == 0 {
                    self.operators.len() - 1
                } else {
                    self.operator_table_index - 1
                };
            }
            TuiTable::DiffLines => {
                self.diff_scroll = self.diff_scroll.saturating_sub(1);
            }
        }
    }

    /// Moves the selection by one visible page. The operators table always
    /// fits, so paging there jumps to the first/last row instead.
    pub fn select_page(&mut self, table: TuiTable, forward: bool) {
        let (len, step) = match table {
            TuiTable::Files => (self.tracked_files.len(), self.file_visible.max(1)),
            TuiTable::Snapshots => (self.snapshots.len(), self.snapshot_visible.max(1)),
            TuiTable::Chunks => (self.fastcdc_chunks.len(), self.chunk_visible.max(1)),
            TuiTable::Checkpoints => (
                self.explorer_checkpoints.len(),
                self.explorer_checkpoint_visible.max(1),
            ),
            TuiTable::Operators => (self.operators.len(), self.operators.len().max(1)),
            TuiTable::DiffLines => (self.diff_lines.len(), self.diff_visible.max(1)),
        };
        if len == 0 {
            return;
        }
        let current = match table {
            TuiTable::Files => self.file_table_index,
            TuiTable::Snapshots => self.snapshot_table_index,
            TuiTable::Chunks => self.chunk_table_index,
            TuiTable::Checkpoints => self.explorer_checkpoint_index,
            TuiTable::Operators => self.operator_table_index,
            TuiTable::DiffLines => self.diff_scroll,
        };
        let next = if forward {
            (current + step).min(len - 1)
        } else {
            current.saturating_sub(step)
        };
        self.set_table_index(table, next);
    }

    /// Jumps the selection to the first or last row.
    pub fn select_edge(&mut self, table: TuiTable, first: bool) {
        let len = match table {
            TuiTable::Files => self.tracked_files.len(),
            TuiTable::Snapshots => self.snapshots.len(),
            TuiTable::Chunks => self.fastcdc_chunks.len(),
            TuiTable::Checkpoints => self.explorer_checkpoints.len(),
            TuiTable::Operators => self.operators.len(),
            TuiTable::DiffLines => self.diff_lines.len(),
        };
        if len == 0 {
            return;
        }
        self.set_table_index(table, if first { 0 } else { len - 1 });
    }

    fn set_table_index(&mut self, table: TuiTable, next: usize) {
        match table {
            TuiTable::Files => {
                self.file_table_index = next;
                self.file_scroll = scroll_offset_for(
                    self.file_scroll,
                    self.file_table_index,
                    self.tracked_files.len(),
                    self.file_visible,
                );
                self.request_inspection();
            }
            TuiTable::Snapshots => {
                self.snapshot_table_index = next;
                self.snapshot_scroll = scroll_offset_for(
                    self.snapshot_scroll,
                    self.snapshot_table_index,
                    self.snapshots.len(),
                    self.snapshot_visible,
                );
            }
            TuiTable::Chunks => {
                self.chunk_table_index = next;
                self.chunk_scroll = scroll_offset_for(
                    self.chunk_scroll,
                    self.chunk_table_index,
                    self.fastcdc_chunks.len(),
                    self.chunk_visible,
                );
            }
            TuiTable::Checkpoints => {
                self.explorer_checkpoint_index = next;
                self.explorer_checkpoint_scroll = scroll_offset_for(
                    self.explorer_checkpoint_scroll,
                    self.explorer_checkpoint_index,
                    self.explorer_checkpoints.len(),
                    self.explorer_checkpoint_visible,
                );
            }
            TuiTable::Operators => {
                self.operator_table_index = next;
            }
            TuiTable::DiffLines => {
                self.diff_scroll = next.min(self.diff_max_scroll());
            }
        }
    }

    /// Refreshes the FastCDC inspector for the selected file. Re-inspection is
    /// skipped when path, size, and mtime match the cached inspection, and the
    /// chunking itself runs in a background task so key navigation never
    /// stalls on file I/O.
    pub fn request_inspection(&mut self) {
        if self.tracked_files.is_empty() {
            self.fastcdc_metrics = None;
            self.fastcdc_chunks.clear();
            self.fastcdc_notice = None;
            self.inspect_cache_key = None;
            return;
        }
        if self.file_table_index >= self.tracked_files.len() {
            self.file_table_index = 0;
        }
        let index = self.file_table_index;
        let path = PathBuf::from(&self.tracked_files[index].path);
        let key = fs::metadata(&path).ok().map(|meta| InspectCacheKey {
            path: path.clone(),
            size: meta.len(),
            mtime: meta.modified().ok(),
        });
        if key.is_some() && key == self.inspect_cache_key && self.fastcdc_metrics.is_some() {
            return;
        }
        if self.inspect_in_flight == Some(index) {
            return;
        }
        if !have_runtime() {
            return;
        }
        self.fastcdc_notice = None;
        self.inspect_in_flight = Some(index);
        // Cache the pre-hash key: a file that changes mid-hash re-inspects on
        // the next request instead of pinning stale chunk data.
        self.inspect_cache_key = key;
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || compute_inspection(&path))
                .await
                .unwrap_or_else(|error| Err(InspectError::Unreadable(error.to_string())));
            TuiTaskOut::Inspected { index, result }
        });
    }

    /// Probes every configured operator in a background task. Results land
    /// via `TuiTaskOut::OperatorsPolled`; the loop keeps rendering and reading
    /// input while the requests are in flight.
    pub fn spawn_operator_poll(&mut self) {
        if self.poll_in_flight || self.operators.is_empty() || !have_runtime() {
            return;
        }
        self.poll_in_flight = true;
        let client = self.operator_http.clone();
        let endpoints: Vec<String> = self
            .operators
            .iter()
            .map(|op| op.endpoint.clone())
            .collect();
        self.tasks.spawn(async move {
            let probes = fetch_operator_probes(client, endpoints.clone()).await;
            TuiTaskOut::OperatorsPolled { endpoints, probes }
        });
    }

    /// Refreshes cluster telemetry and the signed checkpoint feed in a
    /// background task. Telemetry is cached for 30 s and finality for 60 s.
    pub fn spawn_explorer_refresh(&mut self) {
        if self.explorer_in_flight || !have_runtime() {
            return;
        }
        self.explorer_in_flight = true;
        self.tasks
            .spawn(async move { TuiTaskOut::ExplorerRefreshed(fetch_explorer_snapshot().await) });
    }

    /// Presence-only object lookup in a background task: PoS-challenge every
    /// configured operator for the CID in the search buffer. Object bytes are
    /// never fetched.
    pub(crate) fn spawn_chain_explorer(&mut self, query: Option<String>) {
        if self.chain_loading || !have_runtime() {
            return;
        }
        self.chain_loading = true;
        self.tasks.spawn(async move {
            let data = tokio::task::spawn_blocking(move || {
                crate::commands::chain_explorer::read_chain_explorer(query.as_deref())
                    .map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| error.to_string())
            .and_then(|result| result);
            TuiTaskOut::ChainExplored(data)
        });
    }

    pub(crate) fn chain_rows(&self) -> &[crate::commands::chain_explorer::ExplorerBlock] {
        self.chain_explorer
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .map_or(&[], |view| view.blocks.as_slice())
    }

    pub fn spawn_object_probe(&mut self) {
        if self.object_probe_in_flight {
            self.set_status("Object probe already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        let query = self.explorer_search_buffer.trim().to_string();
        self.object_probe_in_flight = true;
        self.set_status(
            "Probing operators for object presence...",
            StatusLevel::Info,
        );
        self.tasks
            .spawn(async move { TuiTaskOut::ObjectProbed(probe_object_presence(query).await) });
    }

    /// Probes PC/SC readers and PIV slot metadata in a background task. The
    /// underlying calls block on smartcard I/O and must never run on the loop.
    pub fn spawn_token_probe(&mut self) {
        if self.token_in_flight || !have_runtime() {
            return;
        }
        self.token_in_flight = true;
        self.token_status.probing = true;
        self.tasks.spawn(async move {
            let outcome = tokio::task::spawn_blocking(probe_token_blocking)
                .await
                .unwrap_or_else(|error| TokenProbeOutcome {
                    readers: Vec::new(),
                    attached: false,
                    token_label: None,
                    slot_9c: SlotReadiness::missing(),
                    slot_9d: SlotReadiness::missing(),
                    error: Some(error.to_string()),
                });
            TuiTaskOut::TokenProbed(outcome)
        });
    }

    /// Runs the quick snapshot push in a background task.
    pub fn spawn_push(&mut self) {
        if self.push_in_flight {
            self.set_status("Snapshot push already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.push_in_flight = true;
        self.set_status(
            "Pushing encrypted snapshot across operators...",
            StatusLevel::Info,
        );
        self.tasks.spawn(async move {
            TuiTaskOut::PushFinished(execute_quick_push().await.map_err(|e| e.to_string()))
        });
    }

    /// Runs the quick L2 anchor in a background task.
    pub fn spawn_anchor(&mut self) {
        if self.anchor_in_flight {
            self.set_status("L2 anchor already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.anchor_in_flight = true;
        self.set_status(
            "Anchoring head commitment to CipherChain sovereign ledger...",
            StatusLevel::Info,
        );
        self.tasks.spawn(async move {
            TuiTaskOut::AnchorFinished(execute_quick_anchor().await.map_err(|e| e.to_string()))
        });
    }

    /// Runs a pull in a background task. `dry_run=true` is the read-only
    /// operator check (`[d]`); `dry_run=false` applies the remote snapshot to
    /// the working files with `force=false` (`[D]` behind the confirm modal),
    /// so dirty files abort with CLI `--force` guidance instead of being lost.
    pub fn spawn_pull(&mut self, dry_run: bool) {
        if self.pull_in_flight {
            self.set_status("Pull already running...", StatusLevel::Info);
            return;
        }
        if !have_runtime() {
            return;
        }
        self.pull_in_flight = true;
        self.set_status(
            if dry_run {
                "Checking operators for snapshot updates (dry run)..."
            } else {
                "Pulling latest snapshot from operators..."
            },
            StatusLevel::Info,
        );
        self.tasks.spawn(async move {
            TuiTaskOut::PullFinished(execute_quick_pull(dry_run).await.map_err(|e| e.to_string()))
        });
    }

    /// One-shot update check in a background task. The boot check is silent
    /// on failure (offline is normal) and opens the update modal when a newer
    /// release exists; the manual check always reports its outcome.
    pub fn spawn_update_check(&mut self, manual: bool) {
        if self.update_in_flight || !have_runtime() {
            return;
        }
        self.update_check_done = true;
        self.update_in_flight = true;
        if manual {
            self.set_status("Checking for CipherVault updates...", StatusLevel::Info);
        }
        self.tasks.spawn(async move {
            let outcome = match crate::check_for_updates().await {
                Ok(check) => UpdateCheckOutcome {
                    manual,
                    pending: check.pending,
                    current: check.current,
                    error: None,
                },
                Err(error) => UpdateCheckOutcome {
                    manual,
                    pending: None,
                    current: String::new(),
                    error: Some(error.to_string()),
                },
            };
            TuiTaskOut::UpdateChecked(outcome)
        });
    }

    /// Installs the pending update in a background task. The running process
    /// keeps the old binary: a restart is always required.
    pub fn spawn_update_apply(&mut self) {
        if self.update_in_flight {
            return;
        }
        let Some(pending) = self.update_pending.take() else {
            self.set_status("No update is pending.", StatusLevel::Warning);
            return;
        };
        if !have_runtime() {
            self.update_pending = Some(pending);
            return;
        }
        self.update_in_flight = true;
        self.update_in_progress = true;
        self.set_status("Installing update in the background...", StatusLevel::Info);
        self.tasks.spawn(async move {
            let tag = pending.tag.clone();
            // Stage progress cannot touch the UI from here; start and finish
            // statuses bracket the install instead.
            let outcome = match crate::apply_update(&pending, |_| {}).await {
                Ok(crate::InstallOutcome::Installed) => UpdateApplyOutcome::Installed,
                Ok(crate::InstallOutcome::PendingRestart) => UpdateApplyOutcome::PendingRestart,
                Err(error) => UpdateApplyOutcome::Failed(error.to_string()),
            };
            let pending = match &outcome {
                UpdateApplyOutcome::Failed(_) => Some(pending),
                _ => None,
            };
            TuiTaskOut::UpdateApplied {
                tag,
                pending,
                outcome,
            }
        });
    }

    /// Drains finished background tasks, applying each completion. Called on
    /// every event-loop tick; never blocks.
    pub fn drain_tasks(&mut self) {
        while let Some(joined) = self.tasks.try_join_next() {
            match joined {
                Ok(out) => self.apply_task_out(out),
                Err(error) => {
                    self.poll_in_flight = false;
                    self.explorer_in_flight = false;
                    self.chain_loading = false;
                    self.token_in_flight = false;
                    self.object_probe_in_flight = false;
                    self.push_in_flight = false;
                    self.anchor_in_flight = false;
                    self.track_in_flight = false;
                    self.pull_in_flight = false;
                    self.restore_in_flight = false;
                    self.diff_in_flight = false;
                    self.update_in_flight = false;
                    self.inspect_in_flight = None;
                    self.token_status.probing = false;
                    self.update_in_progress = false;
                    self.set_status(
                        format!("Background task failed: {error}"),
                        StatusLevel::Error,
                    );
                }
            }
        }
    }

    /// Applies one background-task completion to the visible state. Stale
    /// completions (endpoint list changed, newer inspection requested) are
    /// dropped so late results never overwrite fresher state.
    pub(crate) fn apply_task_out(&mut self, out: TuiTaskOut) {
        match out {
            TuiTaskOut::OperatorsPolled { endpoints, probes } => {
                self.poll_in_flight = false;
                let current: Vec<&str> = self
                    .operators
                    .iter()
                    .map(|op| op.endpoint.as_str())
                    .collect();
                let fresh = endpoints.len() == current.len()
                    && endpoints.iter().zip(current.iter()).all(|(a, b)| a == b);
                if !fresh {
                    return;
                }
                self.polls_completed += 1;
                let before: Vec<bool> = self.operators.iter().map(|op| op.online).collect();
                for (op, probe) in self.operators.iter_mut().zip(probes) {
                    op.online = probe.online;
                    if probe.online {
                        op.latency_window.push_back(probe.latency_ms);
                        while op.latency_window.len() > LATENCY_WINDOW {
                            op.latency_window.pop_front();
                        }
                        op.latency_ms = median_latency(&op.latency_window);
                        if let Some(server_ms) = probe.server_ms {
                            self.operator_server_ms
                                .insert(op.endpoint.clone(), server_ms);
                        } else {
                            self.operator_server_ms.remove(&op.endpoint);
                        }
                        op.binary_version = probe.binary_version;
                        op.build_sha = probe.build_sha;
                        op.receipt_suite = probe.receipt_suite;
                    } else {
                        op.latency_window.clear();
                        op.latency_ms = probe.latency_ms;
                        self.operator_server_ms.remove(&op.endpoint);
                        op.binary_version = None;
                        op.build_sha = None;
                        op.receipt_suite = None;
                    }
                    op.last_error = probe.error;
                    if let Some(operator_id) = probe.operator_id {
                        op.operator_id = operator_id;
                    }
                    if let Some(retention_policy) = probe.retention_policy {
                        op.retention_policy = Some(retention_policy);
                    }
                }
                let after: Vec<bool> = self.operators.iter().map(|op| op.online).collect();
                if self.refresh_echo {
                    self.refresh_echo = false;
                    let up = after.iter().filter(|online| **online).count();
                    let total = after.len();
                    let level = if total > 0 && up == total {
                        StatusLevel::Success
                    } else if up > 0 {
                        StatusLevel::Warning
                    } else {
                        StatusLevel::Error
                    };
                    self.set_status(
                        format!("✓ Refresh finished: {up}/{total} operators responding."),
                        level,
                    );
                } else if before != after {
                    let up = after.iter().filter(|online| **online).count();
                    let total = after.len();
                    let flap: Vec<String> = self
                        .operators
                        .iter()
                        .zip(before.iter())
                        .filter(|(op, was)| op.online != **was)
                        .map(|(op, _)| {
                            format!(
                                "{} {}",
                                short_operator_label(&op.endpoint, &op.operator_id),
                                if op.online { "recovered" } else { "went dark" }
                            )
                        })
                        .collect();
                    let (level, detail) = if up == total {
                        (StatusLevel::Success, "all responding".to_string())
                    } else if up == 0 {
                        (StatusLevel::Error, "none responding".to_string())
                    } else {
                        (StatusLevel::Warning, format!("{up}/{total} responding"))
                    };
                    self.set_status(
                        format!("Operator poll: {detail} ({}).", flap.join(", ")),
                        level,
                    );
                }
            }
            TuiTaskOut::ChainExplored(result) => {
                self.chain_loading = false;
                self.chain_explorer = Some(result);
                self.chain_index = self
                    .chain_index
                    .min(self.chain_rows().len().saturating_sub(1));
            }
            TuiTaskOut::ExplorerRefreshed(snapshot) => {
                self.explorer_in_flight = false;
                self.explorer_observed_at = snapshot.observed_at;
                self.explorer_operators = snapshot.operators;
                self.explorer_feed_configured = snapshot.feed_configured;
                self.explorer_checkpoints = snapshot.checkpoints;
                if let Some(error) = snapshot.feed_error {
                    self.set_status(
                        format!("Checkpoint feed unavailable: {error}"),
                        StatusLevel::Warning,
                    );
                }
                self.clamp_table_indices();
            }
            TuiTaskOut::ObjectProbed(outcome) => {
                self.object_probe_in_flight = false;
                self.explorer_object = outcome.result;
                self.set_status(outcome.status, outcome.level);
            }
            TuiTaskOut::TokenProbed(outcome) => {
                self.token_in_flight = false;
                self.token_status.probing = false;
                self.token_status.readers = outcome.readers;
                self.token_status.token_attached = outcome.attached;
                self.token_status.token_label = outcome.token_label;
                self.token_status.slot_9c_ready = outcome.slot_9c.ready;
                self.token_status.slot_9d_ready = outcome.slot_9d.ready;
                self.token_status.slot_9c_detail = Some(outcome.slot_9c.detail);
                self.token_status.slot_9d_detail = Some(outcome.slot_9d.detail);
                self.token_status.last_error = outcome.error;
            }
            TuiTaskOut::PushFinished(result) => {
                self.push_in_flight = false;
                self.quit_armed_at = None;
                match result {
                    Ok(message) => {
                        self.set_status(message, StatusLevel::Success);
                        self.refresh_local_state();
                    }
                    Err(error) => self
                        .set_status(format!("Snapshot push failed: {error}"), StatusLevel::Error),
                }
            }
            TuiTaskOut::AnchorFinished(result) => {
                self.anchor_in_flight = false;
                self.quit_armed_at = None;
                match result {
                    Ok(message) => {
                        self.set_status(message, StatusLevel::Success);
                        self.refresh_local_state();
                    }
                    Err(error) => {
                        self.set_status(format!("L2 anchor failed: {error}"), StatusLevel::Error)
                    }
                }
            }
            TuiTaskOut::TrackFinished(result) => {
                self.track_in_flight = false;
                self.quit_armed_at = None;
                match result {
                    Ok(message) => {
                        self.set_status(message, StatusLevel::Success);
                        self.refresh_local_state();
                    }
                    Err(error) => {
                        // A mistyped path is a warning, not an error: the
                        // vault is untouched and the user can retry.
                        let level = if error.starts_with("File not found") {
                            StatusLevel::Warning
                        } else {
                            StatusLevel::Error
                        };
                        self.set_status(error, level);
                    }
                }
            }
            TuiTaskOut::PullFinished(result) => {
                self.pull_in_flight = false;
                self.quit_armed_at = None;
                match result {
                    Ok(message) => {
                        self.set_status(message, StatusLevel::Success);
                        self.refresh_local_state();
                    }
                    Err(error) => {
                        self.set_status(format!("Pull failed: {error}"), StatusLevel::Error)
                    }
                }
            }
            TuiTaskOut::RestoreFinished(result) => {
                self.restore_in_flight = false;
                self.quit_armed_at = None;
                match result {
                    Ok(message) => {
                        self.set_status(message, StatusLevel::Success);
                        self.refresh_local_state();
                    }
                    Err(error) => {
                        self.set_status(format!("Restore failed: {error}"), StatusLevel::Error)
                    }
                }
            }
            TuiTaskOut::DiffFinished(result) => {
                self.diff_in_flight = false;
                match result {
                    Ok(output) => {
                        self.diff_title = output.title;
                        self.diff_lines = output.lines;
                        self.diff_scroll = 0;
                        self.show_diff_modal = true;
                        self.clamp_table_indices();
                    }
                    Err(error) => {
                        self.set_status(format!("Diff failed: {error}"), StatusLevel::Error)
                    }
                }
            }
            TuiTaskOut::UpdateChecked(outcome) => {
                self.update_in_flight = false;
                if let Some(error) = outcome.error {
                    if outcome.manual {
                        self.set_status(
                            format!("Update check failed: {error}"),
                            StatusLevel::Error,
                        );
                    }
                    return;
                }
                match outcome.pending {
                    Some(pending) => {
                        let tag = pending.tag.clone();
                        self.update_pending = Some(pending);
                        self.show_update_modal = true;
                        if outcome.manual {
                            self.set_status(
                                format!("Update available: {tag}."),
                                StatusLevel::Warning,
                            );
                        }
                    }
                    None => {
                        if outcome.manual {
                            self.set_status(
                                format!("Already on the latest release (v{}).", outcome.current),
                                StatusLevel::Success,
                            );
                        }
                    }
                }
            }
            TuiTaskOut::UpdateApplied {
                tag,
                pending,
                outcome,
            } => {
                self.update_in_flight = false;
                self.update_in_progress = false;
                match outcome {
                    UpdateApplyOutcome::Installed => {
                        self.show_update_modal = false;
                        self.set_status(
                            format!("✓ Updated to {tag}. Quit ([q]) and relaunch to use it."),
                            StatusLevel::Success,
                        );
                    }
                    UpdateApplyOutcome::PendingRestart => {
                        // Windows: the swap helper can only replace the binary
                        // after this process exits. Lingering would stall it,
                        // so quit now; the user relaunches into the new
                        // version.
                        self.show_update_modal = false;
                        self.set_status(
                            format!(
                                "✓ {tag} staged. Quitting now so Windows can install it — relaunch."
                            ),
                            StatusLevel::Success,
                        );
                        self.should_quit = true;
                    }
                    UpdateApplyOutcome::Failed(error) => {
                        self.update_pending = pending;
                        self.set_status(format!("Update failed: {error}"), StatusLevel::Error);
                    }
                }
            }
            TuiTaskOut::Inspected { index, result } => {
                if self.inspect_in_flight != Some(index) {
                    return;
                }
                self.inspect_in_flight = None;
                match result {
                    Ok(output) => {
                        self.fastcdc_metrics = Some(output.metrics);
                        self.fastcdc_chunks = output.chunks;
                        self.fastcdc_notice = None;
                        self.chunk_table_index = 0;
                        self.chunk_scroll = 0;
                    }
                    Err(InspectError::TooLarge(bytes)) => {
                        self.fastcdc_metrics = None;
                        self.fastcdc_chunks.clear();
                        self.inspect_cache_key = None;
                        let notice = format!(
                            "Selected file is {} (inspector cap {}): not loaded.",
                            format_inspect_bytes(bytes),
                            format_inspect_bytes(MAX_INSPECT_BYTES),
                        );
                        self.fastcdc_notice = Some(notice.clone());
                        self.set_status(
                            format!("Inspector skipped a large file: {notice}"),
                            StatusLevel::Warning,
                        );
                    }
                    Err(InspectError::Unreadable(error)) => {
                        self.fastcdc_metrics = None;
                        self.fastcdc_chunks.clear();
                        self.inspect_cache_key = None;
                        let notice = format!("Inspector could not read the file: {error}");
                        self.fastcdc_notice = Some(notice.clone());
                        self.set_status(notice, StatusLevel::Warning);
                    }
                }
                self.clamp_table_indices();
            }
        }
    }
}

pub(crate) async fn execute_quick_push() -> anyhow::Result<String> {
    crate::cmd_push(
        Some("TUI Snapshot commit".into()),
        false,
        false,
        false,
        None,
        None,
        None,
        None,
        false,
    )
    .await?;
    Ok("✓ Encrypted snapshot created and confirmed across operator quorum.".into())
}

pub(crate) async fn execute_quick_anchor() -> anyhow::Result<String> {
    let store = crate::get_vault_store()?;
    let head = store.get_active_head()?;
    let head_record = match head {
        Some(h) => h,
        None => {
            anyhow::bail!(
                "Vault has no snapshots committed yet. Press [p] to create a snapshot first."
            );
        }
    };
    let head_hex = hex::encode(&head_record.snapshot_id);

    match crate::cmd_anchor(Some(head_hex), None).await {
        Ok(_) => Ok("✓ Checkpoint anchored to CipherChain sovereign ledger.".into()),
        Err(e) => {
            // Alternate display renders the full anyhow chain (outer
            // context plus the relayer's status/body); plain `{e}` shows
            // only "Failed to submit checkpoint..." with no cause.
            anyhow::bail!("{e:#}");
        }
    }
}

/// Pulls the operator-cluster snapshot into the working files.
/// `dry_run=true` only checks for remote updates and writes nothing;
/// `dry_run=false` applies with `force=false`, so dirty working files abort
/// with `pull --force` guidance instead of being overwritten.
pub(crate) async fn execute_quick_pull(dry_run: bool) -> anyhow::Result<String> {
    crate::cmd_pull(dry_run, false).await?;
    if dry_run {
        Ok("✓ Dry run: operators checked, working files untouched.".into())
    } else {
        Ok("✓ Working files synced to the latest operator snapshot.".into())
    }
}

/// Restores one snapshot's confidential files into the working directory.
/// The TUI confirmation modal (telling the user to push first) is the
/// explicit consent, so this passes force=true; the CLI path without
/// --force aborts on dirty files via the shared pull guard.
pub(crate) fn execute_quick_restore(snapshot_id_hex: String) -> anyhow::Result<String> {
    crate::cmd_restore(
        Some(snapshot_id_hex.clone()),
        None,
        false,
        None,
        None,
        false,
        true,
    )?;
    let short: String = snapshot_id_hex.chars().take(12).collect();
    Ok(format!(
        "✓ Snapshot {short}... restored into working directory."
    ))
}

fn explorer_json_str(value: &serde_json::Value, key: &str, fallback: &str) -> String {
    value
        .get(key)
        .and_then(|field| field.as_str())
        .unwrap_or(fallback)
        .to_string()
}

fn explorer_operator_rows(operators: &[serde_json::Value]) -> Vec<ExplorerOperatorRow> {
    operators
        .iter()
        .map(|operator| ExplorerOperatorRow {
            display_name: explorer_json_str(operator, "display_name", "Operator"),
            operator_id: explorer_json_str(operator, "operator_id", "--"),
            region: explorer_json_str(operator, "region", "--"),
            reachable: operator.get("status").and_then(|status| status.as_str())
                == Some("reachable"),
            latency_ms: operator.get("latency_ms").and_then(|value| value.as_u64()),
            identity: explorer_json_str(operator, "identity_verification", "not_observed"),
            last_error: operator
                .get("error")
                .and_then(|value| value.as_str())
                .map(|s| s.to_string()),
        })
        .collect()
}

fn explorer_checkpoint_rows(checkpoints: &[serde_json::Value]) -> Vec<ExplorerCheckpointRow> {
    checkpoints
        .iter()
        .map(|checkpoint| ExplorerCheckpointRow {
            network: explorer_json_str(checkpoint, "network", "--"),
            commitment_hex: explorer_json_str(checkpoint, "commitment_hex", ""),
            tx_hash_hex: checkpoint
                .get("tx_hash_hex")
                .and_then(|value| value.as_str())
                .map(str::to_string),
            finality_status: explorer_json_str(checkpoint, "finality_status", "unverified"),
            confirmations: checkpoint
                .get("confirmations")
                .and_then(|value| value.as_u64()),
            published_at_utc: checkpoint
                .get("published_at_utc")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
        })
        .collect()
}

fn explorer_object_result(
    cid_hex: &str,
    replicas: &[serde_json::Value],
    required: usize,
) -> ExplorerObjectResult {
    let rows = replicas
        .iter()
        .map(|replica| ExplorerReplicaRow {
            endpoint: explorer_json_str(replica, "endpoint", "--"),
            operator_id: replica
                .get("operator_id")
                .and_then(|value| value.as_str())
                .map(str::to_string),
            status: explorer_json_str(replica, "status", "unknown"),
            latency_ms: replica
                .get("latency_ms")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            size_bytes: replica.get("size_bytes").and_then(|value| value.as_u64()),
            error: replica
                .get("error")
                .and_then(|value| value.as_str())
                .map(str::to_string),
        })
        .collect::<Vec<_>>();
    let present = rows.iter().filter(|row| row.status == "present").count();
    ExplorerObjectResult {
        cid_hex: cid_hex.to_string(),
        present,
        checked: rows.len(),
        required,
        satisfied: present >= required,
        replicas: rows,
    }
}

fn build_operator_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        // Reuse DNS, TCP, and TLS connections across refreshes. Constructing
        // a new client for every poll paid the full public-gateway handshake on
        // every cycle, which is why all rows could settle around one second.
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(3))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(30))
        .build()
        .unwrap_or_default()
}

pub struct OperatorProbeResult {
    online: bool,
    latency_ms: u64,
    server_ms: Option<f64>,
    operator_id: Option<String>,
    retention_policy: Option<String>,
    binary_version: Option<String>,
    build_sha: Option<String>,
    receipt_suite: Option<String>,
    error: Option<String>,
}

async fn probe_operator(client: reqwest::Client, endpoint: String) -> OperatorProbeResult {
    let start = Instant::now();
    let url = format!("{}/v1/info", endpoint.trim_end_matches('/'));
    let response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(error) => {
            let label = if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connect failed"
            } else {
                "request failed"
            };
            return OperatorProbeResult {
                online: false,
                latency_ms: 999,
                server_ms: None,
                operator_id: None,
                retention_policy: None,
                binary_version: None,
                build_sha: None,
                receipt_suite: None,
                error: Some(label.into()),
            };
        }
    };

    let latency_ms = (start.elapsed().as_millis() as u64).max(1);
    let server_ms = response
        .headers()
        .get("server-timing")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_server_timing_ms);
    if !response.status().is_success() {
        return OperatorProbeResult {
            online: false,
            latency_ms: 999,
            server_ms,
            operator_id: None,
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
            error: Some(format!("HTTP {}", response.status().as_u16())),
        };
    }

    let info = response.json::<serde_json::Value>().await.ok();
    let operator_id = info.as_ref().and_then(|info| {
        info.get("operator_id")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned)
    });
    let retention_policy = info.as_ref().and_then(|info| {
        info.get("retention_terms")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned)
    });
    let binary_version = info.as_ref().and_then(|info| {
        info.get("binary_version")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned)
    });
    let build_sha = info.as_ref().and_then(|info| {
        info.get("build_sha")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned)
    });
    let receipt_suite = info.as_ref().and_then(|info| {
        info.get("receipt_suite")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    });

    OperatorProbeResult {
        online: true,
        latency_ms,
        server_ms,
        operator_id,
        retention_policy,
        binary_version,
        build_sha,
        receipt_suite,
        error: None,
    }
}

fn parse_server_timing_ms(raw: &str) -> Option<f64> {
    raw.split(',').find_map(|metric| {
        let mut parts = metric.trim().split(';');
        if !parts.next()?.trim().eq_ignore_ascii_case("app") {
            return None;
        }
        parts
            .find_map(|part| part.trim().strip_prefix("dur="))
            .and_then(|value| value.parse::<f64>().ok())
    })
}

fn median_latency(window: &VecDeque<u64>) -> u64 {
    if window.is_empty() {
        return 0;
    }
    let mut sorted: Vec<u64> = window.iter().copied().collect();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn load_replication_health(store: &ciphervault_local_store::LocalVaultStore) -> ReplicationHealth {
    let mut health = ReplicationHealth::default();
    if let Ok(summary) = store.pending_upload_summary() {
        health.pending = summary.count;
        health.failed = summary.failed_count;
        health.oldest_pending_at_utc = summary.oldest_created_at_utc;
    }
    if let Ok(summary) = store.offsite_outbox_summary() {
        health.offsite_owed = summary.entries;
        health.offsite_failed = summary.failed_entries;
        health.offsite_oldest_at_utc = summary.oldest_created_at_utc;
    }
    if let Ok(Some(entry)) = store.latest_sync_success() {
        health.last_ok_at_utc = Some(entry.created_at_utc);
        health.last_ok_kind = Some(entry.event_type.clone());
        if let Ok(details) = serde_json::from_str::<serde_json::Value>(&entry.details_json) {
            health.last_ok_snapshot_hex = details
                .get("snapshot_id")
                .and_then(|value| value.as_str())
                .map(ToOwned::to_owned);
            health.current_endpoints = details
                .get("endpoints")
                .and_then(|value| value.as_array())
                .map(|values| {
                    values
                        .iter()
                        .filter_map(|value| value.as_str())
                        .map(|value| value.trim_end_matches('/').to_string())
                        .collect()
                })
                .unwrap_or_default();
            health.current_closure_digest_hex = details
                .get("closure_digest_hex")
                .and_then(|value| value.as_str())
                .map(ToOwned::to_owned);
        }
    }
    if let Ok(receipts) = store.list_lease_receipts() {
        for receipt in receipts {
            let endpoint = receipt.operator_endpoint.trim_end_matches('/').to_string();
            let at = health
                .last_receipt_at_by_endpoint
                .get(&endpoint)
                .copied()
                .unwrap_or(i64::MIN);
            if receipt.recorded_at_utc > at {
                health
                    .last_receipt_at_by_endpoint
                    .insert(endpoint, receipt.recorded_at_utc);
            }
            if health.current_endpoints.is_empty()
                && health.current_closure_digest_hex.as_deref()
                    == Some(receipt.closure_digest_hex.as_str())
            {
                health
                    .current_endpoints
                    .push(receipt.operator_endpoint.trim_end_matches('/').to_string());
            }
        }
    }
    if health.current_endpoints.is_empty() {
        // Older activity records predate the endpoint list. The current
        // closure digest still identifies the last fully replicated set.
        if let Some(digest) = health.current_closure_digest_hex.as_deref() {
            if let Ok(receipts) = store.list_lease_receipts() {
                for receipt in receipts {
                    if receipt.closure_digest_hex == digest {
                        health
                            .current_endpoints
                            .push(receipt.operator_endpoint.trim_end_matches('/').to_string());
                    }
                }
            }
        }
        health.current_endpoints.sort();
        health.current_endpoints.dedup();
    }
    if let Ok(pending) = store.list_pending_uploads() {
        health.last_error = pending
            .into_iter()
            .find(|upload| upload.attempts > 0)
            .and_then(|upload| upload.last_error);
    }
    health.current_endpoints.sort();
    health.current_endpoints.dedup();
    health
}

fn compute_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Keeps `index` inside the `[offset, offset + visible)` window with the
/// smallest possible scroll adjustment.
fn scroll_offset_for(offset: usize, index: usize, len: usize, visible: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let visible = visible.max(1);
    let mut offset = offset.min(len.saturating_sub(1));
    if index < offset {
        offset = index;
    } else if index >= offset + visible {
        offset = index + 1 - visible;
    }
    offset.min(len.saturating_sub(1))
}

fn short_operator_label(endpoint: &str, operator_id: &str) -> String {
    if !operator_id.is_empty() && operator_id != "--" {
        return operator_id.to_string();
    }
    endpoint
        .split("://")
        .nth(1)
        .unwrap_or(endpoint)
        .split('/')
        .next()
        .unwrap_or(endpoint)
        .to_string()
}

fn format_inspect_bytes(bytes: u64) -> String {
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

/// Probes all gateways concurrently. Concurrency keeps one slow region from
/// delaying the rest and makes each displayed latency representative of its
/// own operator rather than the sum of earlier requests.
async fn fetch_operator_probes(
    client: reqwest::Client,
    endpoints: Vec<String>,
) -> Vec<OperatorProbeResult> {
    futures_util::future::join_all(
        endpoints
            .into_iter()
            .map(|endpoint| probe_operator(client.clone(), endpoint)),
    )
    .await
}

/// Collects cluster telemetry and the signed checkpoint feed, reusing the
/// same collectors as the public web explorer.
async fn fetch_explorer_snapshot() -> ExplorerSnapshot {
    let (telemetry, feed) = tokio::join!(
        crate::public_operator_telemetry(),
        crate::load_public_feed_with_finality()
    );
    let observed_at = telemetry
        .observed_at
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string();
    let operators = explorer_operator_rows(&telemetry.operators);
    match feed {
        Ok(Some(checkpoints)) => ExplorerSnapshot {
            observed_at,
            operators,
            feed_configured: true,
            checkpoints: explorer_checkpoint_rows(&checkpoints),
            feed_error: None,
        },
        Ok(None) => ExplorerSnapshot {
            observed_at,
            operators,
            feed_configured: false,
            checkpoints: Vec::new(),
            feed_error: None,
        },
        Err(error) => ExplorerSnapshot {
            observed_at,
            operators,
            feed_configured: true,
            checkpoints: Vec::new(),
            feed_error: Some(error.to_string()),
        },
    }
}

/// Presence-only object lookup: PoS-challenge every configured operator for
/// the queried CID. Object bytes are never fetched.
async fn probe_object_presence(query: String) -> ObjectProbeOutcome {
    let fail = |status: &str| ObjectProbeOutcome {
        result: None,
        status: status.to_string(),
        level: StatusLevel::Warning,
    };
    let Some((cid, cid_hex)) = crate::parse_explorer_cid(query.trim()) else {
        return fail("Explorer lookup needs a 64-character hex content ID.");
    };
    let endpoints = crate::get_configured_operators();
    if endpoints.is_empty() {
        return fail("Explorer has no operator endpoints configured.");
    }
    let observation = crate::probe_explorer_object_cached(cid, endpoints).await;
    let required = ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS;
    let result = explorer_object_result(&cid_hex, &observation.replicas, required);
    let verdict = if result.satisfied {
        "quorum satisfied"
    } else {
        "quorum NOT satisfied"
    };
    let level = if result.satisfied {
        StatusLevel::Success
    } else {
        StatusLevel::Warning
    };
    let status = format!(
        "Object {}...{}: {}/{} present ({}).",
        &cid_hex[..8],
        &cid_hex[cid_hex.len() - 8..],
        result.present,
        result.checked,
        verdict
    );
    ObjectProbeOutcome {
        result: Some(result),
        status,
        level,
    }
}

/// Blocking PC/SC probe: enumerate readers, find the first responsive PIV
/// token, and read slots 9C/9D metadata. Runs on `spawn_blocking`, never on
/// the event loop.
fn probe_token_blocking() -> TokenProbeOutcome {
    let readers = list_pcsc_readers().unwrap_or_default();
    let tokens = match probe_hw_tokens() {
        Ok(tokens) => tokens,
        Err(error) => {
            return TokenProbeOutcome {
                readers,
                attached: false,
                token_label: None,
                slot_9c: SlotReadiness::missing(),
                slot_9d: SlotReadiness::missing(),
                error: Some(error.to_string()),
            }
        }
    };
    let Some(token) = tokens.into_iter().next() else {
        return TokenProbeOutcome {
            readers,
            attached: false,
            token_label: None,
            slot_9c: SlotReadiness::missing(),
            slot_9d: SlotReadiness::missing(),
            error: None,
        };
    };
    TokenProbeOutcome {
        readers,
        attached: true,
        token_label: Some(token.reader_name().to_string()),
        slot_9c: slot_readiness(&token, HsmSlot::DigitalSignature),
        slot_9d: slot_readiness(&token, HsmSlot::KeyManagement),
        error: None,
    }
}

/// Reads one PIV slot's metadata. Ready means the token answered with a
/// non-empty public key; anything else is reported with its reason, never
/// assumed provisioned.
fn slot_readiness(token: &PcscHardwareToken, slot: HsmSlot) -> SlotReadiness {
    match token.get_slot_info(slot) {
        Ok(info) if !info.public_key_hex.is_empty() => SlotReadiness {
            ready: true,
            detail: format!(
                "{} · touch {} · PIN {}",
                info.algorithm, info.touch_policy, info.pin_policy
            ),
        },
        Ok(_) => SlotReadiness {
            ready: false,
            detail: "empty slot".into(),
        },
        Err(error) => SlotReadiness {
            ready: false,
            detail: format!("unreadable: {error}"),
        },
    }
}

/// Chunks one file for the FastCDC inspector using the active chunk profile
/// (`CIPHERVAULT_CHUNK_PROFILE`, default `default`). Runs on
/// `spawn_blocking` via `request_inspection`.
fn compute_inspection(path: &Path) -> Result<InspectionOutput, InspectError> {
    let source_name = path.to_string_lossy().replace('\\', "/");
    let size = fs::metadata(path)
        .map(|meta| meta.len())
        .map_err(|error| InspectError::Unreadable(error.to_string()))?;
    if size > MAX_INSPECT_BYTES {
        return Err(InspectError::TooLarge(size));
    }
    let raw_bytes = fs::read(path).map_err(|error| InspectError::Unreadable(error.to_string()))?;
    let profile = std::env::var("CIPHERVAULT_CHUNK_PROFILE")
        .map(|name| {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                "default".to_string()
            } else {
                trimmed.to_string()
            }
        })
        .unwrap_or_else(|_| "default".to_string());
    let config = config_from_env();
    let chunks = fastcdc_chunk(&raw_bytes, &config);
    let total_bytes = raw_bytes.len();

    let mut offset = 0usize;
    let mut records = Vec::with_capacity(chunks.len());
    let mut unique_cids = std::collections::HashSet::new();
    let mut unique_bytes = 0usize;

    for (i, slice) in chunks.iter().enumerate() {
        let cid_bytes = ciphervault_format::compute_digest(slice);
        let cid_hex = hex::encode(cid_bytes);
        let entropy = compute_entropy(slice);
        let (boundary_hash, boundary) = replicate_boundary(slice, offset, total_bytes, &config);
        let gear_fingerprint = boundary_hash
            .map(|hash| format!("0x{hash:016x}"))
            .unwrap_or_else(|| "—".to_string());
        let is_dup = !unique_cids.insert(cid_bytes);
        if !is_dup {
            unique_bytes += slice.len();
        }

        records.push(FastCdcTuiChunk {
            index: i,
            offset,
            length: slice.len(),
            cid_hex,
            gear_fingerprint,
            boundary,
            entropy: (entropy * 100.0).round() / 100.0,
            is_duplicate: is_dup,
        });

        offset += slice.len();
    }

    let saved_bytes = total_bytes.saturating_sub(unique_bytes);
    let dedup_savings_pct = if total_bytes > 0 {
        (saved_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };

    Ok(InspectionOutput {
        metrics: FastCdcTuiMetrics {
            source_name,
            profile,
            total_bytes,
            total_chunks: chunks.len(),
            unique_chunks: unique_cids.len(),
            duplicate_chunks: chunks.len().saturating_sub(unique_cids.len()),
            saved_bytes,
            dedup_savings_pct: (dedup_savings_pct * 10.0).round() / 10.0,
        },
        chunks: records,
    })
}

/// Replicates the exact Gear rolling-hash state the chunker held when it cut
/// this chunk, then classifies which mask (if any) the boundary satisfied.
///
/// The chunker hashes bytes `[min_size, cut_point)` with
/// `hash = (hash << 1) + GEAR[byte]` starting from zero; `cut_point` equals
/// the chunk length, so re-running that recurrence over the same range
/// reproduces the decision value bit-for-bit. Remainder chunks (at most
/// `min_size` bytes left) never hash, so they report no boundary.
fn replicate_boundary(
    chunk: &[u8],
    offset: usize,
    total: usize,
    config: &FastCdcConfig,
) -> (Option<u64>, BoundaryKind) {
    let remaining = total.saturating_sub(offset);
    let cut = chunk.len();
    if remaining <= config.min_size || cut == 0 {
        return (None, BoundaryKind::Tail);
    }
    let start = config.min_size.min(cut);
    let mut hash = 0u64;
    for &byte in &chunk[start..cut] {
        hash = (hash << 1).wrapping_add(GEAR_MATRIX[byte as usize]);
    }
    let normal_split = remaining.min(config.avg_size);
    let max_chunk = remaining.min(config.max_size);
    // A cut at max_chunk is ambiguous: it can be a mask hit on the last byte
    // or an exhausted scan (phase 1 may exhaust with no phase 2 when
    // normal_split == max_chunk). The satisfied mask disambiguates: phase-1
    // cuts always satisfy mask_s, phase-2 cuts always satisfy mask_l, and
    // anything else is forced.
    let s_hit = (hash & config.mask_s) == 0;
    let l_hit = (hash & config.mask_l) == 0;
    let in_phase1 = cut <= normal_split;
    let kind = if in_phase1 && s_hit {
        BoundaryKind::MaskS
    } else if !in_phase1 && (cut < max_chunk || l_hit) {
        BoundaryKind::MaskL
    } else {
        BoundaryKind::ForcedMax
    };
    (Some(hash), kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_timing_header_parses_app_duration() {
        assert_eq!(parse_server_timing_ms("app;dur=12.345"), Some(12.345));
        assert_eq!(
            parse_server_timing_ms("cache;dur=1.0, app;dur=2.5"),
            Some(2.5)
        );
        assert_eq!(parse_server_timing_ms("app;desc=one"), None);
    }

    #[test]
    fn replication_health_reads_endpoints_and_receipts() {
        let store = ciphervault_local_store::LocalVaultStore::open(":memory:").unwrap();
        store
            .record_activity(
                "PUSH_OK",
                "snapshot",
                &serde_json::json!({
                    "snapshot_id": "aa".repeat(32),
                    "replicas": 2,
                    "required_replicas": 2,
                    "closure_digest_hex": "bb".repeat(32),
                    "endpoints": ["https://op1.example", "https://op2.example"],
                })
                .to_string(),
            )
            .unwrap();
        store
            .record_lease_receipt(
                "lease-1",
                "https://op1.example",
                &"bb".repeat(32),
                90,
                1024,
                100,
                200,
                "cc",
            )
            .unwrap();
        let health = load_replication_health(&store);
        assert_eq!(health.last_ok_kind.as_deref(), Some("PUSH_OK"));
        assert_eq!(health.current_endpoints.len(), 2);
        assert!(health.is_current("https://op1.example/"));
        assert!(health.last_receipt_at("https://op1.example").is_some());
    }

    #[test]
    fn search_finds_and_opens_a_tracked_file() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.tracked_files = vec![TrackedFileItem {
            path: ".env".into(),
            size_bytes: 128,
            file_id_hex: "ab".repeat(32),
            exists_on_disk: true,
        }];
        app.open_search();
        app.search_buffer = "env".into();
        app.refresh_search_hits();
        assert!(app.search_hits.iter().any(|hit| hit.kind == "FILE"));
        app.search_index = app
            .search_hits
            .iter()
            .position(|hit| hit.kind == "FILE")
            .unwrap();
        app.apply_search_hit();
        assert_eq!(app.active_tab, TuiTab::Files);
        assert_eq!(app.file_table_index, 0);
        assert!(!app.show_search);
    }

    #[test]
    fn command_palette_filters_and_runs_a_tab_action() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.open_command_palette();
        for character in "activity".chars() {
            app.command_input(character);
        }
        let items = app.command_items();
        let index = items
            .iter()
            .position(|item| item.action == CommandAction::Tab(TuiTab::Activity))
            .expect("activity command");
        app.command_index = index;
        app.run_selected_command();
        assert_eq!(app.active_tab, TuiTab::Activity);
        assert!(!app.show_command_palette);
    }

    #[test]
    fn theme_cycle_walks_all_palettes() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        assert_eq!(app.theme, TuiTheme::Quiet);
        for expected in [
            TuiTheme::Midnight,
            TuiTheme::Paper,
            TuiTheme::Ember,
            TuiTheme::Quiet,
        ] {
            app.cycle_theme();
            assert_eq!(app.theme, expected);
        }
        assert!(app.status_message.contains("Theme: Quiet"));
    }

    #[test]
    fn tab_cycle_covers_explorer() {
        assert_eq!(TuiTab::ALL.len(), 8);
        assert_eq!(TuiTab::from_index(6), TuiTab::Explorer);
        assert_eq!(TuiTab::from_index(7), TuiTab::Activity);
        assert_eq!(TuiTab::from_index(8), TuiTab::Overview);
        assert_eq!(TuiTab::Explorer.title(), "7: Explorer");
        assert_eq!(TuiTab::Activity.title(), "8: Activity");

        let mut app = TuiApp::new(Duration::from_secs(30));
        app.switch_tab(TuiTab::HardwareToken);
        app.next_tab();
        assert_eq!(app.active_tab, TuiTab::Explorer);
        app.next_tab();
        assert_eq!(app.active_tab, TuiTab::Activity);
        app.next_tab();
        assert_eq!(app.active_tab, TuiTab::Overview);
        app.previous_tab();
        assert_eq!(app.active_tab, TuiTab::Activity);
    }

    #[test]
    fn explorer_operator_rows_map_telemetry_shapes() {
        let rows = explorer_operator_rows(&[
            serde_json::json!({
                "display_name": "Operator 1",
                "operator_id": "op-1",
                "region": "us-central1",
                "status": "reachable",
                "latency_ms": 42,
                "identity_verification": "verified",
            }),
            serde_json::json!({
                "display_name": "Operator 2",
                "operator_id": "operator-2",
                "status": "unreachable",
                "latency_ms": null,
            }),
        ]);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].reachable);
        assert_eq!(rows[0].latency_ms, Some(42));
        assert_eq!(rows[0].identity, "verified");
        assert!(!rows[1].reachable);
        assert_eq!(rows[1].latency_ms, None);
        assert_eq!(rows[1].region, "--");
        assert_eq!(rows[1].identity, "not_observed");
    }

    #[test]
    fn explorer_checkpoint_rows_default_missing_finality() {
        let rows = explorer_checkpoint_rows(&[serde_json::json!({
            "network": "arbitrum-one",
            "commitment_hex": "ab12",
            "tx_hash_hex": "0x99",
            "finality_status": "deeply_confirmed",
            "confirmations": 20,
            "published_at_utc": 1_700_000_000u64,
        })]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].network, "arbitrum-one");
        assert_eq!(rows[0].tx_hash_hex.as_deref(), Some("0x99"));
        assert_eq!(rows[0].confirmations, Some(20));

        let bare = explorer_checkpoint_rows(&[serde_json::json!({})]);
        assert_eq!(bare[0].finality_status, "unverified");
        assert_eq!(bare[0].tx_hash_hex, None);
    }

    #[test]
    fn explorer_object_result_computes_quorum() {
        let present = serde_json::json!({
            "endpoint": "https://op.example",
            "operator_id": "op-1",
            "status": "present",
            "size_bytes": 128,
            "latency_ms": 12,
        });
        let absent = serde_json::json!({"endpoint": "https://op2.example", "status": "absent", "latency_ms": 9});
        let cid = "ab".repeat(32);

        let satisfied =
            explorer_object_result(&cid, &[present.clone(), present, absent.clone()], 2);
        assert_eq!((satisfied.present, satisfied.checked), (2, 3));
        assert!(satisfied.satisfied);
        assert_eq!(satisfied.replicas[0].size_bytes, Some(128));

        let missing = explorer_object_result(&cid, &[absent], 2);
        assert!(!missing.satisfied);
        assert_eq!(missing.present, 0);
    }

    #[tokio::test]
    async fn explorer_probe_rejects_malformed_cid_without_network() {
        let outcome = probe_object_presence("not-a-cid".into()).await;
        assert!(outcome.result.is_none());
        assert_eq!(outcome.level, StatusLevel::Warning);
    }

    #[test]
    fn tab_cycle_wraps_both_ends() {
        assert_eq!(TuiTab::from_index(8), TuiTab::Overview);
        assert_eq!(TuiTab::from_index(14), TuiTab::Explorer);
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.switch_tab(TuiTab::Explorer);
        app.next_tab();
        assert_eq!(app.active_tab, TuiTab::Activity);
        app.next_tab();
        assert_eq!(app.active_tab, TuiTab::Overview);
        app.previous_tab();
        assert_eq!(app.active_tab, TuiTab::Activity);
    }

    fn prng_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.max(1);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 33) as u8
            })
            .collect()
    }

    /// Every replicated boundary must agree with the real chunker's decision:
    /// phase-1 cuts satisfy mask_s, phase-2 cuts satisfy mask_l, forced cuts
    /// sit exactly on max_chunk with no mask satisfied, and remainder chunks
    /// carry no boundary. Adversarial fills exercise the wrapping arithmetic.
    fn assert_boundaries_match_chunker(data: &[u8], config: &FastCdcConfig) {
        let chunks = fastcdc_chunk(data, config);
        let total = data.len();
        let mut offset = 0usize;
        for slice in &chunks {
            let remaining = total - offset;
            let (hash, kind) = replicate_boundary(slice, offset, total, config);
            let cut = slice.len();
            match kind {
                BoundaryKind::Tail => {
                    assert!(hash.is_none());
                    assert!(
                        remaining <= config.min_size,
                        "tail requires remaining <= min_size"
                    );
                }
                BoundaryKind::MaskS => {
                    let hash = hash.expect("mask cut has a boundary hash");
                    let normal_split = remaining.min(config.avg_size);
                    assert!(cut <= normal_split, "S-cut inside avg window");
                    assert_eq!(hash & config.mask_s, 0, "S-cut satisfies mask_s");
                }
                BoundaryKind::MaskL => {
                    let hash = hash.expect("mask cut has a boundary hash");
                    let normal_split = remaining.min(config.avg_size);
                    assert!(cut > normal_split, "L-cut past avg window");
                    assert_eq!(hash & config.mask_l, 0, "L-cut satisfies mask_l");
                }
                BoundaryKind::ForcedMax => {
                    let hash = hash.expect("forced cut has a boundary hash");
                    assert_eq!(cut, remaining.min(config.max_size), "forced cut at max");
                    // An exhausted scan verified its final byte too, so the
                    // trailing hash provably satisfies neither phase's mask.
                    if cut <= remaining.min(config.avg_size) {
                        assert_ne!(hash & config.mask_s, 0, "phase-1 scan exhausted");
                    } else {
                        assert_ne!(hash & config.mask_l, 0, "phase-2 scan exhausted");
                    }
                }
            }
            offset += cut;
        }
        assert_eq!(offset, total, "chunks tile the input");
    }

    #[test]
    fn boundary_hashes_match_chunker_masks() {
        for config in [
            FastCdcConfig::default(),
            FastCdcConfig::new(2 * 1024, 8 * 1024, 32 * 1024),
            FastCdcConfig::new(16 * 1024, 64 * 1024, 256 * 1024),
        ] {
            assert_boundaries_match_chunker(&prng_bytes(200_000, 0x1234_5678), &config);
            assert_boundaries_match_chunker(&vec![0u8; 100_000], &config);
            assert_boundaries_match_chunker(&vec![0xFFu8; 100_000], &config);
            assert_boundaries_match_chunker(&prng_bytes(3_000, 7), &config);
            assert_boundaries_match_chunker(&[], &config);
        }
    }

    #[test]
    fn scroll_offset_for_keeps_selection_visible() {
        assert_eq!(scroll_offset_for(0, 0, 0, 10), 0);
        assert_eq!(scroll_offset_for(0, 3, 10, 4), 0);
        assert_eq!(scroll_offset_for(0, 4, 10, 4), 1);
        assert_eq!(scroll_offset_for(5, 2, 10, 4), 2);
        assert_eq!(scroll_offset_for(0, 9, 10, 4), 6);
        assert_eq!(scroll_offset_for(99, 1, 10, 4), 1);
        assert_eq!(scroll_offset_for(0, 2, 3, 10), 0);
    }

    #[test]
    fn select_next_wraps_and_scrolls() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.tracked_files = (0..5)
            .map(|i| TrackedFileItem {
                path: format!("/tmp/definitely-not-inspected-{i}.bin"),
                size_bytes: 1,
                file_id_hex: "00".into(),
                exists_on_disk: false,
            })
            .collect();
        app.file_visible = 2;
        for _ in 0..4 {
            app.select_next(TuiTable::Files);
        }
        assert_eq!(app.file_table_index, 4);
        assert_eq!(app.file_scroll, 3);
        app.select_next(TuiTable::Files);
        assert_eq!(app.file_table_index, 0);
        assert_eq!(app.file_scroll, 0);
        app.select_prev(TuiTable::Files);
        assert_eq!(app.file_table_index, 4);
        assert_eq!(app.file_scroll, 3);
    }

    #[test]
    fn clamp_table_indices_resets_out_of_range() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.file_table_index = 9;
        app.snapshot_table_index = 9;
        app.chunk_table_index = 9;
        app.explorer_checkpoint_index = 9;
        app.clamp_table_indices();
        assert_eq!(app.file_table_index, 0);
        assert_eq!(app.snapshot_table_index, 0);
        assert_eq!(app.chunk_table_index, 0);
        assert_eq!(app.explorer_checkpoint_index, 0);
    }

    #[test]
    fn apply_task_out_drops_stale_operator_poll() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://a.example".into(),
            online: false,
            latency_ms: 0,
            latency_window: VecDeque::new(),
            operator_id: "--".into(),
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
            last_error: None,
        }];
        app.poll_in_flight = true;
        app.apply_task_out(TuiTaskOut::OperatorsPolled {
            endpoints: vec!["https://b.example".into()],
            probes: vec![OperatorProbeResult {
                online: true,
                latency_ms: 5,
                server_ms: None,
                operator_id: Some("op-b".into()),
                retention_policy: None,
                binary_version: None,
                build_sha: None,
                receipt_suite: None,
                error: None,
            }],
        });
        assert!(!app.poll_in_flight);
        assert!(!app.operators[0].online);
        assert_eq!(app.operators[0].operator_id, "--");
    }

    fn polled(app: &mut TuiApp, endpoint: &str, online: bool, latency_ms: u64) {
        app.poll_in_flight = true;
        app.apply_task_out(TuiTaskOut::OperatorsPolled {
            endpoints: vec![endpoint.into()],
            probes: vec![OperatorProbeResult {
                online,
                latency_ms,
                server_ms: None,
                operator_id: Some("op-a".into()),
                retention_policy: None,
                binary_version: None,
                build_sha: None,
                receipt_suite: None,
                error: None,
            }],
        });
    }

    fn single_operator_app() -> TuiApp {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.operators = vec![OperatorHealthItem {
            endpoint: "https://a.example".into(),
            online: false,
            latency_ms: 0,
            latency_window: VecDeque::new(),
            operator_id: "--".into(),
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
            last_error: None,
        }];
        app
    }

    #[test]
    fn operator_latency_reports_window_median() {
        let mut app = single_operator_app();
        // A lone retransmit spike must not dominate the displayed value.
        for sample in [300, 310, 1900, 320, 305] {
            polled(&mut app, "https://a.example", true, sample);
        }
        assert_eq!(app.operators[0].latency_ms, 310);
        assert_eq!(app.operators[0].latency_window.len(), LATENCY_WINDOW);
    }

    #[test]
    fn operator_poll_records_build_and_receipt_suite() {
        let mut app = single_operator_app();
        app.poll_in_flight = true;
        app.apply_task_out(TuiTaskOut::OperatorsPolled {
            endpoints: vec!["https://a.example".into()],
            probes: vec![OperatorProbeResult {
                online: true,
                latency_ms: 5,
                server_ms: None,
                operator_id: Some("op-a".into()),
                retention_policy: None,
                binary_version: Some("1.0.40".into()),
                build_sha: Some("aa1dc3bff0e1".into()),
                receipt_suite: Some("hybrid".into()),
                error: None,
            }],
        });
        assert_eq!(app.operators[0].binary_version.as_deref(), Some("1.0.40"));
        assert_eq!(app.operators[0].build_sha.as_deref(), Some("aa1dc3bff0e1"));
        assert_eq!(app.operators[0].receipt_suite.as_deref(), Some("hybrid"));
    }

    #[test]
    fn operator_latency_window_rolls_and_clears_on_failure() {
        let mut app = single_operator_app();
        for sample in [100, 110, 120, 130, 140, 150] {
            polled(&mut app, "https://a.example", true, sample);
        }
        // Oldest sample (100) rolled out: median of [110..150] is 130.
        assert_eq!(app.operators[0].latency_ms, 130);
        polled(&mut app, "https://a.example", false, 999);
        assert!(!app.operators[0].online);
        assert_eq!(app.operators[0].latency_ms, 999);
        assert!(app.operators[0].latency_window.is_empty());
        // Recovery starts from a fresh baseline, not ancient samples.
        polled(&mut app, "https://a.example", true, 400);
        assert_eq!(app.operators[0].latency_ms, 400);
    }

    #[test]
    fn apply_task_out_token_probe_sets_slots() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        app.token_in_flight = true;
        app.token_status.probing = true;
        app.apply_task_out(TuiTaskOut::TokenProbed(TokenProbeOutcome {
            readers: vec!["YubiKey OTP+FIDO+CCID 00 00".into()],
            attached: true,
            token_label: Some("YubiKey OTP+FIDO+CCID 00 00".into()),
            slot_9c: SlotReadiness {
                ready: true,
                detail: "ECCP256 · touch cached · PIN default".into(),
            },
            slot_9d: SlotReadiness {
                ready: false,
                detail: "empty slot".into(),
            },
            error: None,
        }));
        assert!(!app.token_in_flight);
        assert!(!app.token_status.probing);
        assert!(app.token_status.token_attached);
        assert!(app.token_status.slot_9c_ready);
        assert!(!app.token_status.slot_9d_ready);
        assert_eq!(
            app.token_status.slot_9d_detail.as_deref(),
            Some("empty slot")
        );
    }

    #[test]
    fn apply_task_out_inspection_applies_latest_only() {
        let mut app = TuiApp::new(Duration::from_secs(30));
        let output = InspectionOutput {
            metrics: FastCdcTuiMetrics {
                source_name: "stale".into(),
                profile: "default".into(),
                total_bytes: 1,
                total_chunks: 1,
                unique_chunks: 1,
                duplicate_chunks: 0,
                saved_bytes: 0,
                dedup_savings_pct: 0.0,
            },
            chunks: Vec::new(),
        };
        app.inspect_in_flight = Some(1);
        app.apply_task_out(TuiTaskOut::Inspected {
            index: 0,
            result: Ok(output.clone()),
        });
        assert!(app.fastcdc_metrics.is_none());
        app.inspect_in_flight = Some(0);
        app.apply_task_out(TuiTaskOut::Inspected {
            index: 0,
            result: Ok(output),
        });
        assert_eq!(app.fastcdc_metrics.as_ref().unwrap().source_name, "stale");
        assert!(app.inspect_in_flight.is_none());
    }

    #[test]
    fn compute_inspection_chunks_small_file_and_caps_large() {
        let dir = std::env::temp_dir().join(format!("cvtui-inspect-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let small = dir.join("small.bin");
        fs::write(&small, prng_bytes(50_000, 99)).unwrap();
        let output = compute_inspection(&small).expect("small file inspects");
        assert_eq!(output.metrics.total_chunks, output.chunks.len());
        assert!(!output.chunks.is_empty());
        let mut offset = 0usize;
        for chunk in &output.chunks {
            assert_eq!(chunk.offset, offset);
            offset += chunk.length;
        }
        assert_eq!(offset, output.metrics.total_bytes);

        let big = dir.join("big.bin");
        let handle = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&big)
            .unwrap();
        handle.set_len(MAX_INSPECT_BYTES + 1).unwrap();
        drop(handle);
        assert!(matches!(
            compute_inspection(&big),
            Err(InspectError::TooLarge(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    fn file_list_app(count: usize) -> TuiApp {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.tracked_files = (0..count)
            .map(|i| TrackedFileItem {
                path: format!("secret-{i}.env"),
                size_bytes: 10,
                file_id_hex: format!("{:08x}", i),
                exists_on_disk: true,
            })
            .collect();
        app.file_visible = 4;
        app
    }

    #[test]
    fn select_page_moves_by_visible_window_and_clamps() {
        let mut app = file_list_app(10);
        app.select_page(TuiTable::Files, true);
        assert_eq!(app.file_table_index, 4);
        app.select_page(TuiTable::Files, true);
        assert_eq!(app.file_table_index, 8);
        app.select_page(TuiTable::Files, true);
        assert_eq!(app.file_table_index, 9);
        app.select_page(TuiTable::Files, false);
        assert_eq!(app.file_table_index, 5);
    }

    #[test]
    fn select_edge_jumps_to_first_and_last_row() {
        let mut app = file_list_app(10);
        app.select_edge(TuiTable::Files, false);
        assert_eq!(app.file_table_index, 9);
        app.select_edge(TuiTable::Files, true);
        assert_eq!(app.file_table_index, 0);
    }

    #[test]
    fn operator_selection_wraps_without_scrolling() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.operators = ["op1", "op2"]
            .iter()
            .map(|id| OperatorHealthItem {
                endpoint: format!("https://{id}.example"),
                operator_id: id.to_string(),
                online: false,
                latency_ms: 0,
                latency_window: VecDeque::new(),
                last_error: None,
                retention_policy: None,
                binary_version: None,
                build_sha: None,
                receipt_suite: None,
            })
            .collect();
        app.select_next(TuiTable::Operators);
        assert_eq!(app.operator_table_index, 1);
        app.select_next(TuiTable::Operators);
        assert_eq!(app.operator_table_index, 0);
        app.select_prev(TuiTable::Operators);
        assert_eq!(app.operator_table_index, 1);
        app.select_edge(TuiTable::Operators, true);
        assert_eq!(app.operator_table_index, 0);
    }

    #[test]
    fn operator_scope_matches_the_pool_read_preference() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.operator_topology = ciphervault_storage::OperatorTopology::parse(
            "regional@metro=https://near.example;us-central1=https://op1.example",
        );
        let item = |endpoint: &str, online: bool, latency_ms: u64| OperatorHealthItem {
            endpoint: endpoint.to_string(),
            operator_id: "--".into(),
            online,
            latency_ms,
            latency_window: VecDeque::new(),
            last_error: None,
            retention_policy: None,
            binary_version: None,
            build_sha: None,
            receipt_suite: None,
        };
        app.operators = vec![
            item("https://op1.example", true, 40),
            item("https://near.example", true, 60),
            item("http://127.0.0.1:8201", true, 2),
            item("https://op3.example", false, 0),
        ];
        assert_eq!(
            app.operator_scope(&app.operators[0]),
            OperatorScope::Offsite
        );
        assert_eq!(
            app.operator_scope(&app.operators[1]),
            OperatorScope::Regional
        );
        assert_eq!(app.operator_scope(&app.operators[2]), OperatorScope::Local);
        assert_eq!(
            app.operator_scope(&app.operators[3]),
            OperatorScope::Unknown
        );
        // A 40 ms public path is not promoted: the pool would not prefer it.
        assert_eq!(app.preferred_operator_index(), Some(2));
    }

    #[test]
    fn untrack_without_selection_warns_and_touches_nothing() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.untrack_selected_file();
        assert!(app.status_message.contains("No tracked file selected"));
    }

    #[tokio::test]
    async fn enter_opens_and_closes_snapshot_inspector() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use TuiTab::Snapshots;

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(Snapshots);
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "e63584c0".into(),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #1".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            files_count: Some(1),
            is_head: true,
        }];
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, enter).await;
        assert!(app.show_snapshot_modal);
        super::super::events::handle_key_event(&mut app, enter).await;
        assert!(!app.show_snapshot_modal);
    }

    /// Windows regression: a physical [b] arrives as Press then Release.
    /// The Release must not toggle Local CipherChain shut again.
    #[tokio::test]
    async fn windows_press_release_pair_keeps_local_cipherchain_open() {
        use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};

        let key = |kind| {
            KeyEvent::new_with_kind_and_state(
                KeyCode::Char('b'),
                KeyModifiers::empty(),
                kind,
                KeyEventState::NONE,
            )
        };
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Explorer);
        super::super::events::handle_key_event(&mut app, key(KeyEventKind::Press)).await;
        assert!(app.show_chain_explorer, "[b] press opens Local CipherChain");
        super::super::events::handle_key_event(&mut app, key(KeyEventKind::Release)).await;
        assert!(
            app.show_chain_explorer,
            "the release of the same [b] must not close it"
        );
        // A second, deliberate [b] press still closes it.
        super::super::events::handle_key_event(&mut app, key(KeyEventKind::Press)).await;
        super::super::events::handle_key_event(&mut app, key(KeyEventKind::Release)).await;
        assert!(!app.show_chain_explorer);
        // The same holds for the help toggle.
        let help = |kind| {
            KeyEvent::new_with_kind_and_state(
                KeyCode::Char('?'),
                KeyModifiers::empty(),
                kind,
                KeyEventState::NONE,
            )
        };
        super::super::events::handle_key_event(&mut app, help(KeyEventKind::Press)).await;
        super::super::events::handle_key_event(&mut app, help(KeyEventKind::Release)).await;
        assert!(app.show_help);
    }

    #[tokio::test]
    async fn enter_on_files_jumps_to_chunk_inspector() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = file_list_app(2);
        app.switch_tab(TuiTab::Files);
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, enter).await;
        assert_eq!(app.active_tab, TuiTab::FastCdc);
    }

    #[tokio::test]
    async fn untrack_keybinding_warns_when_nothing_selected() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Files);
        let key = KeyEvent::new(KeyCode::Char('x'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, key).await;
        assert!(app.status_message.contains("No tracked file selected"));
    }

    #[tokio::test]
    async fn anchor_confirm_requires_explicit_confirm_and_fires_once() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        let anchor = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::empty());
        // First press stages the confirmation; nothing executes.
        super::super::events::handle_key_event(&mut app, anchor).await;
        assert!(matches!(app.confirm_action, Some(ConfirmAction::Anchor)));
        assert!(!app.anchor_in_flight);
        // A second press re-stages the same single action without executing.
        super::super::events::handle_key_event(&mut app, anchor).await;
        assert!(matches!(app.confirm_action, Some(ConfirmAction::Anchor)));
        assert!(!app.anchor_in_flight);
        // Confirming consumes the staged action single-shot and fires the
        // anchor task exactly once (a tokio runtime exists in tests, so the
        // spawn lands in flight; without one it would be a silent no-op).
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, enter).await;
        assert!(app.confirm_action.is_none());
        assert!(app.anchor_in_flight);
        // With nothing staged, Enter is a no-op: still exactly one task.
        super::super::events::handle_key_event(&mut app, enter).await;
        assert!(app.confirm_action.is_none());
        assert!(app.anchor_in_flight);
        // Bare Esc on a table never quits the TUI.
        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, esc).await;
        assert!(!app.should_quit);
    }

    #[tokio::test]
    async fn quit_arms_two_stroke_guard_while_mutation_in_flight() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        // Idle TUI: [q] quits immediately (no behavior change).
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        assert!(!app.any_mutation_in_flight());
        app.request_quit();
        assert!(app.should_quit);

        // Mutating TUI: first [q] arms the guard instead of quitting.
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.push_in_flight = true;
        assert!(app.any_mutation_in_flight());
        let q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, q).await;
        assert!(!app.should_quit);
        assert!(app.quit_armed_at.is_some());
        assert!(app.status_message.contains("press [q] again"));
        // Second [q] inside the window confirms the quit.
        super::super::events::handle_key_event(&mut app, q).await;
        assert!(app.should_quit);
    }

    #[test]
    fn quit_stays_immediate_during_read_only_probes() {
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.poll_in_flight = true;
        app.token_in_flight = true;
        app.object_probe_in_flight = true;
        app.explorer_in_flight = true;
        assert!(!app.any_mutation_in_flight());
        app.request_quit();
        assert!(app.should_quit);
    }

    #[tokio::test]
    async fn logout_keybinding_stages_confirm_instead_of_signing_out() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.account_authenticated = true;
        let o = KeyEvent::new(KeyCode::Char('o'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, o).await;
        assert!(matches!(app.confirm_action, Some(ConfirmAction::Logout)));
        // Cancel drops the staged action without touching the session.
        let n = KeyEvent::new(KeyCode::Char('n'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, n).await;
        assert!(app.confirm_action.is_none());
        assert!(app.account_authenticated);
        // No session: informs instead of staging a meaningless confirm.
        app.account_authenticated = false;
        super::super::events::handle_key_event(&mut app, o).await;
        assert!(app.confirm_action.is_none());
        assert!(app
            .status_message
            .contains("No active local account session"));
    }

    #[tokio::test]
    async fn pull_keys_stage_confirm_without_stacking_or_quitting() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        // [d] on an idle pull spawns the dry-run task (a runtime exists in
        // these tests) without staging any confirmation.
        app.spawn_pull(true);
        assert!(app.confirm_action.is_none());
        assert!(app.pull_in_flight);
        // [D] while a pull runs reports instead of stacking or staging.
        let big_d = KeyEvent::new(KeyCode::Char('D'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, big_d).await;
        assert!(app.confirm_action.is_none());
        assert!(app.status_message.contains("Pull already running"));

        // Fresh app: [D] stages the real pull behind the confirm modal,
        // and [y] consumes it single-shot into exactly one task.
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        super::super::events::handle_key_event(&mut app, big_d).await;
        assert!(matches!(app.confirm_action, Some(ConfirmAction::Pull)));
        assert!(!app.pull_in_flight);
        let y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, y).await;
        assert!(app.confirm_action.is_none());
        assert!(app.pull_in_flight);
        // Pull counts as a mutation for the quit guard.
        assert!(app.any_mutation_in_flight());
    }

    #[tokio::test]
    async fn restore_key_stages_confirm_and_fires_once() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        // No snapshots: warns instead of staging.
        app.switch_tab(TuiTab::Snapshots);
        app.request_restore_confirm();
        assert!(app.confirm_action.is_none());
        assert!(app.status_message.contains("No snapshots to restore"));

        // Global [R] stages the selected snapshot; [y] fires exactly once.
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "ab".repeat(32),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #1".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            files_count: None,
            is_head: true,
        }];
        let r = KeyEvent::new(KeyCode::Char('R'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, r).await;
        assert!(matches!(
            app.confirm_action,
            Some(ConfirmAction::Restore { .. })
        ));
        assert!(!app.restore_in_flight);
        let y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, y).await;
        assert!(app.confirm_action.is_none());
        assert!(app.restore_in_flight);
        // Restore counts as a mutation for the quit guard.
        assert!(app.any_mutation_in_flight());

        // In-flight restore reports instead of staging again.
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Snapshots);
        app.snapshots = vec![SnapshotItem {
            snapshot_id_hex: "cd".repeat(32),
            parent_id_hex: "Genesis".into(),
            message: "Epoch #2".into(),
            timestamp_rfc3339: "2026-09-28 12:00:00 UTC".into(),
            files_count: None,
            is_head: true,
        }];
        app.restore_in_flight = true;
        super::super::events::handle_key_event(&mut app, r).await;
        assert!(app.confirm_action.is_none());
        assert!(app.status_message.contains("Restore already running"));
    }

    #[tokio::test]
    async fn diff_context_routes_by_tab_and_warns_when_empty() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        // No snapshots on the Snapshots tab: warns, stages nothing.
        let mut app = TuiApp::new(std::time::Duration::from_secs(30));
        app.switch_tab(TuiTab::Snapshots);
        let f = KeyEvent::new(KeyCode::Char('F'), KeyModifiers::empty());
        super::super::events::handle_key_event(&mut app, f).await;
        assert!(app.status_message.contains("No snapshots to diff"));
        assert!(!app.diff_in_flight);
        assert!(!app.show_diff_modal);

        // Overview tab: redirects to the diff-capable tabs.
        app.switch_tab(TuiTab::Overview);
        super::super::events::handle_key_event(&mut app, f).await;
        assert!(app
            .status_message
            .contains("Switch to the Snapshots or Files tab"));

        // In-flight diff reports instead of stacking.
        app.diff_in_flight = true;
        app.switch_tab(TuiTab::Snapshots);
        super::super::events::handle_key_event(&mut app, f).await;
        assert!(app.status_message.contains("Diff already running"));
    }

    #[test]
    fn diff_display_lines_renders_masked_changes() {
        use crate::diff::{FileDiffReport, SecretDiffEntry};

        let mut report = DiffReport::new("snapshot:abcd1234".into(), "head:efgh5678".into());
        report.add_file_report(FileDiffReport {
            file_path: ".env".into(),
            is_dotenv: true,
            entries: vec![
                SecretDiffEntry {
                    key: "ADDED".into(),
                    change: ChangeType::Added {
                        value: "tok***999".into(),
                    },
                },
                SecretDiffEntry {
                    key: "GONE".into(),
                    change: ChangeType::Removed {
                        value: "***".into(),
                    },
                },
                SecretDiffEntry {
                    key: "CHANGED".into(),
                    change: ChangeType::Modified {
                        old_value: "aa***11".into(),
                        new_value: "bb***22".into(),
                    },
                },
                SecretDiffEntry {
                    key: "SAME".into(),
                    change: ChangeType::Unchanged { value: "x".into() },
                },
            ],
            added_count: 1,
            removed_count: 1,
            modified_count: 1,
        });
        let lines = diff_display_lines(&report);
        let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
        assert!(texts[0].contains("snapshot:abcd1234 → head:efgh5678"));
        assert!(texts.contains(&".env (+1 ~1 -1)"));
        assert!(texts.contains(&"+ ADDED = tok***999"));
        assert!(texts.contains(&"- GONE = ***"));
        assert!(texts.contains(&"~ CHANGED: aa***11 -> bb***22"));
        assert!(!texts.iter().any(|t| t.contains("SAME")));
        assert!(texts.iter().any(|t| t.contains("Summary:")));
        assert!(texts.iter().any(|t| t.contains("masked")));
    }

    #[test]
    fn diff_display_lines_reports_no_changes_and_truncates() {
        let empty = DiffReport::new("head:abcd1234".into(), "working tree".into());
        let lines = diff_display_lines(&empty);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].text.contains("No changes detected"));

        let mut big = DiffReport::new("a".into(), "b".into());
        big.add_file_report(crate::diff::FileDiffReport {
            file_path: "big.bin".into(),
            is_dotenv: false,
            entries: (0..2000)
                .map(|i| crate::diff::SecretDiffEntry {
                    key: format!("line-{i}"),
                    change: ChangeType::Added {
                        value: format!("value-{i}"),
                    },
                })
                .collect(),
            added_count: 2000,
            removed_count: 0,
            modified_count: 0,
        });
        let lines = diff_display_lines(&big);
        assert_eq!(lines.len(), MAX_DIFF_LINES + 1);
        assert!(lines[MAX_DIFF_LINES].text.contains("more line(s)"));
        assert!(lines[MAX_DIFF_LINES].text.contains("Files tab"));
    }
}
