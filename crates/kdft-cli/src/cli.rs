#![forbid(unsafe_code)]

//! Clap CLI argument definitions for `kdft`.
//!
//! Preserves full backward compatibility with existing commands, options, and
//! `--json` aliases while adding global `--format`, `--progress`, `--quiet`,
//! `--no-color`, `--non-interactive`, volume controls, and `evidence plan`.

use clap::{Args, Parser, Subcommand, ValueEnum};
use kdft_desktop_core::{ProcessingPreset, ProcessorGroupSelection};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum OutputFormatArg {
    Human,
    Json,
    Jsonl,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ProgressModeArg {
    #[default]
    Auto,
    Tty,
    Plain,
    Jsonl,
    None,
}

#[derive(Debug, Clone, Default, Args)]
pub struct GlobalOptionsArgs {
    /// Output format: human, json, or jsonl. Legacy per-command --json remains supported.
    #[arg(long, global = true, value_enum)]
    pub format: Option<OutputFormatArg>,
    /// Progress display mode: auto, tty, plain, jsonl, or none.
    #[arg(long, global = true, value_enum, default_value_t = ProgressModeArg::Auto)]
    pub progress: ProgressModeArg,
    /// Suppress progress and non-essential informational output.
    #[arg(long, short = 'q', global = true)]
    pub quiet: bool,
    /// Disable ANSI color/control styling.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Disable interactive prompts and TTY-only behavior for scripts and CI.
    #[arg(long, global = true)]
    pub non_interactive: bool,
}

#[derive(Debug, Parser)]
#[command(name = "kdft", version)]
#[command(about = "KDFT-DFIR local read-only digital forensics command-line interface")]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOptionsArgs,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create or inspect KDFT case databases.
    Case {
        #[command(subcommand)]
        command: CaseCommand,
    },
    /// Attach, inspect, plan, process, and analyze forensic evidence.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
    /// Read persisted native EVTX events or export normalized v1 CSV without modifying the case.
    Evtx {
        #[command(subcommand)]
        command: EvtxCommand,
    },
    /// Manage forensic bookmark folders, bookmarks, and items.
    Bookmark {
        #[command(subcommand)]
        command: BookmarkCommand,
    },
    /// Inspect or update case global options.
    Options {
        #[command(subcommand)]
        command: OptionsCommand,
    },
    /// List installed KDFT local resources.
    Resources {
        #[command(subcommand)]
        command: ResourcesCommand,
    },
    /// Preview or export forensic HTML reports.
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Run bounded Deep Search across indexed evidence.
    Search {
        #[command(subcommand)]
        command: SearchCommand,
    },
    /// Import standalone browser history databases.
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Validate golden forensic corpus manifests.
    Corpus {
        #[command(subcommand)]
        command: CorpusCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum CorpusCommand {
    Validate(ValidateCorpusArgs),
}

#[derive(Debug, Args)]
pub struct ValidateCorpusArgs {
    #[arg(long)]
    pub manifest: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum CaseCommand {
    Create(Box<CreateCaseArgs>),
    Info(CasePathArgs),
}

#[derive(Debug, Args)]
pub struct CreateCaseArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub examiner: Option<String>,
    #[arg(long)]
    pub case_number: Option<String>,
    #[arg(long)]
    pub case_type: Option<String>,
    #[arg(long)]
    pub description: Option<String>,
    #[arg(long)]
    pub default_export_folder: Option<PathBuf>,
    #[arg(long)]
    pub temporary_folder: Option<PathBuf>,
    #[arg(long)]
    pub index_folder: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CasePathArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    Add(AddEvidenceArgs),
    /// Resolve and display the shared processing plan without modifying case or evidence (strictly read-only).
    Plan(EvidencePlanArgs),
    Process(ProcessEvidenceArgs),
    SignatureAnalysis(SignatureAnalysisArgs),
    List(CasePathArgs),
    /// List discovered physical partitions, LVM2 PV containers, and LVM logical
    /// volumes for attached evidence (strictly read-only).
    Volumes(EvidenceVolumesArgs),
    /// Inspect live partition offsets and volume types of a disk image without
    /// creating a case (strictly read-only).
    Partitions(EvidencePathArgs),
    /// Inspect disk geometry, hidden/recovery partitions, LVM/APFS/Btrfs,
    /// encryption headers, and unallocated gaps without creating a case
    /// (strictly read-only).
    Inspect(EvidencePathArgs),
    /// Inspect or export persisted per-stage processing performance metrics in JSON/CSV (strictly read-only).
    PerfSummary(EvidencePerfSummaryArgs),
}

#[derive(Debug, Args)]
pub struct EvidencePathArgs {
    #[arg(long)]
    pub path: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EvidencePerfSummaryArgs {
    #[arg(long)]
    pub case: PathBuf,
    /// Optional job ID; defaults to the most recent job in the case.
    #[arg(long)]
    pub job_id: Option<i64>,
    #[arg(long)]
    pub export_json: Option<PathBuf>,
    #[arg(long)]
    pub export_csv: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EvidenceVolumesArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub evidence_id: i64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum EvtxCommand {
    /// Read one bounded native-event page; use next_cursor for continuation, not a deep offset.
    List(EvtxListArgs),
    /// Stream every matching native event to normalized v1 CSV plus a no-clobber provenance manifest.
    Export(EvtxExportArgs),
}

#[derive(Debug, Clone, Args)]
pub struct EvtxScopeArgs {
    /// Existing processed case; opened strictly read-only, with no migrations or evidence parsing.
    #[arg(long)]
    pub case: PathBuf,
    /// Restrict to one attached evidence source; omitted means all evidence in this case.
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    pub evidence_id: Option<i64>,
    /// Contains filter over display name/logical path: ASCII case-insensitive; non-ASCII case-sensitive.
    #[arg(long)]
    pub name: Option<String>,
    /// Inclusive timestamp lower bound, RFC3339 with Z or an explicit timezone offset.
    #[arg(long, value_parser = parse_evtx_timestamp)]
    pub from_utc: Option<String>,
    /// Inclusive timestamp upper bound, RFC3339 with Z or an explicit timezone offset.
    #[arg(long, value_parser = parse_evtx_timestamp)]
    pub to_utc: Option<String>,
}

#[derive(Debug, Args)]
pub struct EvtxListArgs {
    #[command(flatten)]
    pub scope: EvtxScopeArgs,
    /// Maximum rows in this page (1..=1000); 0/unlimited is deliberately unsupported.
    #[arg(long, visible_alias = "page-size", default_value = "100", value_parser = parse_evtx_limit)]
    pub limit: usize,
    /// JSON next_cursor from the previous page. Keep the same filters; a changed case generation is rejected.
    #[arg(long, value_parser = parse_evtx_cursor)]
    pub cursor: Option<kdft_case::CategoryEntryCursor>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EvtxExportArgs {
    #[command(flatten)]
    pub scope: EvtxScopeArgs,
    /// New CSV path; neither it nor <filename>.manifest.json may already exist.
    #[arg(long)]
    pub output: PathBuf,
    /// Include complete native rendered JSON in the existing v1 raw_rendered_json column (may be sensitive/large).
    #[arg(long)]
    pub include_raw_rendered_json: bool,
    #[arg(long)]
    pub json: bool,
}

fn parse_evtx_limit(raw: &str) -> std::result::Result<usize, String> {
    let limit = raw
        .parse::<usize>()
        .map_err(|_| "limit must be an integer in 1..=1000".to_string())?;
    if !(1..=kdft_desktop_core::artifacts::MAX_ARTIFACTS_PAGE_SIZE).contains(&limit) {
        return Err("limit must be in 1..=1000; use next_cursor for another page".to_string());
    }
    Ok(limit)
}

fn parse_evtx_timestamp(raw: &str) -> std::result::Result<String, String> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| {
            value
                .with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
        })
        .map_err(|_| "timestamp must be RFC3339 with Z or an explicit timezone offset".to_string())
}

fn parse_evtx_cursor(raw: &str) -> std::result::Result<kdft_case::CategoryEntryCursor, String> {
    if raw.len() > 16 * 1024 {
        return Err(
            "cursor exceeds the 16 KiB bound; use next_cursor from the preceding response"
                .to_string(),
        );
    }
    let cursor: kdft_case::CategoryEntryCursor = serde_json::from_str(raw).map_err(|_| {
        "cursor must be the JSON next_cursor object from the preceding EVTX page".to_string()
    })?;
    if cursor.id <= 0
        || !cursor.logical_path.starts_with('/')
        || cursor
            .snapshot_generation
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
    {
        return Err("cursor needs a positive id, absolute logical_path, and snapshot_generation from next_cursor".to_string());
    }
    Ok(cursor)
}

#[derive(Debug, Args)]
pub struct AddEvidenceArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub path: PathBuf,
    #[arg(long, default_value = "auto")]
    pub kind: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub read_file_system: Option<bool>,
    #[arg(long = "no-read-file-system", conflicts_with = "read_file_system")]
    pub no_read_file_system: bool,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct EvidencePlanArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub evidence_id: i64,
    /// Shared processing preset.
    #[arg(long, value_enum, default_value_t = CliProcessingPreset::FullForensic)]
    pub preset: CliProcessingPreset,
    /// Explicit processor groups for a custom plan. Repeat or comma-separate.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        conflicts_with = "metadata_only"
    )]
    pub processors: Vec<CliProcessorGroup>,
    /// Fast metadata-only index (no content reads or byte parsers).
    #[arg(long)]
    pub metadata_only: bool,
    /// Skip parsing .eml / RFC-822 messages into email metadata.
    #[arg(long)]
    pub skip_emails: bool,
    /// Materialize every allocated Registry key/value in addition to targeted artifacts.
    #[arg(long, conflicts_with = "metadata_only")]
    pub registry_full_tree: bool,
    /// Select specific discovered volume index(es) to include (repeatable).
    #[arg(long = "volume", value_delimiter = ',')]
    pub volumes: Vec<usize>,
    /// Select every discovered browsable volume.
    #[arg(long, conflicts_with = "volumes")]
    pub all_browsable_volumes: bool,
    /// Disclose explicit filesystem snapshot rebuild behavior in the resolved plan.
    #[arg(long)]
    pub rebuild_filesystem_snapshot: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProcessEvidenceArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub evidence_id: i64,
    /// Maximum entries to index; 0 (the default) means unlimited - the whole
    /// selected evidence is processed.
    #[arg(long, default_value_t = 0)]
    pub max_entries: usize,
    /// Shared processing preset. IR triage skips high-cost mail, document,
    /// archive, and content-head passes while keeping the high-value Windows
    /// and browser processors.
    #[arg(long, value_enum, default_value_t = CliProcessingPreset::FullForensic)]
    pub preset: CliProcessingPreset,
    /// Explicit processor groups for a custom run. Repeat the option or use a
    /// comma-separated list. Filesystem and deleted-record metadata remain on.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        conflicts_with = "metadata_only"
    )]
    pub processors: Vec<CliProcessorGroup>,
    /// Skip every per-file content read (fast metadata-only index). Content
    /// search stays unavailable for this evidence until re-processed.
    #[arg(long)]
    pub metadata_only: bool,
    /// Skip parsing .eml / RFC-822 messages into email metadata.
    #[arg(long)]
    pub skip_emails: bool,
    /// Materialize every allocated Registry key/value in addition to targeted
    /// decoded artifacts. This can be substantially slower and larger.
    #[arg(long, conflicts_with = "metadata_only")]
    pub registry_full_tree: bool,
    /// Select specific discovered volume index(es) to process (repeatable).
    #[arg(long = "volume", value_delimiter = ',')]
    pub volumes: Vec<usize>,
    /// Process every discovered browsable volume.
    #[arg(long, conflicts_with = "volumes")]
    pub all_browsable_volumes: bool,
    /// Explicitly authorize rebuilding an existing filesystem snapshot in non-interactive runs.
    #[arg(long)]
    pub rebuild_filesystem_snapshot: bool,
    /// Optional output directory for parser-specific Collected Triage CSV exports.
    /// Files are written read-only from persisted case rows without altering evidence.
    #[arg(long)]
    pub export_csv_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliProcessingPreset {
    #[default]
    FullForensic,
    IrTriage,
    CollectedTriage,
    FilesystemMetadataOnly,
}

impl From<CliProcessingPreset> for ProcessingPreset {
    fn from(value: CliProcessingPreset) -> Self {
        match value {
            CliProcessingPreset::FullForensic => ProcessingPreset::FullForensicAnalysis,
            CliProcessingPreset::IrTriage => ProcessingPreset::IncidentResponseTriage,
            CliProcessingPreset::CollectedTriage => ProcessingPreset::CollectedTriage,
            CliProcessingPreset::FilesystemMetadataOnly => ProcessingPreset::FilesystemMetadataOnly,
        }
    }
}

/// CLI names for the shared processor catalog groups. Every *implemented*
/// catalog group has exactly one variant here (contract-tested against
/// `kdft_desktop_core::PROCESSOR_CATALOG`); the two reserved
/// not-implemented groups (sqlite/pictures) intentionally have none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliProcessorGroup {
    FilesystemMetadata,
    DeletedRecovery,
    Registry,
    RegistryFullTree,
    EventLogs,
    Browsers,
    Email,
    LnkJumpLists,
    Prefetch,
    ScheduledTasks,
    Srum,
    Identities,
    Linux,
    AwsCloud,
    Archives,
    Documents,
    ContentCapture,
}

/// Resolves a CLI invocation to the shared preset/selection contract.
/// Named presets resolve identically to Desktop/kdft-ui. An explicit
/// `--processors` list is CLI-specific additive custom syntax: it starts
/// from the filesystem-metadata base (inventory + deleted recovery, the
/// minimum needed for any follow-up pass to have candidates) and enables
/// exactly the listed groups; `--preset` is then reported as Custom.
pub fn resolve_processor_selection(
    preset_arg: CliProcessingPreset,
    processors: &[CliProcessorGroup],
    metadata_only: bool,
    skip_emails: bool,
    registry_full_tree: bool,
) -> (ProcessingPreset, ProcessorGroupSelection) {
    let preset = if metadata_only {
        ProcessingPreset::FilesystemMetadataOnly
    } else if processors.is_empty() {
        preset_arg.into()
    } else {
        ProcessingPreset::Custom
    };

    let mut groups = ProcessorGroupSelection::default();
    preset.apply(&mut groups);
    if !processors.is_empty() {
        ProcessingPreset::FilesystemMetadataOnly.apply(&mut groups);
        for processor in processors {
            match processor {
                CliProcessorGroup::FilesystemMetadata => groups.filesystem_metadata = true,
                CliProcessorGroup::DeletedRecovery => groups.deleted_recovery_metadata = true,
                CliProcessorGroup::Registry => groups.windows_registry = true,
                CliProcessorGroup::RegistryFullTree => {
                    groups.windows_registry = true;
                    groups.registry_full_tree = true;
                }
                CliProcessorGroup::EventLogs => groups.windows_event_logs = true,
                CliProcessorGroup::Browsers => groups.browser_activity = true,
                CliProcessorGroup::Email => groups.email = true,
                CliProcessorGroup::LnkJumpLists => groups.lnk_jump_lists = true,
                CliProcessorGroup::Prefetch => groups.prefetch = true,
                CliProcessorGroup::ScheduledTasks => groups.scheduled_tasks = true,
                CliProcessorGroup::Srum => groups.srum_network = true,
                CliProcessorGroup::Identities => groups.accounts_identity = true,
                CliProcessorGroup::Linux => groups.linux_system_artifacts = true,
                CliProcessorGroup::AwsCloud => groups.aws_cloud_artifacts = true,
                CliProcessorGroup::Archives => groups.archives_containers = true,
                CliProcessorGroup::Documents => groups.office_documents = true,
                CliProcessorGroup::ContentCapture => groups.hashing_content_capture = true,
            }
        }
    }
    if skip_emails {
        groups.email = false;
    }
    if registry_full_tree {
        groups.windows_registry = true;
        groups.registry_full_tree = true;
    }
    (preset, groups)
}

#[derive(Debug, Args)]
pub struct SignatureAnalysisArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub evidence_id: Option<i64>,
    /// Maximum entries to analyze; 0 (the default) means unlimited.
    #[arg(long, default_value_t = 0)]
    pub max_entries: usize,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum BookmarkCommand {
    FolderCreate(CreateBookmarkFolderArgs),
    FolderList(CasePathArgs),
    Create(CreateBookmarkArgs),
    List(CasePathArgs),
    ItemAdd(AddBookmarkItemArgs),
    ItemList(ListBookmarkItemsArgs),
    Remove(RemoveBookmarkArgs),
    ItemRemove(RemoveBookmarkItemArgs),
}

#[derive(Debug, Subcommand)]
pub enum OptionsCommand {
    Get(CasePathArgs),
    Set(SetGlobalOptionsArgs),
}

#[derive(Debug, Args)]
pub struct SetGlobalOptionsArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub config_root: Option<PathBuf>,
    #[arg(long)]
    pub clear_config_root: bool,
    #[arg(long)]
    pub evidence_library_root: Option<PathBuf>,
    #[arg(long)]
    pub clear_evidence_library_root: bool,
    #[arg(long)]
    pub default_storage_root: Option<PathBuf>,
    #[arg(long)]
    pub clear_default_storage_root: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ResourcesCommand {
    List(CasePathArgs),
}

#[derive(Debug, Subcommand)]
pub enum ReportCommand {
    /// Fast report summary. Directory trees are only built on export, so
    /// `directory_trees` is always empty here.
    Preview(CasePathArgs),
    Export(ExportReportArgs),
}

#[derive(Debug, Subcommand)]
pub enum SearchCommand {
    Deep(DeepSearchArgs),
}

#[derive(Debug, Subcommand)]
pub enum HistoryCommand {
    Import(ImportHistoryArgs),
}

#[derive(Debug, Args)]
pub struct DeepSearchArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub query: String,
    #[arg(long)]
    pub evidence_id: Option<i64>,
    #[arg(long, default_value_t = true)]
    pub include_content: bool,
    /// Maximum results to emit; 0 follows cursor pages through the complete
    /// indexed search (default). A positive value is an explicit examiner
    /// result limit and is reported as truncated if more matches exist.
    #[arg(long, default_value_t = 0)]
    pub max_results: usize,
    /// Generic indexed-content bytes to consider per file (1..=4096). This
    /// cannot widen the 4,096-byte capture made during processing; complete
    /// persisted DOCX/ZIP parser text segments are searched separately.
    #[arg(long, default_value_t = 4096)]
    pub max_file_bytes: u64,
    /// Restrict hits to entries whose stored category contains this text.
    #[arg(long)]
    pub category: Option<String>,
    /// Restrict hits to these file extensions, comma separated (jpg,png,zip).
    #[arg(long, value_delimiter = ',')]
    pub file_types: Option<Vec<String>>,
    /// Match mode: contains, exact, or whole-word. Surrounding quotes or
    /// syntax prefixes in query (exact:, word:) also select match mode.
    #[arg(long, value_enum)]
    pub match_mode: Option<CliSearchMatchMode>,
    /// Restrict hits to entries with any stored evidence timestamp at or after
    /// this instant (RFC3339, e.g. 2026-01-31T00:00:00Z; offsets are converted
    /// to UTC). Open-ended when omitted. Hits without any timestamp are kept
    /// and counted unless --exclude-undated is given.
    #[arg(long)]
    pub from_utc: Option<String>,
    /// Restrict hits to entries with any stored evidence timestamp at or before
    /// this instant (RFC3339). Open-ended when omitted.
    #[arg(long)]
    pub to_utc: Option<String>,
    /// Drop hits that carry no evidence timestamp while a timeframe is active.
    /// By default such hits are returned so nothing is silently lost; the JSON
    /// summary reports how many undated hits were returned.
    #[arg(long)]
    pub exclude_undated: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum CliSearchMatchMode {
    Contains,
    Exact,
    WholeWord,
}

impl From<CliSearchMatchMode> for kdft_case::SearchMatchMode {
    fn from(mode: CliSearchMatchMode) -> Self {
        match mode {
            CliSearchMatchMode::Contains => kdft_case::SearchMatchMode::Contains,
            CliSearchMatchMode::Exact => kdft_case::SearchMatchMode::Exact,
            CliSearchMatchMode::WholeWord => kdft_case::SearchMatchMode::WholeWord,
        }
    }
}

#[derive(Debug, Args)]
pub struct ImportHistoryArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub path: PathBuf,
    /// Maximum visit rows to import; 0 imports all available rows.
    #[arg(long, default_value_t = 0)]
    pub max_visits: usize,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExportReportArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CreateBookmarkFolderArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub parent_id: Option<i64>,
    #[arg(long)]
    pub comment: Option<String>,
    #[arg(long, default_value_t = true)]
    pub show_in_report: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CreateBookmarkArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub folder_id: i64,
    #[arg(long = "type", default_value = "notable_file")]
    pub bookmark_type: String,
    #[arg(long)]
    pub data_type: Option<String>,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub comment: Option<String>,
    #[arg(long, default_value_t = true)]
    pub in_report: bool,
    #[arg(long)]
    pub source_ref_json: Option<String>,
    #[arg(long)]
    pub content_ref_json: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AddBookmarkItemArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub bookmark_id: i64,
    #[arg(long)]
    pub evidence_id: Option<i64>,
    #[arg(long)]
    pub entry_id: Option<i64>,
    #[arg(long)]
    pub item_order: Option<i64>,
    #[arg(long)]
    pub display_name: Option<String>,
    #[arg(long)]
    pub logical_path: Option<String>,
    #[arg(long)]
    pub selection_offset: Option<i64>,
    #[arg(long)]
    pub selection_length: Option<i64>,
    #[arg(long)]
    pub data_preview: Option<String>,
    #[arg(long)]
    pub item_ref_json: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ListBookmarkItemsArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub bookmark_id: Option<i64>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RemoveBookmarkArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub bookmark_id: i64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RemoveBookmarkItemArgs {
    #[arg(long)]
    pub case: PathBuf,
    #[arg(long)]
    pub item_id: i64,
    #[arg(long)]
    pub json: bool,
}
