#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use kdft_case::corpus::validate_corpus_manifest;
use kdft_case::progress::{
    with_job_progress, EtaStatus, JobProgressSnapshot, JobProgressState, JobProgressTracker,
    ProgressObserver, RateStatus,
};
use kdft_case::{
    add_bookmark_item, add_evidence, analyze_signatures, case_info, create_bookmark,
    create_bookmark_folder, create_case, deep_search_page, filesystem_entry_count, global_options,
    import_browser_history, import_browser_history_for_family, list_bookmark_folders,
    list_bookmark_items, list_bookmarks, list_evidence, list_installed_resources, remove_bookmark,
    remove_bookmark_item, report_data, update_global_options, AddEvidenceOptions,
    AnalyzeSignaturesOptions, BookmarkType, BrowserDatabaseDetected, CreateBookmarkItemOptions,
    CreateBookmarkOptions, CreateCaseOptions, DeepSearchCursor, DeepSearchOptions,
    DeepSearchResult, EvidenceKind, GlobalOptionPathUpdate, ImportBrowserHistoryOptions,
    UpdateGlobalOptions,
};
use kdft_desktop_core::processing::{VolumeInclusion, VolumeRole};
use kdft_desktop_core::{
    NativeCollectedTriageExportService, NativePerformanceExportService, NativeProcessingService,
    ProcessingPreset, ProcessorGroupSelection,
};
use serde::Serialize;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(name = "kdft", version)]
#[command(about = "KDFT-DFIR command-line interface")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Case {
        #[command(subcommand)]
        command: CaseCommand,
    },
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
    Bookmark {
        #[command(subcommand)]
        command: BookmarkCommand,
    },
    Options {
        #[command(subcommand)]
        command: OptionsCommand,
    },
    Resources {
        #[command(subcommand)]
        command: ResourcesCommand,
    },
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    Search {
        #[command(subcommand)]
        command: SearchCommand,
    },
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    Corpus {
        #[command(subcommand)]
        command: CorpusCommand,
    },
}

#[derive(Debug, Subcommand)]
enum CorpusCommand {
    Validate(ValidateCorpusArgs),
}

#[derive(Debug, Args)]
struct ValidateCorpusArgs {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum CaseCommand {
    Create(Box<CreateCaseArgs>),
    Info(CasePathArgs),
}

#[derive(Debug, Args)]
struct CreateCaseArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    name: String,
    #[arg(long)]
    examiner: Option<String>,
    #[arg(long)]
    case_number: Option<String>,
    #[arg(long)]
    case_type: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    default_export_folder: Option<PathBuf>,
    #[arg(long)]
    temporary_folder: Option<PathBuf>,
    #[arg(long)]
    index_folder: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CasePathArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum EvidenceCommand {
    Add(AddEvidenceArgs),
    Process(ProcessEvidenceArgs),
    SignatureAnalysis(SignatureAnalysisArgs),
    List(CasePathArgs),
    /// List discovered physical partitions, LVM2 PV containers, and LVM logical
    /// volumes for attached evidence (strictly read-only).
    Volumes(EvidenceVolumesArgs),
    /// Inspect or export persisted per-stage processing performance metrics in JSON/CSV (strictly read-only).
    PerfSummary(EvidencePerfSummaryArgs),
}

#[derive(Debug, Args)]
struct EvidencePerfSummaryArgs {
    #[arg(long)]
    case: PathBuf,
    /// Optional job ID; defaults to the most recent job in the case.
    #[arg(long)]
    job_id: Option<i64>,
    #[arg(long)]
    export_json: Option<PathBuf>,
    #[arg(long)]
    export_csv: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EvidenceVolumesArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    evidence_id: i64,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AddEvidenceArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    path: PathBuf,
    #[arg(long, default_value = "auto")]
    kind: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    read_file_system: Option<bool>,
    #[arg(long = "no-read-file-system", conflicts_with = "read_file_system")]
    no_read_file_system: bool,
    #[arg(long)]
    notes: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ProcessEvidenceArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    evidence_id: i64,
    /// Maximum entries to index; 0 (the default) means unlimited - the whole
    /// selected evidence is processed.
    #[arg(long, default_value_t = 0)]
    max_entries: usize,
    /// Shared processing preset. IR triage skips high-cost mail, document,
    /// archive, and content-head passes while keeping the high-value Windows
    /// and browser processors.
    #[arg(long, value_enum, default_value_t = CliProcessingPreset::FullForensic)]
    preset: CliProcessingPreset,
    /// Explicit processor groups for a custom run. Repeat the option or use a
    /// comma-separated list. Filesystem and deleted-record metadata remain on.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        conflicts_with = "metadata_only"
    )]
    processors: Vec<CliProcessorGroup>,
    /// Skip every per-file content read (fast metadata-only index). Content
    /// search stays unavailable for this evidence until re-processed.
    #[arg(long)]
    metadata_only: bool,
    /// Skip parsing .eml / RFC-822 messages into email metadata.
    #[arg(long)]
    skip_emails: bool,
    /// Materialize every allocated Registry key/value in addition to targeted
    /// decoded artifacts. This can be substantially slower and larger.
    #[arg(long, conflicts_with = "metadata_only")]
    registry_full_tree: bool,
    /// Optional output directory for parser-specific Collected Triage CSV exports.
    /// Files are written read-only from persisted case rows without altering evidence.
    #[arg(long)]
    export_csv_dir: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
enum CliProcessingPreset {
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

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum CliProcessorGroup {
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

#[derive(Debug, Args)]
struct SignatureAnalysisArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    evidence_id: Option<i64>,
    /// Maximum entries to analyze; 0 (the default) means unlimited.
    #[arg(long, default_value_t = 0)]
    max_entries: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum BookmarkCommand {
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
enum OptionsCommand {
    Get(CasePathArgs),
    Set(SetGlobalOptionsArgs),
}

#[derive(Debug, Args)]
struct SetGlobalOptionsArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    config_root: Option<PathBuf>,
    #[arg(long)]
    clear_config_root: bool,
    #[arg(long)]
    evidence_library_root: Option<PathBuf>,
    #[arg(long)]
    clear_evidence_library_root: bool,
    #[arg(long)]
    default_storage_root: Option<PathBuf>,
    #[arg(long)]
    clear_default_storage_root: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum ResourcesCommand {
    List(CasePathArgs),
}

#[derive(Debug, Subcommand)]
enum ReportCommand {
    /// Fast report summary. Directory trees are only built on export, so
    /// `directory_trees` is always empty here.
    Preview(CasePathArgs),
    Export(ExportReportArgs),
}

#[derive(Debug, Subcommand)]
enum SearchCommand {
    Deep(DeepSearchArgs),
}

#[derive(Debug, Subcommand)]
enum HistoryCommand {
    Import(ImportHistoryArgs),
}

#[derive(Debug, Args)]
struct DeepSearchArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    query: String,
    #[arg(long)]
    evidence_id: Option<i64>,
    #[arg(long, default_value_t = true)]
    include_content: bool,
    /// Maximum results to emit; 0 follows cursor pages through the complete
    /// indexed search (default). A positive value is an explicit examiner
    /// result limit and is reported as truncated if more matches exist.
    #[arg(long, default_value_t = 0)]
    max_results: usize,
    /// Generic indexed-content bytes to consider per file (1..=4096). This
    /// cannot widen the 4,096-byte capture made during processing; complete
    /// persisted DOCX/ZIP parser text segments are searched separately.
    #[arg(long, default_value_t = 4096)]
    max_file_bytes: u64,
    /// Restrict hits to entries whose stored category contains this text.
    #[arg(long)]
    category: Option<String>,
    /// Restrict hits to these file extensions, comma separated (jpg,png,zip).
    #[arg(long, value_delimiter = ',')]
    file_types: Option<Vec<String>>,
    /// Match mode: contains, exact, or whole-word. Surrounding quotes or
    /// syntax prefixes in query (exact:, word:) also select match mode.
    #[arg(long, value_enum)]
    match_mode: Option<CliSearchMatchMode>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
enum CliSearchMatchMode {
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

const CLI_DEEP_SEARCH_PAGE_SIZE: usize = 500;

#[derive(Debug, Serialize)]
struct DeepSearchRunSummary {
    results_returned: usize,
    complete: bool,
    truncated: bool,
    stop_reason: Option<&'static str>,
    examiner_result_limit: Option<usize>,
    continuation: Option<DeepSearchCursor>,
    coverage: Option<serde_json::Value>,
}

#[derive(Debug, Args)]
struct ImportHistoryArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    path: PathBuf,
    /// Maximum visit rows to import; 0 imports all available rows.
    #[arg(long, default_value_t = 0)]
    max_visits: usize,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExportReportArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CreateBookmarkFolderArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    name: String,
    #[arg(long)]
    parent_id: Option<i64>,
    #[arg(long)]
    comment: Option<String>,
    #[arg(long, default_value_t = true)]
    show_in_report: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CreateBookmarkArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    folder_id: i64,
    #[arg(long = "type", default_value = "notable_file")]
    bookmark_type: String,
    #[arg(long)]
    data_type: Option<String>,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    comment: Option<String>,
    #[arg(long, default_value_t = true)]
    in_report: bool,
    #[arg(long)]
    source_ref_json: Option<String>,
    #[arg(long)]
    content_ref_json: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AddBookmarkItemArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    bookmark_id: i64,
    #[arg(long)]
    evidence_id: Option<i64>,
    #[arg(long)]
    entry_id: Option<i64>,
    #[arg(long)]
    item_order: Option<i64>,
    #[arg(long)]
    display_name: Option<String>,
    #[arg(long)]
    logical_path: Option<String>,
    #[arg(long)]
    selection_offset: Option<i64>,
    #[arg(long)]
    selection_length: Option<i64>,
    #[arg(long)]
    data_preview: Option<String>,
    #[arg(long)]
    item_ref_json: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ListBookmarkItemsArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    bookmark_id: Option<i64>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RemoveBookmarkArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    bookmark_id: i64,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RemoveBookmarkItemArgs {
    #[arg(long)]
    case: PathBuf,
    #[arg(long)]
    item_id: i64,
    #[arg(long)]
    json: bool,
}

fn run_deep_search_pages(
    args: &DeepSearchArgs,
    mut emit: impl FnMut(&DeepSearchResult) -> Result<()>,
) -> Result<DeepSearchRunSummary> {
    let examiner_limit = (args.max_results > 0).then_some(args.max_results);
    let mut cursor = None;
    let mut results_returned = 0_usize;

    loop {
        let page_size = examiner_limit
            .map(|limit| {
                limit
                    .saturating_sub(results_returned)
                    .min(CLI_DEEP_SEARCH_PAGE_SIZE)
            })
            .unwrap_or(CLI_DEEP_SEARCH_PAGE_SIZE);
        if page_size == 0 {
            anyhow::bail!("internal Deep Search paging reached a zero-sized page");
        }
        let page = deep_search_page(
            &args.case,
            DeepSearchOptions {
                query: args.query.clone(),
                evidence_id: args.evidence_id,
                include_content: args.include_content,
                // The paged API treats this as a response bound only.
                max_results: page_size,
                max_file_bytes: args.max_file_bytes,
                category: args.category.clone(),
                file_types: args.file_types.clone(),
                match_mode: args.match_mode.map(Into::into),
            },
            cursor,
            page_size,
        )?;
        let coverage = serde_json::to_value(&page.coverage)?;
        for result in &page.results {
            emit(result)?;
        }
        results_returned = results_returned.saturating_add(page.results.len());

        if page.complete {
            return Ok(DeepSearchRunSummary {
                results_returned,
                complete: true,
                truncated: false,
                stop_reason: None,
                examiner_result_limit: examiner_limit,
                continuation: None,
                coverage: Some(coverage),
            });
        }
        let next_cursor = page
            .next_cursor
            .context("incomplete Deep Search page did not provide a continuation")?;
        if examiner_limit.is_some_and(|limit| results_returned >= limit) {
            // A page can end exactly at a search-phase boundary (for example,
            // after the last path hit but before parsed-content inspection).
            // Probe one bounded result so an exact-size complete result set is
            // never mislabeled truncated. Keep the original cursor: the probe
            // is not emitted and a future unlimited run must resume before it.
            let probe = deep_search_page(
                &args.case,
                DeepSearchOptions {
                    query: args.query.clone(),
                    evidence_id: args.evidence_id,
                    include_content: args.include_content,
                    max_results: 1,
                    max_file_bytes: args.max_file_bytes,
                    category: args.category.clone(),
                    file_types: args.file_types.clone(),
                    match_mode: args.match_mode.map(Into::into),
                },
                Some(next_cursor.clone()),
                1,
            )?;
            if probe.complete && probe.results.is_empty() {
                return Ok(DeepSearchRunSummary {
                    results_returned,
                    complete: true,
                    truncated: false,
                    stop_reason: None,
                    examiner_result_limit: examiner_limit,
                    continuation: None,
                    coverage: Some(coverage),
                });
            }
            return Ok(DeepSearchRunSummary {
                results_returned,
                complete: false,
                truncated: true,
                stop_reason: Some("examiner_result_limit"),
                examiner_result_limit: examiner_limit,
                continuation: Some(next_cursor),
                coverage: Some(coverage),
            });
        }
        cursor = Some(next_cursor);
    }
}

fn execute_deep_search(args: &DeepSearchArgs) -> Result<()> {
    if args.json {
        // Stream the result array page-by-page so `--max-results 0` does not
        // require retaining an unbounded case-wide Vec merely to produce JSON.
        let stdout = io::stdout();
        let mut output = io::BufWriter::new(stdout.lock());
        output.write_all(b"{\"results\":[")?;
        let mut first = true;
        let summary = run_deep_search_pages(args, |result| {
            if !first {
                output.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut output, result)?;
            Ok(())
        })?;
        output.write_all(b"],\"summary\":")?;
        serde_json::to_writer(&mut output, &summary)?;
        output.write_all(b"}\n")?;
        output.flush()?;
        return Ok(());
    }

    let summary = run_deep_search_pages(args, |result| {
        println!("{result:#?}");
        Ok(())
    })?;
    println!(
        "Deep Search: {} result(s); state={}; generic indexed content={} bytes/file; parser text=all persisted supported-parser segments.",
        summary.results_returned,
        if summary.complete { "complete" } else { "truncated" },
        summary
            .coverage
            .as_ref()
            .and_then(|value| value["generic_file_content_bytes_per_file"].as_u64())
            .unwrap_or(4096)
    );
    if summary.truncated {
        println!(
            "TRUNCATED by explicit --max-results {}. More indexed matches exist; rerun with --max-results 0 for all cursor pages.",
            summary.examiner_result_limit.unwrap_or(0)
        );
    }
    Ok(())
}

#[derive(Debug)]
enum AddEvidenceOutcome {
    Standard {
        evidence_id: i64,
        filesystem_entries: usize,
    },
    BrowserDatabase {
        detected_label: String,
        result: Box<kdft_case::BrowserHistoryImportResult>,
        value: serde_json::Value,
    },
}

fn execute_add_evidence(args: &AddEvidenceArgs) -> Result<AddEvidenceOutcome> {
    let evidence_path = args.path.clone();
    let add_result = add_evidence(
        &args.case,
        AddEvidenceOptions {
            path: args.path.clone(),
            kind: EvidenceKind::parse(&args.kind)?,
            read_file_system_requested: args.read_file_system.unwrap_or(!args.no_read_file_system),
            notes: args.notes.clone(),
        },
    );
    match add_result {
        Ok(id) => {
            let filesystem_entries =
                usize::try_from(filesystem_entry_count(&args.case)?.max(0)).unwrap_or_default();
            Ok(AddEvidenceOutcome::Standard {
                evidence_id: id,
                filesystem_entries,
            })
        }
        Err(error) => {
            let Some(detected) = error.downcast_ref::<BrowserDatabaseDetected>() else {
                return Err(error);
            };
            let family = detected.family;
            let result = import_browser_history_for_family(
                &args.case,
                family,
                ImportBrowserHistoryOptions {
                    // Preserve the examiner's exact selected file. Passing only its
                    // parent could silently import a different conventional History
                    // database or become ambiguous when a collection folder contains
                    // several browser databases.
                    history_path: evidence_path,
                    max_visits: 0,
                    evidence_name: None,
                },
            )?;
            let mut value = serde_json::to_value(&result)?;
            let object = value
                .as_object_mut()
                .with_context(|| "browser history import result was not a JSON object")?;
            object.insert(
                "detected".to_string(),
                serde_json::Value::String(format!("{}_history_database", family.as_str())),
            );
            Ok(AddEvidenceOutcome::BrowserDatabase {
                detected_label: family.label().to_string(),
                result: Box::new(result),
                value,
            })
        }
    }
}

fn cli_processor_selection(
    args: &ProcessEvidenceArgs,
) -> (ProcessingPreset, ProcessorGroupSelection) {
    let preset = if args.metadata_only {
        ProcessingPreset::FilesystemMetadataOnly
    } else if args.processors.is_empty() {
        args.preset.into()
    } else {
        ProcessingPreset::Custom
    };

    let mut groups = ProcessorGroupSelection::default();
    preset.apply(&mut groups);
    if !args.processors.is_empty() {
        ProcessingPreset::FilesystemMetadataOnly.apply(&mut groups);
        for processor in &args.processors {
            match processor {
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
    if args.skip_emails {
        groups.email = false;
    }
    if args.registry_full_tree {
        groups.windows_registry = true;
        groups.registry_full_tree = true;
    }
    (preset, groups)
}

const MAX_VOLUME_DIAGNOSTIC_CHARS: usize = 512;

#[derive(Debug, Clone, Serialize)]
struct EvidenceVolumesReport {
    evidence_id: i64,
    source_kind: String,
    volume_count: usize,
    volumes: Vec<VolumeInclusion>,
}

fn bound_diagnostic_text(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let bounded: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{bounded}... [truncated]")
    } else {
        bounded
    }
}

fn volume_role_human_label(role: VolumeRole) -> &'static str {
    match role {
        VolumeRole::PhysicalPartition => "physical partition",
        VolumeRole::LvmPhysicalVolume => "LVM2 physical-volume container",
        VolumeRole::LvmLogicalVolume => "LVM logical volume",
    }
}

fn execute_evidence_volumes(args: &EvidenceVolumesArgs) -> Result<EvidenceVolumesReport> {
    let mut config = NativeProcessingService::inspect_evidence(&args.case, args.evidence_id, None)
        .map_err(|error| {
            anyhow::anyhow!(bound_diagnostic_text(
                &format!(
                    "Volume inspection unavailable for evidence {}: {error:#}",
                    args.evidence_id
                ),
                MAX_VOLUME_DIAGNOSTIC_CHARS,
            ))
        })?;
    for volume in &mut config.volumes {
        if let Some(lvm) = &mut volume.lvm {
            if let Some(warning) = &lvm.warning {
                lvm.warning = Some(bound_diagnostic_text(warning, MAX_VOLUME_DIAGNOSTIC_CHARS));
            }
        }
    }
    let volume_count = config.volumes.len();
    Ok(EvidenceVolumesReport {
        evidence_id: config.evidence_id,
        source_kind: config.source_kind,
        volume_count,
        volumes: config.volumes,
    })
}

fn format_evidence_volumes_human(report: &EvidenceVolumesReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Evidence #{} ({}): {} discovered volume(s)",
        report.evidence_id, report.source_kind, report.volume_count
    );
    if report.volumes.is_empty() {
        if report.source_kind == "image" {
            let _ = writeln!(out, "No partitions or LVM volumes were discovered.");
        } else {
            let _ = writeln!(
                out,
                "No disk partitions or LVM volumes (source kind '{}' is non-image evidence).",
                report.source_kind
            );
        }
        return out;
    }

    for volume in &report.volumes {
        let role = volume_role_human_label(volume.role);
        let partition_text = volume
            .partition_number_one_based
            .map(|n| format!("#{n}"))
            .unwrap_or_else(|| "none (whole image)".to_string());

        match volume.role {
            VolumeRole::LvmLogicalVolume => {
                let parent_part = volume
                    .partition_number_one_based
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| "unknown".to_string());
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | parent partition: {} | name: {}",
                    volume.volume_index, role, parent_part, volume.name
                );
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes",
                    volume.filesystem, volume.size_bytes
                );
                if let Some(lvm) = &volume.lvm {
                    if lvm.physical_volume_name.is_empty() {
                        let _ = writeln!(
                            out,
                            "  LVM: VG {} / LV {}",
                            lvm.volume_group_name, lvm.logical_volume_name
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "  LVM: VG {} / LV {} (PV {})",
                            lvm.volume_group_name,
                            lvm.logical_volume_name,
                            lvm.physical_volume_name
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  Parent partition: {} | start 0x{:X} ({} bytes), size {} bytes",
                        parent_part,
                        lvm.parent_partition_start_offset,
                        lvm.parent_partition_start_offset,
                        lvm.parent_partition_size_bytes
                    );
                    let _ = writeln!(
                        out,
                        "  Browsable: {} | LVM reader supported: {}",
                        if volume.browsable { "yes" } else { "no" },
                        if lvm.reader_supported { "yes" } else { "no" }
                    );
                    if let Some(warning) = &lvm.warning {
                        let _ = writeln!(
                            out,
                            "  Warning: {}",
                            bound_diagnostic_text(warning, MAX_VOLUME_DIAGNOSTIC_CHARS)
                        );
                    }
                } else {
                    let _ = writeln!(
                        out,
                        "  Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                }
                let _ = writeln!(
                    out,
                    "  Coordinates: Physical, filesystem-volume, and decoded-media offsets are unavailable for LVM logical bytes because exact LVM extent mapping is not proven."
                );
            }
            VolumeRole::LvmPhysicalVolume => {
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | partition: {} | name: {}",
                    volume.volume_index, role, partition_text, volume.name
                );
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes | Physical partition: start 0x{:X} ({} bytes), size {} bytes",
                    volume.filesystem,
                    volume.size_bytes,
                    volume.start_offset,
                    volume.start_offset,
                    volume.size_bytes
                );
                let _ = writeln!(
                    out,
                    "  Browsable: no (LVM2 physical-volume container; inspect its listed logical volumes)"
                );
            }
            VolumeRole::PhysicalPartition => {
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | partition: {} | name: {}",
                    volume.volume_index, role, partition_text, volume.name
                );
                let range_label = if volume.partition_number_one_based.is_some() {
                    "Physical partition"
                } else {
                    "Whole-image range"
                };
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes | {}: start 0x{:X} ({} bytes), size {} bytes",
                    volume.filesystem,
                    volume.size_bytes,
                    range_label,
                    volume.start_offset,
                    volume.start_offset,
                    volume.size_bytes
                );
                if volume.is_locked_bitlocker() {
                    let _ = writeln!(
                        out,
                        "  Access: locked (BitLocker volume is locked and unavailable)"
                    );
                } else if volume.is_bitlocker {
                    let _ = writeln!(
                        out,
                        "  Access: BitLocker (unlocked for session) | Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                }
                if volume.filesystem == "BTRFS" {
                    let _ = writeln!(
                        out,
                        "  Coordinates: Logical file offsets only; physical offsets are unavailable for Btrfs CoW, compressed, sparse, or fragmented extents."
                    );
                }
            }
        }
    }

    out
}

fn execute_process_evidence(args: &ProcessEvidenceArgs) -> Result<serde_json::Value> {
    let (preset, processors) = cli_processor_selection(args);
    let mut config = NativeProcessingService::inspect_evidence(&args.case, args.evidence_id, None)?;
    config.preset = preset;
    config.processors = processors.clone();
    config.max_entries = args.max_entries;

    let tracker = cli_progress_tracker(args.evidence_id, "process");
    let analyzed = with_job_progress(&tracker, || {
        NativeProcessingService::execute_analysis(&config, &tracker, None)
    });
    let result = match analyzed {
        Ok(result) => result,
        Err(error) => {
            tracker.record_error(None);
            tracker.finish(JobProgressState::Failed);
            persist_failed_progress(&args.case, &tracker);
            return Err(error);
        }
    };

    let csv_export = if let Some(export_dir) = args.export_csv_dir.as_ref() {
        if !result.cancelled {
            Some(NativeCollectedTriageExportService::export_bundle_csvs(
                &args.case,
                args.evidence_id,
                export_dir,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    let stopped_at_examiner_limit = result.truncated;
    let completed_with_diagnostics =
        !stopped_at_examiner_limit && (result.completed_with_diagnostics || result.partial);
    let final_progress = tracker.snapshot();
    let mut output = serde_json::json!({
        "job_id": result.job_id,
        "evidence_id": result.evidence_id,
        "entries_indexed": result.entries_indexed,
        "attempt_entries_indexed": result.attempt_entries_indexed,
        "replacement_committed": result.replacement_committed,
        "canonical_generation_preserved": result.canonical_generation_preserved,
        "retained_entry_count": result.retained_entry_count,
        "cancelled": result.cancelled,
        "terminal_state": format!("{:?}", result.terminal_state).to_ascii_lowercase(),
        "processing_preset": preset.as_str(),
        "processor_selection": processors,
        "stage_summaries": result.stage_summaries,
        "csv_export": csv_export,
    });
    apply_cli_pipeline_status(
        &mut output,
        stopped_at_examiner_limit,
        completed_with_diagnostics,
        &final_progress,
    )?;
    if result.cancelled {
        let object = output
            .as_object_mut()
            .context("process result serialized to a non-object")?;
        object.insert(
            "status".to_string(),
            serde_json::Value::String("cancelled".to_string()),
        );
    }
    Ok(output)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Corpus { command } => match command {
            CorpusCommand::Validate(args) => {
                let report = validate_corpus_manifest(&args.manifest);
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", report.to_human_string());
                    if !report.structural_errors.is_empty() {
                        println!("Structural errors:");
                        for error in &report.structural_errors {
                            println!("- {error}");
                        }
                    }
                }
                if !report.passed {
                    anyhow::bail!(
                        "golden corpus validation did not pass ({})",
                        report.status.as_str()
                    );
                }
            }
        },
        Command::Case { command } => match command {
            CaseCommand::Create(args) => {
                let args = *args;
                let id = create_case(
                    &args.case,
                    CreateCaseOptions {
                        name: args.name,
                        examiner_name: args.examiner,
                        case_number: args.case_number,
                        case_type: args.case_type,
                        description: args.description,
                        default_export_folder: args.default_export_folder,
                        temporary_folder: args.temporary_folder,
                        index_folder: args.index_folder,
                    },
                )?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({ "case_id": id, "case": args.case })
                    );
                } else {
                    println!("Created case {} at {}", id, args.case.display());
                }
            }
            CaseCommand::Info(args) => {
                let info = case_info(&args.case)?;
                print_json_or_debug(args.json, &info)?;
            }
        },
        Command::Evidence { command } => match command {
            EvidenceCommand::Add(args) => match execute_add_evidence(&args)? {
                AddEvidenceOutcome::Standard {
                    evidence_id,
                    filesystem_entries,
                } => {
                    if args.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "evidence_id": evidence_id,
                                "filesystem_entries": filesystem_entries,
                                "indexed": false
                            })
                        );
                    } else {
                        println!("Attached evidence source {evidence_id}; no indexing was run.");
                    }
                }
                AddEvidenceOutcome::BrowserDatabase {
                    detected_label,
                    result,
                    value,
                } => {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&value)?);
                    } else {
                        println!(
                            "Detected {detected_label} history database at {} - parsed {} records ({} visits).",
                            args.path.display(),
                            result.entries_indexed,
                            result.visits_indexed,
                        );
                        print_json_or_debug(false, &result)?;
                    }
                }
            },
            EvidenceCommand::Process(args) => {
                let output = execute_process_evidence(&args)?;
                print_json_or_debug(args.json, &output)?;
            }
            EvidenceCommand::SignatureAnalysis(args) => {
                let tracker = cli_progress_tracker(args.evidence_id.unwrap_or(0), "analyze");
                tracker.start_stage("File signature analysis", 1, Some(2), "files", None);
                if let Some(evidence_id) = args.evidence_id {
                    tracker.set_evidence_id(evidence_id);
                }
                let analyzed = with_job_progress(&tracker, || {
                    analyze_signatures(
                        &args.case,
                        AnalyzeSignaturesOptions {
                            evidence_id: args.evidence_id,
                            max_entries: args.max_entries,
                        },
                    )
                });
                let result = match analyzed {
                    Ok(result) => result,
                    Err(error) => {
                        tracker.record_error(None);
                        tracker.finish(JobProgressState::Failed);
                        persist_failed_progress(&args.case, &tracker);
                        return Err(error);
                    }
                };
                tracker.start_stage("Finalization", 2, Some(2), "steps", Some(1));
                tracker.advance(1, Some("Analysis results committed".to_string()));
                tracker.finish(if args.max_entries > 0 && result.truncated {
                    JobProgressState::Truncated
                } else if result.truncated {
                    JobProgressState::CompleteWithDiagnostics
                } else {
                    JobProgressState::Complete
                });
                kdft_case::record_job_progress_summary(
                    &args.case,
                    result.job_id,
                    &tracker.snapshot(),
                )?;
                print_json_or_debug(args.json, &result)?;
            }
            EvidenceCommand::List(args) => {
                let evidence = list_evidence(&args.case)?;
                print_json_or_debug(args.json, &evidence)?;
            }
            EvidenceCommand::Volumes(args) => {
                let report = execute_evidence_volumes(&args)?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", format_evidence_volumes_human(&report));
                }
            }
            EvidenceCommand::PerfSummary(args) => {
                let summary = NativePerformanceExportService::summarize_job_performance(
                    &args.case,
                    args.job_id,
                )?;
                if let Some(json_dest) = args.export_json.as_ref() {
                    NativePerformanceExportService::export_job_performance_json(
                        &args.case,
                        Some(summary.job_id),
                        json_dest,
                    )?;
                }
                if let Some(csv_dest) = args.export_csv.as_ref() {
                    NativePerformanceExportService::export_job_performance_csv(
                        &args.case,
                        Some(summary.job_id),
                        csv_dest,
                    )?;
                }
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Job #{} ({}, preset={}, status={}): {} stages, elapsed={}ms, discovered={}, completed={}, partial={}, failed={}, skipped={}, rows={}, bytes_read={}",
                        summary.job_id,
                        summary.evidence_name,
                        summary.preset_name.as_deref().unwrap_or("-"),
                        summary.status,
                        summary.stages.len(),
                        summary.total_elapsed_ms,
                        summary.total_candidates_discovered,
                        summary.total_candidates_completed,
                        summary.total_candidates_partial,
                        summary.total_candidates_failed,
                        summary.total_candidates_skipped,
                        summary.total_rows_produced,
                        summary.total_bytes_read,
                    );
                    for stage in &summary.stages {
                        println!(
                            "  Stage #{} {}: status={}, elapsed={}ms, disc={}, comp={}, part={}, fail={}, skip={}, rows={}, bytes={}, class={}, stall={}",
                            stage.stage_index,
                            stage.processor_name,
                            stage.status,
                            stage.elapsed_ms,
                            stage.candidates_discovered,
                            stage.candidates_completed,
                            stage.candidates_partial,
                            stage.candidates_failed,
                            stage.candidates_skipped,
                            stage.rows_produced,
                            stage.bytes_read,
                            stage.blocking_candidate_class.as_deref().unwrap_or("-"),
                            stage.stall_status,
                        );
                    }
                }
            }
        },
        Command::Bookmark { command } => match command {
            BookmarkCommand::FolderCreate(args) => {
                let id = create_bookmark_folder(
                    &args.case,
                    args.parent_id,
                    &args.name,
                    args.comment.as_deref(),
                    args.show_in_report,
                )?;
                if args.json {
                    println!("{}", serde_json::json!({ "folder_id": id }));
                } else {
                    println!("Created bookmark folder {id}");
                }
            }
            BookmarkCommand::FolderList(args) => {
                let folders = list_bookmark_folders(&args.case)?;
                print_json_or_debug(args.json, &folders)?;
            }
            BookmarkCommand::Create(args) => {
                let source_ref_json =
                    parse_optional_json_object(args.source_ref_json, "source-ref-json")?;
                let content_ref_json =
                    parse_optional_json_object(args.content_ref_json, "content-ref-json")?;
                let id = create_bookmark(
                    &args.case,
                    CreateBookmarkOptions {
                        folder_id: args.folder_id,
                        bookmark_type: BookmarkType::parse(&args.bookmark_type)?,
                        data_type: args.data_type,
                        title: args.title,
                        examiner_comment: args.comment,
                        in_report: args.in_report,
                        source_ref_json,
                        content_ref_json,
                    },
                )?;
                if args.json {
                    println!("{}", serde_json::json!({ "bookmark_id": id }));
                } else {
                    println!("Created bookmark {id}");
                }
            }
            BookmarkCommand::List(args) => {
                let bookmarks = list_bookmarks(&args.case)?;
                print_json_or_debug(args.json, &bookmarks)?;
            }
            BookmarkCommand::ItemAdd(args) => {
                let item_ref_json =
                    parse_optional_json_object(args.item_ref_json, "item-ref-json")?;
                let created_item = add_bookmark_item(
                    &args.case,
                    CreateBookmarkItemOptions {
                        bookmark_id: args.bookmark_id,
                        evidence_id: args.evidence_id,
                        entry_id: args.entry_id,
                        item_order: args.item_order,
                        display_name: args.display_name,
                        logical_path: args.logical_path,
                        selection_offset: args.selection_offset,
                        selection_length: args.selection_length,
                        data_preview: args.data_preview,
                        item_ref_json,
                    },
                )?;
                if args.json {
                    print_json_or_debug(true, &created_item)?;
                } else {
                    println!("Added bookmark item {}", created_item.id);
                }
            }
            BookmarkCommand::ItemList(args) => {
                let items = list_bookmark_items(&args.case, args.bookmark_id)?;
                print_json_or_debug(args.json, &items)?;
            }
            BookmarkCommand::Remove(args) => {
                let result = remove_bookmark(&args.case, args.bookmark_id)?;
                print_json_or_debug(args.json, &result)?;
            }
            BookmarkCommand::ItemRemove(args) => {
                let result = remove_bookmark_item(&args.case, args.item_id)?;
                print_json_or_debug(args.json, &result)?;
            }
        },
        Command::Options { command } => match command {
            OptionsCommand::Get(args) => {
                let options = global_options(&args.case)?;
                print_json_or_debug(args.json, &options)?;
            }
            OptionsCommand::Set(args) => {
                let options = update_global_options(
                    &args.case,
                    UpdateGlobalOptions {
                        config_root: path_update(
                            args.config_root,
                            args.clear_config_root,
                            "config-root",
                        )?,
                        evidence_library_root: path_update(
                            args.evidence_library_root,
                            args.clear_evidence_library_root,
                            "evidence-library-root",
                        )?,
                        default_storage_root: path_update(
                            args.default_storage_root,
                            args.clear_default_storage_root,
                            "default-storage-root",
                        )?,
                    },
                )?;
                print_json_or_debug(args.json, &options)?;
            }
        },
        Command::Resources { command } => match command {
            ResourcesCommand::List(args) => {
                let resources = list_installed_resources(&args.case)?;
                print_json_or_debug(args.json, &resources)?;
            }
        },
        Command::Report { command } => match command {
            ReportCommand::Preview(args) => {
                let report = report_data(&args.case)?;
                print_json_or_debug(args.json, &report)?;
            }
            ReportCommand::Export(args) => {
                let report = report_data(&args.case)?;
                let rendered = kdft_case::render_report(&report);
                if let Some(parent) = args
                    .output
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("creating report directory {}", parent.display())
                    })?;
                }
                kdft_case::write_new_file_atomically(&args.output, rendered.html.as_bytes())
                    .with_context(|| format!("writing report {}", args.output.display()))?;
                // Report the standard whole-file digest alongside the embedded
                // footer prefix digest, using the bytes written to disk.
                let report_file_sha256 = kdft_case::sha256_hex(&fs::read(&args.output)?);
                // CLI and workbench exports record the same report.export audit
                // event in the case.
                kdft_case::record_report_export(
                    &args.case,
                    &args.output.to_string_lossy(),
                    &rendered.content_prefix_sha256,
                    &report_file_sha256,
                )?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "report": args.output,
                            "folders": report.folders.len(),
                            "content_prefix_sha256": rendered.content_prefix_sha256,
                            "report_file_sha256": report_file_sha256
                        })
                    );
                } else {
                    println!(
                        "Wrote report {} (file SHA-256 {report_file_sha256})",
                        args.output.display()
                    );
                }
            }
        },
        Command::Search { command } => match command {
            SearchCommand::Deep(args) => {
                execute_deep_search(&args)?;
            }
        },
        Command::History { command } => match command {
            HistoryCommand::Import(args) => {
                let result = import_browser_history(
                    &args.case,
                    ImportBrowserHistoryOptions {
                        history_path: args.path,
                        max_visits: args.max_visits,
                        evidence_name: args.name,
                    },
                )?;
                print_json_or_debug(args.json, &result)?;
            }
        },
    }
    Ok(())
}

/// Keep the CLI's top-level process contract aligned with the UI: a partial
/// optional parser pass makes the *pipeline* partial even when the filesystem
/// inventory itself completed successfully.
fn apply_cli_pipeline_status(
    output: &mut serde_json::Value,
    stopped_at_examiner_limit: bool,
    completed_with_diagnostics: bool,
    progress: &JobProgressSnapshot,
) -> Result<()> {
    let object = output
        .as_object_mut()
        .context("process result serialized to a non-object")?;
    object.insert(
        "status".to_string(),
        serde_json::Value::String(
            if stopped_at_examiner_limit {
                "truncated"
            } else if completed_with_diagnostics {
                "completed_with_diagnostics"
            } else {
                "completed"
            }
            .to_string(),
        ),
    );
    object.insert(
        "truncated".to_string(),
        serde_json::Value::Bool(stopped_at_examiner_limit),
    );
    object.insert(
        "completed_with_diagnostics".to_string(),
        serde_json::Value::Bool(completed_with_diagnostics),
    );
    object.insert(
        "partial_artifact_coverage".to_string(),
        serde_json::Value::Bool(stopped_at_examiner_limit || completed_with_diagnostics),
    );
    object.insert(
        "progress".to_string(),
        serde_json::to_value(progress).context("serializing final process progress")?,
    );
    Ok(())
}

fn parse_optional_json_object(value: Option<String>, field: &str) -> Result<serde_json::Value> {
    let value = match value {
        Some(value) => {
            serde_json::from_str(&value).with_context(|| format!("parsing --{field} as JSON"))?
        }
        None => serde_json::json!({}),
    };
    if value.is_object() {
        Ok(value)
    } else {
        anyhow::bail!("--{field} must be a JSON object");
    }
}

fn path_update(
    value: Option<PathBuf>,
    clear: bool,
    field: &str,
) -> Result<Option<GlobalOptionPathUpdate>> {
    match (value, clear) {
        (Some(_), true) => anyhow::bail!("--{field} conflicts with --clear-{field}"),
        (Some(value), false) => Ok(Some(GlobalOptionPathUpdate::Set(value))),
        (None, true) => Ok(Some(GlobalOptionPathUpdate::Clear)),
        (None, false) => Ok(None),
    }
}

fn cli_progress_tracker(evidence_id: i64, job_type: &str) -> JobProgressTracker {
    let observer: ProgressObserver = Arc::new(|snapshot| {
        eprintln!("{}", format_cli_progress(&snapshot));
    });
    JobProgressTracker::new(
        format!("cli-{job_type}-{}-{evidence_id}", std::process::id()),
        job_type,
        Some(observer),
    )
}

fn persist_failed_progress(case_path: &Path, tracker: &JobProgressTracker) {
    let snapshot = tracker.snapshot();
    let Some(job_id) = snapshot.job_id else {
        return;
    };
    if let Err(error) = kdft_case::record_job_progress_summary(case_path, job_id, &snapshot) {
        eprintln!("recording failed job telemetry for job {job_id} failed: {error:#}");
    }
}

fn format_cli_progress(progress: &JobProgressSnapshot) -> String {
    let state = match progress.state {
        JobProgressState::Active => "active",
        JobProgressState::Complete => "complete",
        JobProgressState::CompleteWithDiagnostics => "complete-with-diagnostics",
        JobProgressState::Truncated => "truncated",
        JobProgressState::Cancelled => "cancelled",
        JobProgressState::Failed => "failed",
    };
    let mut fields = vec![format!("state={state}")];
    if let Some(stage) = progress.stage_name.as_deref() {
        let position = match (progress.stage_index, progress.stage_count) {
            (Some(index), Some(count)) => format!(" ({index}/{count})"),
            (Some(index), None) => format!(" ({index})"),
            _ => String::new(),
        };
        fields.push(format!("stage={stage}{position}"));
    }
    fields.push(format!(
        "elapsed={}",
        format_cli_duration(progress.elapsed_ms)
    ));
    let processed = match progress.total_items {
        Some(total) => format!(
            "processed={}/{} {}",
            progress.processed_items, total, progress.item_unit
        ),
        None => format!(
            "processed={} {}",
            progress.processed_items, progress.item_unit
        ),
    };
    fields.push(processed);
    if let Some(percentage) = progress.percentage {
        fields.push(format!("percent={percentage:.1}%"));
    }
    if let Some(rate) = progress.rate_per_second {
        fields.push(format!("rate={rate:.1} {}/s", progress.item_unit));
    } else if progress.state == JobProgressState::Active {
        fields.push(match progress.rate_status {
            RateStatus::Calculating => "rate=calculating".to_string(),
            RateStatus::Unknown => "rate=unknown".to_string(),
            RateStatus::Available => "rate=unknown".to_string(),
        });
    }
    let eta = match progress.eta_status {
        EtaStatus::Unavailable => None,
        EtaStatus::Calculating => Some("estimated_remaining=calculating".to_string()),
        EtaStatus::Unknown => Some("estimated_remaining=unknown".to_string()),
        EtaStatus::Estimated => Some(format!(
            "estimated_remaining={}",
            format_cli_duration(progress.eta_seconds.unwrap_or(0).saturating_mul(1_000))
        )),
    };
    if let Some(eta) = eta {
        fields.push(eta);
    }
    if let Some(volume) = progress.current_volume.as_deref() {
        fields.push(format!("volume={volume}"));
    }
    if let Some(current) = progress.current_object.as_deref() {
        fields.push(format!("current={current}"));
    }
    fields.push(format!(
        "skipped={} errors={}",
        progress.skipped_count, progress.error_count
    ));
    if progress.truncation_reason_count > 0 {
        fields.push(format!(
            "truncation_reason_reports={} retained={} omitted={}",
            progress.truncation_reason_count,
            progress.truncation_reasons.len(),
            progress.truncation_reasons_omitted
        ));
        if !progress.truncation_reasons.is_empty() {
            fields.push(format!(
                "truncation_reasons={}",
                progress.truncation_reasons.join("; ")
            ));
        }
    }
    if progress.state.is_terminal() && !progress.completed_stages.is_empty() {
        fields.push(format!(
            "stage_times={}",
            progress
                .completed_stages
                .iter()
                .map(|stage| format!("{}:{}", stage.name, format_cli_duration(stage.elapsed_ms)))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    fields.join(" | ")
}

fn format_cli_duration(milliseconds: u64) -> String {
    let seconds = milliseconds / 1_000;
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

fn print_json_or_debug<T>(json: bool, value: &T) -> Result<()>
where
    T: serde::Serialize + std::fmt::Debug,
{
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{value:#?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn parsed_deep_args(extra: &[&str]) -> DeepSearchArgs {
        let mut argv = vec![
            "kdft",
            "search",
            "deep",
            "--case",
            "case.kdft.sqlite",
            "--query",
            "needle",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).expect("Deep Search arguments should parse");
        match cli.command {
            Command::Search {
                command: SearchCommand::Deep(args),
            } => args,
            _ => panic!("expected search deep command"),
        }
    }

    fn parsed_process_args(extra: &[&str]) -> ProcessEvidenceArgs {
        let mut argv = vec![
            "kdft",
            "evidence",
            "process",
            "--case",
            "case.kdft.sqlite",
            "--evidence-id",
            "7",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).expect("process arguments should parse");
        match cli.command {
            Command::Evidence {
                command: EvidenceCommand::Process(args),
            } => args,
            _ => panic!("expected evidence process command"),
        }
    }

    #[test]
    fn cli_processing_presets_match_shared_desktop_groups() {
        let defaults = parsed_process_args(&[]);
        let (preset, full) = cli_processor_selection(&defaults);
        assert_eq!(preset, ProcessingPreset::FullForensicAnalysis);
        assert!(full.windows_registry);
        assert!(full.windows_event_logs);
        assert!(full.email);
        assert!(full.hashing_content_capture);

        let triage = parsed_process_args(&["--preset", "ir-triage"]);
        let (preset, groups) = cli_processor_selection(&triage);
        assert_eq!(preset, ProcessingPreset::IncidentResponseTriage);
        assert!(groups.windows_registry);
        assert!(groups.windows_event_logs);
        assert!(groups.browser_activity);
        assert!(groups.srum_network);
        assert!(!groups.registry_full_tree);
        assert!(!groups.email);
        assert!(!groups.archives_containers);
        assert!(!groups.office_documents);
        assert!(!groups.hashing_content_capture);

        let metadata = parsed_process_args(&["--metadata-only"]);
        let (preset, groups) = cli_processor_selection(&metadata);
        assert_eq!(preset, ProcessingPreset::FilesystemMetadataOnly);
        assert!(groups.filesystem_metadata);
        assert!(!groups.windows_registry);
        assert!(!groups.windows_event_logs);
    }

    #[test]
    fn cli_custom_processor_list_does_not_force_other_windows_modules() {
        let args = parsed_process_args(&[
            "--processors",
            "event-logs,prefetch",
            "--registry-full-tree",
        ]);
        let (preset, groups) = cli_processor_selection(&args);
        assert_eq!(preset, ProcessingPreset::Custom);
        assert!(groups.windows_event_logs);
        assert!(groups.prefetch);
        assert!(groups.windows_registry);
        assert!(groups.registry_full_tree);
        assert!(!groups.lnk_jump_lists);
        assert!(!groups.scheduled_tasks);
        assert!(!groups.srum_network);
        assert!(!groups.browser_activity);
        assert!(!groups.hashing_content_capture);
    }

    #[test]
    fn deep_search_cli_defaults_to_all_and_preserves_explicit_limit() {
        let defaults = parsed_deep_args(&[]);
        assert_eq!(defaults.max_results, 0);
        assert_eq!(defaults.max_file_bytes, 4096);
        assert_eq!(parsed_deep_args(&["--max-results", "17"]).max_results, 17);
    }

    #[test]
    fn corpus_validate_cli_accepts_manifest_and_json_flag() {
        let cli = Cli::try_parse_from([
            "kdft",
            "corpus",
            "validate",
            "--manifest",
            "manifest.json",
            "--json",
        ])
        .expect("corpus validation arguments should parse");
        match cli.command {
            Command::Corpus {
                command: CorpusCommand::Validate(args),
            } => {
                assert_eq!(args.manifest, PathBuf::from("manifest.json"));
                assert!(args.json);
            }
            _ => panic!("expected corpus validate command"),
        }
    }

    #[test]
    fn cli_process_status_marks_optional_parser_partial_at_top_level() -> Result<()> {
        let tracker = cli_progress_tracker(1, "process-test");
        tracker.finish(JobProgressState::CompleteWithDiagnostics);
        let mut output = serde_json::json!({
            "entries_indexed": 42,
            "truncated": false,
            "document_parsing": { "status": "truncated" }
        });
        apply_cli_pipeline_status(&mut output, false, true, &tracker.snapshot())?;
        assert_eq!(output["status"], "completed_with_diagnostics");
        assert_eq!(output["truncated"], false);
        assert_eq!(output["completed_with_diagnostics"], true);
        assert_eq!(output["partial_artifact_coverage"], true);
        assert_eq!(output["progress"]["state"], "complete_with_diagnostics");
        assert_eq!(output["entries_indexed"], 42);
        Ok(())
    }

    #[test]
    fn deep_search_cli_pages_all_results_and_discloses_examiner_limit() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-deep-pages-{}-{unique}",
            std::process::id()
        ));
        let evidence = root.join("evidence");
        fs::create_dir_all(&evidence)?;
        for index in 0..5 {
            fs::write(evidence.join(format!("needle-file-{index}.txt")), b"data")?;
        }
        let case = root.join("case.kdft.sqlite");
        create_case(
            &case,
            CreateCaseOptions {
                name: "CLI paged search".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case,
            AddEvidenceOptions {
                path: evidence.clone(),
                kind: EvidenceKind::Auto,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence(
            &case,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 100,
            },
        )?;

        let mut args = DeepSearchArgs {
            case: case.clone(),
            query: "needle-file".to_string(),
            evidence_id: Some(evidence_id),
            include_content: false,
            max_results: 0,
            max_file_bytes: 4096,
            category: None,
            file_types: None,
            match_mode: None,
            json: false,
        };
        let mut names = Vec::new();
        let all = run_deep_search_pages(&args, |result| {
            names.push(result.display_name.clone());
            Ok(())
        })?;
        assert!(all.complete);
        assert!(!all.truncated);
        assert_eq!(all.results_returned, 5);
        assert_eq!(names.len(), 5);

        args.max_results = 2;
        let limited = run_deep_search_pages(&args, |_| Ok(()))?;
        assert!(!limited.complete);
        assert!(limited.truncated);
        assert_eq!(limited.results_returned, 2);
        assert_eq!(limited.stop_reason, Some("examiner_result_limit"));
        assert!(limited.continuation.is_some());

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_exact_file_import_preserves_selected_scope_without_siblings() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-exact-scope-{}-{unique}",
            std::process::id()
        ));
        let profile_dir = root.join("profile");
        fs::create_dir_all(&profile_dir)?;
        let case_path = root.join("case.kdft.sqlite");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "CLI exact scope test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;

        // Renamed history database that the examiner specifically selects
        let renamed_history = profile_dir.join("examiner-renamed.db");
        let conn = rusqlite::Connection::open(&renamed_history)?;
        conn.execute_batch(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
             INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, 'https://renamed.example/test', 'Renamed Hit', 1, 0, 13300000000000000, 0);
             INSERT INTO visits(id, url, visit_time, transition)
             VALUES (1, 1, 13300000000000000, 1);",
        )?;
        drop(conn);

        // Sibling conventional History database
        let sibling_history = profile_dir.join("History");
        let conn = rusqlite::Connection::open(&sibling_history)?;
        conn.execute_batch(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
             INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, 'https://sibling.example/page', 'Sibling Hit', 1, 0, 13300000000000000, 0);
             INSERT INTO visits(id, url, visit_time, transition)
             VALUES (1, 1, 13300000000000000, 1);",
        )?;
        drop(conn);

        // Sibling Bookmarks
        fs::write(
            profile_dir.join("Bookmarks"),
            r#"{"roots":{"bookmark_bar":{"children":[{"type":"url","name":"Sibling Bookmark","url":"https://sibling.example/bm"}]}}}"#,
        )?;

        // Execute CLI add evidence with exact renamed file
        let outcome = execute_add_evidence(&AddEvidenceArgs {
            case: case_path.clone(),
            path: renamed_history.clone(),
            kind: "auto".to_string(),
            read_file_system: Some(true),
            no_read_file_system: false,
            notes: None,
            json: true,
        })?;

        match outcome {
            AddEvidenceOutcome::BrowserDatabase { result, value, .. } => {
                assert_eq!(value["detected"], "chromium_history_database");
                assert_eq!(result.visits_indexed, 1);
                assert_eq!(result.bookmarks_indexed, 0);
                assert_eq!(
                    PathBuf::from(&result.source_path).canonicalize()?,
                    renamed_history.canonicalize()?
                );
            }
            AddEvidenceOutcome::Standard { .. } => {
                panic!("expected browser database detection for renamed SQLite history");
            }
        }

        // Verify that evidence source in case is the exact file, not its parent directory
        let evidence = list_evidence(&case_path)?;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].source_kind, "browser_history");
        assert_eq!(
            PathBuf::from(&evidence[0].source_path).canonicalize()?,
            renamed_history.canonicalize()?
        );

        // Verify entries in case: only the visit from renamed_history is present
        let entries = kdft_case::list_filesystem_entries(&case_path, Some(evidence[0].id))?;
        assert!(entries.iter().any(|entry| {
            entry.metadata_json["artifact_kind"].as_str() == Some("browser_history_visit")
                && entry.metadata_json["url"].as_str() == Some("https://renamed.example/test")
        }));
        assert!(!entries.iter().any(|entry| {
            entry.metadata_json["url"].as_str() == Some("https://sibling.example/page")
        }));
        assert!(!entries.iter().any(|entry| {
            entry.metadata_json["artifact_kind"].as_str() == Some("browser_bookmark")
        }));

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_parses_evidence_volumes_human_and_json_forms() {
        let human = Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "3",
        ])
        .expect("parse human evidence volumes");
        match human.command {
            Command::Evidence {
                command: EvidenceCommand::Volumes(args),
            } => {
                assert_eq!(args.case, PathBuf::from("case.kdft"));
                assert_eq!(args.evidence_id, 3);
                assert!(!args.json);
            }
            _ => panic!("expected evidence volumes command"),
        }

        let json = Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "7",
            "--json",
        ])
        .expect("parse json evidence volumes");
        match json.command {
            Command::Evidence {
                command: EvidenceCommand::Volumes(args),
            } => {
                assert_eq!(args.case, PathBuf::from("case.kdft"));
                assert_eq!(args.evidence_id, 7);
                assert!(args.json);
            }
            _ => panic!("expected evidence volumes command"),
        }

        // Command must never accept BitLocker credentials or recovery keys.
        assert!(Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "1",
            "--recovery-key",
            "000000-000000",
        ])
        .is_err());
    }

    fn sample_volumes_report() -> EvidenceVolumesReport {
        use kdft_desktop_core::processing::VolumeLvmDetails;

        EvidenceVolumesReport {
            evidence_id: 2,
            source_kind: "image".to_string(),
            volume_count: 4,
            volumes: vec![
                VolumeInclusion {
                    volume_index: 0,
                    // Misleading display name must never imply an LVM role.
                    name: "001-lvm-vg0-not-really-lvm".to_string(),
                    filesystem: "EXT".to_string(),
                    start_offset: 1_048_576,
                    size_bytes: 536_870_912,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: true,
                    role: VolumeRole::PhysicalPartition,
                    partition_number_one_based: Some(1),
                    lvm: None,
                },
                VolumeInclusion {
                    volume_index: 1,
                    name: "002-lvm2".to_string(),
                    filesystem: "LVM2".to_string(),
                    start_offset: 537_919_488,
                    size_bytes: 21_474_836_480,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: false,
                    role: VolumeRole::LvmPhysicalVolume,
                    partition_number_one_based: Some(2),
                    lvm: None,
                },
                VolumeInclusion {
                    volume_index: 2,
                    name: "002-lvm-vg0-lv_root".to_string(),
                    filesystem: "BTRFS".to_string(),
                    start_offset: 537_919_488,
                    size_bytes: 10_737_418_240,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: true,
                    role: VolumeRole::LvmLogicalVolume,
                    partition_number_one_based: Some(2),
                    lvm: Some(VolumeLvmDetails {
                        parent_partition_start_offset: 537_919_488,
                        parent_partition_size_bytes: 21_474_836_480,
                        volume_group_name: "vg0".to_string(),
                        physical_volume_name: "pv0".to_string(),
                        logical_volume_name: "lv_root".to_string(),
                        logical_volume_id: "lv-uuid-1".to_string(),
                        reader_supported: true,
                        warning: Some("sparse extent note".to_string()),
                    }),
                },
                VolumeInclusion {
                    volume_index: 3,
                    name: "003-encrypted".to_string(),
                    filesystem: "BitLocker (Locked)".to_string(),
                    start_offset: 22_012_755_968,
                    size_bytes: 4_294_967_296,
                    is_bitlocker: true,
                    unlocked_for_session: false,
                    included: false,
                    browsable: false,
                    role: VolumeRole::PhysicalPartition,
                    partition_number_one_based: Some(3),
                    lvm: None,
                },
            ],
        }
    }

    #[test]
    fn evidence_volumes_json_has_stable_schema_and_structured_lvm() -> Result<()> {
        let report = sample_volumes_report();
        let json = serde_json::to_value(&report)?;

        assert_eq!(json["evidence_id"], 2);
        assert_eq!(json["source_kind"], "image");
        assert_eq!(json["volume_count"], 4);
        let volumes = json["volumes"].as_array().context("volumes array")?;
        assert_eq!(volumes.len(), 4);

        // Misleading name on physical partition keeps physical_partition role and null lvm.
        assert_eq!(volumes[0]["volume_index"], 0);
        assert_eq!(volumes[0]["role"], "physical_partition");
        assert_eq!(volumes[0]["partition_number_one_based"], 1);
        assert_eq!(volumes[0]["name"], "001-lvm-vg0-not-really-lvm");
        assert_eq!(volumes[0]["filesystem"], "EXT");
        assert_eq!(volumes[0]["start_offset"], 1_048_576);
        assert_eq!(volumes[0]["size_bytes"], 536_870_912);
        assert_eq!(volumes[0]["included"], true);
        assert_eq!(volumes[0]["is_bitlocker"], false);
        assert_eq!(volumes[0]["unlocked_for_session"], false);
        assert_eq!(volumes[0]["browsable"], true);
        assert!(volumes[0]["lvm"].is_null());

        // LVM2 PV container.
        assert_eq!(volumes[1]["role"], "lvm_physical_volume");
        assert!(volumes[1]["lvm"].is_null());

        // LVM logical volume with structured LVM metadata.
        assert_eq!(volumes[2]["volume_index"], 2);
        assert_eq!(volumes[2]["role"], "lvm_logical_volume");
        assert_eq!(volumes[2]["partition_number_one_based"], 2);
        assert_eq!(volumes[2]["lvm"]["volume_group_name"], "vg0");
        assert_eq!(volumes[2]["lvm"]["logical_volume_name"], "lv_root");
        assert_eq!(
            volumes[2]["lvm"]["parent_partition_start_offset"],
            537_919_488
        );
        assert_eq!(
            volumes[2]["lvm"]["parent_partition_size_bytes"],
            21_474_836_480_u64
        );
        assert_eq!(volumes[2]["lvm"]["reader_supported"], true);
        assert_eq!(volumes[2]["lvm"]["warning"], "sparse extent note");

        // Locked BitLocker volume exposes only lock booleans, never key/credential fields.
        let bitlocker_obj = volumes[3].as_object().context("bitlocker object")?;
        assert_eq!(bitlocker_obj["is_bitlocker"], true);
        assert_eq!(bitlocker_obj["unlocked_for_session"], false);
        assert!(!bitlocker_obj.contains_key("recovery_key"));
        assert!(!bitlocker_obj.contains_key("password"));
        assert!(!bitlocker_obj.contains_key("credential"));
        Ok(())
    }

    #[test]
    fn evidence_volumes_human_output_covers_roles_parent_coordinates_and_bitlocker() {
        let report = sample_volumes_report();
        let text = format_evidence_volumes_human(&report);

        // Distinct explicit roles; misleading volume #0 name remains a physical partition.
        assert!(
            text.contains("Volume #0 | role: physical partition | partition: #1 | name: 001-lvm-vg0-not-really-lvm"),
            "{text}"
        );
        assert!(
            text.contains(
                "Volume #1 | role: LVM2 physical-volume container | partition: #2 | name: 002-lvm2"
            ),
            "{text}"
        );
        assert!(
            text.contains("Volume #2 | role: LVM logical volume | parent partition: #2 | name: 002-lvm-vg0-lv_root"),
            "{text}"
        );

        // LV reports VG, LV, parent geometry, browsable/supported state, warning, and unavailable coordinates.
        assert!(text.contains("LVM: VG vg0 / LV lv_root (PV pv0)"), "{text}");
        assert!(
            text.contains(
                "Parent partition: #2 | start 0x20100000 (537919488 bytes), size 21474836480 bytes"
            ),
            "{text}"
        );
        assert!(
            text.contains("Browsable: yes | LVM reader supported: yes"),
            "{text}"
        );
        assert!(text.contains("Warning: sparse extent note"), "{text}");
        assert!(
            text.contains("Physical, filesystem-volume, and decoded-media offsets are unavailable for LVM logical bytes"),
            "{text}"
        );

        // Locked BitLocker reports only locked/unavailable state and no credential material.
        assert!(
            text.contains("Access: locked (BitLocker volume is locked and unavailable)"),
            "{text}"
        );
        assert!(!text.to_ascii_lowercase().contains("recovery key"));
        assert!(!text.to_ascii_lowercase().contains("password"));
    }

    #[test]
    fn evidence_volumes_failure_output_is_clear_and_bounded() -> Result<()> {
        let long_text = "x".repeat(MAX_VOLUME_DIAGNOSTIC_CHARS + 200);
        let bounded = bound_diagnostic_text(&long_text, MAX_VOLUME_DIAGNOSTIC_CHARS);
        assert!(bounded.ends_with("... [truncated]"));
        assert!(bounded.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);

        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-vol-fail-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;

        // Missing case returns clear bounded error without creating a file.
        let missing_case = root.join("missing.kdft");
        let err = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: missing_case.clone(),
            evidence_id: 1,
            json: false,
        })
        .expect_err("missing case must error");
        let msg = err.to_string();
        assert!(msg.contains("Volume inspection unavailable"), "{msg}");
        assert!(msg.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);
        assert!(!missing_case.exists());

        // Missing image file for attached image evidence returns clear bounded error.
        let case_path = root.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Missing Image Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let temp_img = root.join("ephemeral.vmdk");
        fs::write(&temp_img, b"# Disk DescriptorFile\nversion=1\n")?;
        let ev_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: temp_img.clone(),
                kind: EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        // Undecodable VMDK descriptor (missing extents) must fail clearly and boundedly.
        let undecodable_err = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: ev_id,
            json: true,
        })
        .expect_err("undecodable VMDK must fail");
        let msg = undecodable_err.to_string();
        assert!(msg.contains("Volume inspection unavailable"), "{msg}");
        assert!(msg.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn evidence_volumes_inspection_is_read_only_and_preserves_case_generation_and_jobs(
    ) -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-vol-ro-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;
        let case_path = root.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Read-Only Volumes Inspection".to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: Some("RO-1".to_string()),
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;

        // 1. Non-image folder evidence remains backward-compatible.
        let folder = root.join("triage-folder");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("sample.txt"), b"hello")?;
        let folder_ev = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: folder.clone(),
                kind: EvidenceKind::Folder,
                read_file_system_requested: false,
                notes: None,
            },
        )?;

        // 2. Minimal MBR raw image with one Linux partition holding an EXT magic superblock.
        let img_path = root.join("disk.img");
        let partition_start: usize = 2048 * 512;
        let partition_size: usize = 2048 * 512;
        let mut disk = vec![0u8; partition_start + partition_size];
        disk[446 + 4] = 0x83; // Linux partition type
        disk[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;
        // EXT magic 0xEF53 at partition_start + 0x438.
        disk[partition_start + 0x438..partition_start + 0x43A]
            .copy_from_slice(&0xEF53u16.to_le_bytes());
        fs::write(&img_path, &disk)?;
        let image_ev = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: img_path.clone(),
                kind: EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let case_bytes_before = fs::read(&case_path)?;
        let ro_conn_before = rusqlite::Connection::open_with_flags(
            &case_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let generation_before = kdft_case::read_case_generation(&ro_conn_before, None)?;
        let jobs_before: i64 =
            ro_conn_before.query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))?;
        drop(ro_conn_before);
        let entries_before = filesystem_entry_count(&case_path)?;

        // Inspect non-image evidence.
        let folder_report = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: folder_ev,
            json: true,
        })?;
        assert_eq!(folder_report.source_kind, "folder");
        assert_eq!(folder_report.volume_count, 0);
        assert!(folder_report.volumes.is_empty());

        // Inspect image evidence.
        let image_report = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: image_ev,
            json: false,
        })?;
        assert_eq!(image_report.source_kind, "image");
        assert_eq!(image_report.volume_count, 1);
        assert_eq!(image_report.volumes[0].volume_index, 0);
        assert_eq!(image_report.volumes[0].role, VolumeRole::PhysicalPartition);
        assert_eq!(image_report.volumes[0].partition_number_one_based, Some(1));
        assert_eq!(image_report.volumes[0].filesystem, "EXT");
        assert_eq!(image_report.volumes[0].start_offset, partition_start as u64);
        assert_eq!(image_report.volumes[0].size_bytes, partition_size as u64);

        // Verify zero mutations: case generation, job count, entry count, case bytes, and image bytes are identical.
        let case_bytes_after = fs::read(&case_path)?;
        let ro_conn_after = rusqlite::Connection::open_with_flags(
            &case_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let generation_after = kdft_case::read_case_generation(&ro_conn_after, None)?;
        let jobs_after: i64 =
            ro_conn_after.query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))?;
        drop(ro_conn_after);
        let entries_after = filesystem_entry_count(&case_path)?;
        let disk_after = fs::read(&img_path)?;

        assert_eq!(generation_before, generation_after);
        assert_eq!(jobs_before, 0);
        assert_eq!(jobs_after, 0);
        assert_eq!(entries_before, entries_after);
        assert_eq!(case_bytes_before, case_bytes_after);
        assert_eq!(disk, disk_after);

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_parses_collected_triage_preset_and_kind() {
        let add_cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "add",
            "--case",
            "case.kdft",
            "--path",
            "C:\\triage\\bundle",
            "--kind",
            "collected-triage",
        ])
        .expect("parse collected-triage evidence add");
        match add_cli.command {
            Command::Evidence {
                command: EvidenceCommand::Add(args),
            } => {
                assert_eq!(
                    EvidenceKind::parse(&args.kind).expect("parse kind"),
                    EvidenceKind::CollectedTriage
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let proc_args = parsed_process_args(&["--preset", "collected-triage"]);
        let (preset, groups) = cli_processor_selection(&proc_args);
        assert_eq!(preset, ProcessingPreset::CollectedTriage);
        assert!(!groups.filesystem_metadata);
        assert!(!groups.deleted_recovery_metadata);
        assert!(!groups.hashing_content_capture);
        assert!(groups.windows_event_logs);
        assert!(groups.windows_registry);
        assert!(groups.browser_activity);
        assert!(groups.prefetch);
        assert!(groups.lnk_jump_lists);
        assert!(groups.scheduled_tasks);
        assert!(groups.srum_network);
    }

    #[test]
    fn cli_process_collected_triage_runs_end_to_end_and_exports_csvs() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-collected-triage-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let case_path = root.join("cli_triage.kdft");
        let bundle = root.join("kape_bundle");
        let csv_dir = root.join("csv_out");
        fs::create_dir_all(bundle.join("C/Windows/Prefetch"))?;
        fs::write(bundle.join("2026-04-01_CopyLog.csv"), b"Source,Dest\r\n")?;
        let mut pf = vec![0_u8; 304];
        pf[0..4].copy_from_slice(&26_u32.to_le_bytes());
        pf[4..8].copy_from_slice(b"SCCA");
        pf[12..16].copy_from_slice(&304_u32.to_le_bytes());
        for (idx, u) in "NOTEPAD.EXE".encode_utf16().enumerate() {
            pf[16 + idx * 2..18 + idx * 2].copy_from_slice(&u.to_le_bytes());
        }
        fs::write(
            bundle.join("C/Windows/Prefetch/NOTEPAD.EXE-12345678.pf"),
            &pf,
        )?;

        create_case(
            &case_path,
            CreateCaseOptions {
                name: "CLI Collected Triage".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: bundle.clone(),
                kind: EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "process",
            "--case",
            case_path.to_str().unwrap(),
            "--evidence-id",
            &evidence_id.to_string(),
            "--preset",
            "collected-triage",
            "--export-csv-dir",
            csv_dir.to_str().unwrap(),
            "--json",
        ])?;
        let proc_args = match cli.command {
            Command::Evidence {
                command: EvidenceCommand::Process(args),
            } => args,
            other => panic!("unexpected command: {other:?}"),
        };
        let output = execute_process_evidence(&proc_args)?;
        assert_eq!(output["processing_preset"], "collected_triage");
        assert_eq!(output["cancelled"], false);
        assert!(csv_dir.join("triage_manifest.csv").is_file());
        assert!(csv_dir.join("windows_artifacts.csv").is_file());
        assert!(csv_dir.join("triage_provenance_index.csv").is_file());

        // Also test `kdft evidence perf-summary --export-json ... --export-csv ...`
        let perf_json = root.join("perf.json");
        let perf_csv = root.join("perf.csv");
        let perf_cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "perf-summary",
            "--case",
            case_path.to_str().unwrap(),
            "--export-json",
            perf_json.to_str().unwrap(),
            "--export-csv",
            perf_csv.to_str().unwrap(),
            "--json",
        ])?;
        match perf_cli.command {
            Command::Evidence {
                command: EvidenceCommand::PerfSummary(args),
            } => {
                let summary = NativePerformanceExportService::summarize_job_performance(
                    &args.case,
                    args.job_id,
                )?;
                assert_eq!(summary.preset_name.as_deref(), Some("collected_triage"));
                assert!(!summary.stages.is_empty());
                NativePerformanceExportService::export_job_performance_json(
                    &args.case,
                    Some(summary.job_id),
                    args.export_json.as_ref().unwrap(),
                )?;
                NativePerformanceExportService::export_job_performance_csv(
                    &args.case,
                    Some(summary.job_id),
                    args.export_csv.as_ref().unwrap(),
                )?;
                assert!(perf_json.is_file());
                assert!(perf_csv.is_file());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
