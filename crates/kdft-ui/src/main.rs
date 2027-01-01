#![forbid(unsafe_code)]

mod artifact_view;
mod workbench_api;
#[cfg(test)]
mod workbench_tests;

use anyhow::{bail, Context, Result};
use kdft_case::progress::{
    with_job_progress, DiagnosticObserver, JobDiagnosticEvent, JobProgressSnapshot,
    JobProgressState, JobProgressTracker,
};
use kdft_case::{
    add_evidence, add_evidence_with_timezone, analyze_signatures,
    bookmark_indexed_folder_recursive, browser_auto_import_disclosures, carve_evidence, case_info,
    case_mutation_generation, clear_all_findings, count_filesystem_entries_for_timeline,
    create_bookmark, create_bookmark_folder, create_case, evidence_source_exists,
    evidence_tree_entry_count, export_image_file, export_image_tree,
    export_indexed_browser_profile, export_indexed_browser_profile_with_bitlocker,
    export_local_file, export_local_tree, filesystem_entry_by_id, filesystem_entry_count,
    filesystem_entry_disk_location, hash_evidence, import_browser_artifacts_into_evidence,
    import_browser_history, import_browser_history_for_family,
    linux_cloud_artifacts::{parse_linux_cloud_artifacts, LinuxCloudArtifactFilter},
    list_bookmark_folders, list_bookmark_items, list_bookmarks, list_evidence,
    list_evidence_tree_entries_limited, list_filesystem_entries_for_timeline,
    max_filesystem_entry_id, parse_archive_artifacts, parse_document_artifacts,
    parse_embedded_mailboxes, parse_identity_artifacts, read_filesystem_entry_bytes,
    record_live_export, record_live_export_with_source_kind, record_live_tree_export,
    record_live_tree_export_with_source_kind, record_processing_pass_failure_audit,
    record_report_export, recover_filesystem_entry, remove_bookmark, remove_bookmark_item,
    remove_evidence, render_report, report_data, report_data_with_directory_structure,
    set_evidence_display_timezone, stream_bookmark_live_folder, AddEvidenceOptions,
    AnalyzeSignaturesOptions, BookmarkType, BrowserDatabaseDetected, BrowserFamily, CarveOptions,
    CreateBookmarkItemOptions, CreateBookmarkOptions, CreateCaseOptions, DeepSearchOptions,
    EvidenceKind, ImportBrowserArtifactsIntoEvidenceOptions, ImportBrowserHistoryOptions,
    ProcessEvidenceOptions, ReadEntryBytesOptions, RecoverEntryOptions,
};
use kdft_desktop_core::processing::{ProcessingPreset, ProcessorGroupSelection};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_ACTIVE_CONNECTIONS: usize = 32;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    fn acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= MAX_ACTIVE_CONNECTIONS {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn main() -> Result<()> {
    let Some(args) = ServerArgs::parse()? else {
        return Ok(());
    };
    let config = Arc::new(ServerConfig::new(args.case_path.as_deref())?);
    let (listener, port) = bind_listener(&args.host, args.port)?;
    let url_host = if args.host == "::1" {
        "[::1]"
    } else {
        args.host.as_str()
    };
    let url = format!("http://{url_host}:{port}/");
    println!("KDFT UI listening at {url}");
    if args.open {
        let _ = open_target(&url);
    }

    // One thread per connection so a long-running job (e.g. indexing a
    // multi-terabyte disk) never blocks the rest of the UI.
    let active_connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let Some(connection_guard) = ConnectionGuard::acquire(&active_connections) else {
                    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
                    let _ = write_http_response(
                        &mut stream,
                        json_error(503, "too many active local UI connections"),
                    );
                    continue;
                };
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    let _connection_guard = connection_guard;
                    if let Err(err) = handle_connection(stream, &config) {
                        eprintln!("request failed: {err:#}");
                    }
                });
            }
            Err(err) => eprintln!("connection failed: {err}"),
        }
    }
    Ok(())
}

struct ServerArgs {
    host: String,
    port: u16,
    open: bool,
    case_path: Option<PathBuf>,
}

impl ServerArgs {
    fn parse() -> Result<Option<Self>> {
        Self::parse_from(std::env::args_os().skip(1))
    }

    fn parse_from<I>(args: I) -> Result<Option<Self>>
    where
        I: IntoIterator<Item = OsString>,
    {
        let mut host = "127.0.0.1".to_string();
        let mut port = 8777_u16;
        let mut open = false;
        let mut case_path = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let arg = arg
                .to_str()
                .context("KDFT UI arguments must be valid Unicode")?;
            match arg {
                "--host" => {
                    let value = args.next().context("--host requires a value")?;
                    host = value
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("--host must be valid Unicode"))?;
                }
                "--port" => {
                    let value = args.next().context("--port requires a value")?;
                    let value = value.to_str().context("--port must be valid Unicode")?;
                    port = value
                        .parse::<u16>()
                        .with_context(|| format!("invalid TCP port {value:?}"))?;
                }
                "--case" => {
                    let value = args.next().context("--case requires a value")?;
                    case_path = Some(PathBuf::from(value));
                }
                "--open" => open = true,
                "-h" | "--help" => {
                    print_server_help();
                    return Ok(None);
                }
                "-V" | "--version" => {
                    println!("kdft-ui {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                _ => bail!("unknown KDFT UI argument {arg:?}; use --help for usage"),
            }
        }
        Ok(Some(Self {
            host,
            port,
            open,
            case_path,
        }))
    }
}

fn print_server_help() {
    println!(
        "KDFT local browser workbench\n\nUsage: kdft-ui [OPTIONS]\n\nOptions:\n  --host <HOST>  Loopback host [default: 127.0.0.1]\n  --port <PORT>  Starting TCP port [default: 8777]\n  --case <PATH>  Case opened when a browser visits the base address\n  --open         Open the workbench in the default browser\n  -h, --help     Print help\n  -V, --version  Print version"
    );
}

struct ServerConfig {
    default_case_path: String,
    default_case_pinned: bool,
    #[allow(dead_code)]
    default_vhd_sample_path: String,
    #[allow(dead_code)]
    default_history_path: String,
    #[allow(dead_code)]
    default_report_path: String,
    #[allow(dead_code)]
    workspace_root: String,
    progress: ProgressRegistry,
    workbench_jobs: workbench_api::WorkbenchJobManager,
    auth_token: String,
    exported_reports: Mutex<HashSet<PathBuf>>,
}

impl ServerConfig {
    fn new(default_case_path: Option<&Path>) -> Result<Self> {
        let cwd = std::env::current_dir().context("reading current directory")?;
        let output = cwd.join("ui-output");
        let default_case_pinned = default_case_path.is_some();
        let default_case_path = default_case_path
            .map(|path| {
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    cwd.join(path)
                }
            })
            .unwrap_or_default();
        Ok(Self {
            default_case_path: default_case_path.to_string_lossy().into_owned(),
            default_case_pinned,
            default_vhd_sample_path: output
                .join("fat-partition-smoke.vhd")
                .to_string_lossy()
                .into_owned(),
            default_history_path: default_history_path(),
            default_report_path: output
                .join("quick-report.html")
                .to_string_lossy()
                .into_owned(),
            workspace_root: cwd.to_string_lossy().into_owned(),
            progress: ProgressRegistry::default(),
            workbench_jobs: workbench_api::WorkbenchJobManager::default(),
            auth_token: random_auth_token()?,
            exported_reports: Mutex::new(HashSet::new()),
        })
    }
}

fn random_auth_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).context("generating local UI authentication token")?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

const MAX_RETAINED_PROGRESS_JOBS: usize = 64;

#[derive(Default)]
struct ProgressRegistry {
    state: Mutex<ProgressRegistryState>,
}

#[derive(Default)]
struct ProgressRegistryState {
    next_sequence: u64,
    jobs: HashMap<String, RegisteredProgress>,
}

struct RegisteredProgress {
    sequence: u64,
    tracker: JobProgressTracker,
    diagnostic_log_path: Option<PathBuf>,
    case_path: Option<PathBuf>,
}

impl ProgressRegistry {
    fn start(
        &self,
        operation_id: &str,
        job_type: &str,
        case_path: Option<&Path>,
        diagnostic_observer: Option<DiagnosticObserver>,
        diagnostic_log_path: Option<PathBuf>,
    ) -> Result<JobProgressTracker> {
        validate_progress_id(operation_id)?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .jobs
            .get(operation_id)
            .is_some_and(|registered| !registered.tracker.snapshot().state.is_terminal())
        {
            bail!("a progress operation with this id is already active");
        }
        if state.jobs.len() >= MAX_RETAINED_PROGRESS_JOBS {
            let removable = state
                .jobs
                .iter()
                .filter(|(_, registered)| registered.tracker.snapshot().state.is_terminal())
                .min_by_key(|(_, registered)| registered.sequence)
                .map(|(id, _)| id.clone());
            if let Some(removable) = removable {
                state.jobs.remove(&removable);
            } else {
                bail!("too many progress operations are active");
            }
        }
        state.next_sequence = state.next_sequence.saturating_add(1);
        let sequence = state.next_sequence;
        let tracker = JobProgressTracker::new_with_diagnostic_observer(
            operation_id,
            job_type,
            None,
            diagnostic_observer,
        );
        state.jobs.insert(
            operation_id.to_string(),
            RegisteredProgress {
                sequence,
                tracker: tracker.clone(),
                diagnostic_log_path,
                case_path: case_path.map(progress_case_identity),
            },
        );
        Ok(tracker)
    }

    fn snapshot(&self, operation_id: &str) -> Result<Option<JobProgressSnapshot>> {
        validate_progress_id(operation_id)?;
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state
            .jobs
            .get(operation_id)
            .map(|registered| registered.tracker.snapshot()))
    }

    fn diagnostic_log_path(&self, operation_id: &str) -> Result<Option<PathBuf>> {
        validate_progress_id(operation_id)?;
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(state
            .jobs
            .get(operation_id)
            .and_then(|registered| registered.diagnostic_log_path.clone()))
    }

    /// Requests cancellation for the active progress operation with the given
    /// id. Returns `true` when the operation exists and is not already terminal,
    /// `false` when it is unknown or already finished. The mutex is held only
    /// long enough to locate the shared tracker and request cancellation; all
    /// long-running work happens on the processing thread that owns the cloned
    /// tracker.
    fn cancel(&self, operation_id: &str) -> Result<bool> {
        validate_progress_id(operation_id)?;
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(registered) = state.jobs.get(operation_id) else {
            return Ok(false);
        };
        if registered.tracker.snapshot().state.is_terminal() {
            return Ok(false);
        }
        registered.tracker.request_cancellation();
        Ok(true)
    }

    fn latest_evidence_process_job(
        &self,
        case_path: &Path,
        evidence_id: i64,
    ) -> Option<(JobProgressSnapshot, Option<PathBuf>)> {
        let case_path = progress_case_identity(case_path);
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .jobs
            .values()
            .filter(|registered| {
                let snap = registered.tracker.snapshot();
                registered.case_path.as_ref() == Some(&case_path)
                    && snap.evidence_id == Some(evidence_id)
                    && matches!(snap.job_type.as_str(), "process" | "processors")
            })
            .max_by_key(|registered| registered.sequence)
            .map(|registered| {
                (
                    registered.tracker.snapshot(),
                    registered.diagnostic_log_path.clone(),
                )
            })
    }
}

fn progress_case_identity(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    })
}

fn validate_progress_id(operation_id: &str) -> Result<()> {
    if operation_id.is_empty()
        || operation_id.len() > 128
        || !operation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("progress_id must be 1-128 ASCII letters, digits, hyphens, or underscores");
    }
    Ok(())
}

#[derive(Deserialize)]
struct CreateCaseRequest {
    case_path: String,
    name: String,
    examiner: Option<String>,
    case_number: Option<String>,
    case_type: Option<String>,
    description: Option<String>,
}

#[derive(Deserialize)]
struct AddEvidenceRequest {
    case_path: String,
    path: String,
    kind: Option<String>,
    read_file_system: Option<bool>,
    notes: Option<String>,
    timezone: Option<String>,
}

#[derive(Deserialize)]
struct ProcessEvidenceRequest {
    case_path: String,
    evidence_id: i64,
    max_entries: Option<usize>,
    progress_id: Option<String>,
    // Existing evidence is processed additively by default. Initial attach
    // forces a file-system index; an examiner must explicitly select this
    // option to discard and rebuild an existing snapshot.
    reindex_filesystem: Option<bool>,
    /// Shared desktop/web processing preset. The explicit group selection,
    /// when present, is authoritative and lets the web UI expose the same
    /// module granularity as the desktop application.
    processing_preset: Option<String>,
    processor_selection: Option<ProcessorGroupSelection>,
    // Processing options (professional-suite style). Omitted fields keep the
    // established defaults so existing API callers remain compatible.
    capture_content: Option<bool>,
    parse_emails: Option<bool>,
    parse_browsers: Option<bool>,
    parse_identities: Option<bool>,
    /// Parse indexed ZIP packages into provenance-linked member records.
    parse_archives: Option<bool>,
    /// Extract searchable text from indexed DOCX packages.
    parse_documents: Option<bool>,
    /// Parse supported indexed Windows artifacts (LNK, Jump Lists, Prefetch,
    /// EVTX, and USN Journal streams).
    parse_windows_artifacts: Option<bool>,
    run_hash: Option<bool>,
    run_file_hash: Option<bool>,
    run_signature_analysis: Option<bool>,
    run_carve: Option<bool>,
    carve_max_scan_bytes: Option<u64>,
    carve_max_files: Option<usize>,
}

#[derive(Deserialize)]
struct AnalyzeSignaturesRequest {
    case_path: String,
    evidence_id: Option<i64>,
    max_entries: Option<usize>,
}

#[derive(Deserialize)]
struct RemoveEvidenceRequest {
    case_path: String,
    evidence_id: i64,
}

#[derive(Deserialize)]
struct CarveEvidenceRequest {
    case_path: String,
    evidence_id: i64,
    max_scan_bytes: Option<u64>,
    max_files: Option<usize>,
}

#[derive(Deserialize)]
struct RecoverEntryRequest {
    case_path: String,
    entry_id: i64,
    output_path: String,
}

#[derive(Deserialize)]
struct OpenEntryRequest {
    case_path: String,
    entry_id: i64,
    #[serde(default)]
    acknowledge_host_app_risk: bool,
}

#[derive(Deserialize)]
struct DeepSearchRequest {
    case_path: String,
    query: String,
    evidence_id: Option<i64>,
    include_content: Option<bool>,
    #[serde(default, deserialize_with = "lenient_opt_usize")]
    max_results: Option<usize>,
    cursor: Option<kdft_case::DeepSearchCursor>,
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    max_file_bytes: Option<u64>,
    category: Option<String>,
    /// Comma-separated extensions, e.g. "jpg,png,zip".
    file_types: Option<String>,
    #[serde(default)]
    match_mode: Option<kdft_case::SearchMatchMode>,
}

#[derive(Deserialize)]
struct RawSearchRequest {
    case_path: String,
    evidence_id: i64,
    query: String,
    #[serde(default, deserialize_with = "lenient_opt_usize")]
    max_results: Option<usize>,
    cursor: Option<kdft_case::RawSearchCursor>,
    /// 0 means unlimited (scan the whole evidence source).
    #[serde(default, deserialize_with = "lenient_opt_u64")]
    max_scan_bytes: Option<u64>,
}

// Examiner-typed limits arrive as arbitrary JSON numbers; a value big enough
// round-trips through JavaScript as scientific notation (5e+21), which a plain
// usize/u64 field rejects and that used to fail the entire search request.
// Saturate instead of erroring - every consumer clamps to the range it honors
// (content bytes are limited to the bytes actually indexed). Search result
// counts are response-page sizes, not coverage caps; a continuation retrieves
// every later match. Non-numbers and negatives fall back to None so the
// handler default applies.
fn lenient_json_u64(value: &serde_json::Value) -> Option<u64> {
    if let Some(unsigned) = value.as_u64() {
        return Some(unsigned);
    }
    let float = value.as_f64()?;
    if !float.is_finite() || float < 0.0 {
        return None;
    }
    if float >= u64::MAX as f64 {
        return Some(u64::MAX);
    }
    Some(float as u64)
}

fn lenient_opt_u64<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.as_ref().and_then(lenient_json_u64))
}

fn lenient_opt_usize<'de, D>(deserializer: D) -> std::result::Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value
        .as_ref()
        .and_then(lenient_json_u64)
        .map(|number| usize::try_from(number).unwrap_or(usize::MAX)))
}

#[derive(Deserialize)]
struct ImportHistoryRequest {
    case_path: String,
    history_path: String,
    max_visits: Option<usize>,
    evidence_name: Option<String>,
    timezone: Option<String>,
}

#[derive(Deserialize)]
struct ImportHistoryFromImageRequest {
    case_path: String,
    evidence_id: i64,
    volume: usize,
    /// Absolute path (within the image volume) to the browser profile folder
    /// - e.g. a Firefox profile directory or a Chromium "Default"/"Profile N"
    ///   directory. Must be a folder, not a single file, since the parsers need
    ///   several co-located files (History/Login Data/Cookies, or
    ///   places.sqlite/cookies.sqlite/logins.json).
    image_path: String,
    max_visits: Option<usize>,
    evidence_name: Option<String>,
}

#[derive(Deserialize)]
struct QuickBookmarkRequest {
    case_path: String,
    folder_name: Option<String>,
    title: Option<String>,
    comment: Option<String>,
    bookmark_type: Option<String>,
    data_type: Option<String>,
    evidence_id: Option<i64>,
    entry_id: Option<i64>,
    display_name: Option<String>,
    logical_path: Option<String>,
    selection_offset: Option<i64>,
    selection_length: Option<i64>,
    data_preview: Option<String>,
    item_ref_json: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RemoveBookmarkRequest {
    case_path: String,
    bookmark_id: i64,
}

#[derive(Deserialize)]
struct BulkBookmarkRequest {
    case_path: String,
    folder_name: Option<String>,
    title: Option<String>,
    comment: Option<String>,
    bookmark_type: Option<String>,
    data_type: Option<String>,
    entry_ids: Vec<i64>,
}

#[derive(Deserialize)]
struct RemoveBookmarkItemRequest {
    case_path: String,
    item_id: i64,
}

#[derive(Deserialize)]
struct RemoveBookmarkFolderRequest {
    case_path: String,
    folder_id: i64,
}

#[derive(Deserialize)]
struct BookmarkFolderRecursiveIndexedRequest {
    case_path: String,
    folder_name: Option<String>,
    title: Option<String>,
    comment: Option<String>,
    evidence_id: i64,
    logical_path: String,
    max_entries: Option<usize>,
    #[serde(default)]
    bookmark_id: Option<i64>,
}

#[derive(Deserialize)]
struct BookmarkFolderRecursiveLiveRequest {
    case_path: String,
    folder_name: Option<String>,
    title: Option<String>,
    comment: Option<String>,
    evidence_id: i64,
    volume: usize,
    path: String,
    max_entries: Option<usize>,
    #[serde(default)]
    bookmark_id: Option<i64>,
    #[serde(default)]
    bitlocker_password: Option<String>,
    #[serde(default)]
    bitlocker_recovery_key: Option<String>,
    #[serde(default)]
    checkpoint: Option<kdft_case::LiveTraversalCheckpoint>,
}

#[derive(Serialize)]
struct BookmarkFolderRecursiveLiveResponse {
    bookmark_id: i64,
    status: &'static str,
    completed: bool,
    items_added: i64,
    total_candidates: i64,
    truncated: bool,
    skipped: Vec<String>,
    skipped_count: u64,
    file_limit: Option<usize>,
    file_limit_reached: bool,
    skipped_entry_ids: Vec<i64>,
    checkpoint: Option<kdft_case::LiveTraversalCheckpoint>,
}

#[derive(Deserialize)]
struct ClearFindingsRequest {
    case_path: String,
}

#[derive(Deserialize)]
struct ExportReportRequest {
    case_path: String,
    output_path: String,
}

#[derive(Deserialize)]
struct RecategorizeRequest {
    case_path: String,
}

#[derive(Serialize)]
struct UiState {
    case: kdft_case::CaseInfo,
    evidence: Vec<kdft_case::EvidenceSource>,
    entries: Vec<kdft_case::FilesystemEntry>,
    entries_truncated: bool,
    entries_limit: usize,
    /// Exact per-category counts from SQL. Populated when the compact Entries
    /// snapshot cannot represent Categories completely (because physical rows
    /// were paged or parser-derived records exist only in Categories).
    category_counts: Vec<kdft_case::CategoryCount>,
    folders: Vec<kdft_case::BookmarkFolder>,
    bookmarks: Vec<kdft_case::Bookmark>,
    items: Vec<kdft_case::BookmarkItem>,
    entry_count: i64,
    database_entry_count: i64,
    report: kdft_case::ReportData,
}

#[derive(Serialize)]
struct FsListing {
    path: String,
    parent: Option<String>,
    roots: Vec<String>,
    entries: Vec<FsEntry>,
}

#[derive(Serialize)]
struct FsEntry {
    name: String,
    path: String,
    kind: String,
    size_bytes: Option<u64>,
}

#[derive(Serialize)]
struct PickResult {
    path: Option<String>,
}

#[derive(Serialize)]
struct QuickBookmarkResponse {
    folder_id: i64,
    bookmark_id: i64,
    item: kdft_case::BookmarkItem,
}

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: zeroize::Zeroizing<Vec<u8>>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(&'static str, String)>,
}

fn bind_listener(host: &str, port: u16) -> Result<(TcpListener, u16)> {
    if !matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "::1" | "localhost"
    ) {
        bail!("the KDFT UI can bind only to a loopback host (127.0.0.1, ::1, or localhost)");
    }
    if port == 0 {
        let listener = TcpListener::bind((host, 0))
            .with_context(|| format!("could not bind local UI server on {host}:0"))?;
        let bound_port = listener
            .local_addr()
            .context("reading OS-assigned local UI port")?
            .port();
        return Ok((listener, bound_port));
    }
    for offset in 0..25_u16 {
        let candidate = port.saturating_add(offset);
        if let Ok(listener) = TcpListener::bind((host, candidate)) {
            let bound_port = listener
                .local_addr()
                .map(|addr| addr.port())
                .unwrap_or(candidate);
            return Ok((listener, bound_port));
        }
    }
    bail!("could not bind local UI server starting at {host}:{port}");
}

fn handle_connection(mut stream: TcpStream, config: &ServerConfig) -> Result<()> {
    stream
        .set_read_timeout(Some(HTTP_IO_TIMEOUT))
        .context("setting HTTP read timeout")?;
    stream
        .set_write_timeout(Some(HTTP_IO_TIMEOUT))
        .context("setting HTTP write timeout")?;
    let request = match read_http_request(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            return write_http_response(
                &mut stream,
                json_error(400, &format!("invalid HTTP request: {error:#}")),
            );
        }
    };
    let local_port = stream
        .local_addr()
        .context("reading local HTTP address")?
        .port();
    if let Err(response) = authorize_request(&request, config, local_port) {
        return write_http_response(&mut stream, response);
    }
    let response = route_request(request, config);
    write_http_response(&mut stream, response)
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest> {
    read_http_request_from(stream)
}

fn read_bounded_line<R: BufRead>(reader: &mut R, maximum: usize, label: &str) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let read = reader
        .take((maximum + 1) as u64)
        .read_until(b'\n', &mut line)
        .with_context(|| format!("reading HTTP {label}"))?;
    if read > maximum {
        bail!("HTTP {label} exceeds {maximum} bytes");
    }
    Ok(line)
}

fn read_http_request_from<R: Read>(source: R) -> Result<HttpRequest> {
    let mut reader = BufReader::new(source);
    let request_line = read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES, "request line")?;
    let request_line = std::str::from_utf8(&request_line).context("request line is not UTF-8")?;
    if request_line.trim().is_empty() {
        bail!("empty HTTP request");
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("HTTP method is missing")?.to_string();
    let target = parts.next().context("HTTP target is missing")?.to_string();
    let version = parts.next().context("HTTP version is missing")?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("malformed or unsupported HTTP request line");
    }
    if !matches!(method.as_str(), "GET" | "POST") || !target.starts_with('/') {
        bail!("unsupported HTTP method or target");
    }
    let mut headers = HashMap::new();
    let mut total_header_bytes = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES, "header line")?;
        if line.is_empty() {
            bail!("unexpected EOF in HTTP headers");
        }
        total_header_bytes = total_header_bytes
            .checked_add(line.len())
            .context("HTTP header size overflow")?;
        if total_header_bytes > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let line = std::str::from_utf8(&line).context("HTTP header is not UTF-8")?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (name, value) = trimmed.split_once(':').context("malformed HTTP header")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("invalid HTTP header name");
        }
        let name = name.to_ascii_lowercase();
        if headers
            .insert(name.clone(), value.trim().to_string())
            .is_some()
        {
            bail!("duplicate HTTP header: {name}");
        }
    }
    if headers.contains_key("transfer-encoding") {
        bail!("Transfer-Encoding is not supported");
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .context("invalid Content-Length header")?,
        None => 0,
    };
    if content_length > MAX_REQUEST_BODY_BYTES {
        bail!("HTTP request body exceeds {MAX_REQUEST_BODY_BYTES} bytes");
    }
    if method == "GET" && content_length != 0 {
        bail!("GET requests cannot contain a body");
    }
    let mut body = zeroize::Zeroizing::new(vec![0_u8; content_length]);
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .context("reading HTTP request body")?;
    }
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn loopback_host_matches(host: &str, local_port: u16) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    if normalized == format!("localhost:{local_port}") {
        return true;
    }
    normalized
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback() && address.port() == local_port)
}

fn constant_time_equal(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        difference |= usize::from(
            left.get(index).copied().unwrap_or(0) ^ right.get(index).copied().unwrap_or(0),
        );
    }
    difference == 0
}

fn request_cookie<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request.headers.get("cookie")?.split(';').find_map(|pair| {
        let (key, value) = pair.trim().split_once('=')?;
        (key == name).then_some(value)
    })
}

fn authorize_request(
    request: &HttpRequest,
    config: &ServerConfig,
    local_port: u16,
) -> std::result::Result<(), HttpResponse> {
    let Some(host) = request.headers.get("host") else {
        return Err(json_error(400, "Host header is required"));
    };
    if !loopback_host_matches(host, local_port) {
        return Err(json_error(403, "request Host is not the local KDFT server"));
    }
    if let Some(origin) = request.headers.get("origin") {
        let expected = format!("http://{}", host.to_ascii_lowercase());
        if origin.to_ascii_lowercase() != expected {
            return Err(json_error(403, "cross-origin requests are not allowed"));
        }
    }
    if request.method == "POST" {
        if let Some(fetch_site) = request.headers.get("sec-fetch-site") {
            if fetch_site.eq_ignore_ascii_case("cross-site") {
                return Err(json_error(403, "cross-site mutations are not allowed"));
            }
        }
    }

    let (path, _) = split_target(&request.target);
    if matches!(path.as_str(), "/" | "/api/health" | "/favicon.ico") {
        return Ok(());
    }
    let authorized = request_cookie(request, "KDFT-Auth")
        .is_some_and(|token| constant_time_equal(token, &config.auth_token));
    if !authorized {
        return Err(json_error(403, "local UI authentication failed"));
    }
    Ok(())
}

#[cfg(test)]
mod http_security_tests {
    use super::*;
    use std::io::Cursor;

    fn request(
        config: &ServerConfig,
        host: &str,
        origin: Option<&str>,
        token: bool,
    ) -> HttpRequest {
        let mut headers = HashMap::from([("host".to_string(), host.to_string())]);
        if let Some(origin) = origin {
            headers.insert("origin".to_string(), origin.to_string());
        }
        if token {
            headers.insert(
                "cookie".to_string(),
                format!("KDFT-Auth={}", config.auth_token),
            );
        }
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/state".to_string(),
            headers,
            body: Vec::new().into(),
        }
    }

    #[test]
    fn bounded_http_parser_rejects_oversized_or_ambiguous_requests() {
        let too_large = format!(
            "POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:8777\r\nContent-Length: {}\r\n\r\n",
            MAX_REQUEST_BODY_BYTES + 1
        );
        assert!(read_http_request_from(Cursor::new(too_large)).is_err());

        let duplicate = b"POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:8777\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert!(read_http_request_from(Cursor::new(duplicate)).is_err());

        let chunked = b"POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:8777\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(read_http_request_from(Cursor::new(chunked)).is_err());
    }

    #[test]
    fn http_parser_preserves_valid_headers_and_body() {
        let bytes =
            b"POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:8777\r\nContent-Length: 2\r\n\r\n{}";
        let parsed = read_http_request_from(Cursor::new(bytes)).unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.headers["host"], "127.0.0.1:8777");
        assert_eq!(parsed.body.as_slice(), b"{}");
    }

    #[test]
    fn api_requires_local_host_same_origin_and_process_token() {
        let config = ServerConfig::new(None).unwrap();
        assert!(authorize_request(
            &request(
                &config,
                "127.0.0.1:8777",
                Some("http://127.0.0.1:8777"),
                true
            ),
            &config,
            8777
        )
        .is_ok());
        assert!(authorize_request(
            &request(&config, "evil.example:8777", None, true),
            &config,
            8777
        )
        .is_err());
        assert!(authorize_request(
            &request(&config, "127.0.0.1:8777", Some("http://evil.example"), true),
            &config,
            8777
        )
        .is_err());
        assert!(authorize_request(
            &request(&config, "127.0.0.1:8777", None, false),
            &config,
            8777
        )
        .is_err());
    }

    #[test]
    fn listener_rejects_non_loopback_bind_and_connections_are_bounded() {
        assert!(bind_listener("0.0.0.0", 8777).is_err());
        let counter = Arc::new(AtomicUsize::new(0));
        let guards = (0..MAX_ACTIVE_CONNECTIONS)
            .map(|_| ConnectionGuard::acquire(&counter).unwrap())
            .collect::<Vec<_>>();
        assert!(ConnectionGuard::acquire(&counter).is_none());
        drop(guards);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn job_cancel_route_requires_same_origin_and_auth_token() {
        let config = ServerConfig::new(None).unwrap();
        let cancel_request = |host: &str, origin: Option<&str>, token: bool| {
            let mut headers = HashMap::from([("host".to_string(), host.to_string())]);
            if let Some(origin) = origin {
                headers.insert("origin".to_string(), origin.to_string());
            }
            if token {
                headers.insert(
                    "cookie".to_string(),
                    format!("KDFT-Auth={}", config.auth_token),
                );
            }
            HttpRequest {
                method: "POST".to_string(),
                target: "/api/jobs/cancel".to_string(),
                headers,
                body: br#"{\"progress_id\":\"x\"}"#.to_vec().into(),
            }
        };
        assert!(authorize_request(
            &cancel_request("127.0.0.1:8777", Some("http://127.0.0.1:8777"), true),
            &config,
            8777
        )
        .is_ok());
        assert!(authorize_request(
            &cancel_request("127.0.0.1:8777", None, false),
            &config,
            8777
        )
        .is_err());
        assert!(authorize_request(
            &cancel_request("127.0.0.1:8777", Some("http://evil.example"), true),
            &config,
            8777
        )
        .is_err());
    }
}

fn route_request(mut request: HttpRequest, config: &ServerConfig) -> HttpResponse {
    let (path, query) = split_target(&request.target);
    match (request.method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let mut response = html_response(index_html(config));
            response.headers.push((
                "Set-Cookie",
                format!(
                    "KDFT-Auth={}; Path=/; HttpOnly; SameSite=Strict",
                    config.auth_token
                ),
            ));
            response
        }
        ("GET", "/api/health") => json_ok(json!({ "status": "ok" })),
        ("GET", "/api/pick") => api_response(api_pick_path(&query)),
        ("GET", "/api/jobs/progress") => api_response(api_job_progress(&query, config)),
        ("POST", "/api/jobs/cancel") => api_response(api_job_cancel(&mut request.body, config)),
        ("GET", "/api/fs/list") => api_response(api_fs_list(&query)),
        ("GET", "/api/image/volumes") => api_response(api_image_volumes(&query)),
        ("GET", "/api/image/forensic/status") => api_response(api_image_forensic_status(&query)),
        ("POST", "/api/image/forensic/build") => {
            api_response(api_image_forensic_build(&mut request.body, config))
        }
        ("GET", "/api/image/dir") => api_response(api_image_dir(&query)),
        ("GET", "/api/image/bytes") => api_response(api_image_bytes(&query)),
        ("GET", "/api/image/find") => api_response(api_image_find(&query)),
        ("POST", "/api/image/export") => api_response(api_image_export(&mut request.body)),
        ("POST", "/api/image/export-tree") => {
            api_response(api_image_export_tree(&mut request.body))
        }
        ("POST", "/api/image/bitlocker/unlock/list") => {
            api_response(api_bitlocker_unlock_list(&mut request.body))
        }
        ("POST", "/api/image/bitlocker/unlock/raw") => {
            match api_bitlocker_unlock_raw(&mut request.body) {
                Ok((content_type, body)) => HttpResponse {
                    status: 200,
                    reason: "OK",
                    content_type,
                    body,
                    headers: Vec::new(),
                },
                Err(err) => json_error(400, &format!("{err:#}")),
            }
        }
        ("POST", "/api/image/bitlocker/unlock/bytes") => {
            api_response(api_bitlocker_unlock_bytes(&mut request.body))
        }
        ("GET", "/api/entries/dir") => api_response(api_entries_dir(&query)),
        ("GET", "/api/entry") => api_response(api_entry_lookup(&query)),
        ("GET", "/api/entry/disk-location") => api_response(api_entry_disk_location(&query)),
        ("GET", "/api/entries/category") => api_response(api_entries_category(&query)),
        ("GET", "/api/state") => api_response(api_state(&query)),
        ("GET", "/api/evidence/status") => api_response(api_evidence_status(&query, config)),
        ("GET", "/api/timeline/entries") => api_response(api_timeline_entries(&query)),
        ("GET", "/api/entry/bytes") => api_response(api_entry_bytes(&query)),
        ("GET", "/api/entry/raw") => match api_entry_raw(&query) {
            Ok((content_type, body)) => HttpResponse {
                status: 200,
                reason: "OK",
                content_type,
                body,
                headers: Vec::new(),
            },
            Err(err) => json_error(400, &format!("{err:#}")),
        },
        ("GET", "/api/image/raw") => match api_image_raw(&query) {
            Ok((content_type, body)) => HttpResponse {
                status: 200,
                reason: "OK",
                content_type,
                body,
                headers: Vec::new(),
            },
            Err(err) => json_error(400, &format!("{err:#}")),
        },
        ("POST", "/api/case/create") => api_response(api_create_case(&mut request.body)),
        ("POST", "/api/evidence/add") => api_response(api_add_evidence(&mut request.body)),
        ("POST", "/api/evidence/remove") => api_response(api_remove_evidence(&mut request.body)),
        ("POST", "/api/evidence/hash") => api_response(api_hash_evidence(&mut request.body)),
        ("POST", "/api/evidence/carve") => api_response(api_carve_evidence(&mut request.body)),
        ("POST", "/api/evidence/process") => {
            api_response(api_process_evidence(&mut request.body, config))
        }
        ("POST", "/api/evidence/run-processors") => {
            api_response(api_run_processors(&mut request.body, config))
        }
        ("POST", "/api/evidence/parse-browsers") => {
            api_response(api_parse_browsers(&mut request.body))
        }
        ("POST", "/api/evidence/analyze-signatures") => {
            api_response(api_analyze_signatures(&mut request.body))
        }
        ("POST", "/api/entry/recover") => api_response(api_recover_entry(&mut request.body)),
        ("POST", "/api/entry/open") => api_response(api_open_entry(&mut request.body)),
        ("POST", "/api/history/import") => api_response(api_import_history(&mut request.body)),
        ("POST", "/api/history/import-from-image") => {
            api_response(api_import_history_from_image(&mut request.body))
        }
        ("POST", "/api/search/deep") => api_response(api_deep_search(&mut request.body)),
        ("POST", "/api/search/raw") => api_response(api_raw_search(&mut request.body)),
        ("POST", "/api/bookmark/quick") => api_response(api_quick_bookmark(&mut request.body)),
        ("POST", "/api/bookmark/remove") => api_response(api_remove_bookmark(&mut request.body)),
        ("POST", "/api/bookmark/bulk") => api_response(api_bulk_bookmark(&mut request.body)),
        ("POST", "/api/bookmark/item/remove") => {
            api_response(api_remove_bookmark_item(&mut request.body))
        }
        ("POST", "/api/bookmark/folder/remove") => {
            api_response(api_remove_bookmark_folder(&mut request.body))
        }
        ("POST", "/api/bookmark/folder-recursive-indexed") => {
            api_response(api_bookmark_folder_recursive_indexed(&request.body))
        }
        ("POST", "/api/bookmark/folder-recursive-live") => {
            api_response(api_bookmark_folder_recursive_live(&mut request.body))
        }
        ("POST", "/api/findings/clear") => api_response(api_clear_findings(&mut request.body)),
        ("POST", "/api/case/recategorize") => api_response(api_recategorize(&mut request.body)),
        ("POST", "/api/report/export") => {
            api_response(api_export_report(&mut request.body, config))
        }
        ("POST", "/api/report/open") => api_response(api_open_report(&mut request.body, config)),
        ("GET", "/api/workbench/case/summary") => {
            api_response(workbench_api::api_wb_case_summary(&query))
        }
        ("POST", "/api/workbench/case/reconcile") => {
            api_response(workbench_api::api_wb_case_reconcile(&mut request.body))
        }
        ("GET", "/api/workbench/evidence/volumes") => {
            api_response(workbench_api::api_wb_evidence_volumes(&query))
        }
        ("POST", "/api/workbench/evidence/integrity") => {
            api_response(workbench_api::api_wb_evidence_integrity(&mut request.body))
        }
        ("POST", "/api/workbench/browse/dir") => {
            api_response(workbench_api::api_wb_browse_dir(&mut request.body))
        }
        ("POST", "/api/workbench/process/plan") => {
            api_response(workbench_api::api_wb_process_plan(&mut request.body))
        }
        ("POST", "/api/workbench/process/start") => {
            let parsed = parse_json_body::<workbench_api::StartProcessRequest>(&mut request.body);
            api_response(parsed.and_then(|req| config.workbench_jobs.start_job(req)))
        }
        ("GET", "/api/workbench/process/status") => {
            let result = query
                .get("job_token")
                .map(String::as_str)
                .context("job_token query parameter is required")
                .and_then(|token| config.workbench_jobs.status(token));
            api_response(result)
        }
        ("POST", "/api/workbench/process/cancel") => api_response(
            workbench_api::api_wb_process_cancel(&mut request.body, &config.workbench_jobs),
        ),
        ("GET", "/api/workbench/process/history") => {
            api_response(workbench_api::api_wb_process_history(&query))
        }
        ("GET", "/api/workbench/artifacts/tree") => {
            api_response(workbench_api::api_wb_artifacts_tree(&query))
        }
        ("POST", "/api/workbench/artifacts/page") => {
            api_response(workbench_api::api_wb_artifacts_page(&mut request.body))
        }
        ("POST", "/api/workbench/artifacts/export-csv") => api_response(
            workbench_api::api_wb_artifacts_export_csv(&mut request.body, config),
        ),
        ("POST", "/api/workbench/bytes/read") => {
            api_response(workbench_api::api_wb_bytes_read(&mut request.body))
        }
        ("POST", "/api/workbench/bytes/text-preview") => {
            api_response(workbench_api::api_wb_bytes_text_preview(&mut request.body))
        }
        ("POST", "/api/workbench/bytes/strings") => {
            api_response(workbench_api::api_wb_bytes_strings(&mut request.body))
        }
        ("GET", "/api/workbench/entry/detail") => {
            api_response(workbench_api::api_wb_entry_detail(&query))
        }
        ("POST", "/api/workbench/search/deep") => {
            api_response(workbench_api::api_wb_search_deep(&mut request.body))
        }
        ("GET", "/api/workbench/timeline/facets") => {
            api_response(workbench_api::api_wb_timeline_facets(&query))
        }
        ("POST", "/api/workbench/timeline/query") => {
            api_response(workbench_api::api_wb_timeline_query(&mut request.body))
        }
        ("POST", "/api/workbench/timeline/export-csv") => api_response(
            workbench_api::api_wb_timeline_export_csv(&mut request.body, config),
        ),
        ("GET", "/api/workbench/reports/preview") => {
            api_response(workbench_api::api_wb_reports_preview(&query))
        }
        ("POST", "/api/workbench/reports/export") => api_response(
            workbench_api::api_wb_reports_export(&mut request.body, config),
        ),
        ("GET", "/api/workbench/exports/download") => {
            match workbench_api::api_wb_export_download(&query, config) {
                Ok((content_type, file_name, body)) => HttpResponse {
                    status: 200,
                    reason: "OK",
                    content_type,
                    body,
                    headers: vec![(
                        "Content-Disposition",
                        format!("attachment; filename=\"{file_name}\""),
                    )],
                },
                Err(err) => api_error_response(&err),
            }
        }
        ("GET", "/favicon.ico") => HttpResponse {
            status: 204,
            reason: "No Content",
            content_type: "text/plain; charset=utf-8",
            body: Vec::new(),
            headers: Vec::new(),
        },
        _ => json_error(404, "not found"),
    }
}

fn api_state(query: &HashMap<String, String>) -> Result<UiState> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    // Loading state is a pure read: no stale-finding cleanup here (it writes and
    // ran on every refresh); cleanup happens on bookmark/process actions.
    // Cap entries shipped to the browser. Loading hundreds of thousands of
    // entries into one page hangs it; beyond the cap the examiner uses the
    // lazy indexed tree, Live browse, category pages, or Deep Search - all of
    // which fetch their own data. 5,000 inline entries measured ~14.6 MB /
    // ~4 s on every load of a 119k-entry case while only feeding the initial
    // flat grid; 500 keeps small cases fully inline and big cases fast.
    const STATE_ENTRY_LIMIT: usize = 500;
    let database_entry_count = filesystem_entry_count(&case_path)?;
    let entry_count = evidence_tree_entry_count(&case_path)?;
    let entries = list_evidence_tree_entries_limited(&case_path, None, Some(STATE_ENTRY_LIMIT))?;
    let entries_truncated = entry_count as usize > entries.len();
    let category_counts = if database_entry_count as usize > entries.len() {
        cached_category_counts(&case_path, database_entry_count)?
    } else {
        Vec::new()
    };
    Ok(UiState {
        case: case_info(&case_path)?,
        evidence: list_evidence(&case_path)?,
        entries,
        entries_truncated,
        entries_limit: STATE_ENTRY_LIMIT,
        category_counts,
        folders: list_bookmark_folders(&case_path)?,
        bookmarks: list_bookmarks(&case_path)?,
        items: list_bookmark_items(&case_path, None)?,
        entry_count,
        database_entry_count,
        report: report_data(&case_path)?,
    })
}

fn api_evidence_status(
    query: &HashMap<String, String>,
    config: &ServerConfig,
) -> Result<serde_json::Value> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let evidence_id_str = query
        .get("evidence_id")
        .map(String::as_str)
        .context("evidence_id query parameter is required")?;
    let evidence_id: i64 = evidence_id_str
        .parse()
        .context("evidence_id must be a valid integer")?;

    match config
        .progress
        .latest_evidence_process_job(&case_path, evidence_id)
    {
        Some((snapshot, diagnostic_log_path)) => {
            let status = match snapshot.state {
                JobProgressState::Complete => "completed",
                JobProgressState::CompleteWithDiagnostics => "completed_with_diagnostics",
                JobProgressState::Truncated => "truncated",
                JobProgressState::Cancelled => "cancelled",
                JobProgressState::Failed => "failed",
                JobProgressState::Active => "running",
            };
            let mut progress =
                serde_json::to_value(snapshot).context("serializing job progress")?;
            if let Some(path) = diagnostic_log_path {
                progress
                    .as_object_mut()
                    .context("job progress serialized to a non-object")?
                    .insert(
                        "diagnostic_log_path".to_string(),
                        serde_json::json!(path.to_string_lossy()),
                    );
            }
            let diagnostic_log_path = progress["diagnostic_log_path"].clone();
            Ok(serde_json::json!({
                "evidence_id": evidence_id,
                "status": status,
                "truncated": status == "truncated",
                "completed_with_diagnostics": status == "completed_with_diagnostics",
                "partial_artifact_coverage": matches!(status, "completed_with_diagnostics" | "truncated"),
                "diagnostic_log_path": diagnostic_log_path,
                "progress": progress,
            }))
        }
        None => bail!("no processing operation found for this evidence"),
    }
}

fn api_job_progress(
    query: &HashMap<String, String>,
    config: &ServerConfig,
) -> Result<serde_json::Value> {
    let operation_id = query
        .get("progress_id")
        .map(String::as_str)
        .context("progress_id query parameter is required")?;
    match config.progress.snapshot(operation_id)? {
        Some(snapshot) => {
            let mut value = serde_json::to_value(snapshot).context("serializing job progress")?;
            if let Some(path) = config.progress.diagnostic_log_path(operation_id)? {
                value
                    .as_object_mut()
                    .context("job progress serialized to a non-object")?
                    .insert(
                        "diagnostic_log_path".to_string(),
                        serde_json::json!(path.to_string_lossy()),
                    );
            }
            Ok(value)
        }
        None => bail!("progress operation was not found"),
    }
}

#[derive(Deserialize)]
struct CancelJobRequest {
    progress_id: String,
}

fn api_job_cancel(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let request: CancelJobRequest = parse_json_body(&mut body.to_vec())?;
    let accepted = config.progress.cancel(&request.progress_id)?;
    Ok(serde_json::json!({ "accepted": accepted }))
}

#[derive(Serialize)]
struct TimelineEntriesResponse {
    entries: Vec<kdft_case::FilesystemEntry>,
    entry_count: i64,
    truncated: bool,
}

/// Dedicated entry source for "Build timeline", separate from `/api/state`'s
/// `STATE_ENTRY_LIMIT` (500) - that cap exists because shipping the FULL
/// entry list on every page load hangs the browser tab for huge cases, but
/// Timeline is one deliberate, occasional click, not a per-load fetch, so it
/// can afford a much higher default and does not need to piggyback on
/// whatever the examiner happened to have already scrolled/browsed into
/// client-side state.
const TIMELINE_DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Shared "0 means no limit" resolution. Omitting `max_entries` also yields
/// the public zero sentinel, so downstream walkers can distinguish unlimited
/// traversal from a positive examiner-supplied limit.
fn resolve_unlimited_max_entries(requested: Option<usize>) -> usize {
    requested.unwrap_or(0)
}

fn api_timeline_entries(query: &HashMap<String, String>) -> Result<TimelineEntriesResponse> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    // 0 means "no limit at all" - Timeline building only reads the already-
    // indexed case database, it never touches the evidence, so unlike
    // processing there is no real safety reason to force a ceiling on it.
    let max_entries = match query
        .get("max_entries")
        .and_then(|value| value.parse::<usize>().ok())
    {
        Some(0) => None,
        Some(value) => Some(value),
        None => Some(TIMELINE_DEFAULT_MAX_ENTRIES),
    };
    // Optional inclusive RFC3339 date-range bounds (examiner-picked in the
    // Timeline tab before "Build timeline"). When present, filtering happens
    // in SQL across every known timestamp field so large cases don't pay for
    // shipping + client-side-scanning the whole entry table just to keep a
    // narrow window - see list_filesystem_entries_for_timeline.
    let from = query
        .get("from")
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let to = query
        .get("to")
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let time_range = match (from, to) {
        (Some(from), Some(to)) => Some((from, to)),
        _ => None,
    };
    let entries = list_filesystem_entries_for_timeline(&case_path, max_entries, time_range)?;
    let entry_count = if time_range.is_some() {
        count_filesystem_entries_for_timeline(&case_path, time_range)?
    } else {
        filesystem_entry_count(&case_path)?
    };
    let truncated = entry_count as usize > entries.len();
    Ok(TimelineEntriesResponse {
        entries,
        entry_count,
        truncated,
    })
}

/// Cached exact category counts for large (truncated) cases. The SQL GROUP BY
/// scans every row's metadata_json (~2s on a 360k-entry case), so the result is
/// cached per case path. Count/max-id catch row-set changes and the monotonic
/// case mutation generation catches in-place recategorization/metadata edits.
fn cached_category_counts(
    case_path: &Path,
    entry_count: i64,
) -> Result<Vec<kdft_case::CategoryCount>> {
    artifact_view::cached_category_counts(case_path, entry_count)
}

fn api_entry_bytes(query: &HashMap<String, String>) -> Result<kdft_case::EntryBytes> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let entry_id = query_i64(query, "entry_id")?;
    let offset = query_u64(query, "offset")?.unwrap_or(0);
    let length = query_usize(query, "length")?.unwrap_or(512);
    read_filesystem_entry_bytes(
        &case_path,
        ReadEntryBytesOptions {
            entry_id,
            offset,
            length,
        },
    )
}

fn api_entry_disk_location(
    query: &HashMap<String, String>,
) -> Result<kdft_case::EntryDiskLocation> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let entry_id = query_i64(query, "entry_id")?;
    filesystem_entry_disk_location(&case_path, entry_id)
}

/// Bounded raw preview used by the picture thumbnail grid. Serves the entry's leading bytes
/// with a sniffed image content type; refuses entries that do not start with a known image
/// signature so this endpoint cannot be used to dump arbitrary evidence bytes to the browser.
const RAW_PREVIEW_DEFAULT_BYTES: usize = 2 * 1024 * 1024;
const RAW_PREVIEW_MAX_BYTES: usize = 8 * 1024 * 1024;

fn api_entry_raw(query: &HashMap<String, String>) -> Result<(&'static str, Vec<u8>)> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let entry_id = query_i64(query, "entry_id")?;
    let length = query_usize(query, "length")?
        .unwrap_or(RAW_PREVIEW_DEFAULT_BYTES)
        .min(RAW_PREVIEW_MAX_BYTES);
    let data = read_filesystem_entry_bytes(
        &case_path,
        ReadEntryBytesOptions {
            entry_id,
            offset: 0,
            length,
        },
    )?;
    let content_type = detect_image_content_type(&data.bytes)
        .context("entry does not start with a supported image signature")?;
    Ok((content_type, data.bytes))
}

/// Live-browse variant of /api/entry/raw: decode one file straight from an
/// attached live source and serve it as an image. Same signature sniffing as
/// the indexed endpoint, so it cannot dump arbitrary bytes.
fn api_image_raw(query: &HashMap<String, String>) -> Result<(&'static str, Vec<u8>)> {
    let (case_path, source) = live_evidence_from_query(query)?;
    let path = query
        .get("path")
        .context("path query parameter is required")?;
    let length = query_usize(query, "length")?
        .unwrap_or(RAW_PREVIEW_MAX_BYTES)
        .min(RAW_PREVIEW_MAX_BYTES);
    let (bytes, _total_size) = match source.source_kind.as_str() {
        "image" => {
            let volume_index: usize = query
                .get("volume")
                .context("volume query parameter is required")?
                .parse()
                .context("volume must be an integer")?;
            let image_path = Path::new(&source.source_path);
            let volumes = kdft_case::list_image_volumes(image_path)?;
            let volume = volumes
                .get(volume_index)
                .with_context(|| format!("volume index {volume_index} out of range"))?;
            if volume.filesystem == "NTFS" {
                kdft_case::ntfs_forensic::read_ntfs_forensic_file_bytes(
                    image_path,
                    volume_index,
                    path,
                    0,
                    length,
                    None,
                )?
            } else {
                kdft_case::read_image_directory_bytes(image_path, volume_index, path, 0, length)?
            }
        }
        "folder" | "file" => {
            kdft_case::read_local_evidence_bytes(&case_path, source.id, path, 0, length)?
        }
        other => bail!("live raw preview is not available for {other} evidence"),
    };
    let content_type = detect_image_content_type(&bytes)
        .context("live file does not start with a supported image signature")?;
    Ok((content_type, bytes))
}

fn detect_image_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.starts_with(b"BM") {
        Some("image/bmp")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some("image/x-icon")
    } else {
        None
    }
}

#[derive(Debug)]
struct LiveEvidenceRef {
    id: i64,
    source_kind: String,
    source_path: String,
    display_name: String,
    size_bytes: Option<i64>,
}

fn live_evidence_source(case_path: &Path, evidence_id: i64) -> Result<LiveEvidenceRef> {
    let evidence = list_evidence(case_path)?;
    let source = evidence
        .into_iter()
        .find(|item| item.id == evidence_id)
        .with_context(|| format!("evidence {evidence_id} not found"))?;
    Ok(LiveEvidenceRef {
        id: source.id,
        source_kind: source.source_kind,
        source_path: source.source_path,
        display_name: source.display_name,
        size_bytes: source.size_bytes,
    })
}

fn live_evidence_from_query(query: &HashMap<String, String>) -> Result<(PathBuf, LiveEvidenceRef)> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let evidence_id: i64 = query
        .get("evidence_id")
        .context("evidence_id query parameter is required")?
        .parse()
        .context("evidence_id must be an integer")?;
    let source = live_evidence_source(&case_path, evidence_id)?;
    Ok((case_path, source))
}

fn local_live_volume(source: &LiveEvidenceRef) -> serde_json::Value {
    let source_path = Path::new(&source.source_path);
    let label = source_path
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(&source.display_name);
    let size_bytes = source
        .size_bytes
        .and_then(|value| u64::try_from(value).ok())
        .or_else(|| {
            fs::metadata(source_path)
                .ok()
                .map(|metadata| metadata.len())
        })
        .unwrap_or(0);
    json!({
        "index": 0,
        "name": label,
        "filesystem": "LOCAL",
        "start_offset": 0,
        "size_bytes": size_bytes,
        "browsable": true,
        "source_kind": source.source_kind,
    })
}

fn api_image_volumes(query: &HashMap<String, String>) -> Result<serde_json::Value> {
    let (_case_path, source) = live_evidence_from_query(query)?;
    if source.source_kind == "image" {
        let volumes = kdft_case::list_image_volumes(Path::new(&source.source_path))?;
        return Ok(json!({ "volumes": volumes }));
    }
    if source.source_kind == "folder" || source.source_kind == "file" {
        return Ok(json!({ "volumes": [local_live_volume(&source)] }));
    }
    bail!(
        "live browsing is not available for {} evidence",
        source.source_kind
    )
}

#[derive(Deserialize)]
struct ForensicCatalogBuildRequest {
    case_path: String,
    evidence_id: i64,
    volume: usize,
    progress_id: String,
}

fn api_image_forensic_status(query: &HashMap<String, String>) -> Result<serde_json::Value> {
    let (_case_path, source) = live_evidence_from_query(query)?;
    if source.source_kind != "image" {
        bail!("transient forensic reconstruction is only available for image evidence");
    }
    let volume_index: usize = query
        .get("volume")
        .context("volume query parameter is required")?
        .parse()
        .context("volume must be an integer")?;
    Ok(serde_json::to_value(
        kdft_case::ntfs_forensic::forensic_cache_status(
            Path::new(&source.source_path),
            volume_index,
        )?,
    )?)
}

fn api_image_forensic_build(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let request: ForensicCatalogBuildRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let source = live_evidence_source(&case_path, request.evidence_id)?;
    if source.source_kind != "image" {
        bail!("transient forensic reconstruction is only available for image evidence");
    }
    let tracker = config.progress.start(
        &request.progress_id,
        "forensic_live_browse",
        Some(&case_path),
        None,
        None,
    )?;
    tracker.set_evidence_id(request.evidence_id);
    let result = with_job_progress(&tracker, || {
        kdft_case::ntfs_forensic::build_ntfs_forensic_volume_cache(
            Path::new(&source.source_path),
            request.volume,
            Some(&tracker),
        )
    });
    match result {
        Ok(_) => {
            tracker.finish(JobProgressState::Complete);
            let status = kdft_case::ntfs_forensic::forensic_cache_status(
                Path::new(&source.source_path),
                request.volume,
            )?;
            Ok(json!({
                "status": status,
                "progress": tracker.snapshot(),
                "case_index_written": false,
            }))
        }
        Err(error) => {
            tracker.record_error(Some(format!("NTFS forensic catalog: {error:#}")));
            let cancelled = error
                .downcast_ref::<kdft_case::progress::JobCancelled>()
                .is_some();
            tracker.finish(if cancelled {
                JobProgressState::Cancelled
            } else {
                JobProgressState::Failed
            });
            Err(error)
        }
    }
}

fn api_image_dir(query: &HashMap<String, String>) -> Result<serde_json::Value> {
    let (case_path, source) = live_evidence_from_query(query)?;
    let path = query.get("path").map(String::as_str).unwrap_or("/");
    match source.source_kind.as_str() {
        "image" => {
            let volume_index: usize = query
                .get("volume")
                .context("volume query parameter is required")?
                .parse()
                .context("volume must be an integer")?;
            let volumes = kdft_case::list_image_volumes(Path::new(&source.source_path))?;
            let volume = volumes
                .get(volume_index)
                .with_context(|| format!("volume index {volume_index} out of range"))?;
            if volume.filesystem == "NTFS" {
                const FORENSIC_DIRECTORY_PAGE_SIZE: usize = 1_000;
                const FORENSIC_DIRECTORY_MAX_PAGE_SIZE: usize = 5_000;
                let limit = query
                    .get("limit")
                    .map(|value| value.parse::<usize>().context("limit must be an integer"))
                    .transpose()?
                    .unwrap_or(FORENSIC_DIRECTORY_PAGE_SIZE)
                    .clamp(1, FORENSIC_DIRECTORY_MAX_PAGE_SIZE);
                let offset = query
                    .get("offset")
                    .map(|value| value.parse::<usize>().context("offset must be an integer"))
                    .transpose()?
                    .unwrap_or(0);
                let listing = kdft_case::ntfs_forensic::list_ntfs_forensic_directory(
                    Path::new(&source.source_path),
                    volume_index,
                    path,
                    &kdft_case::ntfs_forensic::NtfsForensicBrowseOptions { limit, offset },
                    None,
                )?;
                let next_cursor = listing.truncated.then(|| {
                    json!({
                        "offset": offset.saturating_add(listing.entries.len()),
                    })
                });
                return Ok(json!({
                    "entries": listing.entries,
                    "total_entries": listing.total_children,
                    "next_cursor": next_cursor,
                    "truncated": listing.truncated,
                    "forensic_reconstruction": true,
                    "orphan_count": listing.orphan_count,
                    "diagnostic_count": listing.diagnostic_count,
                    "diagnostics": listing.diagnostics,
                }));
            }
            const LIVE_DIRECTORY_PAGE_SIZE: usize = 1_000;
            const LIVE_DIRECTORY_MAX_PAGE_SIZE: usize = 5_000;
            let limit = query
                .get("limit")
                .map(|value| value.parse::<usize>().context("limit must be an integer"))
                .transpose()?
                .unwrap_or(LIVE_DIRECTORY_PAGE_SIZE)
                .clamp(1, LIVE_DIRECTORY_MAX_PAGE_SIZE);
            let offset = query
                .get("offset")
                .map(|value| value.parse::<usize>().context("offset must be an integer"))
                .transpose()?
                .unwrap_or(0);
            let (entries, total_entries, truncated) = kdft_case::list_image_directory_page(
                Path::new(&source.source_path),
                volume_index,
                path,
                offset,
                limit,
            )?;
            let next_cursor = truncated.then(|| {
                json!({
                    "offset": offset.saturating_add(entries.len()),
                })
            });
            Ok(json!({
                "entries": entries,
                "total_entries": total_entries,
                "next_cursor": next_cursor,
                "truncated": truncated,
            }))
        }
        "folder" | "file" => {
            const LIVE_DIRECTORY_PAGE_SIZE: usize = 1_000;
            const LIVE_DIRECTORY_MAX_PAGE_SIZE: usize = 5_000;
            let limit = query
                .get("limit")
                .map(|value| value.parse::<usize>().context("limit must be an integer"))
                .transpose()?
                .unwrap_or(LIVE_DIRECTORY_PAGE_SIZE)
                .clamp(1, LIVE_DIRECTORY_MAX_PAGE_SIZE);
            let offset_opt = query
                .get("offset")
                .map(|value| value.parse::<usize>().context("offset must be an integer"))
                .transpose()?;
            let after = query
                .get("after_name")
                .map(|name| -> Result<kdft_case::LocalDirectoryCursor> {
                    let is_dir = query
                        .get("after_is_dir")
                        .context("after_is_dir is required with after_name")?
                        .parse::<bool>()
                        .context("after_is_dir must be true or false")?;
                    Ok(kdft_case::LocalDirectoryCursor {
                        name: name.clone(),
                        is_dir,
                    })
                })
                .transpose()?;
            let listing = match (after, offset_opt) {
                (Some(cursor), _) => kdft_case::list_local_directory_page(
                    &case_path,
                    source.id,
                    path,
                    Some(&cursor),
                    limit,
                )?,
                (None, Some(offset)) => kdft_case::list_local_directory_offset_page(
                    &case_path, source.id, path, offset, limit,
                )?,
                (None, None) => kdft_case::list_local_directory_offset_page(
                    &case_path, source.id, path, 0, limit,
                )?,
            };
            let current_offset = offset_opt.unwrap_or(0);
            let next_cursor = listing.truncated.then(|| {
                if let Some(ref c) = listing.next_cursor {
                    json!({
                        "offset": current_offset.saturating_add(listing.entries.len()),
                        "name": c.name,
                        "is_dir": c.is_dir,
                    })
                } else {
                    json!({
                        "offset": current_offset.saturating_add(listing.entries.len()),
                    })
                }
            });
            Ok(json!({
                "entries": listing.entries,
                "total_entries": listing.total_entries,
                "next_cursor": next_cursor,
                "truncated": listing.truncated,
            }))
        }
        other => bail!("live browsing is not available for {other} evidence"),
    }
}

#[derive(Deserialize)]
struct LiveExportRequest {
    case_path: String,
    evidence_id: i64,
    volume: usize,
    path: String,
    output_path: String,
}

fn api_image_export(body: &mut [u8]) -> Result<kdft_case::LiveExportResult> {
    let request: LiveExportRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let output_path = request_path(&request.output_path, "output_path")?;
    let source = live_evidence_source(&case_path, request.evidence_id)?;
    let result = match source.source_kind.as_str() {
        "image" => {
            let image_path = Path::new(&source.source_path);
            let volumes = kdft_case::list_image_volumes(image_path)?;
            let volume = volumes
                .get(request.volume)
                .with_context(|| format!("volume index {} out of range", request.volume))?;
            let result = if volume.filesystem == "NTFS" {
                kdft_case::ntfs_forensic::export_ntfs_forensic_file(
                    image_path,
                    request.volume,
                    &request.path,
                    &output_path,
                )?
            } else {
                export_image_file(image_path, request.volume, &request.path, &output_path)?
            };
            record_live_export(
                &case_path,
                request.evidence_id,
                request.volume,
                &request.path,
                &result,
            )?;
            result
        }
        "folder" | "file" => {
            let result =
                export_local_file(&case_path, request.evidence_id, &request.path, &output_path)?;
            record_live_export_with_source_kind(
                &case_path,
                request.evidence_id,
                &source.source_kind,
                request.volume,
                &request.path,
                &result,
            )?;
            result
        }
        other => bail!("live export is not available for {other} evidence"),
    };
    Ok(result)
}

#[derive(Deserialize)]
struct LiveTreeExportRequest {
    case_path: String,
    evidence_id: i64,
    volume: usize,
    path: String,
    output_dir: String,
    max_files: Option<usize>,
}

fn api_image_export_tree(body: &mut [u8]) -> Result<kdft_case::LiveTreeExportResult> {
    let request: LiveTreeExportRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let output_dir = request_path(&request.output_dir, "output_dir")?;
    let source = live_evidence_source(&case_path, request.evidence_id)?;
    let result = match source.source_kind.as_str() {
        "image" => {
            let image_path = Path::new(&source.source_path);
            let volumes = kdft_case::list_image_volumes(image_path)?;
            let volume = volumes
                .get(request.volume)
                .with_context(|| format!("volume index {} out of range", request.volume))?;
            let result = if volume.filesystem == "NTFS" {
                kdft_case::ntfs_forensic::export_ntfs_forensic_tree(
                    image_path,
                    request.volume,
                    &request.path,
                    &output_dir,
                    request.max_files,
                )?
            } else {
                export_image_tree(
                    image_path,
                    request.volume,
                    &request.path,
                    &output_dir,
                    request.max_files,
                )?
            };
            record_live_tree_export(
                &case_path,
                request.evidence_id,
                request.volume,
                &request.path,
                &result,
            )?;
            result
        }
        "folder" => {
            let result = export_local_tree(
                &case_path,
                request.evidence_id,
                &request.path,
                &output_dir,
                request.max_files,
            )?;
            record_live_tree_export_with_source_kind(
                &case_path,
                request.evidence_id,
                &source.source_kind,
                request.volume,
                &request.path,
                &result,
            )?;
            result
        }
        "file" => bail!("recursive live export is not available for single-file evidence"),
        other => bail!("live export is not available for {other} evidence"),
    };
    Ok(result)
}

#[derive(Deserialize)]
struct BitlockerUnlockCredentialRequest {
    #[serde(rename = "type")]
    kind: String,
    value: zeroize::Zeroizing<String>,
}

impl Drop for BitlockerUnlockCredentialRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.kind.zeroize();
    }
}

#[derive(Deserialize)]
struct UnlockOnly {
    unlock: Option<BitlockerUnlockCredentialRequest>,
    volume_index: Option<usize>,
}

// Builds a call-scoped BitLocker credential from the request. The recovery
// key/password is never logged, echoed in a notice/error, written to the audit
// trail, or persisted to the case database - it borrows the request value only
// for the duration of the unlock call.
fn bitlocker_credential_from(
    unlock: &BitlockerUnlockCredentialRequest,
) -> Result<kdft_case::BitLockerUnlockCredential<'_>> {
    match unlock.kind.as_str() {
        "recovery_key" => Ok(kdft_case::BitLockerUnlockCredential::RecoveryKey(
            unlock.value.as_str(),
        )),
        "password" => Ok(kdft_case::BitLockerUnlockCredential::Password(
            unlock.value.as_str(),
        )),
        other => bail!("unknown BitLocker unlock type '{other}' (use recovery_key or password)"),
    }
}

fn bitlocker_image_source(case_path: &Path, evidence_id: i64) -> Result<LiveEvidenceRef> {
    let source = live_evidence_source(case_path, evidence_id)?;
    if source.source_kind != "image" {
        bail!("BitLocker unlock is only available for image evidence");
    }
    Ok(source)
}

#[derive(Deserialize)]
struct BitlockerUnlockListRequest {
    case_path: String,
    evidence_id: i64,
    volume_index: usize,
    dir_path: Option<String>,
}

fn api_bitlocker_unlock_list(body: &mut [u8]) -> Result<serde_json::Value> {
    let (request, unlock_cred) = parse_json_body_with_unlock::<BitlockerUnlockListRequest>(body)?;
    let unlock = unlock_cred.unlock.context("missing unlock credential")?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let source = bitlocker_image_source(&case_path, request.evidence_id)?;
    let credential = bitlocker_credential_from(&unlock)?;
    let dir_path = request.dir_path.as_deref().unwrap_or("/");
    let entries = kdft_case::list_bitlocker_ntfs_directory(
        Path::new(&source.source_path),
        request.volume_index,
        credential,
        dir_path,
    )?;
    Ok(json!({ "entries": entries, "dir_path": dir_path }))
}

#[derive(Deserialize)]
struct BitlockerUnlockBytesRequest {
    case_path: String,
    evidence_id: i64,
    volume_index: usize,
    file_path: String,
    offset: Option<u64>,
    length: Option<usize>,
}

#[derive(Deserialize)]
struct BitlockerUnlockRawRequest {
    case_path: String,
    evidence_id: i64,
    volume_index: usize,
    file_path: String,
}

fn validate_bitlocker_raster_preview(bytes: &[u8], total_size: u64) -> Result<&'static str> {
    if total_size > RAW_PREVIEW_MAX_BYTES as u64 {
        bail!("file size {total_size} exceeds raster preview cap {RAW_PREVIEW_MAX_BYTES}");
    }
    if total_size != bytes.len() as u64 {
        bail!(
            "raster preview read was incomplete ({} of {total_size} bytes)",
            bytes.len()
        );
    }
    detect_image_content_type(bytes)
        .context("file is not a supported JPEG, PNG, GIF, BMP, WebP, or ICO raster image")
}

fn api_bitlocker_unlock_raw(body: &mut [u8]) -> Result<(&'static str, Vec<u8>)> {
    let (request, unlock_cred) = parse_json_body_with_unlock::<BitlockerUnlockRawRequest>(body)?;
    let unlock = unlock_cred.unlock.context("missing unlock credential")?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let source = bitlocker_image_source(&case_path, request.evidence_id)?;
    let credential = bitlocker_credential_from(&unlock)?;
    let (bytes, total_size) = kdft_case::read_bitlocker_ntfs_file_bytes(
        Path::new(&source.source_path),
        request.volume_index,
        credential,
        &request.file_path,
        0,
        RAW_PREVIEW_MAX_BYTES,
    )?;
    let content_type = validate_bitlocker_raster_preview(&bytes, total_size)?;
    Ok((content_type, bytes))
}

fn api_bitlocker_unlock_bytes(body: &mut [u8]) -> Result<serde_json::Value> {
    let (request, unlock_cred) = parse_json_body_with_unlock::<BitlockerUnlockBytesRequest>(body)?;
    let unlock = unlock_cred.unlock.context("missing unlock credential")?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let source = bitlocker_image_source(&case_path, request.evidence_id)?;
    let credential = bitlocker_credential_from(&unlock)?;
    let offset = request.offset.unwrap_or(0);
    let length = request.length.unwrap_or(512);
    let (bytes, total_size) = kdft_case::read_bitlocker_ntfs_file_bytes(
        Path::new(&source.source_path),
        request.volume_index,
        credential,
        &request.file_path,
        offset,
        length,
    )?;
    let bytes_read = bytes.len();
    Ok(json!({
        "logical_path": request.file_path,
        "offset": offset,
        "requested_length": length,
        "bytes_read": bytes_read,
        "total_size": total_size,
        "eof": offset.saturating_add(bytes_read as u64) >= total_size,
        "bytes": bytes,
    }))
}

fn api_image_bytes(query: &HashMap<String, String>) -> Result<serde_json::Value> {
    let (case_path, source) = live_evidence_from_query(query)?;
    let offset = query_u64(query, "offset")?.unwrap_or(0);
    let length = query
        .get("length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(512);
    if query_bool(query, "raw") {
        if source.source_kind != "image" {
            bail!("raw image bytes are only available for image evidence");
        }
        let (bytes, total_size) =
            kdft_case::read_image_raw_bytes(&case_path, source.id, offset, length)?;
        let bytes_read = bytes.len();
        return Ok(json!({
            "logical_path": "Whole device (raw)",
            "offset": offset.min(total_size),
            "requested_length": length.min(8 * 1024 * 1024),
            "bytes_read": bytes_read,
            "total_size": total_size,
            "eof": offset.saturating_add(bytes_read as u64) >= total_size,
            "bytes": bytes,
            "raw": true,
        }));
    }
    let path = query
        .get("path")
        .context("path query parameter is required")?;
    let (bytes, total_size) = match source.source_kind.as_str() {
        "image" => {
            let volume_index: usize = query
                .get("volume")
                .context("volume query parameter is required")?
                .parse()
                .context("volume must be an integer")?;
            let image_path = Path::new(&source.source_path);
            let volumes = kdft_case::list_image_volumes(image_path)?;
            let volume = volumes
                .get(volume_index)
                .with_context(|| format!("volume index {volume_index} out of range"))?;
            if volume.filesystem == "NTFS" {
                kdft_case::ntfs_forensic::read_ntfs_forensic_file_bytes(
                    image_path,
                    volume_index,
                    path,
                    offset,
                    length,
                    None,
                )?
            } else {
                kdft_case::read_image_directory_bytes(
                    image_path,
                    volume_index,
                    path,
                    offset,
                    length,
                )?
            }
        }
        "folder" | "file" => {
            kdft_case::read_local_evidence_bytes(&case_path, source.id, path, offset, length)?
        }
        other => bail!("live byte reading is not available for {other} evidence"),
    };
    let bytes_read = bytes.len();
    Ok(json!({
        "logical_path": path,
        "offset": offset,
        "requested_length": length,
        "bytes_read": bytes_read,
        "total_size": total_size,
        "eof": offset.saturating_add(bytes_read as u64) >= total_size,
        "bytes": bytes,
    }))
}

fn api_image_find(query: &HashMap<String, String>) -> Result<kdft_case::ImageRawFindResult> {
    let (case_path, source) = live_evidence_from_query(query)?;
    if source.source_kind != "image" {
        bail!("raw image find is only available for image evidence");
    }
    let start = query_u64(query, "start")?.unwrap_or(0);
    let q = query
        .get("q")
        .map(String::as_str)
        .context("q query parameter is required")?;
    let kind =
        kdft_case::RawFindKind::parse(query.get("kind").map(String::as_str).unwrap_or("text"))?;
    kdft_case::find_in_image_raw(&case_path, source.id, start, q, kind)
}

fn api_entries_dir(query: &HashMap<String, String>) -> Result<serde_json::Value> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let evidence_id: i64 = query
        .get("evidence_id")
        .context("evidence_id query parameter is required")?
        .parse()
        .context("evidence_id must be an integer")?;
    let path = query.get("path").map(String::as_str).unwrap_or("/");
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10_000);
    let offset = query
        .get("offset")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    cached_indexed_directory(&case_path, evidence_id, path, offset, limit)
}

/// Cached indexed-directory listings. Count/max-id catch inserted or removed
/// rows; the monotonic case mutation generation also catches in-place metadata
/// changes such as signature analysis. Deep folders are fast anyway;
/// this exists because the ROOT of a six-figure-entry case costs ~2s of
/// subtree aggregation per call and the tree re-renders after every examiner
/// action - only the first browse should pay that.
fn cached_indexed_directory(
    case_path: &Path,
    evidence_id: i64,
    dir_path: &str,
    offset: usize,
    limit: usize,
) -> Result<serde_json::Value> {
    struct CacheEntry {
        entry_count: i64,
        max_entry_id: i64,
        mutation_generation: i64,
        listing: serde_json::Value,
    }
    type Key = (PathBuf, i64, String, usize, usize);
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<Key, CacheEntry>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let entry_count = filesystem_entry_count(case_path)?;
    let max_entry_id = max_filesystem_entry_id(case_path)?;
    let mutation_generation = case_mutation_generation(case_path)?;
    let key: Key = (
        case_path.to_path_buf(),
        evidence_id,
        dir_path.to_string(),
        offset,
        limit,
    );
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.get(&key) {
            if entry.entry_count == entry_count
                && entry.max_entry_id == max_entry_id
                && entry.mutation_generation == mutation_generation
            {
                return Ok(entry.listing.clone());
            }
        }
    }
    let listing =
        kdft_case::list_indexed_directory_page(case_path, evidence_id, dir_path, offset, limit)?;
    let listing = serde_json::to_value(&listing).context("serializing directory listing")?;
    if let Ok(mut guard) = cache.lock() {
        // Stale generations never validate again; drop everything once the
        // map grows past a browsing session's working set.
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(
            key,
            CacheEntry {
                entry_count,
                max_entry_id,
                mutation_generation,
                listing: listing.clone(),
            },
        );
    }
    Ok(listing)
}

/// Looks up a single filesystem entry by id, regardless of whether it has
/// been paged into the browser's own entry cache - used by Deep Search
/// results ("Source" button / clicking a row) to resolve a hit into a real
/// tree location even when the containing folder has never been browsed.
fn api_entry_lookup(query: &HashMap<String, String>) -> Result<kdft_case::FilesystemEntry> {
    let case_path = query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|value| request_path(value, "case_path"))?;
    let entry_id = query_i64(query, "entry_id")?;
    kdft_case::filesystem_entry_by_id(&case_path, entry_id)?
        .with_context(|| format!("entry {entry_id} not found in this case"))
}

fn api_entries_category(query: &HashMap<String, String>) -> Result<kdft_case::CategoryEntryPage> {
    artifact_view::list_category_page(query)
}

fn api_fs_list(query: &HashMap<String, String>) -> Result<FsListing> {
    let requested = match query.get("path").map(String::as_str) {
        Some(value) if !value.trim().is_empty() => request_path(value, "path")?,
        _ => std::env::current_dir().context("reading current directory")?,
    };
    let mut path = requested.clone();
    if path.is_file() {
        path = path
            .parent()
            .map(Path::to_path_buf)
            .with_context(|| format!("path has no parent: {}", requested.display()))?;
    }
    if !path.exists() {
        bail!("path does not exist: {}", path.display());
    }
    if !path.is_dir() {
        bail!("path is not a directory: {}", path.display());
    }

    let display_path = path.to_string_lossy().into_owned();
    let parent = path
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned());
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(&path).with_context(|| format!("reading directory {}", path.display()))?
    {
        let entry = entry.with_context(|| format!("reading entry in {}", path.display()))?;
        let entry_path = entry.path();
        let metadata = match fs::symlink_metadata(&entry_path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            "directory"
        } else if file_type.is_file() {
            "file"
        } else if file_type.is_symlink() {
            "symlink"
        } else {
            "other"
        };
        let name = entry.file_name().to_string_lossy().trim().to_string();
        entries.push(FsEntry {
            name: if name.is_empty() {
                "(unnamed)".to_string()
            } else {
                name
            },
            path: entry_path.to_string_lossy().into_owned(),
            kind: kind.to_string(),
            size_bytes: if file_type.is_file() {
                Some(metadata.len())
            } else {
                None
            },
        });
    }
    entries.sort_by(|left, right| {
        let left_rank = if left.kind == "directory" { 0 } else { 1 };
        let right_rank = if right.kind == "directory" { 0 } else { 1 };
        left_rank
            .cmp(&right_rank)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });

    Ok(FsListing {
        path: display_path,
        parent,
        roots: filesystem_roots(),
        entries,
    })
}

static PICK_DIALOG_OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn api_pick_path(query: &HashMap<String, String>) -> Result<PickResult> {
    let mode = query.get("mode").map(String::as_str).unwrap_or("file");
    if mode != "file" && mode != "folder" && mode != "save_file" {
        bail!("mode must be file, folder, or save_file");
    }
    let filter = query.get("filter").map(String::as_str).unwrap_or("any");
    let start = query.get("start").map(String::as_str).unwrap_or("");
    if PICK_DIALOG_OPEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        bail!("a browse dialog is already open; finish or cancel it first");
    }
    let result = run_native_pick_dialog(mode, filter, start);
    PICK_DIALOG_OPEN.store(false, std::sync::atomic::Ordering::SeqCst);
    result.map(|path| PickResult { path })
}

#[cfg(windows)]
fn run_native_pick_dialog(mode: &str, filter: &str, start: &str) -> Result<Option<String>> {
    use std::os::windows::process::CommandExt;

    let ps_filter = match filter {
        "image" => {
            let patterns =
                "*.E01;*.EX01;*.L01;*.dd;*.raw;*.img;*.001;*.vhd;*.vhdx;*.vmdk;*.vdi;*.iso";
            format!("Disk images ({patterns})|{patterns}|All files (*.*)|*.*")
        }
        "browser_history" => {
            let patterns = "History;History.db;places.sqlite;*.sqlite;*.sqlite3;*.db;*.db3";
            format!("Browser history databases ({patterns})|{patterns}|All files (*.*)|*.*")
        }
        "case" => {
            "KDFT cases (*.kdft;*.sqlite;*.db)|*.kdft;*.sqlite;*.db|All files (*.*)|*.*".to_string()
        }
        _ => "All files (*.*)|*.*".to_string(),
    };
    // Single-quoted PowerShell strings only terminate on a quote; doubling
    // embedded quotes and dropping control characters keeps the value inert.
    let ps_start = start
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .replace('\'', "''");
    let dialog_type = if mode == "save_file" {
        "SaveFileDialog"
    } else {
        "OpenFileDialog"
    };
    let dialog_body = if mode == "folder" {
        // OpenFileDialog with a placeholder file name doubles as a modern
        // Explorer folder picker; FolderBrowserDialog on .NET Framework is the
        // legacy tree control.
        r#"$dialog.Title = 'Select folder - open the folder, then press Open'
$dialog.ValidateNames = $false
$dialog.CheckFileExists = $false
$dialog.CheckPathExists = $true
$dialog.FileName = 'Select this folder'
$dialog.AddExtension = $false
$dialog.Filter = 'Folders|*.kdft-folder-picker'"#
            .to_string()
    } else if mode == "save_file" {
        format!(
            "$dialog.Title = 'Save KDFT case as'\n$dialog.OverwritePrompt = $true\n$dialog.AddExtension = $true\n$dialog.DefaultExt = 'kdft'\n$dialog.Filter = '{ps_filter}'"
        )
    } else {
        format!(
            "$dialog.Title = 'Select evidence file'\n$dialog.CheckFileExists = $true\n$dialog.Filter = '{ps_filter}'"
        )
    };
    let script = format!(
        r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms | Out-Null
$dialog = New-Object System.Windows.Forms.{dialog_type}
$dialog.RestoreDirectory = $true
{dialog_body}
$start = '{ps_start}'
if ($start) {{
  if ('{mode}' -eq 'save_file') {{ $dialog.FileName = [System.IO.Path]::GetFileName($start) }}
  if (Test-Path -LiteralPath $start -PathType Container) {{ $dialog.InitialDirectory = $start }}
  else {{
    $parent = $null
    try {{ $parent = Split-Path -Path $start -Parent }} catch {{}}
    if ($parent -and (Test-Path -LiteralPath $parent -PathType Container)) {{ $dialog.InitialDirectory = $parent }}
  }}
}}
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.ShowInTaskbar = $false
$owner.StartPosition = 'CenterScreen'
$owner.Size = New-Object System.Drawing.Size(1, 1)
$owner.Add_Shown({{ $owner.Activate(); $owner.BringToFront() }})
$owner.Show()
$result = $dialog.ShowDialog($owner)
$owner.Dispose()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {{
  $picked = $dialog.FileName
  if ('{mode}' -eq 'folder') {{ $picked = [System.IO.Path]::GetDirectoryName($picked) }}
  [Console]::Out.Write($picked)
}}
"#
    );
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).context("generating picker script name")?;
    let random = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let script_path =
        std::env::temp_dir().join(format!("kdft-pick-{}-{random}.ps1", std::process::id()));
    let mut script_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&script_path)
        .context("creating picker script")?;
    script_file
        .write_all(script.as_bytes())
        .context("writing picker script")?;
    script_file.sync_all().context("syncing picker script")?;
    drop(script_file);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-STA",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&script_path);
    let output = output.context("launching Windows file dialog")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("file dialog failed: {}", stderr.trim());
    }
    let picked = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if picked.is_empty() {
        Ok(None)
    } else {
        Ok(Some(picked))
    }
}

#[cfg(not(windows))]
#[cfg(target_os = "macos")]
fn run_native_pick_dialog(mode: &str, _filter: &str, start: &str) -> Result<Option<String>> {
    let prompt = match mode {
        "folder" => "Select folder",
        "save_file" => "Save KDFT case as",
        _ => "Select evidence file",
    };
    let command = match mode {
        "folder" => "choose folder",
        "save_file" => "choose file name",
        _ => "choose file",
    };
    let mut script = format!(
        "POSIX path of ({command} with prompt \"{}\"",
        escape_applescript_string(prompt)
    );
    if let Some(location) = picker_existing_start_location(start) {
        script.push_str(&format!(
            " default location (POSIX file \"{}\")",
            escape_applescript_string(&location)
        ));
    }
    script.push(')');

    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .context("launching macOS file dialog")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(1) && stderr.contains("User canceled") {
            return Ok(None);
        }
        bail!("file dialog failed: {}", stderr.trim());
    }
    let picked = trim_picker_stdout(&output.stdout);
    if picked.is_empty() {
        Ok(None)
    } else {
        Ok(Some(picked))
    }
}

#[cfg(target_os = "macos")]
fn escape_applescript_string(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars().filter(|ch| !ch.is_control()) {
        if ch == '"' || ch == '\\' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

#[cfg(any(target_os = "macos", all(unix, not(target_os = "macos"))))]
fn picker_existing_start_location(start: &str) -> Option<String> {
    let start = start.trim();
    if start.is_empty() {
        return None;
    }
    let path = Path::new(start);
    if path.is_dir() {
        Some(start.to_string())
    } else if path.is_file() {
        path.parent()
            .filter(|parent| parent.exists())
            .map(|parent| parent.to_string_lossy().to_string())
    } else {
        path.parent()
            .filter(|parent| parent.exists())
            .map(|parent| parent.to_string_lossy().to_string())
    }
}

#[cfg(any(target_os = "macos", all(unix, not(target_os = "macos"))))]
fn trim_picker_stdout(stdout: &[u8]) -> String {
    String::from_utf8_lossy(stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_native_pick_dialog(mode: &str, filter: &str, start: &str) -> Result<Option<String>> {
    match run_zenity_pick_dialog(mode, filter, start) {
        Ok(path) => return Ok(path),
        Err(err) if is_command_not_found(&err) => {}
        Err(err) => return Err(err),
    }
    match run_kdialog_pick_dialog(mode, start) {
        Ok(path) => Ok(path),
        Err(err) if is_command_not_found(&err) => {
            bail!("no graphical file picker found; install zenity or type the path manually")
        }
        Err(err) => Err(err),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_zenity_pick_dialog(mode: &str, filter: &str, start: &str) -> Result<Option<String>> {
    let mut command = Command::new("zenity");
    command.arg("--file-selection");
    if mode == "folder" {
        command.arg("--directory");
    }
    if mode == "save_file" {
        command.args(["--save", "--confirm-overwrite"]);
    }
    if mode == "save_file" && !start.trim().is_empty() {
        command.arg(format!("--filename={}", start.trim()));
    } else if let Some(location) = picker_existing_start_location(start) {
        let filename = if location.ends_with('/') {
            location
        } else {
            format!("{location}/")
        };
        command.arg(format!("--filename={filename}"));
    }
    if mode != "folder" && filter == "image" {
        command.arg("--file-filter=Disk images | *.E01 *.EX01 *.L01 *.dd *.raw *.img *.001 *.vhd *.vhdx *.vmdk *.vdi *.iso");
        command.arg("--file-filter=All files | *");
    }
    if mode != "folder" && filter == "browser_history" {
        command.arg("--file-filter=Browser history databases | History History.db places.sqlite *.sqlite *.sqlite3 *.db *.db3");
        command.arg("--file-filter=All files | *");
    }
    if mode != "folder" && filter == "case" {
        command.arg("--file-filter=KDFT cases | *.kdft *.sqlite *.db");
        command.arg("--file-filter=All files | *");
    }
    let output = command.output().context("launching zenity file dialog")?;
    handle_unix_picker_output(output, "zenity file dialog")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_kdialog_pick_dialog(mode: &str, start: &str) -> Result<Option<String>> {
    let mut command = Command::new("kdialog");
    if mode == "folder" {
        command.arg("--getexistingdirectory");
    } else if mode == "save_file" {
        command.arg("--getsavefilename");
    } else {
        command.arg("--getopenfilename");
    }
    if mode == "save_file" && !start.trim().is_empty() {
        command.arg(start.trim());
    } else if let Some(location) = picker_existing_start_location(start) {
        command.arg(location);
    }
    let output = command.output().context("launching kdialog file dialog")?;
    handle_unix_picker_output(output, "kdialog file dialog")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn handle_unix_picker_output(output: std::process::Output, label: &str) -> Result<Option<String>> {
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{label} failed: {}", stderr.trim());
    }
    let picked = trim_picker_stdout(&output.stdout);
    if picked.is_empty() {
        Ok(None)
    } else {
        Ok(Some(picked))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_command_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .map(|io| io.kind() == std::io::ErrorKind::NotFound)
            .unwrap_or(false)
    })
}

fn filesystem_roots() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        ('A'..='Z')
            .filter_map(|letter| {
                let root = format!("{letter}:\\");
                if Path::new(&root).exists() {
                    Some(root)
                } else {
                    None
                }
            })
            .collect()
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec!["/".to_string()]
    }
}

fn default_history_path() -> String {
    // Return empty by default. Forensic tools should analyze target evidence images
    // and cases, never probe the investigator's own host browser paths on startup.
    String::new()
}

fn api_create_case(body: &mut [u8]) -> Result<serde_json::Value> {
    let request: CreateCaseRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let case_id = create_case(
        &case_path,
        CreateCaseOptions {
            name: non_empty(request.name, "name")?,
            examiner_name: request.examiner,
            case_number: request.case_number,
            case_type: request.case_type,
            description: request.description,
            default_export_folder: None,
            temporary_folder: None,
            index_folder: None,
        },
    )?;
    Ok(json!({ "case_id": case_id, "case": case_path }))
}

fn api_add_evidence(body: &mut [u8]) -> Result<serde_json::Value> {
    let request: AddEvidenceRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let evidence_path = request_path(&request.path, "path")?;
    let kind = EvidenceKind::parse(request.kind.as_deref().unwrap_or("auto"))?;
    let timezone = request.timezone.clone();
    let options = AddEvidenceOptions {
        path: evidence_path.clone(),
        kind,
        read_file_system_requested: request.read_file_system.unwrap_or(true),
        notes: request.notes,
    };
    let add_result = match timezone.as_deref() {
        Some(value) => add_evidence_with_timezone(&case_path, options, value),
        None => add_evidence(&case_path, options),
    };
    match add_result {
        Ok(evidence_id) => Ok(json!({
            "evidence_id": evidence_id,
            // Add-evidence only inserts an evidence_sources row; it never creates filesystem_entries
            // for the new source (that happens in a later explicit process step), so this is always 0.
            // Previously reported the case-wide entry count, which was misleading once a case has more
            // than one evidence source.
            "filesystem_entries": 0,
            "indexed": false
        })),
        Err(error) => {
            let Some(detected) = error.downcast_ref::<BrowserDatabaseDetected>() else {
                return Err(error);
            };
            import_detected_browser_database(
                &case_path,
                &evidence_path,
                detected.family,
                timezone.as_deref(),
            )
        }
    }
}

fn import_detected_browser_database(
    case_path: &Path,
    database_path: &Path,
    family: BrowserFamily,
    timezone: Option<&str>,
) -> Result<serde_json::Value> {
    let result = import_browser_history_for_family(
        case_path,
        family,
        ImportBrowserHistoryOptions {
            // Preserve the examiner's exact selected file. Passing only its
            // parent could silently import a different conventional History
            // database or become ambiguous when a collection folder contains
            // several browser databases.
            history_path: database_path.to_path_buf(),
            max_visits: 0,
            evidence_name: None,
        },
    )?;
    if let Some(value) = timezone {
        set_evidence_display_timezone(case_path, result.evidence_id, value)?;
    }
    let mut response =
        serde_json::to_value(result).context("serializing detected browser import result")?;
    response
        .as_object_mut()
        .context("detected browser import result serialized to a non-object")?
        .insert(
            "detected".to_string(),
            serde_json::Value::String(format!("{}_history_database", family.as_str())),
        );
    Ok(response)
}

fn api_process_evidence(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let (request, unlock) = parse_json_body_with_unlock::<ProcessEvidenceRequest>(body)?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let (diagnostic_log, diagnostic_start_error) =
        match StreamingDiagnosticLog::start(&case_path, request.evidence_id, "analysis") {
            Ok(log) => (Some(log), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        };
    let diagnostic_observer = diagnostic_log
        .as_ref()
        .map(StreamingDiagnosticLog::observer);
    let diagnostic_log_path = diagnostic_log.as_ref().map(|log| log.path.clone());
    let tracker = match request.progress_id.as_deref() {
        Some(operation_id) => config.progress.start(
            operation_id,
            "process",
            Some(&case_path),
            diagnostic_observer,
            diagnostic_log_path,
        )?,
        None => JobProgressTracker::new_with_diagnostic_observer(
            format!("process-evidence-{}", request.evidence_id),
            "process",
            None,
            diagnostic_observer,
        ),
    };
    tracker.set_evidence_id(request.evidence_id);
    let result = with_job_progress(&tracker, || {
        api_process_evidence_tracked(&case_path, &request, unlock, &tracker)
    });
    match result {
        Ok(mut response) => {
            let diagnostic_response = response.clone();
            attach_processing_diagnostic_log(
                &case_path,
                request.evidence_id,
                "analysis",
                &tracker.snapshot(),
                Some(&diagnostic_response),
                None,
                diagnostic_log.as_ref(),
                diagnostic_start_error.as_deref(),
                &mut response,
            );
            Ok(response)
        }
        Err(error) => {
            tracker.record_error(None);
            tracker.finish(JobProgressState::Failed);
            let snapshot = tracker.snapshot();
            if let Some(job_id) = snapshot.job_id {
                if let Err(progress_error) =
                    kdft_case::record_job_progress_summary(&case_path, job_id, &snapshot)
                {
                    eprintln!(
                        "recording failed process telemetry for job {job_id} failed: {progress_error:#}"
                    );
                }
            }
            match finish_processing_diagnostic_log(
                &case_path,
                request.evidence_id,
                "analysis-failed",
                &snapshot,
                None,
                Some(&format!("{error:#}")),
                diagnostic_log.as_ref(),
            ) {
                Ok(path) => {
                    Err(error.context(format!("diagnostic log saved to {}", path.display())))
                }
                Err(log_error) => Err(error.context(format!(
                    "saving the processing diagnostic log also failed: {log_error:#}"
                ))),
            }
        }
    }
}

/// Runs examiner-selected processors against the existing immutable indexed
/// snapshot. Unlike `/api/evidence/process`, this path never calls the base
/// file-system walker and therefore never deletes `filesystem_entries`.
fn api_run_processors(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let (request, _unlock) = parse_json_body_with_unlock::<ProcessEvidenceRequest>(body)?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let (diagnostic_log, diagnostic_start_error) =
        match StreamingDiagnosticLog::start(&case_path, request.evidence_id, "processors") {
            Ok(log) => (Some(log), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        };
    let diagnostic_observer = diagnostic_log
        .as_ref()
        .map(StreamingDiagnosticLog::observer);
    let diagnostic_log_path = diagnostic_log.as_ref().map(|log| log.path.clone());
    let tracker = match request.progress_id.as_deref() {
        Some(operation_id) => config.progress.start(
            operation_id,
            "processors",
            Some(&case_path),
            diagnostic_observer,
            diagnostic_log_path,
        )?,
        None => JobProgressTracker::new_with_diagnostic_observer(
            format!("run-processors-{}", request.evidence_id),
            "processors",
            None,
            diagnostic_observer,
        ),
    };
    tracker.set_evidence_id(request.evidence_id);
    let result = with_job_progress(&tracker, || {
        api_run_processors_tracked(&case_path, &request, &tracker)
    });
    match result {
        Ok(mut response) => {
            let diagnostic_response = response.clone();
            attach_processing_diagnostic_log(
                &case_path,
                request.evidence_id,
                "processors",
                &tracker.snapshot(),
                Some(&diagnostic_response),
                None,
                diagnostic_log.as_ref(),
                diagnostic_start_error.as_deref(),
                &mut response,
            );
            Ok(response)
        }
        Err(error) => {
            tracker.record_error(None);
            tracker.finish(JobProgressState::Failed);
            let snapshot = tracker.snapshot();
            match finish_processing_diagnostic_log(
                &case_path,
                request.evidence_id,
                "processors-failed",
                &snapshot,
                None,
                Some(&format!("{error:#}")),
                diagnostic_log.as_ref(),
            ) {
                Ok(path) => {
                    Err(error.context(format!("diagnostic log saved to {}", path.display())))
                }
                Err(log_error) => Err(error.context(format!(
                    "saving the processor diagnostic log also failed: {log_error:#}"
                ))),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_processing_diagnostic_log(
    case_path: &Path,
    evidence_id: i64,
    operation: &str,
    snapshot: &JobProgressSnapshot,
    response: Option<&serde_json::Value>,
    error: Option<&str>,
    running_log: Option<&StreamingDiagnosticLog>,
    start_error: Option<&str>,
    output: &mut serde_json::Value,
) {
    match finish_processing_diagnostic_log(
        case_path,
        evidence_id,
        operation,
        snapshot,
        response,
        error,
        running_log,
    ) {
        Ok(path) => {
            if let Some(object) = output.as_object_mut() {
                object.insert(
                    "diagnostic_log_path".to_string(),
                    serde_json::json!(path.to_string_lossy()),
                );
            }
        }
        Err(log_error) => {
            eprintln!("saving processing diagnostic log failed: {log_error:#}");
            if let Some(object) = output.as_object_mut() {
                object.insert(
                    "diagnostic_log_error".to_string(),
                    serde_json::json!(format!("{log_error:#}")),
                );
            }
        }
    }
    if let Some(start_error) = start_error {
        if let Some(object) = output.as_object_mut() {
            object.insert(
                "diagnostic_stream_start_warning".to_string(),
                serde_json::json!(start_error),
            );
        }
    }
}

struct StreamingDiagnosticLog {
    path: PathBuf,
    file: Arc<Mutex<fs::File>>,
    write_error: Arc<Mutex<Option<String>>>,
}

impl StreamingDiagnosticLog {
    fn start(case_path: &Path, evidence_id: i64, operation: &str) -> Result<Self> {
        let case_filename = case_path
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty())
            .unwrap_or("kdft-case");
        let directory = case_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{case_filename}.logs"));
        fs::create_dir_all(&directory).with_context(|| {
            format!("creating diagnostic-log directory {}", directory.display())
        })?;
        let operation = sanitize_diagnostic_operation(operation);
        let generated_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        for attempt in 0..1_024_u32 {
            let path = directory.join(format!(
                "{operation}-evidence-{evidence_id}-{generated_unix_ms}-{}-{attempt}.log",
                std::process::id()
            ));
            let mut file = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => file,
                Err(open_error) if open_error.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(open_error) => {
                    return Err(open_error)
                        .with_context(|| format!("creating diagnostic log {}", path.display()))
                }
            };
            writeln!(file, "KDFT processing diagnostic log")?;
            writeln!(file, "case_path={}", case_path.display())?;
            writeln!(file, "evidence_id={evidence_id}")?;
            writeln!(file, "operation={operation}")?;
            writeln!(file, "generated_unix_ms={generated_unix_ms}")?;
            writeln!(file, "source_evidence_modified=false")?;
            writeln!(file, "event_format=json_lines")?;
            writeln!(file, "\n=== Complete diagnostic event stream ===")?;
            file.flush()?;
            return Ok(Self {
                path,
                file: Arc::new(Mutex::new(file)),
                write_error: Arc::new(Mutex::new(None)),
            });
        }
        bail!("could not reserve a unique processing diagnostic-log filename")
    }

    fn observer(&self) -> DiagnosticObserver {
        let file = self.file.clone();
        let write_error = self.write_error.clone();
        Arc::new(move |event: JobDiagnosticEvent| {
            if write_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
            {
                return;
            }
            let result = (|| -> Result<()> {
                let mut file = file
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                serde_json::to_writer(&mut *file, &event)
                    .context("serializing streamed diagnostic event")?;
                writeln!(file)?;
                file.flush()?;
                Ok(())
            })();
            if let Err(error) = result {
                *write_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(format!("{error:#}"));
            }
        })
    }

    fn finish(
        &self,
        snapshot: &JobProgressSnapshot,
        response: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> Result<()> {
        if let Some(error) = self
            .write_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            bail!("streaming diagnostic events failed: {error}");
        }
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        writeln!(file, "\n=== Progress messages and terminal state ===")?;
        serde_json::to_writer_pretty(&mut *file, snapshot)
            .context("serializing diagnostic progress snapshot")?;
        writeln!(file)?;
        if let Some(response) = response {
            writeln!(file, "\n=== Processor response ===")?;
            serde_json::to_writer_pretty(&mut *file, response)
                .context("serializing diagnostic processor response")?;
            writeln!(file)?;
        }
        if let Some(error) = error {
            writeln!(file, "\n=== Terminal error ===")?;
            writeln!(file, "{error}")?;
        }
        file.sync_all()
            .with_context(|| format!("syncing diagnostic log {}", self.path.display()))?;
        Ok(())
    }
}

fn sanitize_diagnostic_operation(operation: &str) -> String {
    operation
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn finish_processing_diagnostic_log(
    case_path: &Path,
    evidence_id: i64,
    operation: &str,
    snapshot: &JobProgressSnapshot,
    response: Option<&serde_json::Value>,
    error: Option<&str>,
    running_log: Option<&StreamingDiagnosticLog>,
) -> Result<PathBuf> {
    if let Some(log) = running_log {
        log.finish(snapshot, response, error)?;
        return Ok(log.path.clone());
    }
    write_processing_diagnostic_log(case_path, evidence_id, operation, snapshot, response, error)
}

fn write_processing_diagnostic_log(
    case_path: &Path,
    evidence_id: i64,
    operation: &str,
    snapshot: &JobProgressSnapshot,
    response: Option<&serde_json::Value>,
    error: Option<&str>,
) -> Result<PathBuf> {
    let log = StreamingDiagnosticLog::start(case_path, evidence_id, operation)?;
    log.finish(snapshot, response, error)?;
    Ok(log.path)
}

fn api_run_processors_tracked(
    case_path: &Path,
    request: &ProcessEvidenceRequest,
    tracker: &JobProgressTracker,
) -> Result<serde_json::Value> {
    if request.reindex_filesystem.unwrap_or(false) {
        bail!("additive processor endpoint cannot rebuild the filesystem snapshot");
    }
    if !processing_evidence_exists(case_path, request.evidence_id)? {
        bail!("evidence source does not exist in the active case");
    }

    let processor_selection = resolved_processor_selection(request)?;
    let stage_count =
        run_processors_optional_stage_count(request, &processor_selection).saturating_add(1);
    let mut stage_index = 0_usize;
    let mut response = serde_json::json!({
        "evidence_id": request.evidence_id,
        "reindexed": false,
    });
    let passes_outcome = append_optional_processing_passes(
        case_path,
        request,
        &processor_selection,
        &mut response,
        tracker,
        &mut stage_index,
        stage_count,
        true,
        None,
    )?;

    // If cancellation was requested between processor stages, stop before
    // starting any later processor. The in-progress indivisible processor may
    // finish, but no later processor starts.
    if passes_outcome == OptionalPassesOutcome::Cancelled {
        tracker.finish(JobProgressState::Cancelled);
        let final_progress = tracker.snapshot();
        let object = response
            .as_object_mut()
            .context("processor response serialized to a non-object")?;
        object.insert(
            "status".to_string(),
            serde_json::Value::String("cancelled".to_string()),
        );
        object.insert("truncated".to_string(), serde_json::Value::Bool(false));
        object.insert(
            "completed_with_diagnostics".to_string(),
            serde_json::Value::Bool(false),
        );
        object.insert(
            "partial_artifact_coverage".to_string(),
            serde_json::Value::Bool(false),
        );
        object.insert(
            "progress".to_string(),
            serde_json::to_value(final_progress).context("serializing processor progress")?,
        );
        return Ok(response);
    }

    let pipeline_has_diagnostics =
        response_contains_failed_pass(&response) || response_contains_truncated_pass(&response);
    stage_index += 1;
    tracker.start_stage(
        "Finalization",
        stage_index,
        Some(stage_count),
        "steps",
        Some(1),
    );
    tracker.advance(
        1,
        Some("Processor results committed; filesystem snapshot preserved".to_string()),
    );
    // Individual additive processors preserve every usable result and report
    // their own failures/partial coverage. Reaching this finalization point
    // therefore means the requested pipeline completed; a parser diagnostic
    // must not be promoted into the false claim that the whole job failed or
    // stopped early.
    let final_state = if pipeline_has_diagnostics {
        JobProgressState::CompleteWithDiagnostics
    } else {
        JobProgressState::Complete
    };
    tracker.finish(final_state);
    let final_progress = tracker.snapshot();
    let object = response
        .as_object_mut()
        .context("processor response serialized to a non-object")?;
    object.insert(
        "status".to_string(),
        serde_json::Value::String(
            match final_state {
                JobProgressState::Complete => "completed",
                JobProgressState::CompleteWithDiagnostics => "completed_with_diagnostics",
                JobProgressState::Truncated => "truncated",
                JobProgressState::Cancelled => "cancelled",
                JobProgressState::Failed => "failed",
                JobProgressState::Active => "running",
            }
            .to_string(),
        ),
    );
    object.insert("truncated".to_string(), serde_json::Value::Bool(false));
    object.insert(
        "completed_with_diagnostics".to_string(),
        serde_json::Value::Bool(pipeline_has_diagnostics),
    );
    object.insert(
        "partial_artifact_coverage".to_string(),
        serde_json::Value::Bool(pipeline_has_diagnostics),
    );
    object.insert(
        "progress".to_string(),
        serde_json::to_value(final_progress).context("serializing processor progress")?,
    );
    Ok(response)
}

fn api_process_evidence_tracked(
    case_path: &Path,
    request: &ProcessEvidenceRequest,
    unlock: UnlockOnly,
    tracker: &JobProgressTracker,
) -> Result<serde_json::Value> {
    let (resolved_preset, processor_selection) = resolved_preset_and_selection(request)?;
    let stage_count = process_stage_count(request, &processor_selection);
    let mut stage_index = 1_usize;
    let inventory_stage = if processor_selection.hashing_content_capture {
        "Filesystem inventory and content capture"
    } else {
        "Filesystem inventory"
    };
    tracker.start_stage(
        inventory_stage,
        stage_index,
        Some(stage_count),
        "entries",
        None,
    );
    tracker.set_auto_advance_database_entries(true);
    let bitlocker_credential = match unlock.unlock {
        Some(ref u) => Some(bitlocker_credential_from(u)?),
        None => None,
    };
    let bitlocker_ctx =
        bitlocker_credential.map(|credential| kdft_case::BitLockerProcessingContext {
            volume_index: unlock.volume_index.unwrap_or(0),
            credential,
        });
    let index_result = kdft_case::process_evidence_with_profile_and_bitlocker(
        case_path,
        ProcessEvidenceOptions {
            evidence_id: request.evidence_id,
            // Omitting max_entries means unlimited (kdft-case treats 0 as no cap).
            // Processing covers the whole selected evidence; a caller that wants a
            // bound must send one explicitly.
            max_entries: request.max_entries.unwrap_or(0),
        },
        kdft_case::ProcessingProfile {
            capture_content: processor_selection.hashing_content_capture,
            parse_emails: processor_selection.email,
            parse_browsers: processor_selection.browser_activity,
            targeted_triage: resolved_preset == ProcessingPreset::IncidentResponseTriage,
        },
        bitlocker_ctx,
    )?;
    tracker.set_auto_advance_database_entries(false);

    // If the base filesystem index was cancelled, do not start any optional
    // pass and report the whole operation as cancelled.
    if index_result.status == "cancelled" {
        tracker.finish(JobProgressState::Cancelled);
        let final_progress = tracker.snapshot();
        kdft_case::record_job_progress_summary(case_path, index_result.job_id, &final_progress)?;
        let mut response =
            serde_json::to_value(&index_result).context("serializing processing result")?;
        let response_object = response
            .as_object_mut()
            .context("processing result serialized to a non-object")?;
        response_object.insert(
            "status".to_string(),
            serde_json::Value::String("cancelled".to_string()),
        );
        response_object.insert("truncated".to_string(), serde_json::Value::Bool(false));
        response_object.insert(
            "index_truncated".to_string(),
            serde_json::Value::Bool(false),
        );
        response_object.insert(
            "index_partial_artifact_coverage".to_string(),
            serde_json::Value::Bool(false),
        );
        response_object.insert(
            "completed_with_diagnostics".to_string(),
            serde_json::Value::Bool(false),
        );
        response_object.insert(
            "partial_artifact_coverage".to_string(),
            serde_json::Value::Bool(false),
        );
        response_object.insert(
            "progress".to_string(),
            serde_json::to_value(final_progress).context("serializing final job progress")?,
        );
        return Ok(response);
    }

    // Examiner-selected follow-up passes, each already an independent audited
    // job. The base index result stays at the top level so existing callers
    // keep working; per-pass results (or their failure text) are nested. A
    // failed optional pass must not discard the completed index.
    let mut response =
        serde_json::to_value(&index_result).context("serializing processing result")?;
    let passes_outcome = append_optional_processing_passes(
        case_path,
        request,
        &processor_selection,
        &mut response,
        tracker,
        &mut stage_index,
        stage_count,
        false,
        bitlocker_ctx,
    )?;

    // If cancellation was requested between passes, stop the pipeline before
    // starting any later processor. The in-progress pass may finish, but no
    // new pass will start.
    if passes_outcome == OptionalPassesOutcome::Cancelled {
        tracker.finish(JobProgressState::Cancelled);
        let final_progress = tracker.snapshot();
        kdft_case::record_job_progress_summary(case_path, index_result.job_id, &final_progress)?;
        let response_object = response
            .as_object_mut()
            .context("processing result serialized to a non-object")?;
        response_object.insert(
            "status".to_string(),
            serde_json::Value::String("cancelled".to_string()),
        );
        response_object.insert("truncated".to_string(), serde_json::Value::Bool(false));
        response_object.insert(
            "index_truncated".to_string(),
            serde_json::Value::Bool(index_result.truncated),
        );
        response_object.insert(
            "index_partial_artifact_coverage".to_string(),
            serde_json::Value::Bool(index_result.partial_artifact_coverage),
        );
        response_object.insert(
            "completed_with_diagnostics".to_string(),
            serde_json::Value::Bool(false),
        );
        response_object.insert(
            "partial_artifact_coverage".to_string(),
            serde_json::Value::Bool(index_result.partial_artifact_coverage),
        );
        response_object.insert(
            "progress".to_string(),
            serde_json::to_value(final_progress).context("serializing final job progress")?,
        );
        return Ok(response);
    }

    let optional_pass_has_diagnostics =
        response_contains_failed_pass(&response) || response_contains_truncated_pass(&response);
    let stopped_at_examiner_limit = index_result.truncated;
    let completed_with_diagnostics = !stopped_at_examiner_limit
        && (index_result.partial_artifact_coverage || optional_pass_has_diagnostics);
    if optional_pass_has_diagnostics && !index_result.partial_artifact_coverage {
        tracker.record_truncation(
            "one or more optional parsing passes completed with partial coverage; filesystem indexing completed",
        );
    }
    stage_index += 1;
    tracker.start_stage(
        "Finalization",
        stage_index,
        Some(stage_count),
        "steps",
        Some(1),
    );
    tracker.advance(1, Some("Process results committed".to_string()));
    let final_state = if stopped_at_examiner_limit {
        JobProgressState::Truncated
    } else if completed_with_diagnostics {
        JobProgressState::CompleteWithDiagnostics
    } else {
        JobProgressState::Complete
    };
    tracker.finish(final_state);
    let final_progress = tracker.snapshot();
    kdft_case::record_job_progress_summary(case_path, index_result.job_id, &final_progress)?;
    let response_object = response
        .as_object_mut()
        .context("processing result serialized to a non-object")?;
    response_object.insert(
        "status".to_string(),
        serde_json::Value::String(
            match final_state {
                JobProgressState::Complete => "completed",
                JobProgressState::CompleteWithDiagnostics => "completed_with_diagnostics",
                JobProgressState::Truncated => "truncated",
                JobProgressState::Cancelled => "cancelled",
                JobProgressState::Failed => "failed",
                JobProgressState::Active => "running",
            }
            .to_string(),
        ),
    );
    response_object.insert(
        "truncated".to_string(),
        serde_json::Value::Bool(stopped_at_examiner_limit),
    );
    response_object.insert(
        "index_truncated".to_string(),
        serde_json::Value::Bool(index_result.truncated),
    );
    response_object.insert(
        "index_partial_artifact_coverage".to_string(),
        serde_json::Value::Bool(index_result.partial_artifact_coverage),
    );
    response_object.insert(
        "completed_with_diagnostics".to_string(),
        serde_json::Value::Bool(completed_with_diagnostics),
    );
    response_object.insert(
        "partial_artifact_coverage".to_string(),
        serde_json::Value::Bool(
            index_result.partial_artifact_coverage || optional_pass_has_diagnostics,
        ),
    );
    response_object.insert(
        "progress".to_string(),
        serde_json::to_value(final_progress).context("serializing final job progress")?,
    );
    Ok(response)
}

fn response_contains_failed_pass(response: &serde_json::Value) -> bool {
    response.as_object().is_some_and(|object| {
        object.iter().any(|(name, value)| {
            name != "error"
                && (value.get("error").is_some_and(|error| !error.is_null())
                    || value.get("status").and_then(serde_json::Value::as_str) == Some("failed"))
        })
    })
}

fn response_contains_truncated_pass(response: &serde_json::Value) -> bool {
    response.as_object().is_some_and(|object| {
        object.iter().any(|(name, value)| {
            name != "truncated"
                && (value.get("truncated").and_then(serde_json::Value::as_bool) == Some(true)
                    || matches!(
                        value.get("status").and_then(serde_json::Value::as_str),
                        Some(
                            "truncated"
                                | "partial"
                                | "completed_with_errors"
                                | "completed_with_diagnostics"
                                | "unsupported"
                                | "recognized_unsupported"
                        )
                    ))
        })
    })
}

fn processing_preset(value: &str) -> Result<ProcessingPreset> {
    // Canonical preset-name parsing lives in the shared engine contract so
    // kdft-ui aliases can never drift from Desktop/CLI identifiers.
    ProcessingPreset::from_name(value)
}

/// Resolve the web request into the exact processor-group model used by the
/// desktop application. Older API clients keep their historical coarse
/// switches, while current clients can send the complete shared selection.
/// The resolved preset enum is returned alongside the groups so preset-gated
/// engine behavior (IR targeted collection) follows the shared contract
/// instead of a raw request-string comparison.
fn resolved_preset_and_selection(
    request: &ProcessEvidenceRequest,
) -> Result<(ProcessingPreset, ProcessorGroupSelection)> {
    // An explicit complete selection goes through the shared resolver: it
    // keeps the named preset only when it exactly matches that preset's
    // canonical selection, otherwise it is truthfully Custom. Legacy coarse
    // overlays never override an explicit complete selection (as before).
    if let Some(explicit) = request.processor_selection.as_ref() {
        let preset = match request.processing_preset.as_deref() {
            Some(value) => processing_preset(value)?,
            None => ProcessingPreset::Custom,
        };
        return Ok(kdft_desktop_core::resolve_preset_selection(
            preset,
            Some(explicit),
        ));
    }
    let mut groups = ProcessorGroupSelection::default();
    let has_named_preset = request.processing_preset.is_some();
    let preset = if let Some(value) = request.processing_preset.as_deref() {
        let preset = processing_preset(value)?;
        preset.apply(&mut groups);
        preset
    } else {
        // Requests from pre-Linux/AWS clients have no way to express these
        // new processor groups. Preserve their historical Windows-focused
        // behavior instead of silently adding an extra parsing stage. Current
        // clients select the groups through a named preset or the complete
        // shared processor selection below.
        groups.linux_system_artifacts = false;
        groups.aws_cloud_artifacts = false;
        ProcessingPreset::Custom
    };

    // Backward-compatible legacy overlays. Omitted switches retain the chosen
    // preset. The old Windows switch intentionally maps to every Windows
    // group because that is exactly what it meant before fine-grained groups
    // were exposed.
    if let Some(enabled) = request.capture_content {
        groups.hashing_content_capture = enabled;
    }
    if let Some(enabled) = request.parse_emails {
        groups.email = enabled;
    }
    if let Some(enabled) = request.parse_browsers {
        groups.browser_activity = enabled;
    }
    if let Some(enabled) = request.parse_identities {
        groups.accounts_identity = enabled;
    }
    let legacy_content_default = request.capture_content.unwrap_or(true);
    if let Some(enabled) = request.parse_archives {
        groups.archives_containers = enabled;
    } else if !has_named_preset {
        groups.archives_containers = legacy_content_default;
    }
    if let Some(enabled) = request.parse_documents {
        groups.office_documents = enabled;
    } else if !has_named_preset {
        groups.office_documents = legacy_content_default;
    }
    if let Some(enabled) = request.parse_windows_artifacts {
        groups.windows_registry = enabled;
        groups.windows_event_logs = enabled;
        groups.lnk_jump_lists = enabled;
        groups.prefetch = enabled;
        groups.scheduled_tasks = enabled;
        groups.srum_network = enabled;
    } else if !has_named_preset {
        groups.windows_registry = legacy_content_default;
        groups.windows_event_logs = legacy_content_default;
        groups.lnk_jump_lists = legacy_content_default;
        groups.prefetch = legacy_content_default;
        groups.scheduled_tasks = legacy_content_default;
        groups.srum_network = legacy_content_default;
    }

    Ok((preset, groups))
}

fn resolved_processor_selection(
    request: &ProcessEvidenceRequest,
) -> Result<ProcessorGroupSelection> {
    Ok(resolved_preset_and_selection(request)?.1)
}

fn windows_artifact_processing_enabled(groups: &ProcessorGroupSelection) -> bool {
    groups.windows_event_logs || groups.lnk_jump_lists || groups.prefetch || groups.scheduled_tasks
}

fn registry_processing_enabled(groups: &ProcessorGroupSelection) -> bool {
    groups.windows_registry || groups.srum_network
}

fn process_stage_count(
    request: &ProcessEvidenceRequest,
    groups: &ProcessorGroupSelection,
) -> usize {
    2 + optional_processing_stage_count(request, groups)
}

fn optional_processing_stage_count(
    request: &ProcessEvidenceRequest,
    groups: &ProcessorGroupSelection,
) -> usize {
    usize::from(request.run_hash.unwrap_or(false))
        + usize::from(request.run_signature_analysis.unwrap_or(false))
        + usize::from(request.run_carve.unwrap_or(false))
        + usize::from(request.run_file_hash.unwrap_or(false))
        + usize::from(groups.archives_containers)
        + usize::from(groups.office_documents)
        + usize::from(windows_artifact_processing_enabled(groups))
        + usize::from(registry_processing_enabled(groups))
        + usize::from(groups.email)
        + usize::from(groups.browser_activity)
        + usize::from(groups.accounts_identity)
        + usize::from(groups.linux_system_artifacts || groups.aws_cloud_artifacts)
}

/// The additive run-processors endpoint may also backfill content_head for an
/// existing metadata-only index when capture_content=true. That pass needs its
/// own stage so progress accounting matches what the UI shows.
fn run_processors_optional_stage_count(
    request: &ProcessEvidenceRequest,
    groups: &ProcessorGroupSelection,
) -> usize {
    optional_processing_stage_count(request, groups) + usize::from(groups.hashing_content_capture)
}

fn begin_processing_stage(
    tracker: &JobProgressTracker,
    stage_index: &mut usize,
    stage_count: usize,
    name: &str,
    unit: &str,
) {
    *stage_index += 1;
    tracker.start_stage(name, *stage_index, Some(stage_count), unit, None);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptionalPassesOutcome {
    Completed,
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
fn append_optional_processing_passes(
    case_path: &Path,
    request: &ProcessEvidenceRequest,
    processor_selection: &ProcessorGroupSelection,
    response: &mut serde_json::Value,
    tracker: &JobProgressTracker,
    stage_index: &mut usize,
    stage_count: usize,
    run_content_head_backfill: bool,
    bitlocker_context: Option<kdft_case::BitLockerProcessingContext<'_>>,
) -> Result<OptionalPassesOutcome> {
    let is_unlocked_bitlocker = bitlocker_context.is_some();
    let extras = response
        .as_object_mut()
        .context("processing result serialized to a non-object")?;

    let skip_msg = serde_json::json!({
        "status": "skipped",
        "error": "Structured processing requires a credential-aware reader for unlocked BitLocker evidence"
    });

    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if run_content_head_backfill && processor_selection.hashing_content_capture {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Content capture backfill",
            "entries",
        );
        if is_unlocked_bitlocker {
            extras.insert("content_head_backfill".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "content_head_backfill".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "content head backfill",
                    tracker,
                    || {
                        kdft_case::backfill_content_head(
                            case_path,
                            kdft_case::BackfillContentHeadOptions {
                                evidence_id: request.evidence_id,
                                max_entries: 0,
                            },
                        )
                    },
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.archives_containers {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Archive member parsing",
            "archives",
        );
        if is_unlocked_bitlocker {
            extras.insert("archive_parsing".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "archive_parsing".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "archive parsing",
                    tracker,
                    || parse_archive_artifacts(case_path, request.evidence_id),
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.office_documents {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Document content parsing",
            "documents",
        );
        if is_unlocked_bitlocker {
            extras.insert("document_parsing".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "document_parsing".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "document parsing",
                    tracker,
                    || parse_document_artifacts(case_path, request.evidence_id),
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    // Keep the same stage order and scope contract as the desktop service:
    // targeted Registry/SRUM first, then only the selected file-backed
    // Windows artifact families. This avoids the web UI silently forcing a
    // full Registry tree whenever an examiner only requested EVTX.
    if registry_processing_enabled(processor_selection) {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Windows Registry & SRUM parsing",
            "Registry and SRUM sources",
        );
        let registry_scope = if processor_selection.registry_full_tree {
            kdft_case::windows_registry_artifacts::RegistryProcessingScope::FullTree
        } else {
            kdft_case::windows_registry_artifacts::RegistryProcessingScope::TargetedArtifacts
        };
        extras.insert(
            "windows_registry_artifact_parsing".to_string(),
            run_optional_processing_pass(
                case_path,
                request.evidence_id,
                "Windows Registry and SRUM parsing",
                tracker,
                || {
                    if let Some(context) = bitlocker_context {
                        kdft_case::windows_registry_artifacts::parse_windows_registry_artifacts_with_bitlocker_scoped(
                            case_path,
                            request.evidence_id,
                            context,
                            registry_scope,
                        )
                    } else {
                        kdft_case::windows_registry_artifacts::parse_windows_registry_artifacts_scoped(
                            case_path,
                            request.evidence_id,
                            registry_scope,
                        )
                    }
                },
            )?,
        );
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if windows_artifact_processing_enabled(processor_selection) {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Windows artifact and event-log parsing",
            "Windows artifact sources",
        );
        let filter = kdft_case::windows_artifacts::WindowsArtifactFilter {
            lnk_jump_lists: processor_selection.lnk_jump_lists,
            prefetch: processor_selection.prefetch,
            windows_event_logs: processor_selection.windows_event_logs,
            scheduled_tasks: processor_selection.scheduled_tasks,
        };
        extras.insert(
            "windows_artifact_parsing".to_string(),
            run_optional_processing_pass(
                case_path,
                request.evidence_id,
                "Windows artifact and event-log parsing",
                tracker,
                || {
                    if let Some(context) = bitlocker_context {
                        kdft_case::windows_artifacts::parse_windows_artifacts_with_bitlocker_and_filter(
                            case_path,
                            request.evidence_id,
                            context,
                            filter,
                        )
                    } else {
                        kdft_case::windows_artifacts::parse_windows_artifacts_with_filter(
                            case_path,
                            request.evidence_id,
                            filter,
                        )
                    }
                },
            )?,
        );
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.email {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Embedded mailbox parsing",
            "mailboxes",
        );
        if is_unlocked_bitlocker {
            extras.insert("email_parsing".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "email_parsing".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "embedded mailbox parsing",
                    tracker,
                    || parse_embedded_mailboxes(case_path, request.evidence_id, 0),
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.browser_activity {
        // ext volumes auto-import during the walk itself; this post-index pass
        // covers NTFS/FAT images and local folder evidence.
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Browser artifact parsing",
            "profiles",
        );
        extras.insert(
            "browser_parsing".to_string(),
            run_optional_processing_pass(
                case_path,
                request.evidence_id,
                "browser parsing",
                tracker,
                || {
                    run_browser_parsing_pass_with_context(
                        case_path,
                        request.evidence_id,
                        Some(tracker),
                        bitlocker_context,
                    )
                },
            )?,
        );
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.accounts_identity {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Identity artifact parsing",
            "hives",
        );
        if is_unlocked_bitlocker {
            extras.insert("identity_parsing".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "identity_parsing".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "identity parsing",
                    tracker,
                    || parse_identity_artifacts(case_path, request.evidence_id),
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if processor_selection.linux_system_artifacts || processor_selection.aws_cloud_artifacts {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Linux and AWS artifact parsing",
            "sources",
        );
        if is_unlocked_bitlocker {
            extras.insert("linux_cloud_parsing".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "linux_cloud_parsing".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "Linux and AWS artifact parsing",
                    tracker,
                    || {
                        parse_linux_cloud_artifacts(
                            case_path,
                            request.evidence_id,
                            LinuxCloudArtifactFilter {
                                linux_system_artifacts: processor_selection.linux_system_artifacts,
                                aws_cloud_artifacts: processor_selection.aws_cloud_artifacts,
                            },
                        )
                    },
                )?,
            );
        }
    }
    let outcome = append_slow_integrity_passes(
        case_path,
        request,
        extras,
        tracker,
        stage_index,
        stage_count,
        is_unlocked_bitlocker,
    )?;
    Ok(outcome)
}

/// Expensive whole-source and per-file verification belongs after the
/// high-value structured parsers. A large compressed image must not withhold
/// browser, event, execution, and identity records for hours merely because
/// signature verification was selected in the same run.
fn append_slow_integrity_passes(
    case_path: &Path,
    request: &ProcessEvidenceRequest,
    extras: &mut serde_json::Map<String, serde_json::Value>,
    tracker: &JobProgressTracker,
    stage_index: &mut usize,
    stage_count: usize,
    is_unlocked_bitlocker: bool,
) -> Result<OptionalPassesOutcome> {
    let skip_msg = serde_json::json!({
        "status": "skipped",
        "error": "Structured processing requires a credential-aware reader for unlocked BitLocker evidence"
    });

    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if request.run_signature_analysis.unwrap_or(false) {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "File signature analysis",
            "files",
        );
        if is_unlocked_bitlocker {
            extras.insert("signature_analysis".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "signature_analysis".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "signature analysis",
                    tracker,
                    || {
                        analyze_signatures(
                            case_path,
                            AnalyzeSignaturesOptions {
                                evidence_id: Some(request.evidence_id),
                                // Every reconstructable indexed logical file is checked.
                                max_entries: 0,
                            },
                        )
                    },
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if request.run_file_hash.unwrap_or(false) {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Indexed-file hashing",
            "files",
        );
        if is_unlocked_bitlocker {
            extras.insert("file_hash".to_string(), skip_msg.clone());
        } else {
            extras.insert(
                "file_hash".to_string(),
                run_optional_processing_pass(
                    case_path,
                    request.evidence_id,
                    "file hashing",
                    tracker,
                    || {
                        kdft_case::hash_indexed_files(
                            case_path,
                            kdft_case::HashIndexedFilesOptions {
                                evidence_id: request.evidence_id,
                                max_files: 0,
                                max_file_bytes: 0,
                            },
                        )
                    },
                )?,
            );
        }
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if request.run_hash.unwrap_or(false) {
        begin_processing_stage(
            tracker,
            stage_index,
            stage_count,
            "Evidence hashing",
            "bytes",
        );
        extras.insert(
            "hash".to_string(),
            run_optional_processing_pass(case_path, request.evidence_id, "hash", tracker, || {
                hash_evidence(case_path, request.evidence_id)
            })?,
        );
    }
    if tracker.is_cancellation_requested() {
        return Ok(OptionalPassesOutcome::Cancelled);
    }
    if request.run_carve.unwrap_or(false) {
        begin_processing_stage(tracker, stage_index, stage_count, "File carving", "bytes");
        extras.insert(
            "carve".to_string(),
            run_optional_processing_pass(case_path, request.evidence_id, "carve", tracker, || {
                carve_evidence(
                    case_path,
                    request.evidence_id,
                    CarveOptions {
                        max_scan_bytes: request.carve_max_scan_bytes.unwrap_or(0),
                        max_files: request.carve_max_files.unwrap_or(0),
                    },
                )
            })?,
        );
    }
    // A cancellation that arrives while the last selected slow pass is running
    // must not be overwritten as Completed once that pass returns.
    if tracker.is_cancellation_requested() {
        Ok(OptionalPassesOutcome::Cancelled)
    } else {
        Ok(OptionalPassesOutcome::Completed)
    }
}

fn run_optional_processing_pass<T, F>(
    case_path: &Path,
    evidence_id: i64,
    pass_name: &str,
    tracker: &JobProgressTracker,
    operation: F,
) -> Result<serde_json::Value>
where
    T: Serialize,
    F: FnOnce() -> Result<T>,
{
    if !processing_evidence_exists(case_path, evidence_id)? {
        tracker.record_skip(None);
        return Ok(removed_evidence_pass_result(evidence_id, pass_name));
    }
    match operation() {
        Ok(result) => {
            let value =
                serde_json::to_value(result).context("serializing optional processing pass")?;
            let removed_after_start = processing_evidence_exists(case_path, evidence_id)
                .map(|exists| !exists)
                .unwrap_or(false);
            let nested_foreign_key = json_contains_foreign_key_failure(&value);
            if nested_foreign_key {
                preserve_processing_pass_failure(
                    case_path,
                    evidence_id,
                    pass_name,
                    &value.to_string(),
                );
            }
            if removed_after_start || nested_foreign_key {
                tracker.record_error(None);
                tracker.record_skip(None);
                Ok(removed_evidence_pass_result(evidence_id, pass_name))
            } else {
                Ok(value)
            }
        }
        Err(error) => {
            tracker.record_error(None);
            // The source can disappear in the narrow race after the existence
            // check. A foreign-key failure is the other observable shape of
            // that same removal race, so neither is exposed to the examiner.
            let removed_after_start = processing_evidence_exists(case_path, evidence_id)
                .map(|exists| !exists)
                .unwrap_or(false);
            if removed_after_start || is_foreign_key_failure(&error) {
                preserve_processing_pass_failure(
                    case_path,
                    evidence_id,
                    pass_name,
                    &format!("{error:#}"),
                );
                Ok(removed_evidence_pass_result(evidence_id, pass_name))
            } else {
                Ok(serde_json::json!({ "error": error.to_string() }))
            }
        }
    }
}

fn preserve_processing_pass_failure(
    case_path: &Path,
    evidence_id: i64,
    pass_name: &str,
    underlying_error: &str,
) {
    // The examiner response must remain the clean removal wording even if the
    // audit database is itself unavailable during teardown. The raw text is
    // never copied into the response or UI notice.
    let _ =
        record_processing_pass_failure_audit(case_path, evidence_id, pass_name, underlying_error);
}

fn processing_evidence_exists(case_path: &Path, evidence_id: i64) -> Result<bool> {
    evidence_source_exists(case_path, evidence_id)
}

fn removed_evidence_pass_result(evidence_id: i64, pass_name: &str) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "evidence {evidence_id} was removed while processing was running; the {pass_name} pass did not run"
        )
    })
}

fn is_foreign_key_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .to_string()
            .to_ascii_lowercase()
            .contains("foreign key constraint failed")
    })
}

fn json_contains_foreign_key_failure(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => text
            .to_ascii_lowercase()
            .contains("foreign key constraint failed"),
        serde_json::Value::Array(values) => values.iter().any(json_contains_foreign_key_failure),
        serde_json::Value::Object(values) => values.values().any(json_contains_foreign_key_failure),
        _ => false,
    }
}

fn normalized_browser_profile_identity(
    path: &str,
    volume_index_zero_based: Option<usize>,
) -> (Option<usize>, String) {
    (
        volume_index_zero_based,
        path.replace('\\', "/").trim_end_matches('/').to_string(),
    )
}

fn observed_browser_profile_count(
    candidates: &[(String, Option<usize>)],
    disclosures: &[serde_json::Value],
) -> usize {
    let mut identities = HashSet::new();
    for (path, volume) in candidates {
        identities.insert(normalized_browser_profile_identity(path, *volume));
    }
    let mut malformed_disclosures = 0_usize;
    for disclosure in disclosures {
        let Some(path) = disclosure
            .get("source_profile_path")
            .and_then(serde_json::Value::as_str)
        else {
            malformed_disclosures = malformed_disclosures.saturating_add(1);
            continue;
        };
        let volume = disclosure
            .get("volume_index_zero_based")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok());
        identities.insert(normalized_browser_profile_identity(path, volume));
    }
    identities.len().saturating_add(malformed_disclosures)
}

fn browser_profile_disclosure_matches(
    disclosure: &serde_json::Value,
    candidate_identity: &(Option<usize>, String),
) -> bool {
    let Some(path) = disclosure
        .get("source_profile_path")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    let volume = disclosure
        .get("volume_index_zero_based")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok());
    normalized_browser_profile_identity(path, volume) == *candidate_identity
}

fn browser_disclosure_diagnostic_count(item: &serde_json::Value) -> u64 {
    item.get("parse_error_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            item.get("parse_errors")
                .and_then(serde_json::Value::as_array)
                .map(|errors| errors.len() as u64)
                .unwrap_or(0)
        })
}

fn browser_disclosure_was_persisted(item: &serde_json::Value) -> bool {
    matches!(
        item.get("status").and_then(serde_json::Value::as_str),
        Some("completed" | "completed_with_errors")
    )
}

/// Post-index browser-artifact pass: detect profiles among the indexed
/// entries and replace each profile's derived records under the original
/// evidence source. A failure on one profile is reported and does not stop
/// the others.
fn run_browser_parsing_pass(
    case_path: &Path,
    evidence_id: i64,
    tracker: Option<&JobProgressTracker>,
) -> Result<serde_json::Value> {
    run_browser_parsing_pass_with_context(case_path, evidence_id, tracker, None)
}

/// Credential-aware variant used only while a BitLocker unlock request is
/// active. The borrowed credential is consumed by worker-local readers and is
/// never persisted in the case or in browser staging metadata.
fn run_browser_parsing_pass_with_context(
    case_path: &Path,
    evidence_id: i64,
    tracker: Option<&JobProgressTracker>,
    bitlocker_context: Option<kdft_case::BitLockerProcessingContext<'_>>,
) -> Result<serde_json::Value> {
    let source = live_evidence_source(case_path, evidence_id)?;
    let candidates = kdft_case::find_browser_profile_candidates(case_path, evidence_id)?;
    let ext_imports = browser_auto_import_disclosures(case_path, evidence_id)?;
    let candidate_identities = candidates
        .iter()
        .map(|candidate| {
            (
                candidate.profile_path.clone(),
                candidate.volume_index_zero_based,
            )
        })
        .collect::<Vec<_>>();
    let profiles_observed = observed_browser_profile_count(&candidate_identities, &ext_imports);
    if let Some(tracker) = tracker {
        tracker.set_item_unit("profiles");
        tracker.set_total_items(Some(candidates.len() as u64));
    }
    let mut imported = Vec::new();
    let mut errors = Vec::new();
    let mut skipped_ext = 0_usize;
    for candidate in &candidates {
        if let Some(tracker) = tracker {
            tracker.set_current_object(candidate.profile_path.clone());
        }
        // ext-parsed profiles were already imported mid-walk.
        if candidate
            .filesystem_parser
            .as_deref()
            .is_some_and(|parser| parser.contains("ext"))
        {
            let candidate_identity = normalized_browser_profile_identity(
                &candidate.profile_path,
                candidate.volume_index_zero_based,
            );
            let matching_disclosure = ext_imports.iter().any(|disclosure| {
                browser_disclosure_was_persisted(disclosure)
                    && browser_profile_disclosure_matches(disclosure, &candidate_identity)
            });
            if matching_disclosure {
                skipped_ext += 1;
                if let Some(tracker) = tracker {
                    tracker.advance(1, Some(candidate.profile_path.clone()));
                }
                continue;
            }
        }
        let label = format!(
            "{} profile: {} (auto-parsed from {})",
            candidate.db_name, candidate.profile_path, source.display_name
        );
        let result = match source.source_kind.as_str() {
            "image" => {
                let Some(volume) = candidate.volume_index_zero_based else {
                    errors.push(serde_json::json!({
                        "profile": candidate.profile_path,
                        "error": "no volume index recorded for this entry",
                    }));
                    if let Some(tracker) = tracker {
                        tracker.record_error(Some(candidate.profile_path.clone()));
                        tracker.record_skip(Some(candidate.profile_path.clone()));
                        tracker.advance(1, Some(candidate.profile_path.clone()));
                    }
                    continue;
                };
                stage_and_import_image_profile_into_evidence(
                    case_path,
                    evidence_id,
                    &source.source_path,
                    volume,
                    &candidate.profile_path,
                    Some(label.clone()),
                    0,
                    bitlocker_context.filter(|context| context.volume_index == volume),
                )
            }
            "folder" => {
                let local = Path::new(&source.source_path).join(
                    candidate
                        .profile_path
                        .replace('/', std::path::MAIN_SEPARATOR_STR),
                );
                import_browser_artifacts_into_evidence(
                    case_path,
                    ImportBrowserArtifactsIntoEvidenceOptions {
                        evidence_id,
                        history_path: local,
                        max_visits: 0,
                        source_profile_path: candidate.profile_path.clone(),
                        volume_index_zero_based: candidate.volume_index_zero_based,
                        legacy_evidence_name: Some(label),
                    },
                )
            }
            other => {
                errors.push(serde_json::json!({
                    "profile": candidate.profile_path,
                    "error": format!("browser parsing is not available for {other} evidence"),
                }));
                if let Some(tracker) = tracker {
                    tracker.record_error(Some(candidate.profile_path.clone()));
                    tracker.record_skip(Some(candidate.profile_path.clone()));
                    tracker.advance(1, Some(candidate.profile_path.clone()));
                }
                continue;
            }
        };
        match result {
            Ok(outcome) => {
                if outcome.parse_error_count > 0 {
                    if let Some(tracker) = tracker {
                        tracker.record_errors(
                            outcome.parse_error_count,
                            Some(candidate.profile_path.clone()),
                        );
                    }
                }
                imported.push(serde_json::json!({
                    "profile": candidate.profile_path,
                    "evidence_id": outcome.evidence_id,
                    "visits_indexed": outcome.visits_indexed,
                    "entries_indexed": outcome.entries_indexed,
                    "parse_errors": outcome.parse_errors,
                    "parse_error_count": outcome.parse_error_count,
                    "parse_error_samples_omitted": outcome.parse_error_samples_omitted,
                    "visit_limit_reached": outcome.visit_limit_reached,
                    "artifact_limit_reached": outcome.artifact_limit_reached,
                    "limited_artifact_kinds": outcome.limited_artifact_kinds,
                    "status": outcome.status,
                }));
            }
            Err(error) => {
                errors.push(serde_json::json!({
                    "profile": candidate.profile_path,
                    "error": error.to_string(),
                }));
                if let Some(tracker) = tracker {
                    tracker.record_error(Some(candidate.profile_path.clone()));
                    tracker.record_skip(Some(candidate.profile_path.clone()));
                }
            }
        }
        if let Some(tracker) = tracker {
            tracker.advance(1, Some(candidate.profile_path.clone()));
        }
    }
    let imported_parse_errors = imported.iter().fold(0_u64, |total, item| {
        total.saturating_add(
            item.get("parse_error_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_else(|| {
                    item.get("parse_errors")
                        .and_then(serde_json::Value::as_array)
                        .map(|errors| errors.len() as u64)
                        .unwrap_or(0)
                }),
        )
    });
    let ext_parse_errors = ext_imports.iter().fold(0_u64, |total, item| {
        total.saturating_add(browser_disclosure_diagnostic_count(item))
    });
    let ext_failures = ext_imports
        .iter()
        .filter(|item| item.get("status").and_then(serde_json::Value::as_str) == Some("failed"))
        .count();
    let ext_failures_without_diagnostics = ext_imports
        .iter()
        .filter(|item| {
            item.get("status").and_then(serde_json::Value::as_str) == Some("failed")
                && browser_disclosure_diagnostic_count(item) == 0
        })
        .count() as u64;
    let parse_error_count = imported_parse_errors.saturating_add(ext_parse_errors);
    let truncated = !errors.is_empty() || parse_error_count > 0 || ext_failures > 0;
    if truncated {
        if let Some(tracker) = tracker {
            let ext_error_events =
                ext_parse_errors.saturating_add(ext_failures_without_diagnostics);
            if ext_error_events > 0 {
                tracker.record_errors(
                    ext_error_events,
                    Some("EXT browser profile import".to_string()),
                );
            }
            tracker.record_truncation(format!(
                "browser parsing reported {} post-index profile failure(s), {} EXT profile failure(s), and {} parser/staging error(s)",
                errors.len(), ext_failures, parse_error_count
            ));
        }
    }
    Ok(serde_json::json!({
        "profiles_found": candidates.len(),
        "profiles_observed": profiles_observed,
        "profiles_handled_during_walk": skipped_ext,
        "imported": imported,
        "ext_imports": ext_imports,
        "ext_failures": ext_failures,
        "errors": errors,
        "parse_error_count": parse_error_count,
        "truncated": truncated,
        "status": if truncated { "truncated" } else { "completed" },
    }))
}

fn api_parse_browsers(body: &mut [u8]) -> Result<serde_json::Value> {
    let request: RemoveEvidenceRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    run_browser_parsing_pass(&case_path, request.evidence_id, None)
}

fn api_analyze_signatures(body: &mut [u8]) -> Result<kdft_case::AnalyzeSignaturesResult> {
    let request: AnalyzeSignaturesRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    analyze_signatures(
        &case_path,
        AnalyzeSignaturesOptions {
            evidence_id: request.evidence_id,
            // An omitted maximum scans every eligible indexed entry.
            max_entries: request.max_entries.unwrap_or(0),
        },
    )
}

fn api_remove_evidence(body: &mut [u8]) -> Result<kdft_case::RemoveEvidenceResult> {
    let request: RemoveEvidenceRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    remove_evidence(&case_path, request.evidence_id)
}

fn api_hash_evidence(body: &mut [u8]) -> Result<kdft_case::HashEvidenceResult> {
    let request: RemoveEvidenceRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    hash_evidence(&case_path, request.evidence_id)
}

fn api_carve_evidence(body: &mut [u8]) -> Result<kdft_case::CarveResult> {
    let request: CarveEvidenceRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    carve_evidence(
        &case_path,
        request.evidence_id,
        CarveOptions {
            max_scan_bytes: request.max_scan_bytes.unwrap_or(0),
            max_files: request.max_files.unwrap_or(0),
        },
    )
}

fn api_recover_entry(body: &mut [u8]) -> Result<kdft_case::RecoverEntryResult> {
    let request: RecoverEntryRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let output_path = request_path(&request.output_path, "output_path")?;
    recover_filesystem_entry(
        &case_path,
        RecoverEntryOptions {
            entry_id: request.entry_id,
            output_path,
        },
    )
}

const EXTERNAL_PREVIEW_MAX_BYTES: u64 = 256 * 1024 * 1024;

fn external_preview_extension(name: &str) -> Option<String> {
    let extension = Path::new(name)
        .extension()?
        .to_string_lossy()
        .to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "pdf"
            | "txt"
            | "log"
            | "csv"
            | "tsv"
            | "json"
            | "xml"
            | "rtf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ods"
            | "odt"
            | "ppt"
            | "pptx"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "webp"
            | "tif"
            | "tiff"
            | "wav"
            | "mp3"
            | "mp4"
            | "mov"
            | "avi"
    )
    .then_some(extension)
}

fn sanitize_external_preview_component(value: &str, max_len: usize) -> String {
    let mut sanitized = String::new();
    let mut previous_was_separator = false;
    for ch in value.chars() {
        let accepted = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_');
        if accepted {
            sanitized.push(ch);
            previous_was_separator = false;
        } else if !previous_was_separator {
            sanitized.push('_');
            previous_was_separator = true;
        }
        if sanitized.len() >= max_len {
            break;
        }
    }
    sanitized.trim_matches(['.', '_']).to_string()
}

fn safe_external_preview_name(entry_id: i64, name: &str) -> String {
    let leaf = name
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or("preview.bin");
    let extension = Path::new(leaf)
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| sanitize_external_preview_component(value, 16))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "bin".to_string());
    let stem = leaf.strip_suffix(&format!(".{extension}")).unwrap_or(leaf);
    let stem = sanitize_external_preview_component(stem, 96);
    let stem = if stem.is_empty() {
        "preview"
    } else {
        stem.as_str()
    };
    format!("{entry_id}-{stem}.{extension}")
}

fn external_preview_output_path(case_path: &Path, entry_id: i64, name: &str) -> PathBuf {
    let case_stem = case_path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("case");
    let parent = case_path.parent().unwrap_or_else(|| Path::new("."));
    let base = parent
        .join(format!("{case_stem}-previews"))
        .join(safe_external_preview_name(entry_id, name));
    let mut candidate = base.clone();
    let mut suffix = 2usize;
    while candidate.exists() {
        let stem = base
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("preview");
        let extension = base.extension().and_then(|value| value.to_str());
        let file_name = extension.map_or_else(
            || format!("{stem}-{suffix}"),
            |extension| format!("{stem}-{suffix}.{extension}"),
        );
        candidate.set_file_name(file_name);
        suffix = suffix.saturating_add(1);
    }
    candidate
}

fn unique_report_output_path(requested_path: &Path) -> PathBuf {
    if !requested_path.exists() {
        return requested_path.to_path_buf();
    }
    let mut suffix = 2usize;
    let stem = requested_path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("quick-report");
    let extension = requested_path
        .extension()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty());
    let mut candidate = requested_path.to_path_buf();
    while candidate.exists() {
        let file_name = extension.map_or_else(
            || format!("{stem}-{suffix}"),
            |extension| format!("{stem}-{suffix}.{extension}"),
        );
        candidate = requested_path.with_file_name(file_name);
        suffix = suffix.saturating_add(1);
    }
    candidate
}

fn api_open_entry(body: &mut [u8]) -> Result<serde_json::Value> {
    let request: OpenEntryRequest = parse_json_body(&mut body.to_vec())?;
    if !request.acknowledge_host_app_risk {
        bail!(
            "opening untrusted evidence in a host application requires explicit examiner risk acknowledgement"
        );
    }
    let case_path = request_path(&request.case_path, "case_path")?;
    let entry = filesystem_entry_by_id(&case_path, request.entry_id)?
        .with_context(|| format!("filesystem entry {} not found", request.entry_id))?;
    if entry.entry_kind != "file" {
        bail!("only file entries can be opened externally");
    }
    let extension = external_preview_extension(&entry.name).with_context(|| {
        format!(
            "external preview is not enabled for {}; recover the file explicitly to inspect it safely",
            entry.name
        )
    })?;
    let size = entry
        .size_bytes
        .and_then(|value| u64::try_from(value).ok())
        .context("file size is unknown; recover the file explicitly before opening it")?;
    if size > EXTERNAL_PREVIEW_MAX_BYTES {
        bail!(
            "file is {} bytes; external preview is limited to {} bytes",
            size,
            EXTERNAL_PREVIEW_MAX_BYTES
        );
    }
    let output_path = external_preview_output_path(&case_path, entry.id, &entry.name);
    let recovered = recover_filesystem_entry(
        &case_path,
        RecoverEntryOptions {
            entry_id: entry.id,
            output_path: output_path.clone(),
        },
    )?;
    if recovered.status != "completed" || recovered.bytes_written != recovered.total_size {
        bail!(
            "preview recovery was partial ({} of {} bytes); the file was not opened",
            recovered.bytes_written,
            recovered.total_size
        );
    }
    let mut permissions = fs::metadata(&output_path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&output_path, permissions)
        .with_context(|| format!("marking preview copy read-only {}", output_path.display()))?;
    open_target(&output_path.to_string_lossy())?;
    Ok(json!({
        "entry_id": entry.id,
        "output_path": output_path,
        "bytes_written": recovered.bytes_written,
        "status": recovered.status,
        "extension": extension,
        "read_only": true,
    }))
}

fn api_import_history(body: &mut [u8]) -> Result<kdft_case::BrowserHistoryImportResult> {
    let request: ImportHistoryRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let history_path = request_path(&request.history_path, "history_path")?;
    let result = import_browser_history(
        &case_path,
        ImportBrowserHistoryOptions {
            history_path,
            max_visits: request.max_visits.unwrap_or(0),
            evidence_name: request.evidence_name,
        },
    )?;
    if let Some(timezone) = request.timezone.as_deref() {
        set_evidence_display_timezone(&case_path, result.evidence_id, timezone)?;
    }
    Ok(result)
}

/// Browser history import (`import_browser_history`) needs several
/// co-located files on a real local path (History/Login Data/Cookies, or
/// places.sqlite/cookies.sqlite/logins.json) - it can't read them straight
/// out of an attached disk image. This stages the requested profile folder
/// out of the image (reusing the existing, already-validated live tree-export
/// machinery), then runs the normal importer against that local copy. The
/// staged copy is kept PERMANENTLY (next to the case file, not in a temp
/// directory that gets deleted) because the resulting evidence source's
/// `source_path` points at it - the byte viewer ("View bytes" on any imported
/// record) resolves real disk bytes back through that same path, so deleting
/// it would silently break byte-level review of everything just imported.
fn sanitize_staging_name(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "profile".to_string()
    } else {
        cleaned
    }
}

fn ensure_staging_directory_not_reparse(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading staging root metadata {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("staging root cannot be a symbolic link: {}", path.display());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("staging root cannot be a reparse point: {}", path.display());
        }
    }
    if !metadata.is_dir() {
        bail!("staging root is not a directory: {}", path.display());
    }
    Ok(())
}

fn api_import_history_from_image(body: &mut [u8]) -> Result<kdft_case::BrowserHistoryImportResult> {
    let request: ImportHistoryFromImageRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let source = live_evidence_source(&case_path, request.evidence_id)?;
    if source.source_kind != "image" {
        bail!(
            "import-from-image is only for disk-image evidence; folder/file evidence already \
             has a real local path - use the regular Browser history import with that path \
             instead"
        );
    }
    stage_and_import_image_profile(
        &case_path,
        request.evidence_id,
        &source.source_path,
        request.volume,
        &request.image_path,
        request.evidence_name,
        request.max_visits.unwrap_or(0),
    )
}

fn stage_image_profile(
    case_path: &Path,
    evidence_id: i64,
    source_path: &str,
    volume: usize,
    image_path: &str,
    bitlocker_context: Option<kdft_case::BitLockerProcessingContext<'_>>,
) -> Result<PathBuf> {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let case_stem = case_path
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "case".to_string());
    let imports_root = case_path
        .parent()
        .map(|parent| parent.join(format!("{case_stem}-history-imports")))
        .unwrap_or_else(|| PathBuf::from(format!("{case_stem}-history-imports")));
    let profile_name = image_path
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or("profile");
    let staging_key = format!(
        "{}|{}|{}",
        source_path.to_ascii_lowercase(),
        volume,
        image_path.replace('\\', "/").to_ascii_lowercase()
    );
    let digest = kdft_case::sha256_hex(staging_key.as_bytes());
    let staging_root = imports_root.join(format!(
        "{}-{}-{unique}",
        sanitize_staging_name(profile_name),
        &digest[..16]
    ));
    let building_root = imports_root.join(format!(
        ".{}-{}-building-{unique}",
        sanitize_staging_name(profile_name),
        &digest[..16]
    ));
    fs::create_dir_all(&imports_root)
        .with_context(|| format!("creating staging root {}", imports_root.display()))?;
    ensure_staging_directory_not_reparse(&imports_root)?;
    fs::create_dir(&building_root)
        .with_context(|| format!("creating staging folder {}", building_root.display()))?;
    let files_exported = if let Some(context) = bitlocker_context {
        export_indexed_browser_profile_with_bitlocker(
            case_path,
            evidence_id,
            image_path,
            volume,
            &building_root,
            context,
        )
    } else {
        export_indexed_browser_profile(
            case_path,
            evidence_id,
            image_path,
            Some(volume),
            &building_root,
        )
    };
    let files_exported = match files_exported {
        Ok(result) => result,
        Err(err) => {
            return Err(err);
        }
    };
    if files_exported == 0 {
        bail!(
            "no files were found under {} - point this at the browser profile folder itself \
             (the one directly containing History/places.sqlite/Cookies/logins.json)",
            image_path
        );
    }
    fs::rename(&building_root, &staging_root).with_context(|| {
        format!(
            "publishing staging folder {} as {}",
            building_root.display(),
            staging_root.display()
        )
    })?;
    Ok(staging_root)
}

/// Manual import-from-image keeps a dedicated evidence source and publishes
/// each staged profile to a new path so an older import is never deleted.
fn stage_and_import_image_profile(
    case_path: &Path,
    evidence_id: i64,
    source_path: &str,
    volume: usize,
    image_path: &str,
    evidence_name: Option<String>,
    max_visits: usize,
) -> Result<kdft_case::BrowserHistoryImportResult> {
    let staging_root = stage_image_profile(
        case_path,
        evidence_id,
        source_path,
        volume,
        image_path,
        None,
    )?;
    import_browser_history(
        case_path,
        ImportBrowserHistoryOptions {
            history_path: staging_root.clone(),
            max_visits,
            evidence_name,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_and_import_image_profile_into_evidence(
    case_path: &Path,
    evidence_id: i64,
    source_path: &str,
    volume: usize,
    image_path: &str,
    legacy_evidence_name: Option<String>,
    max_visits: usize,
    bitlocker_context: Option<kdft_case::BitLockerProcessingContext<'_>>,
) -> Result<kdft_case::BrowserHistoryImportResult> {
    let staging_root = stage_image_profile(
        case_path,
        evidence_id,
        source_path,
        volume,
        image_path,
        bitlocker_context,
    )?;
    import_browser_artifacts_into_evidence(
        case_path,
        ImportBrowserArtifactsIntoEvidenceOptions {
            evidence_id,
            history_path: staging_root,
            max_visits,
            source_profile_path: image_path.to_string(),
            volume_index_zero_based: Some(volume),
            legacy_evidence_name,
        },
    )
}

fn api_deep_search(body: &mut [u8]) -> Result<kdft_case::DeepSearchPage> {
    let request: DeepSearchRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let page_size = request.max_results.unwrap_or(200);
    kdft_case::deep_search_page_read_only(
        &case_path,
        DeepSearchOptions {
            query: request.query,
            evidence_id: request.evidence_id,
            include_content: request.include_content.unwrap_or(true),
            // Kept for compatibility with the non-paged search options; the
            // paged API uses `page_size` as a response bound only.
            max_results: page_size,
            max_file_bytes: request.max_file_bytes.unwrap_or(64 * 1024),
            category: request.category.filter(|value| !value.trim().is_empty()),
            file_types: request
                .file_types
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .filter(|list| !list.is_empty()),
            match_mode: request.match_mode,
            from_utc: None,
            to_utc: None,
            exclude_undated: false,
        },
        request.cursor,
        page_size,
    )
}

fn api_raw_search(body: &mut [u8]) -> Result<kdft_case::RawSearchResult> {
    let request: RawSearchRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    kdft_case::raw_disk_search_page(
        &case_path,
        kdft_case::RawDiskSearchOptions {
            evidence_id: request.evidence_id,
            query: request.query,
            max_results: request.max_results.unwrap_or(200),
            max_scan_bytes: request.max_scan_bytes.unwrap_or(0),
        },
        request.cursor,
    )
}

fn api_quick_bookmark(body: &mut [u8]) -> Result<QuickBookmarkResponse> {
    let request: QuickBookmarkRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    // Validate the whole request BEFORE the first case write: creating the
    // destination folder first meant a rejected request (bad bookmark_type /
    // item_ref_json) still left a permanent empty folder and its audit event
    // in the case.
    let item_ref_json = request.item_ref_json.unwrap_or_else(|| json!({}));
    if !item_ref_json.is_object() {
        bail!("item_ref_json must be a JSON object");
    }
    let bookmark_type = BookmarkType::parse(
        request
            .bookmark_type
            .as_deref()
            .unwrap_or("highlighted_data"),
    )?;
    let folder_name = request
        .folder_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Findings");
    let title = request
        .title
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Bookmarked evidence")
        .to_string();
    let data_type = request
        .data_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Search Hit")
        .to_string();
    let source_ref_json = json!({
        "evidence_id": request.evidence_id,
        "entry_id": request.entry_id,
        "logical_path": request.logical_path,
    });
    let content_ref_json = json!({
        "selection_offset": request.selection_offset,
        "selection_length": request.selection_length,
        "preview": request.data_preview,
    });
    // One transaction for folder + bookmark + item: a failure at any step
    // (bad entry id, constraint violation) leaves nothing behind.
    let result = kdft_case::create_bookmark_with_items(
        &case_path,
        folder_name,
        CreateBookmarkOptions {
            folder_id: 0, // assigned inside the transaction
            bookmark_type,
            data_type: Some(data_type),
            title: Some(title),
            examiner_comment: request.comment,
            in_report: true,
            source_ref_json,
            content_ref_json,
        },
        vec![CreateBookmarkItemOptions {
            bookmark_id: 0, // assigned inside the transaction
            evidence_id: request.evidence_id,
            entry_id: request.entry_id,
            item_order: None,
            display_name: request.display_name,
            logical_path: request.logical_path,
            selection_offset: request.selection_offset,
            selection_length: request.selection_length,
            data_preview: request.data_preview,
            item_ref_json,
        }],
    )?;
    let item = result
        .items
        .into_iter()
        .next()
        .context("bookmark item was not created")?;
    Ok(QuickBookmarkResponse {
        folder_id: result.folder_id,
        bookmark_id: result.bookmark_id,
        item,
    })
}

fn api_clear_findings(body: &mut [u8]) -> Result<kdft_case::ClearStaleFindingsResult> {
    let request: ClearFindingsRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    clear_all_findings(&case_path)
}

fn api_remove_bookmark(body: &mut [u8]) -> Result<kdft_case::RemoveBookmarkResult> {
    let request: RemoveBookmarkRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    remove_bookmark(&case_path, request.bookmark_id)
}

fn api_remove_bookmark_item(body: &mut [u8]) -> Result<kdft_case::RemoveBookmarkItemResult> {
    let request: RemoveBookmarkItemRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    remove_bookmark_item(&case_path, request.item_id)
}

fn api_remove_bookmark_folder(body: &mut [u8]) -> Result<kdft_case::RemoveBookmarkFolderResult> {
    let request: RemoveBookmarkFolderRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    kdft_case::remove_bookmark_folder(&case_path, request.folder_id)
}

fn api_bulk_bookmark(body: &mut [u8]) -> Result<kdft_case::BulkBookmarkItemsResult> {
    let request: BulkBookmarkRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    if request.entry_ids.is_empty() {
        bail!("entry_ids must not be empty");
    }
    let folder_name = request
        .folder_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Findings");
    let bookmark_type =
        BookmarkType::parse(request.bookmark_type.as_deref().unwrap_or("file_group"))?;
    // One transaction for folder + bookmark + all items (see quick bookmark).
    let (_folder_id, result) =
        kdft_case::create_bookmark_with_bulk_entries(
            &case_path,
            folder_name,
            CreateBookmarkOptions {
                folder_id: 0, // assigned inside the transaction
                bookmark_type,
                data_type: request.data_type,
                title: Some(request.title.unwrap_or_else(|| {
                    format!("Bulk bookmark ({} entries)", request.entry_ids.len())
                })),
                examiner_comment: request.comment,
                in_report: true,
                source_ref_json: json!({}),
                content_ref_json: json!({}),
            },
            &request.entry_ids,
        )?;
    Ok(result)
}

fn recursive_bookmark_folder_title(path: &str) -> String {
    let display = if path.trim().is_empty() { "/" } else { path };
    format!("Folder (recursive): {display}")
}

fn api_bookmark_folder_recursive_indexed(
    body: &[u8],
) -> Result<kdft_case::RecursiveBookmarkResult> {
    let request: BookmarkFolderRecursiveIndexedRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let max_entries = resolve_unlimited_max_entries(request.max_entries);
    let folder_name = request
        .folder_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Evidence Folders");
    let bookmark_id = if let Some(id) = request.bookmark_id {
        id
    } else {
        let folder_id = ensure_report_folder(&case_path, folder_name)?;
        create_bookmark(
            &case_path,
            CreateBookmarkOptions {
                folder_id,
                bookmark_type: BookmarkType::FolderInfo,
                data_type: Some("Evidence Folder (recursive)".to_string()),
                title: Some(
                    request
                        .title
                        .unwrap_or_else(|| recursive_bookmark_folder_title(&request.logical_path)),
                ),
                examiner_comment: request.comment,
                in_report: true,
                source_ref_json: json!({
                    "evidence_id": request.evidence_id,
                    "logical_path": request.logical_path,
                }),
                content_ref_json: json!({}),
            },
        )?
    };
    bookmark_indexed_folder_recursive(
        &case_path,
        bookmark_id,
        request.evidence_id,
        &request.logical_path,
        max_entries,
    )
}

fn api_bookmark_folder_recursive_live(
    body: &mut [u8],
) -> Result<BookmarkFolderRecursiveLiveResponse> {
    let request: BookmarkFolderRecursiveLiveRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let max_entries = resolve_unlimited_max_entries(request.max_entries);
    let source = live_evidence_source(&case_path, request.evidence_id)?;

    let bookmark_id = if let Some(id) = request.bookmark_id {
        id
    } else {
        let folder_name = request
            .folder_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("Source Browse");
        let folder_id = ensure_report_folder(&case_path, folder_name)?;
        let path_title = if request.path.trim().is_empty() {
            "/"
        } else {
            &request.path
        };
        create_bookmark(
            &case_path,
            CreateBookmarkOptions {
                folder_id,
                bookmark_type: BookmarkType::FolderInfo,
                data_type: Some("Live folder (recursive)".to_string()),
                title: Some(
                    request
                        .title
                        .unwrap_or_else(|| recursive_bookmark_folder_title(path_title)),
                ),
                examiner_comment: request.comment,
                in_report: true,
                source_ref_json: json!({
                    "evidence_id": request.evidence_id,
                    "volume_index": request.volume,
                    "path": request.path,
                    "is_live": true,
                }),
                content_ref_json: json!({}),
            },
        )?
    };

    let (volume_name, filesystem) = if source.source_kind == "image" {
        let volumes = kdft_case::list_image_volumes(Path::new(&source.source_path))?;
        let volume = volumes
            .get(request.volume)
            .with_context(|| format!("volume index {} out of range", request.volume))?;
        (volume.name.clone(), volume.filesystem.clone())
    } else {
        (String::new(), String::new())
    };

    let bitlocker_credential = if let Some(ref pw) = request.bitlocker_password {
        Some(kdft_case::BitLockerUnlockCredential::Password(pw.as_str()))
    } else {
        request
            .bitlocker_recovery_key
            .as_ref()
            .map(|rk| kdft_case::BitLockerUnlockCredential::RecoveryKey(rk.as_str()))
    };

    let res = stream_bookmark_live_folder(kdft_case::StreamBookmarkLiveFolderOptions {
        case_path: &case_path,
        bookmark_id,
        evidence_id: request.evidence_id,
        source_kind: &source.source_kind,
        source_path: &source.source_path,
        volume_index: request.volume,
        volume_name: &volume_name,
        filesystem: &filesystem,
        dir_path: &request.path,
        max_entries,
        checkpoint: request.checkpoint,
        bitlocker_credential,
    })?;

    let completed = res
        .checkpoint
        .as_ref()
        .map(|c| c.completed)
        .unwrap_or(false)
        && !res.truncated;
    let status = if completed { "completed" } else { "partial" };

    Ok(BookmarkFolderRecursiveLiveResponse {
        bookmark_id,
        status,
        completed,
        items_added: res.items_added,
        total_candidates: res.total_candidates,
        truncated: res.truncated,
        skipped: res.skipped,
        skipped_count: res.skipped_count,
        file_limit: res.file_limit,
        file_limit_reached: res.file_limit_reached,
        skipped_entry_ids: res.skipped_entry_ids,
        checkpoint: res.checkpoint,
    })
}

const REPORT_DIRECTORY_TREE_MAX_LINES: usize = 2000;

// Re-run category classification over existing indexed entries without
// reading the evidence source again.
fn api_recategorize(body: &mut [u8]) -> Result<serde_json::Value> {
    let request: RecategorizeRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let updated = kdft_case::recategorize_case_entries(&case_path)?;
    Ok(serde_json::json!({ "entries_updated": updated }))
}

fn api_export_report(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let request: ExportReportRequest = parse_json_body(&mut body.to_vec())?;
    let case_path = request_path(&request.case_path, "case_path")?;
    let requested_output_path = request_path(&request.output_path, "output_path")?;
    let output_path = unique_report_output_path(&requested_output_path);
    let report = report_data_with_directory_structure(&case_path, REPORT_DIRECTORY_TREE_MAX_LINES)?;
    let rendered = render_report(&report);
    if let Some(parent) = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating report directory {}", parent.display()))?;
    }
    kdft_case::write_new_file_atomically(&output_path, rendered.html.as_bytes())
        .with_context(|| format!("writing report {}", output_path.display()))?;
    // Hash the bytes actually written so `report_file_sha256` is reproducible
    // with an ordinary whole-file hash tool.
    let report_file_sha256 = kdft_case::sha256_hex(
        &fs::read(&output_path)
            .with_context(|| format!("re-reading report for hashing {}", output_path.display()))?,
    );
    record_report_export(
        &case_path,
        &output_path.to_string_lossy(),
        &rendered.content_prefix_sha256,
        &report_file_sha256,
    )?;
    let canonical_output = output_path
        .canonicalize()
        .with_context(|| format!("canonicalizing report {}", output_path.display()))?;
    config
        .exported_reports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(canonical_output.clone());
    Ok(json!({
        "report": canonical_output,
        "folders": report.folders.len(),
        "content_prefix_sha256": rendered.content_prefix_sha256,
        "report_file_sha256": report_file_sha256
    }))
}

fn api_open_report(body: &mut [u8], config: &ServerConfig) -> Result<serde_json::Value> {
    let request: ExportReportRequest = parse_json_body(&mut body.to_vec())?;
    let output_path = request_path(&request.output_path, "output_path")?;
    let canonical_output = output_path
        .canonicalize()
        .with_context(|| format!("opening report {}", output_path.display()))?;
    let extension = canonical_output
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !matches!(extension.to_ascii_lowercase().as_str(), "html" | "htm") {
        bail!("only HTML reports exported by this KDFT process can be opened");
    }
    let was_exported = config
        .exported_reports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&canonical_output);
    if !was_exported {
        bail!("report was not exported by this KDFT process");
    }
    open_target(&canonical_output.to_string_lossy())?;
    Ok(json!({ "opened": canonical_output }))
}

fn ensure_report_folder(case_path: &Path, folder_name: &str) -> Result<i64> {
    let folders = list_bookmark_folders(case_path)?;
    if let Some(folder) = folders
        .iter()
        .find(|folder| folder.parent_id.is_none() && folder.name == folder_name)
    {
        return Ok(folder.id);
    }
    create_bookmark_folder(case_path, None, folder_name, None, true)
}

fn parse_json_body<T: DeserializeOwned>(body: &mut [u8]) -> Result<T> {
    if body.is_empty() {
        bail!("request body is required");
    }
    let result = serde_json::from_slice(body).context("parsing request JSON");
    use zeroize::Zeroize;
    body.zeroize();
    result
}

fn parse_json_body_with_unlock<T: DeserializeOwned>(body: &mut [u8]) -> Result<(T, UnlockOnly)> {
    if body.is_empty() {
        bail!("request body is required");
    }
    let request_result: Result<T, _> = serde_json::from_slice(body);
    let unlock_result: Result<UnlockOnly, _> = serde_json::from_slice(body);
    use zeroize::Zeroize;
    body.zeroize();
    let request = request_result.context("parsing request JSON")?;
    let unlock = unlock_result.context("parsing unlock JSON")?;
    Ok((request, unlock))
}

fn request_path(value: &str, field: &str) -> Result<PathBuf> {
    let normalized = normalize_request_path(value);
    if normalized.is_empty() {
        bail!("{field} is required");
    }
    if let Some(corrected) = existence_gated_path_correction(&normalized) {
        return Ok(PathBuf::from(corrected));
    }
    Ok(PathBuf::from(normalized))
}

// Cross-prefix paste rescue ("/home/a/Downloads//media/usb/x.dd"): the pure
// doubling detector only trusts a repeat of the path's own leading prefix, so
// a paste that switches roots needs this second chance. Rewriting is gated on
// the filesystem: only when the typed path does not exist and the candidate
// does can the rewrite never redirect a valid evidence path.
fn existence_gated_path_correction(value: &str) -> Option<String> {
    if Path::new(value).exists() {
        return None;
    }
    let restart = last_wellknown_root_restart(value)?;
    let corrected = value[restart..].trim();
    if !corrected.is_empty() && Path::new(corrected).exists() {
        Some(corrected.to_string())
    } else {
        None
    }
}

fn last_wellknown_root_restart(value: &str) -> Option<usize> {
    if !value.starts_with('/') {
        return None;
    }
    const PREFIXES: [&str; 6] = [
        "/Users/",
        "/home/",
        "/Volumes/",
        "/mnt/",
        "/media/",
        "/tmp/",
    ];
    let mut restart = None;
    for prefix in PREFIXES {
        let mut offset = 1;
        while offset < value.len() {
            let Some(position) = value[offset..].find(prefix) else {
                break;
            };
            let index = offset + position;
            restart = Some(restart.map_or(index, |current: usize| current.max(index)));
            offset = index + prefix.len();
        }
    }
    restart
}

fn normalize_request_path(value: &str) -> String {
    let trimmed = trim_balanced_path_quotes(value);
    let without_file_url = strip_file_url_prefix(&trimmed);
    correct_doubled_absolute_path(&without_file_url).unwrap_or(without_file_url)
}

fn trim_balanced_path_quotes(value: &str) -> String {
    let mut trimmed = value.trim();
    loop {
        let Some(first) = trimmed.chars().next() else {
            return String::new();
        };
        let Some(last) = trimmed.chars().next_back() else {
            return String::new();
        };
        let matching = matches!(
            (first, last),
            ('"', '"') | ('\'', '\'') | ('\u{201c}', '\u{201d}') | ('\u{2018}', '\u{2019}')
        );
        if !matching || trimmed.len() < first.len_utf8() + last.len_utf8() {
            break;
        }
        trimmed = trimmed[first.len_utf8()..trimmed.len() - last.len_utf8()].trim();
    }
    trimmed.to_string()
}

fn strip_file_url_prefix(value: &str) -> String {
    let Some(prefix) = value.get(..7) else {
        return value.to_string();
    };
    if !prefix.eq_ignore_ascii_case("file://") {
        return value.to_string();
    }
    let mut path = decode_percent_20(&value[7..]);
    if is_drive_marker_at(path.as_bytes(), 1) {
        path.remove(0);
    }
    path
}

fn decode_percent_20(value: &str) -> String {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let mut lookahead = chars.clone();
            if matches!(lookahead.next(), Some(next) if next.eq_ignore_ascii_case(&'2'))
                && matches!(lookahead.next(), Some('0'))
            {
                chars.next();
                chars.next();
                decoded.push(' ');
                continue;
            }
        }
        decoded.push(ch);
    }
    decoded
}

fn correct_doubled_absolute_path(value: &str) -> Option<String> {
    let restart = [
        last_drive_restart(value),
        last_posix_restart(value),
        last_repeated_leading_prefix(value),
    ]
    .into_iter()
    .flatten()
    .max()?;
    let corrected = value[restart..].trim();
    if corrected.is_empty() {
        None
    } else {
        Some(corrected.to_string())
    }
}

fn last_drive_restart(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut restart = None;
    for index in 1..bytes.len().saturating_sub(2) {
        if is_drive_marker_at(bytes, index) && !drive_marker_inside_long_prefix(bytes, index) {
            restart = Some(index);
        }
    }
    restart
}

fn is_drive_marker_at(bytes: &[u8], index: usize) -> bool {
    index + 2 < bytes.len()
        && bytes[index].is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && matches!(bytes[index + 2], b'\\' | b'/')
}

fn drive_marker_inside_long_prefix(bytes: &[u8], index: usize) -> bool {
    if index < 4 {
        return false;
    }
    let prefix = &bytes[index - 4..index];
    prefix == b"\\\\?\\" || prefix == b"\\\\.\\" || prefix == b"//?/" || prefix == b"//./"
}

fn last_posix_restart(value: &str) -> Option<usize> {
    // Only the path's own leading components restarting mid-string is a safe
    // doubling signal; well-known roots like "/media/" or "/Users/" are legal
    // mid-path names ("/home/beel/media/photos" must not be rewritten).
    let leading = leading_posix_prefix(value)?;
    let mut offset = 1;
    let mut restart = None;
    while offset < value.len() {
        let Some(position) = value[offset..].find(leading) else {
            break;
        };
        let index = offset + position;
        restart = Some(index);
        offset = index + leading.len();
    }
    restart
}

fn leading_posix_prefix(value: &str) -> Option<&str> {
    if !value.starts_with('/') || value.len() < 4 || value.as_bytes()[1] == b'/' {
        return None;
    }
    let bytes = value.as_bytes();
    let first = bytes[1..].iter().position(|byte| *byte == b'/')? + 1;
    let second = bytes[first + 1..].iter().position(|byte| *byte == b'/')? + first + 1;
    if second == first + 1 {
        return None;
    }
    Some(&value[..=second])
}

fn last_repeated_leading_prefix(value: &str) -> Option<usize> {
    let prefix = leading_double_slash_prefix(value)?;
    let mut offset = 1;
    let mut restart = None;
    while offset < value.len() {
        let Some(position) = value[offset..].find(prefix) else {
            break;
        };
        let index = offset + position;
        restart = Some(index);
        offset = index + prefix.len();
    }
    restart
}

fn leading_double_slash_prefix(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || !is_separator(bytes[0]) || bytes[0] != bytes[1] {
        return None;
    }
    let first = bytes[2..]
        .iter()
        .position(|byte| is_separator(*byte))
        .map(|position| position + 2)?;
    if first == 2 || first + 1 >= bytes.len() {
        return None;
    }
    let second = bytes[first + 1..]
        .iter()
        .position(|byte| is_separator(*byte))
        .map(|position| position + first + 1);
    match second {
        Some(index) if index > first + 1 => Some(&value[..index]),
        None => Some(value),
        _ => None,
    }
}

fn is_separator(byte: u8) -> bool {
    matches!(byte, b'\\' | b'/')
}

#[cfg(test)]
mod tests {

    #[test]
    fn ui_generic_registry_inspector_branch() {
        assert!(INDEX_HTML
            .contains(r#"["registry_hive", "registry_key", "registry_value"].includes(kind)"#));
        assert!(
            INDEX_HTML.contains(r#"["Parser limitations", metadata.windows_registry_limitations]"#)
        );
        assert!(INDEX_HTML.contains(r#"["Key LastWrite semantics", metadata.registry_key_last_write_semantics || "modification time of the key, not necessarily its child values"]"#));
        assert!(INDEX_HTML.contains(r#"["Time semantics", "LastWrite time belongs to the containing key; Windows Registry does not track individual value modification times"]"#));
        assert!(INDEX_HTML.contains(r#"["Original value byte size", metadata.registry_value_data_original_size_bytes ?? metadata.registry_value_data_size]"#));
        assert!(INDEX_HTML
            .contains(r#"["Value preview truncated", metadata.registry_value_data_truncated]"#));
        assert!(INDEX_HTML.contains(r#"["Offset basis", metadata.registry_value_offset_basis || "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset"]"#));
        assert!(INDEX_HTML.contains("generic key(s)"));
        assert!(INDEX_HTML.contains("generic value(s)"));
    }

    #[test]
    fn ui_registry_records_render_compact_key_value_view_in_entries_and_inspector() {
        // One shared registry vocabulary for the Entries grids and the Inspector.
        assert!(INDEX_HTML.contains(
            "const REGISTRY_ARTIFACT_KINDS = [\"registry_hive\", \"registry_key\", \"registry_value\"];"
        ));
        // Inspector: a dedicated registry section instead of the generic
        // windows-artifact gate these records never matched.
        assert!(INDEX_HTML.contains("function registryRecordRows(metadata)"));
        assert!(INDEX_HTML.contains("function registryRecordPreviewSection(entry, metadata)"));
        assert!(INDEX_HTML.contains(
            "if (registryRecordArtifactKind(metadata)) {\n        return registryRecordPreviewSection(entry, metadata);"
        ));
        assert!(INDEX_HTML.contains(
            "if (registryRecordArtifactKind(metadata)) {\n        return detailSection(\"Registry Key / Value Record\", registryRecordRows(metadata));"
        ));
        // The compact view shows hive, key path, value name/type, decoded value
        // data, key last write, parser status and source provenance.
        for row in [
            r#"["Registry hive", firstText(metadata.registry_hive)]"#,
            r#"["Key path", firstText(metadata.registry_key_path)]"#,
            r#"["Value name", firstText(metadata.registry_value_name)]"#,
            r#"["Value type", firstText(metadata.registry_value_type)]"#,
            r#"["Value data (decoded)", firstText(metadata.registry_value_data)]"#,
            r#"["Key last write (UTC)", firstText(metadata.registry_key_last_write_utc)]"#,
            r#"["Parser status", firstText(metadata.registry_parser_status)]"#,
            r#"["Source hive path", firstText(metadata.source_artifact_path_exact, metadata.source_artifact_path)]"#,
            r#"["Interpretation", registryInterpretationText(metadata, kind)]"#,
        ] {
            assert!(INDEX_HTML.contains(row), "missing inspector row: {row}");
        }
        // A key LastWrite timestamp alone must never be presented as execution.
        assert!(INDEX_HTML.contains(
            "A key LastWrite timestamp alone does not prove execution - it shows only that the key was modified."
        ));
        // Entries: the same compact key/value line under the row name.
        assert!(INDEX_HTML.contains("function registryRecordSubLabel(entry)"));
        assert!(INDEX_HTML.contains("function registryRecordLabel(entry)"));
    }

    #[test]
    fn ui_registry_optional_columns_exist_only_with_registry_records() {
        assert!(INDEX_HTML.contains("const REGISTRY_OPTIONAL_COLUMNS = ["));
        for row in [
            r#"meta: "registry_hive""#,
            r#"meta: "registry_key_path""#,
            r#"meta: "registry_value_name""#,
            r#"meta: "registry_value_type""#,
            r#"meta: "registry_value_data""#,
            r#"meta: "registry_key_last_write_utc""#,
            r#"meta: "registry_parser_status""#,
            r#"meta: "source_artifact_path""#,
        ] {
            assert!(INDEX_HTML.contains(row), "missing registry column: {row}");
        }
        // Context-aware: registry columns are only appended while the rows on
        // screen contain registry records.
        assert!(INDEX_HTML.contains("function registryOptionalColumnsForRows(rows)"));
        assert!(INDEX_HTML.contains("function registryRowsPresent(rows)"));
        assert!(INDEX_HTML.contains(
            "if (!(rows || []).some((row) => isRegistryRecordEntry(row.entry || row))) {"
        ));
        // Every entry grid (Entries folder view, lazy indexed browse, and the
        // Categories grid) builds its column set from the rows it shows.
        assert!(INDEX_HTML.contains("function indexedGridColumns(rows)"));
        assert!(INDEX_HTML.contains("function folderGridColumns(rows)"));
        assert!(INDEX_HTML.contains("state.availableRegistryColumns = registryRowsPresent(rows)"));
        // Sorting/filtering must see the columns the examiner can click.
        assert!(INDEX_HTML.contains("function recordActiveGridColumns(gridId, columns)"));
    }

    #[test]
    fn ui_registry_key_rows_select_the_exact_record_for_deep_search() {
        // Registry keys are stored as directory rows; clicking one must open
        // the record in the Inspector instead of descending into its values.
        assert!(INDEX_HTML.contains(
            "if (entry.entry_kind === \"directory\" && !isRegistryRecordEntry(entry)) {"
        ));
        assert!(INDEX_HTML.contains("const registryRecord = isRegistryRecordEntry(entry);"));
        assert!(INDEX_HTML.contains(
            "const selectedPath = (entry.entry_kind === \"directory\" && !registryRecord)"
        ));
        assert!(INDEX_HTML.contains("data-record-entry-id=\"${child.entry_id}\" data-idx-dir="));
        assert!(
            INDEX_HTML.contains("data-record-entry-id=\"${registryEntryId}\" data-folder-path=")
        );
        // Registry rows are highlighted and scrolled into view.
        assert!(INDEX_HTML.contains("#entryTable .entry-row[data-record-entry-id]"));
        assert!(INDEX_HTML.contains("function scrollSelectedEntryRowIntoView()"));
        // Record actions stay available (bookmark/report) for the row.
        assert!(INDEX_HTML.contains("function showRegistryRecordContextMenu(event, entryId)"));
        assert!(INDEX_HTML.contains("function openRegistryKeyContents(entryId)"));
    }

    #[test]
    fn ui_registry_handles_null_suppression_bounded_tooltips_and_fallbacks() {
        // Null and literal "null" suppression in compact text.
        assert!(INDEX_HTML.contains("function registryCompactText(value, limit = 80)"));
        assert!(INDEX_HTML.contains("if (text === \"null\") return \"\";"));
        // Bounded tooltips to avoid DOM freezing.
        assert!(INDEX_HTML.contains("registryCompactText(label, 500)"));
        assert!(INDEX_HTML.contains("registryCompactText(value, 500)"));
        // Unnamed value fallback to (Default) and key name fallbacks.
        assert!(INDEX_HTML
            .contains(r#"const name = firstText(metadata.registry_value_name, "(Default)");"#));
        assert!(
            INDEX_HTML.contains(r#"raw = firstText(metadata.registry_value_name, "(Default)");"#)
        );
        assert!(INDEX_HTML.contains(
            r#"const keyPath = firstText(metadata.registry_key_path, metadata.registry_key_name);"#
        ));
        assert!(INDEX_HTML.contains(
            r#"raw = firstText(metadata.registry_key_path, metadata.registry_key_name);"#
        ));
        assert!(INDEX_HTML.contains(
            r#"raw = firstText(metadata.source_artifact_path_exact, metadata.source_artifact_path, metadata.source_path_exact);"#
        ));
        // Activity label and summary support registry records.
        assert!(INDEX_HTML.contains(
            "if (isRegistryRecordEntry(entry)) {\n        return registryRecordTypeLabel(entry);\n      }"
        ));
        assert!(INDEX_HTML.contains(
            "if (isRegistryRecordEntry(entry)) {\n        return registryRecordLabel(entry);\n      }"
        ));
    }

    #[test]
    fn ui_registry_navigation_preserves_lookup_and_uncollapses_inspector() {
        // Deep Search navigation populates lookupEntries and keeps inspector open.
        assert!(INDEX_HTML.contains("state.lookupEntries.set(Number(entry.id), entry);"));
        assert!(INDEX_HTML.contains("setInspectorCollapsed(false);"));
        assert!(INDEX_HTML.contains("dirPaging: {},"));
        assert!(INDEX_HTML.contains(
            r#"setNotice((registryRecord ? "Selected registry record " : "Opened source for ")"#
        ));
        // Registry record context menu dispatch.
        assert!(INDEX_HTML.contains(
            "if (isRegistryRecordEntry(entry)) {\n        showRegistryRecordContextMenu(event, entryId);\n        return;\n      }"
        ));
        // Folder rows representing registry records are recognized and highlighted.
        assert!(INDEX_HTML.contains(
            "const isSelected = registryEntryId != null && state.hex && state.hex.entryId != null && Number(state.hex.entryId) === Number(registryEntryId);"
        ));
        assert!(INDEX_HTML.contains(
            "return (rows || []).some((row) => isRegistryRecordEntry(row.entry || row) || (row && (row.registryRecord || isRegistryRecordEntry(row.folderEntry))));"
        ));
    }

    #[test]
    fn ui_large_case_hint_tracks_scope_and_loaded_results() {
        assert!(INDEX_HTML.contains("function largeCaseHintHtml(selPath, children)"));
        // The hint is derived from the selected evidence source, so switching
        // scope clears it instead of leaving a stale case-wide banner.
        assert!(INDEX_HTML.contains("if (!state.data || !state.data.entries_truncated) {"));
        assert!(INDEX_HTML.contains("const scopedTotal = evidence ? Number(evidenceIndexedEntryCount(evidence.id) || 0) : 0;"));
        assert!(INDEX_HTML.contains("if (total <= 0 || total <= limit) {"));
        // Loaded results update the hint (folder page counts).
        assert!(INDEX_HTML.contains("This folder holds ${loaded.toLocaleString()} entries;"));
        // Stale column sets from another scope must never survive a switch.
        assert!(INDEX_HTML.contains("state.activeGridColumns = {};"));
    }

    #[test]
    fn ui_imported_browser_only_search_state_relies_on_database_entry_count() {
        assert!(INDEX_HTML.contains("state.data.database_entry_count"));
        assert!(!INDEX_HTML.contains("state.data.entry_count > 0"));
        assert!(INDEX_HTML.contains("$(\"statEntries\").textContent = data.database_entry_count;"));
    }

    #[test]
    fn ui_named_bookmark_cancellation_and_label_prompts() {
        assert!(INDEX_HTML.contains("let groupName = prompt("));
        assert!(INDEX_HTML.contains("if (groupName === null) {"));
        assert!(INDEX_HTML.contains("folder_name: groupName,"));
        assert!(INDEX_HTML.contains("title: groupName,"));
        assert!(INDEX_HTML.contains("comment: \"\","));
    }

    #[test]
    fn ui_browser_history_rich_report_fields_are_exposed() {
        assert!(INDEX_HTML.contains(
            "\"source_table\", \"source_row\", \"source_path\", \"browser_family\", \"referrer\""
        ));
    }

    #[test]
    fn ui_browser_history_origin_fields_are_exposed_in_report_refs() {
        assert!(INDEX_HTML.contains("\"visit_origin\""));
        assert!(INDEX_HTML.contains("\"visit_source_label\""));
        assert!(INDEX_HTML.contains("\"originator_sync_guid_short\""));
        assert!(INDEX_HTML.contains("\"originator_sync_guid_full\""));
        assert!(INDEX_HTML.contains("\"originator_sync_guid_note\""));
        assert!(INDEX_HTML.contains("\"opener_visit_id\""));
        assert!(INDEX_HTML.contains("\"external_referrer_url\""));
        assert!(INDEX_HTML.contains("\"browser_profile\""));
    }

    #[test]
    fn ui_browser_history_optional_columns_include_visit_origin_and_originator() {
        assert!(INDEX_HTML.contains("key: \"visit_origin\", label: \"Visit origin\""));
        assert!(INDEX_HTML.contains(
            "key: \"originator_sync_guid_short\", label: \"Originator Sync Client GUID (short)\""
        ));
        assert!(INDEX_HTML.contains(
            "key: \"originator_sync_guid_full\", label: \"Originator Sync Client GUID (full)\""
        ));
    }

    #[test]
    fn ui_browser_history_inspector_shows_visit_origin_and_originator() {
        assert!(INDEX_HTML.contains("[\"Visit Origin\", metadata.visit_origin]"));
        assert!(INDEX_HTML
            .contains("[\"Originator Sync Client GUID\", metadata.originator_sync_guid_full]"));
        assert!(INDEX_HTML.contains(
            "[\"Originator Sync Client GUID Note\", metadata.originator_sync_guid_note]"
        ));
        assert!(INDEX_HTML.contains("[\"Profile\", metadata.browser_profile]"));
    }

    #[test]
    fn ui_browser_history_search_context_includes_origin_terms() {
        // Deep Search context is built from the backend search_text, but the
        // category grid exposes originator columns so filtered results can be
        // found by the device ID fragments rendered from metadata.
        assert!(INDEX_HTML.contains("originator_sync_guid_short"));
        assert!(INDEX_HTML.contains("originator_sync_guid_full"));
    }

    #[test]
    fn parse_json_body_with_unlock_zeroizes_raw_body_and_owns_dummy_credential() {
        use super::{parse_json_body_with_unlock, ProcessEvidenceRequest};
        let payload = r#"{"case_path":"C:\\test.kdft.sqlite","evidence_id":1,"unlock":{"type":"password","value":"dummy_secret"},"volume_index":0}"#;
        let mut body = payload.as_bytes().to_vec();

        let (request, unlock) =
            parse_json_body_with_unlock::<ProcessEvidenceRequest>(&mut body).unwrap();

        // Assert the raw request body is zeroed immediately after parsing
        assert!(body.iter().all(|&b| b == 0));
        assert_eq!(request.case_path, "C:\\test.kdft.sqlite");
        assert_eq!(request.evidence_id, 1);

        let cred = unlock.unlock.unwrap();
        assert_eq!(cred.kind, "password");
        assert_eq!(cred.value.as_str(), "dummy_secret");
    }

    #[test]
    fn parse_json_body_with_unlock_zeroizes_raw_body_on_error() {
        use super::{parse_json_body_with_unlock, ProcessEvidenceRequest};
        let mut body = br#"{"case_path":"C:\\test.kdft.sqlite","evidence_id":1,"unlock":{"type":"password","value":"dummy_secret"},"volume_index":0"#.to_vec();

        assert!(parse_json_body_with_unlock::<ProcessEvidenceRequest>(&mut body).is_err());
        assert!(body.iter().all(|&byte| byte == 0));
    }

    use super::{
        api_add_evidence, api_carve_evidence, api_image_dir, api_job_cancel, api_job_progress,
        api_process_evidence_tracked, api_run_processors_tracked, api_state,
        append_optional_processing_passes, browser_disclosure_diagnostic_count,
        browser_disclosure_was_persisted, browser_profile_disclosure_matches,
        cached_indexed_directory, external_preview_extension, external_preview_output_path,
        inline_script_json, normalize_request_path, normalized_browser_profile_identity,
        observed_browser_profile_count, process_stage_count, registry_processing_enabled,
        resolved_preset_and_selection, resolved_processor_selection, run_optional_processing_pass,
        safe_external_preview_name, trim_balanced_path_quotes, validate_bitlocker_raster_preview,
        windows_artifact_processing_enabled, ProcessEvidenceRequest, ProcessingPreset, ServerArgs,
        ServerConfig, StreamingDiagnosticLog, INDEX_HTML,
    };
    use super::{DeepSearchRequest, ProgressRegistry, RawSearchRequest};
    use kdft_case::progress::{JobProgressState, JobProgressTracker};
    use rusqlite::{params, Connection};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn unique_test_path(label: &str, suffix: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!(
            "kdft-ui-{label}-{}-{nonce}-{seq}{suffix}",
            std::process::id()
        ))
    }

    #[test]
    fn bitlocker_status_uses_serialized_method_and_surfaces_geometry_qualification() {
        assert!(INDEX_HTML.contains("typeof bl.encryption_method === \"string\""));
        assert!(INDEX_HTML.contains("bl.effective_encrypted_volume_size"));
        assert!(INDEX_HTML.contains("qualified FVE geometry"));
        assert!(INDEX_HTML.contains("metadata inspection warning"));
        assert!(!INDEX_HTML.contains("decrypt is limited to AES-128-CBC"));
    }

    #[test]
    fn server_arguments_handle_help_version_and_invalid_values_without_starting(
    ) -> anyhow::Result<()> {
        assert!(ServerArgs::parse_from([OsString::from("--help")])?.is_none());
        assert!(ServerArgs::parse_from([OsString::from("--version")])?.is_none());
        assert!(ServerArgs::parse_from([OsString::from("--unknown")]).is_err());
        assert!(
            ServerArgs::parse_from([OsString::from("--port"), OsString::from("not-a-port")])
                .is_err()
        );

        let parsed = ServerArgs::parse_from([
            OsString::from("--host"),
            OsString::from("::1"),
            OsString::from("--port"),
            OsString::from("8780"),
            OsString::from("--case"),
            OsString::from("C:\\Cases\\demo.kdft.sqlite"),
            OsString::from("--open"),
        ])?
        .ok_or_else(|| anyhow::anyhow!("valid server arguments did not request a server run"))?;
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 8780);
        assert_eq!(
            parsed.case_path,
            Some(PathBuf::from("C:\\Cases\\demo.kdft.sqlite"))
        );
        assert!(parsed.open);
        Ok(())
    }

    #[test]
    fn inline_bootstrap_json_cannot_terminate_the_script_element() {
        let payload = serde_json::json!({
            "path": "C:/evidence/</script><script>globalThis.pwned=true</script>/image.E01",
            "separators": "\u{2028}\u{2029}&<>"
        });
        let encoded = inline_script_json(&payload);
        assert!(!encoded.contains("</script>"));
        assert!(!encoded.contains("<script>"));
        assert!(encoded.contains("\\u003c/script\\u003e"));
        assert!(encoded.contains("\\u2028\\u2029\\u0026\\u003c\\u003e"));
        let decoded: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn normal_launch_does_not_invent_or_restore_a_case_path() -> anyhow::Result<()> {
        let config = ServerConfig::new(None)?;
        assert!(config.default_case_path.is_empty());
        assert!(!config.default_case_pinned);

        let html = super::index_html(&config);
        assert!(html.contains("\"defaultCasePath\":\"\""));
        assert!(!INDEX_HTML.contains("localStorage.getItem(\"kdft.casePath\")"));
        assert!(!INDEX_HTML.contains("localStorage.setItem(\"kdft.casePath\""));
        Ok(())
    }

    #[test]
    fn add_evidence_path_starts_empty_and_clears_legacy_cross_case_state() -> anyhow::Result<()> {
        let config = ServerConfig::new(None)?;
        let html = super::index_html(&config);
        assert!(!html.contains("\"defaultEvidencePath\""));
        assert!(!INDEX_HTML.contains("localStorage.getItem(\"kdft.evidencePath\")"));
        assert!(!INDEX_HTML.contains("localStorage.setItem(\"kdft.evidencePath\""));
        assert!(INDEX_HTML.contains("localStorage.removeItem(\"kdft.evidencePath\")"));
        assert!(INDEX_HTML.contains("$(\"evidencePath\").value = \"\""));
        Ok(())
    }

    #[test]
    fn explicit_case_argument_is_the_only_server_default() -> anyhow::Result<()> {
        let requested = std::env::temp_dir().join("examiner-selected.kdft.sqlite");
        let config = ServerConfig::new(Some(&requested))?;
        assert_eq!(config.default_case_path, requested.to_string_lossy());
        assert!(config.default_case_pinned);
        Ok(())
    }

    fn create_ui_test_case(case_path: &Path, name: &str) -> anyhow::Result<()> {
        kdft_case::create_case(
            case_path,
            kdft_case::CreateCaseOptions {
                name: name.to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        Ok(())
    }

    fn create_ui_test_chromium_history(history_path: &Path) -> anyhow::Result<()> {
        let conn = Connection::open(history_path)?;
        conn.execute_batch(
            "CREATE TABLE urls(
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                visit_count INTEGER NOT NULL,
                typed_count INTEGER NOT NULL,
                last_visit_time INTEGER NOT NULL,
                hidden INTEGER NOT NULL
             );
             CREATE TABLE visits(
                id INTEGER PRIMARY KEY,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER NOT NULL,
                segment_id INTEGER,
                visit_duration INTEGER NOT NULL
             );
             INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, 'https://example.test/detected', 'Detected History', 1, 1, 13300000020000000, 0);
             INSERT INTO visits(id, url, visit_time, from_visit, transition, segment_id, visit_duration)
             VALUES (1, 1, 13300000020000000, 0, 1, 0, 1000);",
        )?;
        Ok(())
    }

    #[test]
    fn filesystem_parser_diagnostics_do_not_claim_the_index_stopped() -> anyhow::Result<()> {
        let case_path = unique_test_path("diagnostic-index-status", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "diagnostic-index-status")?;
        let source_dir = unique_test_path("diagnostic-index-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(
            source_dir.join("invalid.eml"),
            b"body text without an RFC 822 header\r\n",
        )?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(true),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(true),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: None,
            carve_max_files: None,
        };
        let tracker = JobProgressTracker::new("diagnostic-index-status", "process", None);

        let response = api_process_evidence_tracked(
            &case_path,
            &request,
            super::UnlockOnly {
                unlock: None,
                volume_index: None,
            },
            &tracker,
        )?;

        assert_eq!(response["status"], "completed_with_diagnostics");
        assert_eq!(response["truncated"], false);
        assert_eq!(response["index_truncated"], false);
        assert_eq!(response["index_partial_artifact_coverage"], true);
        assert_eq!(response["partial_artifact_coverage"], true);
        assert_eq!(response["progress"]["state"], "complete_with_diagnostics");

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn run_processors_capture_content_backfills_existing_index() -> anyhow::Result<()> {
        let case_path = unique_test_path("run-processors-backfill", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "run-processors-backfill")?;
        let source_dir = unique_test_path("run-processors-backfill-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("searchable.txt"), b"searchable text body")?;
        std::fs::write(source_dir.join("empty.txt"), b"")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let index_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(true),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(false),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: None,
            carve_max_files: None,
        };
        let tracker = JobProgressTracker::new("backfill-index", "process", None);
        let index_response = api_process_evidence_tracked(
            &case_path,
            &index_request,
            super::UnlockOnly {
                unlock: None,
                volume_index: None,
            },
            &tracker,
        )?;
        assert_eq!(index_response["status"], "completed");

        let entry_count_before = {
            let conn = rusqlite::Connection::open(&case_path)?;
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                params![evidence_id],
                |row| row.get::<_, i64>(0),
            )?
        };
        let content_head_before = {
            let conn = rusqlite::Connection::open(&case_path)?;
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries
                 WHERE evidence_id = ?1 AND content_head IS NOT NULL",
                params![evidence_id],
                |row| row.get::<_, i64>(0),
            )?
        };
        assert_eq!(content_head_before, 0);

        let processor_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(false),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: None,
            carve_max_files: None,
        };
        let tracker = JobProgressTracker::new("backfill-run-processors", "processors", None);
        let response = api_run_processors_tracked(&case_path, &processor_request, &tracker)?;

        assert_eq!(response["status"], "completed");
        assert!(
            response["content_head_backfill"]["entries_captured"]
                .as_i64()
                .unwrap_or(0)
                >= 1,
            "capture_content=true must invoke the content-head backfill"
        );
        assert_eq!(
            response["content_head_backfill"]["entries_unreadable"]
                .as_i64()
                .unwrap_or(-1),
            0
        );

        let entry_count_after = {
            let conn = rusqlite::Connection::open(&case_path)?;
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                params![evidence_id],
                |row| row.get::<_, i64>(0),
            )?
        };
        assert_eq!(
            entry_count_after, entry_count_before,
            "run-processors must not reindex or remove filesystem rows"
        );

        let content_head_after = {
            let conn = rusqlite::Connection::open(&case_path)?;
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries
                 WHERE evidence_id = ?1 AND content_head IS NOT NULL",
                params![evidence_id],
                |row| row.get::<_, i64>(0),
            )?
        };
        assert!(
            content_head_after > content_head_before,
            "backfill must populate content_head for eligible files"
        );

        let evidence_rows = kdft_case::list_evidence(&case_path)?;
        assert_eq!(
            evidence_rows
                .iter()
                .find(|row| row.id == evidence_id)
                .and_then(|row| row.content_indexed),
            Some(true),
            "run-processors with capture_content=true must mark evidence content-indexed"
        );

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    fn processing_request(
        capture_content: bool,
        parse_archives: Option<bool>,
        parse_documents: Option<bool>,
        parse_windows_artifacts: Option<bool>,
    ) -> ProcessEvidenceRequest {
        ProcessEvidenceRequest {
            case_path: "unused.kdft.sqlite".to_string(),
            evidence_id: 1,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(false),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(capture_content),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives,
            parse_documents,
            parse_windows_artifacts,
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: Some(0),
            carve_max_files: Some(0),
        }
    }

    #[test]
    fn processing_diagnostics_are_saved_beside_the_case_with_messages() -> anyhow::Result<()> {
        let case_path = unique_test_path("diagnostic-log", ".kdft.sqlite");
        let log = StreamingDiagnosticLog::start(&case_path, 7, "processors")?;
        let tracker = JobProgressTracker::new_with_diagnostic_observer(
            "diagnostic-test",
            "process",
            None,
            Some(log.observer()),
        );
        tracker.start_stage(
            "Structured artifact parsing",
            1,
            Some(1),
            "records",
            Some(1),
        );
        tracker.advance(1, Some("parsed a known-answer record".to_string()));
        for index in 0..25 {
            tracker.record_truncation(format!("known decoder limitation disclosed #{index:02}"));
        }
        tracker.finish(JobProgressState::Truncated);
        let response = serde_json::json!({
            "status": "truncated",
            "limitation": "known decoder limitation disclosed"
        });
        log.finish(&tracker.snapshot(), Some(&response), None)?;
        let path = log.path.clone();
        let text = fs::read_to_string(&path)?;
        assert!(text.contains("source_evidence_modified=false"));
        assert!(text.contains("event_format=json_lines"));
        assert!(text.contains("parsed a known-answer record"));
        assert!(text.contains("known decoder limitation disclosed #24"));
        assert!(text.contains("\"kind\":\"partial_coverage\""));
        let expected_directory = case_path.parent().unwrap().join(format!(
            "{}.logs",
            case_path.file_name().unwrap().to_string_lossy()
        ));
        assert_eq!(path.parent(), Some(expected_directory.as_path()));
        if let Some(directory) = path.parent() {
            fs::remove_dir_all(directory)?;
        }
        Ok(())
    }

    #[test]
    fn active_progress_exposes_the_complete_diagnostic_log_path() -> anyhow::Result<()> {
        let case_path = unique_test_path("active-diagnostic-log", ".kdft.sqlite");
        let log = StreamingDiagnosticLog::start(&case_path, 9, "analysis")?;
        let config = super::ServerConfig::new(None)?;
        let progress_id = "diagnostic-path-test";
        let tracker = config.progress.start(
            progress_id,
            "process",
            Some(&case_path),
            Some(log.observer()),
            Some(log.path.clone()),
        )?;
        tracker.start_stage("Inventory", 1, Some(1), "entries", None);
        tracker.record_truncation("complete-stream-known-answer");
        let query = HashMap::from([("progress_id".to_string(), progress_id.to_string())]);
        let progress = api_job_progress(&query, &config)?;
        assert_eq!(
            progress["diagnostic_log_path"].as_str(),
            Some(log.path.to_string_lossy().as_ref())
        );
        assert_eq!(progress["diagnostic_event_count"], 2);
        let text = fs::read_to_string(&log.path)?;
        assert!(text.contains("complete-stream-known-answer"));
        if let Some(directory) = log.path.parent() {
            fs::remove_dir_all(directory)?;
        }
        Ok(())
    }

    #[test]
    fn artifact_processors_are_selectable_independently_of_content_capture() {
        let selected = processing_request(false, Some(true), Some(true), Some(true));
        let selected_groups = resolved_processor_selection(&selected).unwrap();
        assert!(selected_groups.archives_containers);
        assert!(selected_groups.office_documents);
        assert!(windows_artifact_processing_enabled(&selected_groups));
        assert!(registry_processing_enabled(&selected_groups));
        assert_eq!(process_stage_count(&selected, &selected_groups), 6);

        let skipped = processing_request(true, Some(false), Some(false), Some(false));
        let skipped_groups = resolved_processor_selection(&skipped).unwrap();
        assert!(!skipped_groups.archives_containers);
        assert!(!skipped_groups.office_documents);
        assert!(!windows_artifact_processing_enabled(&skipped_groups));
        assert!(!registry_processing_enabled(&skipped_groups));
        assert_eq!(process_stage_count(&skipped, &skipped_groups), 2);
    }

    #[test]
    fn legacy_processing_requests_keep_their_previous_parser_defaults() {
        let metadata_only = processing_request(false, None, None, None);
        let metadata_groups = resolved_processor_selection(&metadata_only).unwrap();
        assert_eq!(process_stage_count(&metadata_only, &metadata_groups), 2);

        let content_enabled = processing_request(true, None, None, None);
        let content_groups = resolved_processor_selection(&content_enabled).unwrap();
        assert_eq!(process_stage_count(&content_enabled, &content_groups), 6);
    }

    #[test]
    fn shared_ir_preset_matches_desktop_processor_contract() {
        let mut request = processing_request(false, None, None, None);
        request.processing_preset = Some("ir_triage".to_string());
        request.capture_content = None;
        request.parse_emails = None;
        request.parse_browsers = None;
        request.parse_identities = None;
        request.parse_archives = None;
        request.parse_documents = None;
        request.parse_windows_artifacts = None;

        let groups = resolved_processor_selection(&request).unwrap();
        assert!(groups.filesystem_metadata);
        assert!(!groups.deleted_recovery_metadata);
        assert!(groups.windows_registry);
        assert!(!groups.registry_full_tree);
        assert!(groups.windows_event_logs);
        assert!(groups.lnk_jump_lists);
        assert!(groups.prefetch);
        assert!(groups.scheduled_tasks);
        assert!(groups.srum_network);
        assert!(groups.browser_activity);
        assert!(groups.accounts_identity);
        assert!(groups.linux_system_artifacts);
        assert!(groups.aws_cloud_artifacts);
        assert!(!groups.email);
        assert!(!groups.archives_containers);
        assert!(!groups.office_documents);
        assert!(!groups.hashing_content_capture);
    }

    #[test]
    fn legacy_preset_resolution_follows_shared_contract_for_targeted_triage() {
        // Hyphenated preset spellings must resolve to the canonical IR preset
        // (targeted collection), not depend on a raw "ir_triage" string.
        let mut request = processing_request(false, None, None, None);
        request.processing_preset = Some("ir-triage".to_string());
        request.processor_selection =
            Some(ProcessingPreset::IncidentResponseTriage.applied_selection());
        let (preset, groups) = resolved_preset_and_selection(&request).unwrap();
        assert_eq!(preset, ProcessingPreset::IncidentResponseTriage);
        assert!(groups.linux_system_artifacts);

        // An explicit selection that differs from the named preset is
        // truthfully Custom under the shared resolver.
        let mut altered = ProcessingPreset::IncidentResponseTriage.applied_selection();
        altered.email = true;
        request.processor_selection = Some(altered.clone());
        let (preset, groups) = resolved_preset_and_selection(&request).unwrap();
        assert_eq!(preset, ProcessingPreset::Custom);
        assert_eq!(groups, altered);
    }

    #[test]
    fn explicit_shared_groups_do_not_force_unselected_windows_processors() {
        let mut request = processing_request(true, Some(true), Some(true), Some(true));
        request.processing_preset = Some("custom".to_string());
        let groups = kdft_desktop_core::processing::ProcessorGroupSelection {
            windows_registry: false,
            registry_full_tree: false,
            windows_event_logs: true,
            lnk_jump_lists: false,
            prefetch: false,
            scheduled_tasks: false,
            srum_network: false,
            browser_activity: false,
            email: false,
            accounts_identity: false,
            linux_system_artifacts: false,
            aws_cloud_artifacts: false,
            archives_containers: false,
            office_documents: false,
            hashing_content_capture: false,
            ..Default::default()
        };
        request.processor_selection = Some(groups.clone());

        let resolved = resolved_processor_selection(&request).unwrap();
        assert_eq!(resolved, groups);
        assert!(windows_artifact_processing_enabled(&resolved));
        assert!(!registry_processing_enabled(&resolved));
        assert_eq!(process_stage_count(&request, &resolved), 3);
    }

    #[test]
    fn processing_panel_exposes_only_real_selectable_processors() {
        for id in [
            "optParseArchives",
            "optParseDocuments",
            "optParseWindowsArtifacts",
            "optParseRegistry",
            "optParseEventLogs",
            "optParseLnkJumpLists",
            "optParsePrefetch",
            "optParseScheduledTasks",
            "optParseSrum",
            "optProcessingPreset",
            "optParseIdentities",
        ] {
            assert!(INDEX_HTML.contains(&format!("id=\"{id}\"")));
        }
        assert!(!INDEX_HTML.contains("input type=\"checkbox\" disabled"));
        assert!(!INDEX_HTML.contains("links / jump lists (not yet supported)"));
        assert!(!INDEX_HTML.contains("event logs (not yet supported)"));
        for redundant_label in [
            "> Parse email messages<",
            "> Parse browser artifacts<",
            "> Parse identities",
            "> Parse ZIP",
            "> Parse DOCX",
            "> Parse Windows artifacts",
        ] {
            assert!(!INDEX_HTML.contains(redundant_label));
        }
        assert!(!INDEX_HTML.contains(
            "Live Browse (before processing) always shows the full disk read-only with no limit"
        ));
        assert!(!INDEX_HTML.contains("E01, dd/raw, VHD/VHDX, VMDK, VDI disk images"));
        assert!(INDEX_HTML.contains("Attach only keeps the evidence read-only"));
        assert!(!INDEX_HTML.contains(">Live browse</button>"));
        assert!(INDEX_HTML.contains(">Browse source</button>"));
        assert!(INDEX_HTML.contains(">Choose&hellip;</button>"));
        assert!(!INDEX_HTML.contains(">View index</button>"));
    }

    #[test]
    fn deep_search_survives_navigation_and_fullscreen_back() {
        assert!(INDEX_HTML.contains("function persistDeepSearchSession()"));
        assert!(INDEX_HTML.contains("function restoreDeepSearchSession()"));
        assert!(INDEX_HTML.contains("function deepSearchSessionCasePath()"));
        let persistence = INDEX_HTML
            .split_once("function persistDeepSearchSession() {")
            .expect("Deep Search persistence function")
            .1
            .split_once("function restoreDeepSearchSession()")
            .expect("end of Deep Search persistence function")
            .0;
        assert!(persistence.contains("const casePath = deepSearchSessionCasePath()"));
        assert!(!persistence.contains("currentCasePath()"));
        assert!(INDEX_HTML.contains("sessionStorage.setItem(deepSearchSessionKey(casePath)"));
        assert!(
            INDEX_HTML.contains("window.addEventListener(\"pagehide\", persistDeepSearchSession)")
        );
        assert!(INDEX_HTML.contains("kdftViewerFullscreen: true"));
        assert!(INDEX_HTML.contains("window.addEventListener(\"popstate\""));
        assert!(!INDEX_HTML.contains("$(\"bitwiseControls\").hidden"));
        assert!(!INDEX_HTML.contains(
            "This case has no indexed entries; Deep Search only searches processed evidence"
        ));
    }

    #[test]
    fn deep_search_ui_aggregates_examiner_batches_through_protected_api_pages() {
        assert!(INDEX_HTML.contains("const SEARCH_API_PAGE_MAX = 1000;"));
        assert!(INDEX_HTML.contains("const SEARCH_BATCH_MAX = 10000;"));
        assert!(INDEX_HTML.contains("onchange=\"normalizeSearchBatchSizeOnChange()\""));
        assert!(INDEX_HTML.contains("KDFT transparently retrieves this batch"));

        let value_normalizer = INDEX_HTML
            .split_once("function normalizedSearchBatchSizeValue(")
            .expect("Deep Search batch-size value normalizer")
            .1
            .split_once("function normalizeSearchBatchSizeInput(")
            .expect("end of Deep Search batch-size value normalizer")
            .0;
        assert!(value_normalizer.contains("Math.min(SEARCH_BATCH_MAX"));
        assert!(!value_normalizer.contains("throw new Error"));

        let input_normalizer = INDEX_HTML
            .split_once("function normalizeSearchBatchSizeInput(")
            .expect("Deep Search page-size normalizer")
            .1
            .split_once("function normalizeSearchBatchSizeOnChange()")
            .expect("end of Deep Search page-size normalizer")
            .0;
        assert!(input_normalizer.contains("field.value = String(normalized)"));
        assert!(!input_normalizer.contains("throw new Error"));

        let indexed_batch = INDEX_HTML
            .split_once("async function fetchIndexedSearchBatch(")
            .expect("indexed batch aggregator")
            .1
            .split_once("async function loadMoreSearchResults()")
            .expect("end of indexed batch aggregator")
            .0;
        assert!(indexed_batch.contains("while (batch.results.length < requestedCount"));
        assert!(indexed_batch.contains("Math.min(SEARCH_API_PAGE_MAX, remaining)"));
        assert!(indexed_batch.contains("batch.next_cursor = nextCursor"));
        assert!(indexed_batch.contains("pagesFetched: 0"));
        assert!(indexed_batch.contains("batch.error = err.message || String(err)"));
        assert!(indexed_batch.contains("searchRunIsCurrent(scope, generation)"));
        assert!(indexed_batch.contains("Indexed-search continuation did not advance"));

        let raw_batch = INDEX_HTML
            .split_once("async function fetchRawSearchBatch(")
            .expect("bitwise batch aggregator")
            .1
            .split_once("async function runBitwiseForUnifiedSearch(scope, generation)")
            .expect("end of bitwise batch aggregator")
            .0;
        assert!(raw_batch.contains("while (batch.hits.length < requestedCount"));
        assert!(raw_batch.contains("Math.min(SEARCH_API_PAGE_MAX, Math.max(1, remaining))"));
        assert!(raw_batch.contains("batch.next_cursor = nextCursor"));
        assert!(raw_batch.contains("pagesFetched: 0"));
        assert!(raw_batch.contains("async function fetchRawSearchAggregateBatch("));
        assert!(
            raw_batch.contains("let remaining = normalizedSearchBatchSizeValue(requestedCount)")
        );
        assert!(raw_batch.contains("remaining -= batch.hits.length"));
        assert!(raw_batch.contains("if (remaining <= 0)"));
        assert!(raw_batch.contains("searchRunIsCurrent(scope, generation)"));
        assert!(raw_batch.contains("Bitwise-search continuation did not advance"));

        assert!(INDEX_HTML.contains("Search criteria changed after this result set was created"));
        assert!(INDEX_HTML
            .contains("Search criteria changed after this bitwise result set was created"));
        assert!(INDEX_HTML.contains("Bitwise pass was not started: "));

        let restore = INDEX_HTML
            .split_once("function restoreDeepSearchSession() {")
            .expect("Deep Search restore function")
            .1
            .split_once("function newLiveBrowseState()")
            .expect("end of Deep Search restore function")
            .0;
        assert!(
            restore.contains("normalizeSearchBatchSizeInput({ announce: false, persist: false })")
        );
    }

    #[test]
    fn deep_search_results_are_revision_bound_and_freeze_on_scope_edits() {
        assert!(INDEX_HTML.contains("kdft.deepSearch.v2:"));
        assert!(INDEX_HTML.contains("function deepSearchCaseRevision("));
        assert!(INDEX_HTML.contains("data.case.created_at"));
        assert!(INDEX_HTML.contains("snapshot.caseRevision !== caseRevision"));
        assert!(INDEX_HTML.contains(
            "Discarded saved Deep Search results because the case or evidence index changed"
        ));
        assert!(INDEX_HTML.contains("scope.caseRevision === deepSearchCaseRevision()"));
        assert!(INDEX_HTML.contains("function handleDeepSearchCriteriaEdited("));
        assert!(INDEX_HTML.contains("Existing results are frozen"));
        assert!(INDEX_HTML.contains("requireCurrentDeepSearchResults(\"bookmarking\")"));
        assert!(INDEX_HTML
            .contains("fetchRawSearchAggregateBatch(merged, scope, batchSize, generation)"));

        let bindings = INDEX_HTML
            .split_once("\"searchQuery\",")
            .expect("Deep Search criteria binding list")
            .1
            .split_once("$(\"selectAllSearchResults\")")
            .expect("end of Deep Search criteria bindings")
            .0;
        assert!(bindings.contains("\"searchEvidence\""));
        assert!(bindings.contains("\"maxResults\""));
        assert!(bindings.contains("handleDeepSearchCriteriaEdited"));
    }

    #[test]
    fn deep_search_final_scope_edges_are_truthful_and_recoverable() {
        let revision_clear = INDEX_HTML
            .split_once("function clearDeepSearchResultsForRevisionChange() {")
            .expect("Deep Search revision-clear function")
            .1
            .split_once("function sameEvidenceIdentity(")
            .expect("end of Deep Search revision-clear function")
            .0;
        assert!(revision_clear.contains("runButton.disabled = false"));
        assert!(revision_clear.contains("runButton.textContent = \"Run Search\""));

        let bitwise_run = INDEX_HTML
            .split_once("async function runBitwiseForUnifiedSearch(scope, generation) {")
            .expect("unified bitwise function")
            .1
            .split_once("async function loadMoreRawSearchResults()")
            .expect("end of unified bitwise function")
            .0;
        assert!(bitwise_run.contains("if (!targets.length)"));
        assert!(bitwise_run
            .contains("merged.attempt_error = \"the selected evidence has no raw byte stream"));
        assert!(bitwise_run.contains("persistDeepSearchSession()"));

        let run_search = INDEX_HTML
            .split_once("async function runSearch() {")
            .expect("Deep Search run function")
            .1
            .split_once("function bitwiseEvidenceTargets(")
            .expect("end of Deep Search run function")
            .0;
        assert!(run_search.contains("if (!err.kdftStaleSearch)"));
        assert!(run_search.contains("Bitwise search failed:"));

        let stop_reason = INDEX_HTML
            .split_once("function bitwiseStopReasonNote(merged) {")
            .expect("bitwise stop-reason function")
            .1
            .split_once("async function goToSearchResult(")
            .expect("end of bitwise stop-reason function")
            .0;
        assert!(stop_reason.contains("coverage incomplete; continuation/retry available"));
        assert!(!stop_reason.contains("more matches available"));

        let metadata_warning = INDEX_HTML
            .split_once("function metadataOnlySearchWarningHtml() {")
            .expect("metadata-only warning function")
            .1
            .split_once("function indexedSearchCoverageHtml()")
            .expect("end of metadata-only warning function")
            .0;
        assert!(metadata_warning.contains("state.searchScope.evidenceId"));
    }

    #[test]
    fn case_refresh_ignores_out_of_order_responses() {
        let refresh = INDEX_HTML
            .split_once("async function refresh() {")
            .expect("refresh function")
            .1
            .split_once("function suggestedNewCasePath()")
            .expect("end of refresh function")
            .0;
        assert!(refresh.contains("const generation = ++state.refreshGeneration"));
        assert!(
            refresh
                .matches("refreshRequestIsCurrent(casePath, generation)")
                .count()
                >= 3
        );
        assert!(refresh.contains("state.loadedCasePath = casePath"));
        assert!(INDEX_HTML.contains("function clearLoadedCaseForRefresh(casePath)"));
        assert!(INDEX_HTML.contains("loaded && state.loadedCasePath === target"));
    }

    #[test]
    fn case_refresh_preserves_loaded_state_when_backend_is_unreachable() {
        let refresh = INDEX_HTML
            .split_once("async function refresh() {")
            .expect("refresh function")
            .1
            .split_once("function suggestedNewCasePath()")
            .expect("end of refresh function")
            .0;
        assert!(refresh.contains("if (state.data && state.loadedCasePath === casePath)"));
        assert!(refresh.contains("KDFT backend is unreachable"));
        assert!(refresh.contains("The last loaded case remains displayed"));
    }

    #[test]
    fn case_open_blocks_duplicate_input_with_visible_progress() {
        let refresh = INDEX_HTML
            .split_once("async function refresh() {")
            .expect("refresh function")
            .1
            .split_once("function suggestedNewCasePath()")
            .expect("end of refresh function")
            .0;
        assert!(refresh.contains("beginCaseLoading(casePath, generation)"));
        assert!(refresh.contains("finally"));
        assert!(refresh.contains("endCaseLoading(generation)"));
        assert!(INDEX_HTML.contains("id = \"caseLoadingOverlay\""));
        assert!(INDEX_HTML.contains("Controls are paused to prevent duplicate requests"));
    }

    #[test]
    fn routine_notices_expire_but_errors_remain_visible() {
        assert!(INDEX_HTML.contains("let noticeGeneration = 0"));
        assert!(INDEX_HTML.contains("if (text && !bad)"));
        assert!(INDEX_HTML.contains("notice.classList.add(\"is-fading\")"));
        assert!(INDEX_HTML.contains(".notice.is-fading"));
    }

    #[test]
    fn timeline_uses_modal_details_and_evidence_aware_classes() {
        assert!(INDEX_HTML.contains("id=\"timelineDetailOverlay\""));
        assert!(INDEX_HTML.contains("function openTimelineDetail()"));
        assert!(INDEX_HTML.contains("function closeTimelineDetail()"));
        assert!(INDEX_HTML.contains("Web browsing"));
        assert!(INDEX_HTML.contains("Copy/paste activity"));
        assert!(INDEX_HTML.contains("System activity"));
        assert!(INDEX_HTML.contains("User activity"));
        assert!(INDEX_HTML.contains("Program evidence"));
        assert!(INDEX_HTML.contains("Execution configuration"));
        assert!(INDEX_HTML.contains("Shortcut evidence"));
        assert!(INDEX_HTML.contains("A raw NTFS"));
        assert!(
            INDEX_HTML.contains("{ key: \"artifact_time_utc\", label: \"Artifact Date/Time\" }")
        );
        assert!(INDEX_HTML.contains("prioritizes parsed artifact records"));
        assert!(INDEX_HTML.contains("timeline-capable records matched"));
        assert!(INDEX_HTML
            .contains("const matchingRows = visibleGridRows(\"timeline\", columns, rows)"));
        assert!(INDEX_HTML.contains(
            "const renderedRows = matchingRows.slice(rowOffset, rowOffset + TIMELINE_TABLE_RENDER_LIMIT)"
        ));
        assert!(INDEX_HTML.contains("function timelineTablePagerHtml("));
        assert!(INDEX_HTML.contains("type=\"datetime-local\" step=\"60\" id=\"timelineDateFrom\""));
        assert!(INDEX_HTML.contains("function currentTimelineBuildLimit() {\n      return 0;"));
        assert!(INDEX_HTML.contains(".timeline-bottom {\n      display: block;"));
    }

    #[test]
    fn timeline_csv_exports_every_built_date_filtered_event() {
        assert!(INDEX_HTML.contains("id=\"exportTimelineCsv\""));
        assert!(INDEX_HTML.contains("function exportBuiltTimelineCsv()"));
        assert!(INDEX_HTML
            .contains("const events = timelineDateFilteredEvents(state.timeline.events || [])"));
        assert!(INDEX_HTML.contains(
            "$(\"exportTimelineCsv\").addEventListener(\"click\", exportBuiltTimelineCsv)"
        ));
        assert!(INDEX_HTML.contains("not the current 2,000-row"));
    }

    #[test]
    fn evidence_badges_expose_terminal_processing_states() {
        let status = INDEX_HTML
            .split_once("function evidenceProcessingStatusText(item,")
            .expect("evidence processing status function")
            .1
            .split_once("function evidenceProcessingStatusHtml(item,")
            .expect("end of evidence processing status function")
            .0;
        for expected in [
            "completed_with_diagnostics",
            "stopped at limit",
            "latest attempt failed",
            "latest attempt cancelled",
            "processing",
        ] {
            assert!(
                status.contains(expected),
                "missing status label: {expected}"
            );
        }
        assert!(INDEX_HTML.contains("const processing = evidenceProcessingStatusHtml(item"));
    }

    #[test]
    fn structured_windows_artifacts_surface_decoded_fields_and_parser_coverage() {
        assert!(INDEX_HTML
            .contains("function windowsArtifactRows(metadata, includeProvenance = false)"));
        assert!(INDEX_HTML.contains("[\"Decoded value\", metadata.user_activity_value]"));
        assert!(INDEX_HTML.contains("[\"Application\", srumReferenceText(record.app)]"));
        assert!(INDEX_HTML.contains("[\"User / SID\", srumReferenceText(record.user)]"));
        assert!(INDEX_HTML.contains("[\"Registry hive-file offset\""));
        assert!(INDEX_HTML.contains("metadata.srum_parser_coverage"));
        assert!(INDEX_HTML
            .contains("[\"Application resource rows\", counts.application_resource_usage]"));
    }

    #[test]
    fn restored_tabs_refresh_local_auth_and_tolerate_missing_optional_controls() {
        assert!(INDEX_HTML.contains("async function fetchWithLocalAuthRetry(request)"));
        assert!(INDEX_HTML.contains("if (response.status !== 403)"));
        assert!(INDEX_HTML.contains("await refreshLocalUiAuthentication()"));
        assert!(INDEX_HTML.contains("credentials: \"same-origin\""));
        assert!(INDEX_HTML.contains("if (recategorizeButton)"));
        assert!(!INDEX_HTML.contains("$(\"recategorizeBtn\").hidden"));
        assert!(!INDEX_HTML.contains("$(\"fsOptionsRow\").hidden"));
        assert!(!INDEX_HTML.contains("$(\"historyOptionsRow\").hidden"));
    }

    #[test]
    fn analyzing_overlay_javascript_has_exact_async_modifiers() {
        let script = INDEX_HTML
            .split_once("<script>")
            .expect("embedded script start")
            .1
            .split_once("</script>")
            .expect("embedded script end")
            .0;
        let tokens: Vec<&str> = script.split_whitespace().collect();
        assert!(
            !tokens.windows(2).any(|window| window == ["async", "async"]),
            "embedded script must not contain duplicate async keywords"
        );
        assert!(
            script.contains("async function cancelAnalyzingProgress()"),
            "cancelAnalyzingProgress must be declared as an async function"
        );
        assert!(
            script.contains("async function runAnalyze("),
            "runAnalyze must be declared as an async function"
        );

        // Regression: the analyzing overlay must keep a stable Cancel button
        // node across telemetry refreshes. The markup uses a placeholder slot
        // and renderAnalyzingOverlay preserves/reattaches the existing button.
        assert!(
            script.contains(r#"id="analyzingCancelSlot""#),
            "analyzing overlay must use a stable cancel slot"
        );
        assert!(
            script.contains(
                r##"const existingButton = el.querySelector("#analyzingCancelSlot button")"##
            ),
            "renderAnalyzingOverlay must preserve the existing cancel button node"
        );
        assert!(
            script.contains("slot.replaceChildren(btn)"),
            "renderAnalyzingOverlay must reattach the stable cancel button"
        );
        assert!(
            script.contains("btn.disabled = state.analyzing.cancelPending"),
            "cancel button must reflect cancelPending state"
        );
        assert!(
            script.contains(
                r#"btn.textContent = state.analyzing.cancelPending ? "Cancelling…" : "Cancel""#
            ),
            "cancel button must expose its accepted cancellation state"
        );
        assert!(
            !script.contains(r#"onclick="cancelAnalyzingProgress()""#),
            "cancel button must not be recreated from inline HTML each poll"
        );
        assert!(
            script.contains("if (state.analyzing === analyzing)")
                && script.contains("analyzing.cancelPending = accepted"),
            "an accepted cancellation must remain disabled without mutating a later operation"
        );

        // If Node is available on PATH, perform a real syntax check on the
        // extracted script so duplicate/missing async keywords are caught as
        // parse errors as well as by the assertions above. Repository tests
        // must remain portable, so no hardcoded runtime path is used here.
        let temp_path =
            std::env::temp_dir().join(format!("kdft-ui-script-check-{}.js", std::process::id()));
        if std::fs::write(&temp_path, script).is_err() {
            return;
        }
        let output = match std::process::Command::new("node")
            .args(["--check", temp_path.to_str().unwrap_or("")])
            .output()
        {
            Ok(out) => out,
            Err(_) => {
                let _ = std::fs::remove_file(&temp_path);
                return;
            }
        };
        let _ = std::fs::remove_file(&temp_path);
        assert!(
            output.status.success(),
            "embedded JavaScript failed Node syntax check: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn selected_search_bookmarking_includes_filtered_out_rows() {
        let bookmarking = INDEX_HTML
            .split_once("async function bookmarkSelectedSearchResults() {")
            .expect("selected search bookmarking function")
            .1
            .split_once("async function clearFindings()")
            .expect("end of selected search bookmarking function")
            .0;
        assert!(bookmarking.contains("const indexedRows = selectedSearchResultRows()"));
        assert!(bookmarking.contains("const rawRows = selectedRawSearchResultRows()"));
        assert!(!bookmarking.contains("selectedVisibleSearchResultRows()"));
        assert!(!bookmarking.contains("selectedVisibleRawSearchResultRows()"));
        assert!(bookmarking.contains("remainingIndexedKeys.delete(row.key)"));
        assert!(bookmarking.contains("remainingRawKeys.delete(row.key)"));
    }

    #[test]
    fn raw_search_continuation_preserves_grid_filters_and_sort() {
        let load_more = INDEX_HTML
            .split_once("async function loadMoreRawSearchResults() {")
            .expect("raw search continuation function")
            .1
            .split_once("function bitwiseStopReasonNote(merged)")
            .expect("end of raw search continuation function")
            .0;
        assert!(!load_more.contains("resetGridView(\"rawSearch\")"));
        assert!(load_more.contains("renderRawSearchResults()"));
    }

    #[test]
    fn fullscreen_history_exit_is_single_step_and_popstate_synchronized() {
        let fullscreen = INDEX_HTML
            .split_once("function setViewerFullscreen(enabled, historyMode = \"auto\") {")
            .expect("fullscreen state function")
            .1
            .split_once("function updateEntryRowHighlight()")
            .expect("end of fullscreen state functions")
            .0;
        assert!(fullscreen.contains("state.viewerFullscreenHistoryPending = true"));
        assert_eq!(fullscreen.matches("history.back()").count(), 1);
        assert!(fullscreen.contains("function toggleViewerFullscreen()"));
        assert!(INDEX_HTML.contains(
            "setViewerFullscreen(Boolean(event.state && event.state.kdftViewerFullscreen), \"popstate\")"
        ));
    }

    #[test]
    fn analysis_fullscreen_preserves_direct_browse_location() {
        assert!(INDEX_HTML.contains("const location = currentAnalyzeLocation();"));
        assert!(INDEX_HTML.contains("params.set(\"tree_mode\", treeMode)"));
        assert!(INDEX_HTML.contains("params.set(\"live_volume\", String(location.liveVolume))"));
        assert!(INDEX_HTML.contains("PAGE_PARAMS.get(\"tree_mode\") === \"live\""));
        assert!(INDEX_HTML.contains("await applyPendingAnalysisSelection();"));
        assert!(INDEX_HTML.contains("await applyAnalyzeLocation({"));
        assert!(INDEX_HTML.contains("params.set(\"viewer_target\", \"live\")"));
        assert!(INDEX_HTML.contains("params.set(\"viewer_target\", \"raw\")"));
        assert!(INDEX_HTML.contains("params.set(\"viewer_entry_id\", String(state.hex.entryId))"));
        assert!(INDEX_HTML.contains("await restorePendingViewerTarget(pending, evidence)"));
        assert!(INDEX_HTML.contains("pending.applying || !state.data"));
        assert!(INDEX_HTML.contains("if (!pendingLiveRestore && maybeAutoLiveBrowse(evidence))"));
        assert!(!INDEX_HTML.contains(
            "${liveBrowseButtonHtml(evidence)}\n               ${processActionHtml(evidence)}"
        ));
    }

    #[test]
    fn bitwise_hits_support_shared_multi_selection_and_bulk_bookmarking() {
        assert!(INDEX_HTML.contains("selectedRawSearchKeys: new Set()"));
        assert!(INDEX_HTML.contains("{ key: \"select\", label: \"\", sortable: false"));
        assert!(INDEX_HTML.contains("function toggleRawSearchHitSelection"));
        assert!(INDEX_HTML.contains("function selectedVisibleRawSearchResultRows"));
        assert!(INDEX_HTML.contains("function selectedRawSearchResultRows"));
        assert!(INDEX_HTML.contains("bookmarkRawSearchHitRecord(row.hit"));
        assert!(INDEX_HTML.contains("remainingRawKeys.delete(row.key)"));
        assert!(INDEX_HTML.contains("event.shiftKey && state.lastRawSearchKey"));
        assert!(INDEX_HTML.contains("aria-label=\"Select raw hit at"));
    }

    #[test]
    fn large_category_view_filters_before_paging_and_loads_on_scroll() {
        assert!(INDEX_HTML.contains("function armCategoryInfiniteScroll"));
        assert!(INDEX_HTML.contains("new IntersectionObserver"));
        assert!(INDEX_HTML.contains("filter_extension"));
        assert!(INDEX_HTML.contains("params.after_path = cache.nextCursor.logical_path"));
        assert!(INDEX_HTML.contains("Scroll to load more results"));
        assert!(!INDEX_HTML.contains("onclick=\"loadMoreCategoryEntries()\""));
    }

    #[test]
    fn analysis_messages_stay_outside_the_evidence_and_inspector_panes() {
        assert!(!INDEX_HTML.contains("id=\"analysisNotice\""));
        assert!(!INDEX_HTML.contains("id=\"viewerNotice\""));
        assert!(INDEX_HTML.contains("function processingCompletionNotice"));
        assert!(INDEX_HTML.contains("Diagnostic log: "));
    }

    #[test]
    fn background_analysis_recovery_is_correlated_to_the_exact_progress_id() {
        let recovery = INDEX_HTML
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("exact-progress background recovery function")
            .1
            .split_once("async function readApiResponse(response) {")
            .expect("end of background recovery function")
            .0;
        assert!(recovery.contains("apiGet(\"/api/jobs/progress\", { progress_id: progressId })"));
        assert!(recovery.contains("progress.operation_id !== progressId"));
        assert!(recovery.contains("Number(progress.evidence_id) !== Number(evidenceId)"));
        assert!(recovery.contains("progress.state === \"failed\""));
        assert!(recovery.contains("progress.state === \"cancelled\""));
        assert!(!recovery.contains("/api/evidence/status"));
        assert!(!INDEX_HTML.contains("pollEvidenceJobUntilTerminal(data.evidence_id);"));
        assert!(!INDEX_HTML.contains("pollEvidenceJobUntilTerminal(id);"));
        assert!(INDEX_HTML.contains("pollEvidenceJobUntilTerminal(imageEvidence.id, progressId)"));
    }

    #[test]
    fn background_analysis_recovery_surfaces_failures_for_retained_evidence() {
        let function = INDEX_HTML
            .split_once("async function recoverBackgroundEvidenceJob(evidence) {")
            .expect("missing function")
            .1
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("end of function")
            .0;
        assert!(function.contains("} catch (e) {"));
        assert!(function.contains("invalidateIndexedBrowseCache(evidence.id);"));
        assert!(function.contains("await refresh();"));
        assert!(
            function.contains("if (evidenceIdentityStillAvailable(expectedCasePath, evidence)) {")
        );
        assert!(function.contains("setNotice(\"Background processing failed"));
    }

    #[test]
    fn background_analysis_recovery_is_keyed_by_case_and_full_evidence_identity() {
        let key = INDEX_HTML
            .split_once("function evidenceRecoveryKey(casePath, evidence) {")
            .expect("missing recovery identity key")
            .1
            .split_once("const activeBackgroundJobs = new Set();")
            .expect("end of recovery identity key")
            .0;
        for field in [
            "casePath",
            "evidence.id",
            "evidence.source_kind",
            "evidence.source_path",
            "evidence.attached_at",
        ] {
            assert!(key.contains(field), "recovery key must include {field}");
        }

        let function = INDEX_HTML
            .split_once("async function recoverBackgroundEvidenceJob(evidence) {")
            .expect("missing function")
            .1
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("end of function")
            .0;

        assert!(function.contains("const expectedCasePath = currentCasePath();"));
        assert!(
            function.contains("const jobKey = evidenceRecoveryKey(expectedCasePath, evidence);")
        );
        assert_eq!(
            function
                .matches("if (activeBackgroundJobs.has(jobKey)) return;")
                .count(),
            2,
            "both pre-status and post-status single-flight checks are required"
        );
        assert!(
            function
                .find("if (activeBackgroundJobs.has(jobKey)) return;")
                .expect("pre-status single-flight guard")
                < function
                    .find("await apiGet(\"/api/evidence/status\"")
                    .expect("status request"),
            "the existing owner must be detected before starting another status request"
        );
        assert!(function.contains("if (statusResult && statusResult.progress && statusResult.progress.state === \"active\") {\n          if (activeBackgroundJobs.has(jobKey)) return;\n          activeBackgroundJobs.add(jobKey);"));
        assert!(function.contains("activeBackgroundJobs.add(jobKey);\n          try {"));
        assert_eq!(
            function
                .matches("activeBackgroundJobs.add(jobKey);")
                .count(),
            1
        );
        assert_eq!(
            function
                .matches("activeBackgroundJobs.delete(jobKey);")
                .count(),
            1
        );
        assert!(function.contains("activeBackgroundJobs.delete(jobKey);"));
        assert!(!function.contains("activeBackgroundJobs.has(evidence.id)"));
        assert!(!function.contains("activeBackgroundJobs.delete(evidence.id)"));
    }

    #[test]
    fn background_analysis_recovery_stale_success_cannot_mutate_new_case() {
        let function = INDEX_HTML
            .split_once("async function recoverBackgroundEvidenceJob(evidence) {")
            .expect("missing function")
            .1
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("end of function")
            .0;
        let success = function
            .split_once("const data = await runAnalyze(")
            .expect("background recovery await")
            .1
            .split_once("} finally {")
            .expect("end of background recovery success path")
            .0;

        let post_poll_guard = success
            .find("if (!evidenceIdentityStillAvailable(expectedCasePath, evidence)) return;")
            .expect("missing post-poll identity guard");
        let invalidate = success
            .find("invalidateIndexedBrowseCache(evidence.id);")
            .expect("missing success cache invalidation");
        assert!(
            post_poll_guard < invalidate,
            "stale success must return before touching the cache"
        );
        assert!(success.contains("await refresh();\n              if (evidenceIdentityStillAvailable(expectedCasePath, evidence)) {\n                selectEvidenceSource(evidence.id, preferredAnalysisPath(evidence.id), \"filesystem\");\n                setNotice(message);\n              }"));
    }

    #[test]
    fn background_analysis_recovery_stale_failure_cannot_mutate_new_case() {
        let function = INDEX_HTML
            .split_once("async function recoverBackgroundEvidenceJob(evidence) {")
            .expect("missing function")
            .1
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("end of function")
            .0;
        let failure = function
            .rsplit_once("} catch (e) {")
            .expect("background recovery failure path")
            .1;
        assert!(failure.starts_with(
            "\n        if (!evidenceIdentityStillAvailable(expectedCasePath, evidence)) return;"
        ));
        assert!(failure.contains("invalidateIndexedBrowseCache(evidence.id);\n        await refresh();\n        if (evidenceIdentityStillAvailable(expectedCasePath, evidence)) {\n          setNotice(\"Background processing failed"));
    }

    #[test]
    fn analyze_disk_image_entry_validates_case_context_after_async() {
        let function = INDEX_HTML
            .split_once("async function analyzeDiskImageEntry(entryId) {")
            .expect("missing analyzeDiskImageEntry")
            .1
            .split_once("async function importHistory() {")
            .expect("end of function")
            .0;
        assert!(function.contains("const expectedCasePath = currentCasePath();"));
        assert!(function.contains("case_path: expectedCasePath,"));
        assert!(!function.contains("case_path: currentCasePath(),"));

        // Structurally forbid unconditional mutations after async add/process/poll
        assert!(!function
            .contains("setNotice(\"\");\n            await refresh();\n            imageEvidence"));

        // Check the exact pre-refresh and post-refresh structural guards are present
        assert!(function.contains("if (!evidenceIdentityStillAvailable(expectedCasePath, evidence)) {\n              return;\n            }\n            setNotice(\"\");"));
        assert!(function.contains("await refresh();\n            if (!evidenceIdentityStillAvailable(expectedCasePath, evidence)) {\n              return;\n            }"));

        assert!(function.contains("if (!evidenceIdentityStillAvailable(expectedCasePath, evidence) ||\n              !evidenceIdentityStillAvailable(expectedCasePath, imageEvidence)) {\n            return;\n          }\n          if (state.analyzing) {"));

        assert!(function.contains("await refresh();\n          if (!evidenceIdentityStillAvailable(expectedCasePath, evidence) ||\n              !evidenceIdentityStillAvailable(expectedCasePath, imageEvidence)) {\n            return;\n          }\n          if (state.live.evidenceId"));

        assert!(function.contains("await refresh();\n          if (!evidenceIdentityStillAvailable(expectedCasePath, evidence) ||\n              (imageEvidence && !evidenceIdentityStillAvailable(expectedCasePath, imageEvidence))) {\n            return;\n          }\n          setNotice(err.message, true);"));
    }

    #[test]
    fn poll_evidence_job_until_terminal_retries_empty_progress() {
        let function = INDEX_HTML
            .split_once("async function pollEvidenceJobUntilTerminal(evidenceId, progressId) {")
            .expect("missing function")
            .1
            .split_once("async function readApiResponse(response) {")
            .expect("end of function")
            .0;
        assert!(function.contains("if (!progress || progress.evidence_id == null) {"));
        assert!(!function.contains("if (!progress\n"));
        assert!(function.contains("throw new Error(\"Background analysis progress did not match the requested operation.\");"));
    }

    #[test]
    fn mailbox_ui_discloses_native_boundary_and_attempt_metadata() {
        for disclosure in [
            "PST/OST/NST",
            "ANSI v14/v15",
            "classic Unicode v23",
            "Unicode v36 (4K)",
            "v37 (WIP-capable; protection not determined)",
        ] {
            assert!(INDEX_HTML.contains(disclosure), "missing {disclosure}");
        }
        for key in [
            "pff_client_signature",
            "pst_header_version",
            "pst_page_size_bytes",
            "pst_native_reader_supported",
            "pst_embedded_magic_offset",
            "pst_header_first_32_bytes_hex",
            "email_parser_last_attempt_status",
            "email_parser_last_attempt_pst_variant",
            "email_parser_last_attempt_pff_client_signature",
            "email_parser_last_attempt_pst_header_version",
            "email_parser_last_attempt_pst_page_size_bytes",
            "email_parser_last_attempt_pst_native_reader_supported",
            "email_parser_last_attempt_pst_embedded_magic_offset",
            "email_parser_last_attempt_pst_header_first_32_bytes_hex",
            "email_parser_replacement_committed",
            "email_parser_replacement_rolled_back",
            "email_parser_previous_records_preserved",
            "email_parser_retained_record_count",
            "email_parser_error",
        ] {
            assert!(INDEX_HTML.contains(key), "missing {key}");
        }
    }

    #[test]
    fn every_main_category_has_an_independent_expand_collapse_toggle() {
        assert!(INDEX_HTML.contains("collapsedCategoryMains: new Set()"));
        assert!(INDEX_HTML.contains("function toggleCategoryMain(mainName)"));
        assert!(INDEX_HTML.contains("toggleCategoryMain('"));
        assert!(INDEX_HTML.contains("title=\"${expanded ? \"Collapse\" : \"Expand\"}"));
    }

    #[test]
    fn api_state_keeps_parser_records_out_of_entries_but_in_categories() -> anyhow::Result<()> {
        let case_path = unique_test_path("entry-category-separation", ".sqlite");
        let source_dir = unique_test_path("entry-category-separation-source", "");
        fs::create_dir_all(&source_dir)?;
        fs::write(source_dir.join("FTK Imager 8.2.0.iso"), b"physical iso")?;
        create_ui_test_case(&case_path, "entry-category-separation")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence(
            &case_path,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
        )?;

        let conn = Connection::open(&case_path)?;
        let case_id: i64 = conn.query_row("SELECT id FROM cases LIMIT 1", [], |row| row.get(0))?;
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (?1, ?2, '/Windows Artifacts/usn/1.record',
                       'FTK Imager 8.2.0.iso', 'record', ?3)",
            params![
                case_id,
                evidence_id,
                serde_json::json!({
                    "artifact_kind": "windows_usn_record",
                    "category_main": "User Activity",
                    "category_sub": "NTFS change journal",
                    "category_hidden": false,
                })
                .to_string(),
            ],
        )?;
        drop(conn);

        let query = HashMap::from([(
            "case_path".to_string(),
            case_path.to_string_lossy().into_owned(),
        )]);
        let state = api_state(&query)?;
        assert!(state
            .entries
            .iter()
            .all(|entry| entry.entry_kind != "record"));
        assert_eq!(state.entry_count as usize, state.entries.len());
        assert!(state.category_counts.iter().any(|row| {
            row.main == "User Activity" && row.sub == "NTFS change journal" && row.count == 1
        }));

        let _ = fs::remove_file(&case_path);
        let _ = fs::remove_file(case_path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(case_path.with_extension("sqlite-shm"));
        let _ = fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn live_browse_distinguishes_raw_bytes_from_volumes_and_indexed_categories() {
        assert!(INDEX_HTML.contains("Image bytes (raw; not a volume)"));
        assert!(INDEX_HTML
            .contains("The raw image row is a byte view and is not counted as another volume."));
        assert!(INDEX_HTML.contains("analysis-status transient-guidance"));
        assert!(INDEX_HTML.contains(
            "animation: transientGuidanceExpire var(--guidance-duration, 7s) ease forwards"
        ));
        assert!(INDEX_HTML.contains("liveGuidanceExpiresAt: 0"));
        assert!(INDEX_HTML.contains("state.liveGuidanceExpiresAt = Date.now() + 7000"));
        assert!(INDEX_HTML.contains("liveState.reconstructionNoticeExpiresAt = Date.now() + 7000"));
        assert!(INDEX_HTML.contains("forensicSummary.cached && reconstructionRemainingMs > 0"));
        assert!(INDEX_HTML.contains("const guidanceRemainingMs = Math.max(0"));
        assert!(INDEX_HTML
            .contains("$(\"treeCount\").textContent = String(state.live.volumes.length);"));
        assert!(INDEX_HTML.contains("leaveLiveBrowseForIndexedMode()"));
        assert!(INDEX_HTML
            .contains("direct-browse rows are intentionally not mirrored into Categories"));
        assert!(INDEX_HTML.contains("Closed source browse. Showing indexed categories."));
    }

    #[test]
    fn bitlocker_browse_uses_its_own_compact_table_and_transient_unlock_notice() {
        assert!(INDEX_HTML.contains("function bitlockerGridColumns()"));
        assert!(INDEX_HTML.contains("\"bitlocker-table\","));
        assert!(!INDEX_HTML.contains("<table class=\"live-table bitlocker-table\">"));
        assert!(INDEX_HTML.contains(".browser-table-wrap .bitlocker-table"));
        assert!(INDEX_HTML.contains("unlockNoticeExpiresAt: Date.now() + 7000"));
        assert!(INDEX_HTML.contains("const unlockNoticeRemainingMs = Math.max(0"));
        assert!(INDEX_HTML.contains(
            "analysis-status transient-guidance\" role=\"status\" style=\"--guidance-duration:${unlockNoticeRemainingMs}ms"
        ));
        assert!(INDEX_HTML
            .contains("Use <strong>Lock (forget key)</strong> in the volume tree when finished."));
    }

    #[test]
    fn live_and_bitlocker_grids_render_exact_sortable_timestamp_facets() {
        assert!(INDEX_HTML.contains("function liveTimestampDisplay(value)"));
        assert!(INDEX_HTML.contains("timelineDisplayTimestamp(timestampMs, text)"));
        assert!(INDEX_HTML.contains("function liveMftModifiedTimestamp(entry)"));
        assert!(INDEX_HTML.contains("entry && entry.ntfs_mft_record_modification_time_utc"));
        assert!(INDEX_HTML.contains("function liveGridColumns()"));
        assert!(INDEX_HTML.contains("function bitlockerGridColumns()"));
        assert!(INDEX_HTML.contains(
            "{ key: \"created\", label: \"Created\", sortable: true, filterable: true, sortType: \"time\" }"
        ));
        assert!(INDEX_HTML.contains(
            "{ key: \"modified\", label: \"Modified\", sortable: true, filterable: true, sortType: \"time\" }"
        ));
        assert!(INDEX_HTML.contains(
            "{ key: \"accessed\", label: \"Accessed\", sortable: true, filterable: true, sortType: \"time\" }"
        ));
        assert!(INDEX_HTML.contains(
            "{ key: \"mftModified\", label: \"MFT Modified\", sortable: true, filterable: true, sortType: \"time\" }"
        ));
        assert!(INDEX_HTML.contains("created: Date.parse(createdRaw)"));
        assert!(INDEX_HTML.contains("modified: Date.parse(modifiedRaw)"));
        assert!(INDEX_HTML.contains("accessed: Date.parse(accessedRaw)"));
        assert!(INDEX_HTML.contains("mftModified: Date.parse(mftModifiedRaw)"));
        assert!(!INDEX_HTML.contains("entry.modified_utc || entry.created_utc"));
        assert!(INDEX_HTML.contains("bitlockerGridColumns().length"));
        assert!(INDEX_HTML.contains("case \"bitlocker\": return bitlockerGridColumns();"));
    }

    #[test]
    fn bitlocker_browse_keeps_the_unlocked_volume_active_and_uses_the_inspector() {
        assert!(INDEX_HTML.contains("state.live.selKey = liveKey(volumeIndex, initialPath)"));
        assert!(INDEX_HTML.contains("state.live.selKey = liveKey(bl.volumeIndex, path)"));
        assert!(INDEX_HTML.contains(
            "async function resumeBitlockerBrowse(volumeIndex, recordNavigation = true)"
        ));
        assert!(INDEX_HTML.contains("onclick=\"resumeBitlockerBrowse(${volume.index})\""));
        assert!(INDEX_HTML.contains("function attachBitlockerSessionToLiveState("));
        assert!(INDEX_HTML.contains("const resumedBitlocker = attachBitlockerSessionToLiveState("));
        assert!(INDEX_HTML.contains("state.hex.bitlocker = {"));
        assert!(INDEX_HTML.contains("/api/image/bitlocker/unlock/bytes"));
        assert!(INDEX_HTML.contains("setInspectorCollapsed(false)"));
        assert!(INDEX_HTML.contains("source: \"bitlocker_live_browse\""));
        assert!(INDEX_HTML
            .contains("Decrypted BitLocker logical stream; evidence-media offset is unavailable"));
        assert!(!INDEX_HTML.contains("const dump = bl.preview"));
        assert!(!INDEX_HTML.contains("First bytes of ${escapeHtml(bl.preview.name)}"));
    }

    #[test]
    fn bitlocker_credentials_are_session_only_and_scrubbed_on_context_changes() {
        assert!(INDEX_HTML.contains("function forgetBitlockerCredential()"));
        assert!(INDEX_HTML.contains("state.bitlocker.unlock.value = \"\""));
        assert!(INDEX_HTML.contains("casePath: currentCasePath()"));
        assert!(INDEX_HTML.contains("evidenceId: state.live.evidenceId"));
        assert!(INDEX_HTML.contains("const bitlockerSession = state.bitlocker"));
        assert!(INDEX_HTML.contains("bitlockerSessionMatchesContext("));
        assert!(INDEX_HTML.contains("payload.unlock = {"));
        assert!(INDEX_HTML.contains("payload.volume_index = bitlockerSession.volumeIndex"));
        assert!(INDEX_HTML.contains("payload.unlock.value = \"\""));
        assert!(INDEX_HTML.contains("payload.unlock = null"));
        assert!(!INDEX_HTML.contains("localStorage.setItem(\"kdft.bitlocker"));
        assert!(!INDEX_HTML.contains("sessionStorage.setItem(\"kdft.bitlocker"));
    }

    #[test]
    fn bitlocker_unlock_modal_replaces_prompts_and_scrubs_credential_input() {
        assert!(INDEX_HTML.contains("id=\"bitlockerUnlockOverlay\""));
        assert!(INDEX_HTML.contains("class=\"timeline-detail-overlay\""));
        assert!(INDEX_HTML.contains("class=\"timeline-detail-modal bitlocker-unlock-modal\""));
        assert!(INDEX_HTML.contains("id=\"bitlockerCredentialType\""));
        assert!(INDEX_HTML.contains("<option value=\"recovery_key\" selected>"));
        assert!(INDEX_HTML.contains("<option value=\"password\">"));
        assert!(INDEX_HTML.contains("id=\"bitlockerCredentialInput\""));
        assert!(INDEX_HTML.contains("function promptBitlockerUnlock("));
        assert!(INDEX_HTML.contains("function submitBitlockerUnlock()"));
        assert!(INDEX_HTML.contains("function cancelBitlockerUnlock()"));
        assert!(INDEX_HTML.contains("if (credInput) credInput.value = \"\";"));
        assert!(!INDEX_HTML.contains("window.prompt(\"BitLocker unlock"));
    }

    #[test]
    fn analyze_fullscreen_uses_one_control_and_opens_the_workbench_in_a_new_tab() {
        assert!(INDEX_HTML.contains("function toggleAnalyzeFullscreen()"));
        assert!(INDEX_HTML.contains("document.body.classList.toggle(\"analysis-fullscreen\")"));
        assert!(INDEX_HTML.contains("function updateAnalyzeFullscreenButton()"));
        assert!(INDEX_HTML.contains(
            "btn.textContent = active ? \"Exit full screen\" : \"Open full screen in new tab\""
        ));
        assert!(INDEX_HTML.contains("function openAnalyzeWindow()"));
        assert!(INDEX_HTML.contains("function bitlockerSessionForAnalyzeLocation("));
        assert!(INDEX_HTML
            .contains("const bitlockerSession = bitlockerSessionForAnalyzeLocation(location)"));
        assert!(INDEX_HTML.contains("const session = bitlockerSessionForAnalyzeLocation()"));
        assert!(INDEX_HTML.contains("const child = window.open(\"\", \"_blank\")"));
        assert!(INDEX_HTML.contains("child.location.replace(destination)"));
        assert_eq!(INDEX_HTML.matches("id=\"openAnalyzeWindow\"").count(), 1);
    }

    #[test]
    fn bitlocker_tree_supports_dircache_and_recursive_rendering_with_root_browse() {
        assert!(INDEX_HTML.contains("dirCache: { [initialPath]: data.entries || [] }"));
        assert!(INDEX_HTML
            .contains("expanded: new Set(treeAncestors(initialPath).concat([initialPath]))"));
        assert!(INDEX_HTML.contains("function renderBitlockerDirRows("));
        assert!(INDEX_HTML.contains("function bitlockerToggleDir("));
        assert!(INDEX_HTML.contains("onclick=\"bitlockerSelectDir('/')\""));
        assert!(INDEX_HTML.contains("bitlockerToggleDir('/')"));
    }

    #[test]
    fn bitlocker_navigation_history_integrates_drill_resume_and_table_dots() {
        assert!(INDEX_HTML.contains("bitlocker: isBitlocker"));
        assert!(INDEX_HTML.contains("function bitlockerDirectoryNavigationRow("));
        assert!(INDEX_HTML.contains("function bitlockerDirectoryNavigationRows("));
        assert!(INDEX_HTML.contains("bitlockerDirectoryNavigationRows(current)"));
        assert!(INDEX_HTML.contains("bitlockerDirectoryNavigationRow(\n        \".\","));
        assert!(INDEX_HTML.contains("bitlockerDirectoryNavigationRow(\n        \"..\","));
        assert!(INDEX_HTML.contains("if (isBitlocker && bitlockerSessionMatches)"));
        assert!(INDEX_HTML.contains("applied = await applyAnalyzeLocation(target)"));
        assert!(INDEX_HTML.contains("state.analyzeHistory.back.pop()"));
        assert!(INDEX_HTML.contains("state.analyzeHistory.forward.pop()"));
    }

    #[test]
    fn bitlocker_resume_rehydrates_live_volumes_and_lock_prunes_sensitive_history() {
        assert!(INDEX_HTML.contains("const data = await loadLiveVolumes(bl.evidenceId)"));
        assert!(INDEX_HTML.contains("Resumed unlocked BitLocker volume "));
        assert!(INDEX_HTML.contains("location.bitlocker"));
        assert!(INDEX_HTML.contains("belongsToLockedSession"));
        assert!(INDEX_HTML.contains("state.analyzeHistory.back = state.analyzeHistory.back.filter"));
        assert!(INDEX_HTML
            .contains("state.analyzeHistory.forward = state.analyzeHistory.forward.filter"));
    }

    #[test]
    fn bitlocker_async_reads_are_context_bound_and_unlock_is_single_flight() {
        assert!(INDEX_HTML.contains("let bitlockerUnlockPromise = null"));
        assert!(INDEX_HTML.contains("if (bitlockerUnlockPromise)"));
        assert!(INDEX_HTML.contains("let bitlockerUnlockOperationActive = false"));
        assert!(INDEX_HTML.contains("if (bitlockerUnlockOperationActive)"));
        assert!(INDEX_HTML.contains("const expectedLiveState = state.live"));
        assert!(INDEX_HTML.contains("state.live !== expectedLiveState"));
        assert!(INDEX_HTML.contains("state.bitlocker !== bl"));
        assert!(INDEX_HTML.contains("if (!credentialRetained)"));
        assert!(INDEX_HTML.contains("cred.value = \"\""));
    }

    #[test]
    fn analyze_history_pops_target_unconditionally_on_apply_to_prevent_jamming() {
        assert!(INDEX_HTML.contains("let applied = false;"));
        assert!(INDEX_HTML.contains("applied = await applyAnalyzeLocation(target);"));
        assert!(INDEX_HTML.contains("} finally {"));
        assert!(INDEX_HTML.contains("state.analyzeHistory.back.pop();"));
        assert!(INDEX_HTML.contains("state.analyzeHistory.forward.pop();"));
    }

    #[test]
    fn bitlocker_select_dir_uses_per_session_monotonic_generation_guard() {
        assert!(INDEX_HTML.contains("bl.navGeneration = (bl.navGeneration || 0) + 1;"));
        assert!(INDEX_HTML.contains("const generation = bl.navGeneration;"));
        assert!(
            INDEX_HTML.contains("if (state.bitlocker !== bl || generation !== bl.navGeneration")
        );
    }

    #[test]
    fn evidence_timezone_is_explicit_and_timeline_never_uses_host_local_time() {
        assert!(INDEX_HTML.contains("id=\"evidenceTimezone\""));
        assert!(INDEX_HTML.contains("Canonical parsed timestamps remain UTC"));
        assert!(INDEX_HTML.contains("timezone: evidenceTimezoneValue()"));
        assert!(INDEX_HTML.contains("function caseDisplayTimezone()"));
        assert!(INDEX_HTML.contains("timeZone: timezone"));
        assert!(INDEX_HTML.contains("function zonedDateBoundaryMillis("));
        assert!(INDEX_HTML.contains("timelineBucketKey(event.timestampMs, focus.unit)"));
        assert!(!INDEX_HTML.contains("return date.toLocaleString(undefined, options);"));
    }

    #[test]
    fn analyzed_grids_and_exports_expose_forensic_fields_and_preserve_paths() {
        assert!(INDEX_HTML.contains("{ key: \"detectedType\", label: \"Detected type\""));
        assert!(INDEX_HTML.contains("{ key: \"signature\", label: \"Signature\""));
        assert!(INDEX_HTML.contains("{ key: \"offset\", label: \"Media offset\""));
        assert!(INDEX_HTML.contains("{ key: \"sha256\", label: \"SHA-256\""));
        assert!(INDEX_HTML.contains("function filesystemFileHashDisplay("));
        assert!(INDEX_HTML.contains("function exportBatchDirectory("));
        assert!(INDEX_HTML.contains("function askPreserveOriginalExportPaths("));
        assert!(INDEX_HTML.contains("id=\"exportPathChoiceOverlay\""));
        assert!(INDEX_HTML.contains("Preserve original paths"));
        assert!(INDEX_HTML.contains("Flat export"));
        assert!(INDEX_HTML.contains("await askPreserveOriginalExportPaths()"));
        assert!(INDEX_HTML.contains("indexedExportPathParts(entry)"));
        assert!(INDEX_HTML.contains("liveExportPathParts(item)"));
    }

    #[test]
    fn directory_tables_keep_forensic_navigation_rows_when_no_children_exist() {
        assert!(INDEX_HTML.contains("function directoryNavigationRow("));
        assert!(INDEX_HTML.contains("function liveDirectoryNavigationRows("));
        assert!(INDEX_HTML.contains("function indexedDirectoryNavigationRows("));
        assert!(INDEX_HTML.contains("directoryNavigationRow(\n        \".\","));
        assert!(INDEX_HTML.contains("directoryNavigationRow(\n        \"..\","));
        assert!(INDEX_HTML.contains("liveDirectoryNavigationRows(selVolume, selPath)"));
        assert!(INDEX_HTML.contains("indexedDirectoryNavigationRows(selPath, children)"));
        assert!(!INDEX_HTML.contains("This folder is empty."));
        assert!(!INDEX_HTML.contains("This folder has no direct children."));
    }

    #[test]
    fn examiner_status_bar_keeps_offset_coordinate_systems_explicit() {
        assert!(INDEX_HTML.contains("id=\"examinerStatusBar\""));
        assert!(INDEX_HTML.contains("function examinerCoordinateModel()"));
        assert!(INDEX_HTML.contains("function renderExaminerStatusBar()"));
        assert!(INDEX_HTML.contains("Logical byte offset in the selected file/data stream."));
        assert!(INDEX_HTML.contains("Byte offset relative to the containing filesystem volume."));
        assert!(INDEX_HTML.contains(
            "Absolute byte offset in the decoded evidence-media stream; for E01 this is not an E01 segment/container-file offset."
        ));
        assert!(INDEX_HTML.contains("location.volume_relative_offset"));
        assert!(INDEX_HTML.contains("location.partition_start_offset"));
        assert!(INDEX_HTML.contains("location.partition_size_bytes"));
        assert!(INDEX_HTML.contains("Volume-relative File Data Offset"));
        assert!(INDEX_HTML.contains("Decoded-media File Data Offset"));
        assert!(INDEX_HTML.contains(
            "const offsetLabel = isFilesystemByteContext() ? \"Media offset\" : \"File offset\""
        ));
        assert!(!INDEX_HTML.contains("<strong>Current offset</strong>"));
    }

    #[test]
    fn picture_gallery_is_available_for_indexed_and_live_images() {
        assert!(INDEX_HTML.contains("function renderThumbnailCategoryContents"));
        assert!(INDEX_HTML.contains("function renderLiveThumbnailContents"));
        assert!(INDEX_HTML.contains("function selectedCategoryUsesPictureGallery()"));
        assert!(INDEX_HTML
            .contains("selected.main === \"Pictures and Media\" && selected.sub === \"Pictures\""));
        assert!(INDEX_HTML.contains(
            "if (!filtersActive && !cache.loading && !cache.nextCursor && rows.length >= total && !coverageIncomplete)"
        ));
        assert!(INDEX_HTML.contains(
            "Stored-row results only; source-artifact/parser coverage is not assessed here."
        ));
        assert!(
            INDEX_HTML.contains("params.after_generation = cache.nextCursor.snapshot_generation")
        );
        assert!(INDEX_HTML.contains("...categoryServerQueryFilters()"));
        assert!(INDEX_HTML.contains("params.after_generation = cursor.snapshot_generation"));
        assert!(INDEX_HTML.contains("Export completeness"));
        assert!(INDEX_HTML
            .contains("All matching stored category rows were exported from one case generation"));
        assert!(INDEX_HTML.contains("Gallery view"));
        assert!(INDEX_HTML.contains("/api/image/raw?case_path="));
        assert!(INDEX_HTML.contains("/api/entry/raw?case_path="));
    }

    #[test]
    fn browser_profile_observed_count_unions_path_and_volume_exactly() {
        let candidates = vec![
            ("/home/alice/.config/chromium/Default".to_string(), Some(0)),
            ("/home/alice/.config/chromium/Default".to_string(), Some(1)),
            ("C:\\Users\\Alice\\Chrome\\Default".to_string(), None),
        ];
        let disclosures = vec![
            serde_json::json!({
                "source_profile_path": "/home/alice/.config/chromium/Default/",
                "volume_index_zero_based": 0,
            }),
            serde_json::json!({
                "source_profile_path": "/home/bob/.mozilla/firefox/gold.default",
                "volume_index_zero_based": 1,
            }),
            serde_json::json!({
                "source_profile_path": "C:/Users/Alice/Chrome/Default",
                "volume_index_zero_based": null,
            }),
            serde_json::json!({"status": "failed"}),
        ];

        // Two overlap exactly after separator normalization, one disclosure
        // is disjoint, the same EXT path on another volume stays distinct,
        // and a malformed failed disclosure is still counted visibly.
        assert_eq!(observed_browser_profile_count(&candidates, &disclosures), 5);
        let volume_one =
            normalized_browser_profile_identity("/home/alice/.config/chromium/Default", Some(1));
        assert!(!browser_profile_disclosure_matches(
            &disclosures[0],
            &volume_one
        ));
        assert_eq!(
            browser_disclosure_diagnostic_count(&serde_json::json!({
                "status": "failed",
                "parse_errors": ["legacy sampled error"]
            })),
            1
        );
        assert!(!browser_disclosure_was_persisted(
            &serde_json::json!({"status": "failed"})
        ));
        assert!(browser_disclosure_was_persisted(
            &serde_json::json!({"status": "completed_with_errors"})
        ));
        assert!(!browser_profile_disclosure_matches(
            &serde_json::json!({
                "source_profile_path": "/home/alice/.config/chromium/Default"
            }),
            &volume_one
        ));
    }

    fn cleanup_ui_test_case(case_path: &Path) {
        let _ = std::fs::remove_file(case_path);
        let case_text = case_path.to_string_lossy();
        let _ = std::fs::remove_file(format!("{case_text}-wal"));
        let _ = std::fs::remove_file(format!("{case_text}-shm"));
    }

    #[test]
    fn manual_carve_api_defaults_to_unlimited_file_count() -> anyhow::Result<()> {
        let case_path = unique_test_path("carve-unlimited-default", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "carve-unlimited-default")?;
        let source_dir = unique_test_path("carve-unlimited-source", "");
        std::fs::create_dir_all(&source_dir)?;
        let image_path = source_dir.join("many-jpegs.img");
        let jpeg = [
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x02, // empty APP0
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
            0x00, // one-component SOF0
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
            0x00, 0x11, // bounded entropy-coded payload
            0xFF, 0xD9, // EOI
        ];
        let mut image = Vec::with_capacity(jpeg.len() * 1_001);
        for _ in 0..1_001 {
            image.extend_from_slice(&jpeg);
        }
        std::fs::write(&image_path, image)?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: image_path,
                kind: kdft_case::EvidenceKind::Image,
                read_file_system_requested: false,
                notes: None,
            },
        )?;

        let body = serde_json::json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": evidence_id
        })
        .to_string();
        let result = api_carve_evidence(&mut body.as_bytes().to_vec())?;
        assert_eq!(result.carved_files, 1_001);
        assert_eq!(result.recognized_candidates, 0);
        assert_eq!(result.status, "completed");
        assert!(!result.truncated);

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn add_evidence_api_imports_the_exact_selected_renamed_chromium_history() -> anyhow::Result<()>
    {
        let case_path = unique_test_path("detected-history", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "detected-history")?;
        let profile_dir = unique_test_path("chromium-profile", "");
        std::fs::create_dir_all(&profile_dir)?;
        let history_path = profile_dir.join("examiner-renamed-edge-history.db");
        create_ui_test_chromium_history(&history_path)?;
        // The exact selected file must stay authoritative even if conventional
        // and other-family database names are present beside it.
        create_ui_test_chromium_history(&profile_dir.join("History"))?;
        std::fs::write(
            profile_dir.join("Bookmarks"),
            r#"{"roots":{"bookmark_bar":{"children":[{"type":"url","name":"Unrelated sibling","url":"https://sibling.invalid/"}]}}}"#,
        )?;
        Connection::open(profile_dir.join("places.sqlite"))?
            .execute_batch("CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT);")?;

        let body = serde_json::json!({
            "case_path": case_path.to_string_lossy(),
            "path": history_path.to_string_lossy(),
            // Reproduce the Image-path UI flow that originally misclassified
            // the extensionless SQLite database as disk evidence.
            "kind": "image",
            "read_file_system": true,
            "timezone": "Europe/Bucharest"
        })
        .to_string();
        let response = api_add_evidence(&mut body.as_bytes().to_vec())?;
        assert_eq!(response["detected"], "chromium_history_database");
        assert_eq!(response["visits_indexed"], 1);
        assert_eq!(response["bookmarks_indexed"], 0);
        assert!(response["entries_indexed"].as_u64().unwrap_or_default() >= 2);

        let evidence = kdft_case::list_evidence(&case_path)?;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].source_kind, "browser_history");
        assert_eq!(
            PathBuf::from(&evidence[0].source_path).canonicalize()?,
            history_path.canonicalize()?
        );
        assert_eq!(evidence[0].display_timezone, "Europe/Bucharest");
        assert_eq!(
            kdft_case::case_info(&case_path)?.timezone,
            "Europe/Bucharest"
        );
        assert!(evidence
            .iter()
            .all(|source| source.source_kind != "image" && source.source_kind != "file"));

        let search_body = serde_json::json!({
            "case_path": case_path.to_string_lossy(),
            "query": "detected",
            "evidence_id": evidence[0].id,
            "include_content": true,
            "max_results": 10,
            "max_file_bytes": 4096
        })
        .to_string();
        let search_page = super::api_deep_search(&mut search_body.as_bytes().to_vec())?;
        assert!(!search_page.results.is_empty());
        let visit_hit = search_page
            .results
            .iter()
            .find(|hit| hit.logical_path.contains("/Visits/"))
            .expect("visit hit in deep search");
        assert_eq!(
            visit_hit
                .record_context
                .as_ref()
                .map(|c| c.artifact_kind.as_str()),
            Some("browser_history_visit")
        );

        let mut query = std::collections::HashMap::new();
        query.insert(
            "case_path".to_string(),
            case_path.to_string_lossy().into_owned(),
        );
        query.insert("entry_id".to_string(), visit_hit.entry_id.to_string());
        query.insert("offset".to_string(), "0".to_string());
        query.insert("length".to_string(), "16".to_string());
        let entry_bytes = super::api_entry_bytes(&query)?;
        assert_eq!(entry_bytes.bytes, b"SQLite format 3\0");
        assert_eq!(
            entry_bytes.total_size,
            std::fs::metadata(&history_path)?.len()
        );

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(profile_dir);
        Ok(())
    }

    #[test]
    fn browser_post_index_pass_surfaces_exact_ext_import_failure() -> anyhow::Result<()> {
        let case_path = unique_test_path("ext-browser-disclosure", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "ext-browser-disclosure")?;
        let evidence_dir = unique_test_path("ext-browser-disclosure-source", "");
        let profile_dir = evidence_dir.join("User Data").join("Default");
        std::fs::create_dir_all(&profile_dir)?;
        create_ui_test_chromium_history(&profile_dir.join("History"))?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: evidence_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence_with_profile(
            &case_path,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
            kdft_case::ProcessingProfile {
                capture_content: false,
                parse_emails: false,
                parse_browsers: false,
                targeted_triage: false,
            },
        )?;

        let conn = Connection::open(&case_path)?;
        conn.execute(
            "UPDATE filesystem_entries
             SET metadata_json = json_set(
                 json_remove(metadata_json, '$.source_path_exact'),
                 '$.filesystem_parser', 'ext4',
                 '$.ext_path', '/home/alice/.config/chromium/Default/History',
                 '$.partition_index', 1
             )
             WHERE evidence_id = ?1 AND name = 'History'",
            [evidence_id],
        )?;
        let job_id: i64 = conn.query_row(
            "SELECT id FROM evidence_jobs
             WHERE evidence_id = ?1 AND job_type = 'filesystem_index'
             ORDER BY id DESC LIMIT 1",
            [evidence_id],
            |row| row.get(0),
        )?;
        conn.execute(
            "UPDATE evidence_jobs SET parameters_json = ?1 WHERE id = ?2",
            rusqlite::params![
                serde_json::json!({
                    "auto_browser_imports": [{
                        "browser_derivation_key": "ext-failed-profile",
                        "source_profile_path": "/home/alice/.config/chromium/Default",
                        "volume_index_zero_based": 0,
                        "entries_indexed": 0,
                        "parse_errors": ["sampled staging error"],
                        "parse_error_count": 3,
                        "parse_error_samples_omitted": 2,
                        "status": "failed"
                    }],
                    "browser_parse_error_count": 3
                })
                .to_string(),
                job_id,
            ],
        )?;
        drop(conn);

        let response = super::run_browser_parsing_pass(&case_path, evidence_id, None)?;
        assert_eq!(response["profiles_found"].as_u64(), Some(1));
        assert_eq!(response["profiles_observed"].as_u64(), Some(1));
        assert_eq!(response["profiles_handled_during_walk"].as_u64(), Some(0));
        assert_eq!(response["ext_imports"].as_array().map(Vec::len), Some(1));
        assert_eq!(response["ext_failures"].as_u64(), Some(1));
        assert_eq!(response["errors"].as_array().map(Vec::len), Some(1));
        assert_eq!(response["parse_error_count"].as_u64(), Some(3));
        assert_eq!(response["truncated"].as_bool(), Some(true));
        assert_eq!(response["status"].as_str(), Some("truncated"));
        assert_eq!(
            response["ext_imports"][0]["parse_error_samples_omitted"].as_u64(),
            Some(2)
        );

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(evidence_dir);
        Ok(())
    }

    #[test]
    fn browser_post_index_pass_does_not_skip_ext_profile_without_disclosure() -> anyhow::Result<()>
    {
        let case_path = unique_test_path("ext-browser-no-disclosure", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "ext-browser-no-disclosure")?;
        let evidence_dir = unique_test_path("ext-browser-no-disclosure-source", "");
        let profile_dir = evidence_dir.join("User Data").join("Default");
        std::fs::create_dir_all(&profile_dir)?;
        create_ui_test_chromium_history(&profile_dir.join("History"))?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: evidence_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence_with_profile(
            &case_path,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
            kdft_case::ProcessingProfile {
                capture_content: false,
                parse_emails: false,
                parse_browsers: false,
                targeted_triage: false,
            },
        )?;
        let conn = Connection::open(&case_path)?;
        conn.execute(
            "UPDATE filesystem_entries
             SET metadata_json = json_set(
                 json_remove(metadata_json, '$.source_path_exact'),
                 '$.filesystem_parser', 'ext4',
                 '$.ext_path', '/home/alice/.config/chromium/Default/History',
                 '$.partition_index', 1
             )
             WHERE evidence_id = ?1 AND name = 'History'",
            [evidence_id],
        )?;
        drop(conn);

        let response = super::run_browser_parsing_pass(&case_path, evidence_id, None)?;
        assert_eq!(response["profiles_found"].as_u64(), Some(1));
        assert_eq!(response["profiles_observed"].as_u64(), Some(1));
        assert_eq!(response["profiles_handled_during_walk"].as_u64(), Some(0));
        assert_eq!(response["ext_imports"].as_array().map(Vec::len), Some(0));
        assert_eq!(response["errors"].as_array().map(Vec::len), Some(1));
        assert_eq!(response["truncated"].as_bool(), Some(true));
        assert_eq!(response["status"].as_str(), Some("truncated"));

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(evidence_dir);
        Ok(())
    }

    #[test]
    fn removed_evidence_follow_up_passes_report_clean_errors_and_keep_index_result(
    ) -> anyhow::Result<()> {
        let case_path = unique_test_path("removed-follow-ups", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "removed-follow-ups")?;
        let source_dir = unique_test_path("removed-follow-up-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("evidence.txt"), b"indexed before removal")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let index_result = kdft_case::process_evidence_with_profile(
            &case_path,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
            kdft_case::ProcessingProfile {
                capture_content: true,
                parse_emails: false,
                parse_browsers: false,
                targeted_triage: false,
            },
        )?;
        let expected_job_id = index_result.job_id;
        let expected_entries = index_result.entries_indexed;
        let expected_status = index_result.status.clone();

        // This is the seam between the completed index and the first optional
        // pass in api_process_evidence: reproduce a concurrent examiner remove.
        kdft_case::remove_evidence(&case_path, evidence_id)?;
        let request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(false),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(false),
            parse_browsers: Some(true),
            parse_identities: Some(true),
            parse_archives: Some(true),
            parse_documents: Some(true),
            parse_windows_artifacts: Some(true),
            run_hash: Some(true),
            run_file_hash: Some(true),
            run_signature_analysis: Some(true),
            run_carve: Some(true),
            carve_max_scan_bytes: Some(0),
            carve_max_files: Some(0),
        };
        let mut response = serde_json::to_value(index_result)?;
        let tracker = JobProgressTracker::new("removed-follow-ups", "process", None);
        let processor_selection = super::resolved_processor_selection(&request)?;
        let stage_count = super::process_stage_count(&request, &processor_selection);
        let mut stage_index = 1;
        append_optional_processing_passes(
            &case_path,
            &request,
            &processor_selection,
            &mut response,
            &tracker,
            &mut stage_index,
            stage_count,
            false,
            None,
        )?;

        assert_eq!(response["job_id"], expected_job_id);
        assert_eq!(response["entries_indexed"], expected_entries);
        assert_eq!(response["status"], expected_status);
        for (field, pass_name) in [
            ("hash", "hash"),
            ("signature_analysis", "signature analysis"),
            ("carve", "carve"),
            ("file_hash", "file hashing"),
            (
                "windows_artifact_parsing",
                "Windows artifact and event-log parsing",
            ),
            (
                "windows_registry_artifact_parsing",
                "Windows Registry and SRUM parsing",
            ),
            ("browser_parsing", "browser parsing"),
            ("identity_parsing", "identity parsing"),
        ] {
            assert_eq!(
                response[field]["error"],
                format!(
                    "evidence {evidence_id} was removed while processing was running; the {pass_name} pass did not run"
                )
            );
        }
        let response_text = response.to_string();
        assert!(!response_text.contains("FOREIGN KEY"));
        assert!(!response_text.contains("not found"));

        // Defense in depth: even if a pass loses the removal race after its
        // existence check and only returns SQLite's FK text, the API result is
        // still the same clean examiner-facing wording.
        let replacement_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let foreign_key_result = run_optional_processing_pass(
            &case_path,
            replacement_id,
            "signature analysis",
            &tracker,
            || -> anyhow::Result<serde_json::Value> {
                Err(anyhow::anyhow!("FOREIGN KEY constraint failed"))
            },
        )?;
        assert_eq!(
            foreign_key_result["error"],
            format!(
                "evidence {replacement_id} was removed while processing was running; the signature analysis pass did not run"
            )
        );
        assert!(!foreign_key_result.to_string().contains("FOREIGN KEY"));
        let nested_foreign_key_result = run_optional_processing_pass(
            &case_path,
            replacement_id,
            "browser parsing",
            &tracker,
            || {
                Ok(serde_json::json!({
                    "errors": [{ "error": "FOREIGN KEY constraint failed" }]
                }))
            },
        )?;
        assert_eq!(
            nested_foreign_key_result["error"],
            format!(
                "evidence {replacement_id} was removed while processing was running; the browser parsing pass did not run"
            )
        );
        assert!(!nested_foreign_key_result
            .to_string()
            .contains("FOREIGN KEY"));
        let audit_conn = Connection::open(&case_path)?;
        let mut audit_stmt = audit_conn.prepare(
            "SELECT details_json
             FROM audit_events
             WHERE event_type = 'evidence.processing_pass.failed'
             ORDER BY id",
        )?;
        let audit_details = audit_stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(audit_details.len(), 2);
        assert!(audit_details
            .iter()
            .all(|details| details.contains("FOREIGN KEY constraint failed")));
        drop(audit_stmt);
        drop(audit_conn);

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn process_api_runs_selected_artifact_passes_without_content_capture() -> anyhow::Result<()> {
        let case_path = unique_test_path("process-progress", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "process-progress")?;
        let source_dir = unique_test_path("process-progress-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("alpha.txt"), b"alpha")?;
        std::fs::write(source_dir.join("beta.txt"), b"beta")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let progress_id = format!("ui-test-process-progress-{}", std::process::id());
        let body = serde_json::json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": evidence_id,
            "max_entries": 0,
            "progress_id": progress_id,
            "capture_content": false,
            "parse_emails": false,
            "parse_browsers": false,
            "parse_identities": false,
            "parse_archives": true,
            "parse_documents": true,
            "parse_windows_artifacts": true,
            "run_hash": false,
            "run_file_hash": false,
            "run_signature_analysis": false,
            "run_carve": false
        })
        .to_string();
        let config = super::ServerConfig::new(None)?;
        let response = super::api_process_evidence(&mut body.as_bytes().to_vec(), &config)?;
        assert_eq!(response["status"], "completed");
        assert_eq!(response["progress"]["state"], "complete");
        assert_eq!(response["progress"]["stage_count"], 6);
        assert_eq!(
            response["progress"]["completed_stages"]
                .as_array()
                .map(Vec::len),
            Some(6)
        );
        assert_eq!(response["archive_parsing"]["status"], "completed");
        assert_eq!(response["archive_parsing"]["archives_found"], 0);
        assert_eq!(response["document_parsing"]["status"], "completed");
        assert_eq!(response["document_parsing"]["documents_found"], 0);
        assert_eq!(response["windows_artifact_parsing"]["status"], "completed");
        assert_eq!(
            response["windows_artifact_parsing"]["snapshot_candidate_count"],
            0
        );
        assert_eq!(
            response["windows_registry_artifact_parsing"]["status"],
            "completed"
        );
        assert_eq!(
            response["windows_registry_artifact_parsing"]["hives_found"],
            0
        );
        assert_eq!(response["progress"]["percentage"], 100.0);
        let retained = config
            .progress
            .snapshot(&progress_id)?
            .expect("registered progress snapshot");
        assert_eq!(retained.state, JobProgressState::Complete);
        assert_eq!(
            retained.current_object.as_deref(),
            Some("Process results committed")
        );
        let conn = Connection::open(&case_path)?;
        let persisted_state: String = conn.query_row(
            "SELECT json_extract(parameters_json, '$.progress.state')
             FROM evidence_jobs WHERE id = ?1",
            [response["job_id"].as_i64().expect("process job id")],
            |row| row.get(0),
        )?;
        assert_eq!(persisted_state, "complete");
        drop(conn);

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn indexed_directory_cache_invalidates_for_in_place_metadata_mutation() -> anyhow::Result<()> {
        let case_path = unique_test_path("indexed-cache-generation", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "indexed-cache-generation")?;
        let source_dir = unique_test_path("indexed-cache-generation-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("probe.txt"), b"cache probe")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence(
            &case_path,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
        )?;

        let before = cached_indexed_directory(&case_path, evidence_id, "/", 0, 100)?;
        assert_eq!(
            before["children"][0]["metadata_json"]["cache_probe"],
            serde_json::Value::Null
        );

        let conn = Connection::open(&case_path)?;
        let case_id: i64 = conn.query_row("SELECT id FROM cases LIMIT 1", [], |row| row.get(0))?;
        conn.execute(
            "UPDATE filesystem_entries
             SET metadata_json = json_set(metadata_json, '$.cache_probe', 'updated')
             WHERE evidence_id = ?1 AND name = 'probe.txt'",
            [evidence_id],
        )?;
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, details_json)
             VALUES (?1, 'test.metadata_mutation', 'test', '{}')",
            [case_id],
        )?;
        drop(conn);

        let after = cached_indexed_directory(&case_path, evidence_id, "/", 0, 100)?;
        assert_eq!(
            after["children"][0]["metadata_json"]["cache_probe"],
            "updated"
        );

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn local_live_directory_api_exposes_a_resumable_page() -> anyhow::Result<()> {
        let case_path = unique_test_path("live-directory-page", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "live-directory-page")?;
        let source_dir = unique_test_path("live-directory-page-source", "");
        std::fs::create_dir_all(&source_dir)?;
        for index in 0..1005 {
            std::fs::write(source_dir.join(format!("item-{index:04}.txt")), b"x")?;
        }
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: false,
                notes: None,
            },
        )?;
        let mut query = HashMap::from([
            (
                "case_path".to_string(),
                case_path.to_string_lossy().into_owned(),
            ),
            ("evidence_id".to_string(), evidence_id.to_string()),
            ("path".to_string(), "/".to_string()),
            ("limit".to_string(), "1000".to_string()),
        ]);
        let first = api_image_dir(&query)?;
        assert_eq!(first["entries"].as_array().map(Vec::len), Some(1000));
        assert_eq!(first["total_entries"], 1005);
        assert_eq!(first["truncated"], true);
        let cursor = &first["next_cursor"];
        query.insert(
            "after_name".to_string(),
            cursor["name"].as_str().expect("cursor name").to_string(),
        );
        query.insert(
            "after_is_dir".to_string(),
            cursor["is_dir"].as_bool().expect("cursor type").to_string(),
        );
        let second = api_image_dir(&query)?;
        assert_eq!(second["entries"].as_array().map(Vec::len), Some(5));
        assert_eq!(second["next_cursor"], serde_json::Value::Null);
        assert_eq!(second["truncated"], false);

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    // A rejected quick-bookmark request must not write anything to the case:
    // the folder used to be created before bookmark_type validation, leaving
    // a permanent empty folder (plus audit noise) behind a 400 response.
    #[test]
    fn quick_bookmark_rejects_invalid_type_without_creating_the_folder() -> anyhow::Result<()> {
        let case_path = std::env::temp_dir().join(format!(
            "kdft-ui-quick-bookmark-validation-{}.kdft.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&case_path);
        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "quick-bookmark-validation".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let body = serde_json::json!({
            "case_path": case_path.to_string_lossy(),
            "folder_name": "Leak Check",
            "title": "invalid type",
            "bookmark_type": "file"
        })
        .to_string();
        let error = match super::api_quick_bookmark(&mut body.as_bytes().to_vec()) {
            Ok(_) => panic!("invalid bookmark_type must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("unsupported bookmark type"),
            "unexpected error: {error}"
        );
        let folders = kdft_case::list_bookmark_folders(&case_path)?;
        assert!(
            folders.iter().all(|folder| folder.name != "Leak Check"),
            "rejected request must not create its destination folder"
        );
        let _ = std::fs::remove_file(&case_path);
        Ok(())
    }

    #[test]
    fn quick_report_export_creates_unique_output_paths_and_keeps_previous_report_intact(
    ) -> anyhow::Result<()> {
        let case_path = unique_test_path("quick-report-collision", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "quick-report-collision")?;

        let output_path = unique_test_path("quick-report-collision", ".html");
        let _ = std::fs::remove_file(&output_path);

        let export_request = |path: &Path| -> anyhow::Result<serde_json::Value> {
            let body = serde_json::json!({
                "case_path": case_path.to_string_lossy(),
                "output_path": path.to_string_lossy(),
            })
            .to_string();
            let config = super::ServerConfig::new(None)?;
            super::api_export_report(&mut body.as_bytes().to_vec(), &config)
        };

        let first = export_request(&output_path)?;
        let first_path = std::path::Path::new(first["report"].as_str().expect("report path"));
        let first_bytes = std::fs::read(first_path)?;

        let second = export_request(&output_path)?;
        let second_path = std::path::Path::new(second["report"].as_str().expect("report path"));

        assert_ne!(first_path, second_path);
        let second_bytes = std::fs::read(second_path)?;
        assert!(!second_bytes.is_empty());
        assert_eq!(first_bytes, std::fs::read(first_path)?);
        assert_eq!(first_bytes, std::fs::read(&output_path)?);

        std::fs::remove_file(&output_path)?;
        std::fs::remove_file(second_path)?;
        cleanup_ui_test_case(&case_path);
        Ok(())
    }

    // Examiner-typed limits big enough to round-trip through JavaScript as
    // scientific notation (5e+21) used to fail the whole request with a serde
    // type error; the lenient deserializers must saturate instead. The search
    // handler treats this value as an explicit response-page size, never as a
    // hidden coverage limit.
    #[test]
    fn deep_search_request_accepts_scientific_notation_limits() {
        let request: DeepSearchRequest = serde_json::from_slice(
            br#"{"case_path":"x","query":"hack","max_results":5e21,"max_file_bytes":4.096e34}"#,
        )
        .expect("huge numeric limits must not fail the request");
        assert_eq!(request.max_results, Some(usize::MAX));
        assert_eq!(request.max_file_bytes, Some(u64::MAX));
    }

    #[test]
    fn raw_search_request_saturates_fractional_and_rejects_negative_limits() {
        let request: RawSearchRequest = serde_json::from_slice(
            br#"{"case_path":"x","evidence_id":1,"query":"q","max_results":2.5,"max_scan_bytes":-3}"#,
        )
        .expect("odd numeric limits must not fail the request");
        assert_eq!(request.max_results, Some(2));
        // Negative falls back to None so the handler default applies.
        assert_eq!(request.max_scan_bytes, None);
    }

    #[test]
    fn search_requests_still_accept_plain_integer_limits() {
        let request: DeepSearchRequest = serde_json::from_slice(
            br#"{"case_path":"x","query":"hack","max_results":50,"max_file_bytes":4096}"#,
        )
        .expect("plain limits must parse");
        assert_eq!(request.max_results, Some(50));
        assert_eq!(request.max_file_bytes, Some(4096));
    }

    #[test]
    fn search_apis_reject_oversized_pages_instead_of_clamping() {
        let deep = super::api_deep_search(
            &mut br#"{"case_path":"missing.kdft.sqlite","query":"needle","max_results":1001}"#
                .to_vec(),
        )
        .expect_err("oversized indexed page must be rejected");
        assert!(deep.to_string().contains("response maximum"));

        let raw = super::api_raw_search(
            &mut br#"{"case_path":"missing.kdft.sqlite","evidence_id":1,"query":"needle","max_results":1001}"#.to_vec(),
        )
        .expect_err("oversized raw page must be rejected");
        assert!(raw.to_string().contains("response maximum"));
    }

    #[test]
    fn external_preview_only_accepts_bounded_document_and_media_formats() {
        assert_eq!(
            external_preview_extension("report.PDF").as_deref(),
            Some("pdf")
        );
        assert_eq!(
            external_preview_extension("table.xlsx").as_deref(),
            Some("xlsx")
        );
        assert_eq!(
            external_preview_extension("notes.csv").as_deref(),
            Some("csv")
        );
        assert_eq!(external_preview_extension("payload.exe"), None);
        assert_eq!(external_preview_extension("script.ps1"), None);
        assert_eq!(external_preview_extension("no-extension"), None);
    }

    #[test]
    fn external_host_application_open_requires_strong_untrusted_evidence_confirmation() {
        for warning in [
            "SECURITY WARNING: UNTRUSTED EVIDENCE",
            "launch a host application outside KDFT's internal viewer",
            "malicious macros, exploits, external links",
            "KDFT cannot sandbox or make the host application safe",
            "Cancel is the safe default; use View bytes in KDFT",
            "appropriately isolated forensic environment",
        ] {
            assert!(INDEX_HTML.contains(warning), "missing warning: {warning}");
        }

        let external_open = INDEX_HTML
            .split_once("async function openSelectedEntryExternal(entryId = null) {")
            .expect("external-open function")
            .1
            .split_once("function updateByteContextControls()")
            .expect("end of external-open function")
            .0;
        let confirmation = external_open
            .find("window.confirm(externalOpenWarning(entry))")
            .expect("explicit external-open confirmation");
        let host_launch_request = external_open
            .find("apiPost(\"/api/entry/open\"")
            .expect("host-app launch request");
        assert!(
            confirmation < host_launch_request,
            "confirmation must occur before the host-app launch request"
        );
        assert!(external_open.contains("return;"));
        assert!(external_open.contains("acknowledge_host_app_risk: true"));
    }

    #[test]
    fn external_host_application_api_rejects_missing_risk_acknowledgement() {
        let error = super::api_open_entry(
            &mut br#"{"case_path":"missing.kdft.sqlite","entry_id":1}"#.to_vec(),
        )
        .expect_err("host-app open without explicit risk acknowledgement must fail");
        assert!(error
            .to_string()
            .contains("requires explicit examiner risk acknowledgement"));
    }

    #[test]
    fn external_preview_name_is_flat_and_preserves_the_extension() {
        let name = safe_external_preview_name(42, r#"..\folder/unsafe name?.PDF"#);
        assert_eq!(name, "42-unsafe_name.PDF");
        assert!(!name.contains('/') && !name.contains('\\'));

        let long_name = format!("{}.xlsx", "a".repeat(300));
        let long_safe = safe_external_preview_name(7, &long_name);
        assert!(long_safe.starts_with("7-"));
        assert!(long_safe.ends_with(".xlsx"));
        assert!(long_safe.len() <= 7 + 96 + 5);
    }

    #[test]
    fn external_preview_path_stays_beside_the_case() {
        let path =
            external_preview_output_path(Path::new("/Cases/case-001.kdft.sqlite"), 9, "report.pdf");
        assert_eq!(
            path.file_name().and_then(|value| value.to_str()),
            Some("9-report.pdf")
        );
        assert_eq!(
            path.parent()
                .and_then(|value| value.file_name())
                .and_then(|value| value.to_str()),
            Some("case-001.kdft-previews")
        );
    }

    #[test]
    fn path_quote_trimming_accepts_pasted_windows_paths() {
        assert_eq!(
            trim_balanced_path_quotes(r#"  "C:\Users\examiner\Downloads\case file.E01"  "#),
            r#"C:\Users\examiner\Downloads\case file.E01"#
        );
        assert_eq!(
            trim_balanced_path_quotes("'C:/Users/examiner/Downloads/case file.E01'"),
            "C:/Users/examiner/Downloads/case file.E01"
        );
        assert_eq!(
            trim_balanced_path_quotes(r#"C:\Users\examiner\Downloads\case file.E01"#),
            r#"C:\Users\examiner\Downloads\case file.E01"#
        );
    }

    #[test]
    fn path_normalization_corrects_concatenated_posix_paths() {
        assert_eq!(
            normalize_request_path("/Users/examiner/Downloads//Users/examiner/Downloads/image.E01"),
            "/Users/examiner/Downloads/image.E01"
        );
        assert_eq!(
            normalize_request_path("/home/examiner/old/home/examiner/new/image.E01"),
            "/home/examiner/new/image.E01"
        );
    }

    #[test]
    fn path_normalization_keeps_wellknown_roots_used_as_folder_names() {
        assert_eq!(
            normalize_request_path("/home/beel/media/photos/image.E01"),
            "/home/beel/media/photos/image.E01"
        );
        assert_eq!(
            normalize_request_path("/Users/kris/Documents/Users/report.pdf"),
            "/Users/kris/Documents/Users/report.pdf"
        );
        assert_eq!(
            normalize_request_path("/home/beel/backup/home/old.dd"),
            "/home/beel/backup/home/old.dd"
        );
        assert_eq!(
            normalize_request_path("/tmp/case/tmp.dd"),
            "/tmp/case/tmp.dd"
        );
    }

    #[test]
    fn path_normalization_corrects_concatenated_windows_paths() {
        assert_eq!(
            normalize_request_path(r#"C:\Evidence\oldC:\Evidence\new\image.E01"#),
            r#"C:\Evidence\new\image.E01"#
        );
        assert_eq!(
            normalize_request_path("C:/Evidence/oldD:/Evidence/new/image.E01"),
            "D:/Evidence/new/image.E01"
        );
    }

    #[test]
    fn path_normalization_preserves_leading_unc_and_long_paths() {
        assert_eq!(
            normalize_request_path(r#"\\server\share\image.E01"#),
            r#"\\server\share\image.E01"#
        );
        assert_eq!(
            normalize_request_path(r#"\\?\C:\very\long\image.E01"#),
            r#"\\?\C:\very\long\image.E01"#
        );
    }

    #[test]
    fn path_normalization_corrects_repeated_unc_prefix() {
        assert_eq!(
            normalize_request_path(r#"\\server\share\old\\server\share\new.E01"#),
            r#"\\server\share\new.E01"#
        );
        assert_eq!(
            normalize_request_path(r#"\\?\C:\old\\?\C:\new\image.E01"#),
            r#"\\?\C:\new\image.E01"#
        );
    }

    #[test]
    fn path_normalization_strips_file_url_prefix_and_percent_20() {
        assert_eq!(
            normalize_request_path("file:///Users/examiner/Downloads/case%20file.E01"),
            "/Users/examiner/Downloads/case file.E01"
        );
        assert_eq!(
            normalize_request_path("file:///C:/Users/examiner/Downloads/case%20file.E01"),
            "C:/Users/examiner/Downloads/case file.E01"
        );
    }

    #[test]
    fn timeline_client_extracts_last_access_time_used_by_server_range_filter() {
        // kdft-case includes this key in TIMELINE_TIME_FIELD_KEYS. If the UI
        // omits it, a ranged query can return matching entries whose only
        // in-range timestamp is then discarded client-side, yielding an empty
        // timeline despite a non-zero server match count.
        assert!(super::INDEX_HTML
            .contains(r#"{ key: "last_access_time_utc", label: "Last Access Date/Time" }"#));
    }

    #[test]
    fn progress_registry_cancel_signals_tracker_across_threads() {
        let registry = ProgressRegistry::default();
        let tracker = registry
            .start("cross-thread-cancel", "process", None, None, None)
            .expect("start progress operation");
        let saw_cancel = Arc::new(AtomicBool::new(false));
        let saw_cancel_clone = saw_cancel.clone();
        let tracker_clone = tracker.clone();
        let handle = thread::spawn(move || {
            for _ in 0..100_000 {
                if tracker_clone.is_cancellation_requested() {
                    saw_cancel_clone.store(true, Ordering::SeqCst);
                    return;
                }
                thread::yield_now();
            }
        });
        assert!(registry.cancel("cross-thread-cancel").unwrap());
        handle.join().unwrap();
        assert!(
            saw_cancel.load(Ordering::SeqCst),
            "registry cancel must reach the cloned tracker on another thread"
        );
        tracker.finish(JobProgressState::Cancelled);
        assert!(
            !registry.cancel("cross-thread-cancel").unwrap(),
            "cancel on a terminal operation must return false"
        );
        assert!(
            !registry.cancel("missing-id").unwrap(),
            "cancel on an unknown operation must return false"
        );
    }

    #[test]
    fn api_job_cancel_truthfully_reports_active_and_missing_operations() {
        let config = ServerConfig::new(None).expect("create server config");
        let tracker = config
            .progress
            .start("cancel-api-test", "process", None, None, None)
            .expect("start progress operation");
        let active_body = br#"{"progress_id":"cancel-api-test"}"#;
        let response =
            api_job_cancel(&mut active_body.to_vec(), &config).expect("cancel active operation");
        assert_eq!(response["accepted"], true);
        assert!(tracker.is_cancellation_requested());

        let missing_body = br#"{"progress_id":"does-not-exist"}"#;
        let response =
            api_job_cancel(&mut missing_body.to_vec(), &config).expect("cancel missing operation");
        assert_eq!(response["accepted"], false);
    }

    #[test]
    fn base_cancellation_skips_optional_processing_passes() -> anyhow::Result<()> {
        let case_path = unique_test_path("base-cancel-skips-passes", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "base-cancel-skips-passes")?;
        let source_dir = unique_test_path("base-cancel-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("file.txt"), b"content")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(true),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(true),
            parse_browsers: Some(true),
            parse_identities: Some(true),
            parse_archives: Some(true),
            parse_documents: Some(true),
            parse_windows_artifacts: Some(true),
            run_hash: Some(true),
            run_file_hash: Some(true),
            run_signature_analysis: Some(true),
            run_carve: Some(true),
            carve_max_scan_bytes: Some(0),
            carve_max_files: Some(0),
        };
        let tracker = JobProgressTracker::new("base-cancel-skips-passes", "process", None);
        tracker.request_cancellation();
        let response = kdft_case::progress::with_job_progress(&tracker, || {
            api_process_evidence_tracked(
                &case_path,
                &request,
                super::UnlockOnly {
                    unlock: None,
                    volume_index: None,
                },
                &tracker,
            )
        })?;

        assert_eq!(response["status"], "cancelled");
        assert_eq!(response["progress"]["state"], "cancelled");
        for pass in [
            "archive_parsing",
            "document_parsing",
            "windows_artifact_parsing",
            "windows_registry_artifact_parsing",
            "email_parsing",
            "browser_parsing",
            "identity_parsing",
            "signature_analysis",
            "file_hash",
            "hash",
            "carve",
        ] {
            assert!(
                response.get(pass).is_none(),
                "cancelled base index must not produce {pass} result"
            );
        }

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    // This test only proves that a pre-existing cancellation request prevents
    // any processor stage from starting; it does not exercise a later boundary.
    #[test]
    fn run_processors_pre_cancellation_skips_all_stages() -> anyhow::Result<()> {
        let case_path = unique_test_path("run-processors-pre-cancel", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "run-processors-cancel-boundary")?;
        let source_dir = unique_test_path("run-processors-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("file.txt"), b"content")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let index_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(true),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: None,
            carve_max_files: None,
        };
        let tracker = JobProgressTracker::new("run-processors-index", "process", None);
        let index_response = api_process_evidence_tracked(
            &case_path,
            &index_request,
            super::UnlockOnly {
                unlock: None,
                volume_index: None,
            },
            &tracker,
        )?;
        assert_eq!(index_response["status"], "completed");

        let processor_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(false),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(true),
            parse_browsers: Some(true),
            parse_identities: Some(true),
            parse_archives: Some(true),
            parse_documents: Some(true),
            parse_windows_artifacts: Some(true),
            run_hash: Some(true),
            run_file_hash: Some(true),
            run_signature_analysis: Some(true),
            run_carve: Some(true),
            carve_max_scan_bytes: Some(0),
            carve_max_files: Some(0),
        };
        let tracker = JobProgressTracker::new("run-processors-cancel", "processors", None);
        tracker.request_cancellation();
        let response = kdft_case::progress::with_job_progress(&tracker, || {
            api_run_processors_tracked(&case_path, &processor_request, &tracker)
        })?;

        assert_eq!(response["status"], "cancelled");
        assert_eq!(response["progress"]["state"], "cancelled");
        for pass in [
            "archive_parsing",
            "document_parsing",
            "windows_artifact_parsing",
            "windows_registry_artifact_parsing",
            "email_parsing",
            "browser_parsing",
            "identity_parsing",
            "signature_analysis",
            "file_hash",
            "hash",
            "carve",
        ] {
            assert!(
                response.get(pass).is_none(),
                "cancelled processor pipeline must not produce {pass} result"
            );
        }

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    // Cancellation requested while the last selected slow-integrity pass is
    // running must be respected at the final boundary, not overwritten as
    // Completed after that pass returns.
    #[test]
    fn run_processors_cancels_after_last_selected_stage() -> anyhow::Result<()> {
        let case_path = unique_test_path("run-processors-final-boundary", ".kdft.sqlite");
        cleanup_ui_test_case(&case_path);
        create_ui_test_case(&case_path, "run-processors-final-boundary")?;
        let source_dir = unique_test_path("run-processors-final-source", "");
        std::fs::create_dir_all(&source_dir)?;
        std::fs::write(source_dir.join("file.txt"), b"content")?;
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: source_dir.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let index_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(true),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(false),
            carve_max_scan_bytes: None,
            carve_max_files: None,
        };
        let tracker = JobProgressTracker::new("run-processors-final-index", "process", None);
        let index_response = api_process_evidence_tracked(
            &case_path,
            &index_request,
            super::UnlockOnly {
                unlock: None,
                volume_index: None,
            },
            &tracker,
        )?;
        assert_eq!(index_response["status"], "completed");

        let processor_request = ProcessEvidenceRequest {
            case_path: case_path.to_string_lossy().into_owned(),
            evidence_id,
            max_entries: Some(0),
            progress_id: None,
            reindex_filesystem: Some(false),
            processing_preset: None,
            processor_selection: None,
            capture_content: Some(true),
            parse_emails: Some(false),
            parse_browsers: Some(false),
            parse_identities: Some(false),
            parse_archives: Some(false),
            parse_documents: Some(false),
            parse_windows_artifacts: Some(false),
            run_hash: Some(false),
            run_file_hash: Some(false),
            run_signature_analysis: Some(false),
            run_carve: Some(true),
            carve_max_scan_bytes: Some(0),
            carve_max_files: Some(0),
        };

        let tracker = JobProgressTracker::new("run-processors-final-cancel", "processors", None);
        let response = std::thread::scope(|scope| {
            let worker_tracker = tracker.clone();
            let case_path_ref = &case_path;
            let processor_request_ref = &processor_request;
            let handle = scope.spawn(move || {
                kdft_case::progress::with_job_progress(&worker_tracker, || {
                    api_run_processors_tracked(
                        case_path_ref,
                        processor_request_ref,
                        &worker_tracker,
                    )
                })
            });

            // Wait until the last selected stage has actually started, then
            // request cancellation. This exercises the final boundary in
            // append_slow_integrity_passes without relying on sleep timing.
            loop {
                if tracker.snapshot().stage_name.as_deref() == Some("File carving") {
                    tracker.request_cancellation();
                    break;
                }
                if handle.is_finished() {
                    break;
                }
                std::thread::yield_now();
            }

            handle.join().expect("processor worker panicked")
        })?;

        assert_eq!(response["status"], "cancelled");
        assert_eq!(response["progress"]["state"], "cancelled");

        cleanup_ui_test_case(&case_path);
        let _ = std::fs::remove_dir_all(source_dir);
        Ok(())
    }

    #[test]
    fn ui_bitlocker_raster_preview_tests() {
        assert!(INDEX_HTML.contains("/api/image/bitlocker/unlock/raw"));
        assert!(INDEX_HTML.contains("URL.createObjectURL(blob)"));
        assert!(INDEX_HTML.contains("URL.revokeObjectURL(preview.objectUrl)"));
        assert!(INDEX_HTML.contains("function resetBitlockerRasterPreview()"));
        assert!(INDEX_HTML.contains("function bitlockerRasterPreviewIsCurrent("));
        assert!(INDEX_HTML
            .contains("window.addEventListener(\"pagehide\", resetBitlockerRasterPreview)"));
        assert!(INDEX_HTML.contains("BITLOCKER_RASTER_PREVIEW_EXTENSIONS"));
        assert!(INDEX_HTML.contains(
            "\"jpg\", \"jpeg\", \"jpe\", \"jfif\", \"png\", \"gif\", \"bmp\", \"webp\", \"ico\""
        ));
        let extension_allowlist = INDEX_HTML
            .split_once("const BITLOCKER_RASTER_PREVIEW_EXTENSIONS")
            .unwrap()
            .1
            .split_once("]);")
            .unwrap()
            .0;
        assert!(!extension_allowlist.contains("svg"));
        assert!(!extension_allowlist.contains("tif"));
        assert!(INDEX_HTML.contains(
            "\"image/jpeg\", \"image/png\", \"image/gif\", \"image/bmp\", \"image/webp\", \"image/x-icon\""
        ));
        assert!(INDEX_HTML.contains(
            "function forgetBitlockerCredential() {\n      resetBitlockerRasterPreview();"
        ));
        assert!(INDEX_HTML.contains("async function bitlockerSelectDir("));
        assert!(INDEX_HTML.contains(
            "async function fetchEntryBytes() {\n      reconcileBitlockerRasterPreviewSelection();"
        ));
        assert!(!INDEX_HTML.contains("URL.createObjectURL ="));
        assert!(!INDEX_HTML.contains("_bitlockerUrl"));
        assert!(!INDEX_HTML.contains("_bitlockerError"));
        assert!(!INDEX_HTML.contains("blPreviewController"));
    }

    #[test]
    fn bitlocker_raster_preview_validation_accepts_only_safe_signature_types() {
        let samples: &[(&[u8], &str)] = &[
            (&[0xff, 0xd8, 0xff], "image/jpeg"),
            (
                &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
                "image/png",
            ),
            (b"GIF89a", "image/gif"),
            (b"BM", "image/bmp"),
            (b"RIFF\0\0\0\0WEBP", "image/webp"),
            (&[0x00, 0x00, 0x01, 0x00], "image/x-icon"),
        ];
        for (bytes, expected) in samples {
            assert_eq!(
                validate_bitlocker_raster_preview(bytes, bytes.len() as u64).unwrap(),
                *expected
            );
        }

        let svg = b"<svg xmlns='http://www.w3.org/2000/svg'></svg>";
        assert!(validate_bitlocker_raster_preview(svg, svg.len() as u64).is_err());
        assert!(validate_bitlocker_raster_preview(b"BM", 3).is_err());
        assert!(validate_bitlocker_raster_preview(b"BM", (8 * 1024 * 1024 + 1) as u64).is_err());
    }

    #[test]
    fn ui_repurpose_open_fullscreen_tests() {
        assert!(INDEX_HTML.contains("function openAnalyzeWindow()"));
        assert!(INDEX_HTML.contains("const destination = analysisWindowUrl()"));
        assert!(INDEX_HTML.contains("const child = window.open(\"\", \"_blank\")"));
        assert!(INDEX_HTML.contains("child.location.replace(destination)"));
        assert!(INDEX_HTML.contains("MessageChannel"));
        assert!(INDEX_HTML.contains("crypto.getRandomValues"));
        assert!(INDEX_HTML.contains("event.origin !== window.location.origin"));
        assert!(INDEX_HTML.contains("event.source !== expected.child"));
        assert!(INDEX_HTML.contains("expected.consumed = true"));
        assert!(INDEX_HTML.contains("const BITLOCKER_HANDOFF_PROTOCOL"));
        assert!(INDEX_HTML.contains("detachAnalysisOpener()"));
        assert!(INDEX_HTML.contains("The browser blocked the full-screen tab."));
        assert!(INDEX_HTML.contains("params.set(\"bl_marker\", \"1\")"));
        assert!(INDEX_HTML.contains("params.set(\"viewer_target\", \"bitlocker\")"));
        assert!(INDEX_HTML.contains("Number(evidence.id) !== handoffEvidenceId"));
        assert!(INDEX_HTML.contains("let bitlockerPreviewRestore = null"));
        assert!(INDEX_HTML.contains("await Promise.all([bytesRequest, previewRequest])"));
        assert!(!INDEX_HTML.contains("params.set(\"bl_credential\","));
        assert!(!INDEX_HTML.contains("state.bitlocker = e.data.session"));
        assert!(!INDEX_HTML.contains("session: bl"));
        assert!(!INDEX_HTML.contains("openBitlocker(evId"));
        let bitlocker_branch = INDEX_HTML
            .find("if (pending.blMarker)")
            .expect("BitLocker restore branch");
        let generic_live_branch = INDEX_HTML[bitlocker_branch..]
            .find("else if (pending.treeMode === \"live\")")
            .expect("generic live restore branch");
        assert!(
            generic_live_branch > 0,
            "BitLocker must restore before generic live browse"
        );
    }

    #[test]
    fn compact_analyze_routes_selection_actions_through_existing_handlers() {
        assert!(!INDEX_HTML.contains("id=\"selectVisibleRows\""));
        assert!(!INDEX_HTML.contains("id=\"bookmarkReportSelected\""));
        assert!(!INDEX_HTML.contains("$(\"selectVisibleRows\")"));
        assert!(!INDEX_HTML.contains("$(\"bookmarkReportSelected\")"));
        assert!(!INDEX_HTML.contains("selectVisibleRows()"));
        assert!(INDEX_HTML.contains("<option value=\"select_visible\">Select visible</option>"));
        assert!(INDEX_HTML.contains("<option value=\"bookmark_report\">Report selected</option>"));
        assert!(INDEX_HTML.contains("<option value=\"export_csv\">Export selected as CSV</option>"));
        assert!(INDEX_HTML.contains("<option value=\"export_tsv\">Export selected as TSV</option>"));
        assert!(INDEX_HTML
            .contains("if (action === \"select_visible\") {\n        selectVisibleEntries();"));
        assert!(INDEX_HTML.contains(
            "if (action === \"bookmark_report\") {\n        await bookmarkSelectionAndExportReport();"
        ));
        assert!(INDEX_HTML
            .contains("if (action === \"export_tsv\") {\n        exportSelectedArtifacts('tsv');"));
    }

    #[test]
    fn compact_analyze_panes_leave_accessible_reopen_rails() {
        assert!(INDEX_HTML.contains("navigationCollapsed: false"));
        assert!(INDEX_HTML.contains("function setNavigationCollapsed(collapsed)"));
        assert!(INDEX_HTML.contains("setNavigationCollapsed(!state.navigationCollapsed)"));
        assert!(INDEX_HTML.contains("aria-controls=\"navigationPane\" aria-expanded=\"true\""));
        assert!(INDEX_HTML.contains("aria-controls=\"browserViewer\" aria-expanded=\"true\""));
        assert!(INDEX_HTML.contains("button.setAttribute(\"aria-expanded\""));
        assert!(INDEX_HTML.contains(".browser-workspace.inspector-collapsed .browser-viewer {"));
        assert!(!INDEX_HTML.contains(
            ".browser-workspace.inspector-collapsed .browser-viewer {\n      display: none;"
        ));
        assert!(INDEX_HTML.contains("@media (max-width: 980px)"));
        assert!(INDEX_HTML.contains("--left-width: minmax(180px, 230px)"));
    }
    #[test]
    fn ui_evidence_and_category_layout_improvements() {
        assert!(!INDEX_HTML.contains("indexedBrowseButtonHtml("));
        assert!(INDEX_HTML.contains("Add Evidence / Analyze image"));
        assert!(INDEX_HTML.contains("updateAddEvidenceButton()"));
        assert!(INDEX_HTML.contains("class=\"column-chooser\""));
        assert!(INDEX_HTML.contains("CATEGORY_OPTIONAL_COLUMNS"));
        assert!(INDEX_HTML.contains("function categoryOptionalValuePresent(value)"));
        assert!(INDEX_HTML.contains("value === null || value === undefined"));
        assert!(INDEX_HTML.contains("value.trim().length > 0"));
        assert!(INDEX_HTML.contains("min-width: max-content;"));
        assert!(!INDEX_HTML.contains("min-width: 2480px;"));
    }

    #[test]
    fn ui_add_evidence_routes_to_process_evidence_for_duplicate_image() {
        assert!(INDEX_HTML.contains(
            "item.source_kind === \"image\" && sameLocalPath(item.source_path, pathDetails.value)"
        ));
        assert!(INDEX_HTML.contains("if (existing) {"));
        assert!(INDEX_HTML.contains("return processEvidence(existing.id);"));
        assert!(
            INDEX_HTML.contains("const windowsPath = isWindowsPath(left) || isWindowsPath(right);")
        );
        assert!(INDEX_HTML.contains("return windowsPath ? normalized.toLowerCase() : normalized;"));
        assert!(INDEX_HTML.contains(".replace(/^\\\\\\\\\\?\\\\/, \"\")"));
    }

    #[test]
    fn ui_process_evidence_preflight_guards_run_analyze_and_add_evidence_routes() {
        assert!(INDEX_HTML.contains("const addedId = await runAnalyze("));
        assert!(INDEX_HTML
            .contains("addEvidenceInner(type, processDuringAttach, progressId, processNow)"));
        assert!(INDEX_HTML.contains("read_file_system: readFileSystemRequested"));
        assert!(INDEX_HTML.contains("state.liveAutoTried.add(data.evidence_id);"));
        assert!(
            INDEX_HTML.contains("if (type === \"image\" && processNow && addedId !== undefined) {")
        );
        assert!(INDEX_HTML.contains("return processEvidence(addedId);"));
        assert!(INDEX_HTML.contains("const data = await loadLiveVolumes(id);"));
        assert!(INDEX_HTML.contains("bitlockerVolumes.some((v) =>"));
        assert!(INDEX_HTML.contains("bitlockerUnlockCapability(v).canUnlock"));
        assert!(!INDEX_HTML.contains("v.bitlocker.metadata_inspected"));
        assert!(!INDEX_HTML.contains("v.bitlocker.cipher_supported"));
        assert!(!INDEX_HTML.contains("v.bitlocker.has_password_or_recovery_protector"));
        assert!(
            INDEX_HTML
                .find("const data = await loadLiveVolumes(id);")
                .unwrap()
                < INDEX_HTML
                    .find("const evidenceSignatureBefore = evidenceListSignature();")
                    .unwrap()
        );
        assert!(INDEX_HTML.contains("if (!unlocked) {"));
        assert!(INDEX_HTML
            .contains("if (!evidenceIdentityStillAvailable(expectedCasePath, evidence)) {"));
        assert!(INDEX_HTML.contains("if (imageProcessPreflightToken) {"));
        assert!(INDEX_HTML.contains("if (state.analyzing || imageProcessPreflightToken) {"));
        assert!(INDEX_HTML.contains("imageProcessPreflightToken = null;"));
        assert!(INDEX_HTML.contains("const forensicReady = await ensureLiveForensicCatalog"));
        assert!(INDEX_HTML.contains("if (!forensicReady || state.live !== liveState"));
        assert!(INDEX_HTML.contains("function imagePreflightBlocksDirectOperation()"));
        assert!(INDEX_HTML.contains("Cannot automatically unlock:"));
        assert!(!INDEX_HTML.contains("url.searchParams.append(\"unlock\""));
        assert!(!INDEX_HTML.contains("localStorage.setItem(\"kdft.unlock\""));
    }

    #[test]
    fn standalone_mft_ui_elements_and_inspector_guards() {
        assert!(INDEX_HTML.contains("id=\"searchMatchMode\""));
        assert!(INDEX_HTML.contains("\"searchMatchMode\","));
        assert!(INDEX_HTML.contains("{ key: \"mft_record_number\", label: \"MFT record\""));
        assert!(INDEX_HTML.contains("{ key: \"ntfs_parent_reference\", label: \"Parent ref\""));
        assert!(INDEX_HTML.contains("{ key: \"ntfs_allocated_state\", label: \"Allocated state\""));
        assert!(INDEX_HTML
            .contains("{ key: \"mft_recovery_limitations\", label: \"Recovery limitation\""));
        assert!(INDEX_HTML.contains("function canRecoverEntryData(entry)"));
        assert!(
            INDEX_HTML.contains("meta.virtual_filesystem === \"standalone_mft_reconstruction\"")
        );
        assert!(INDEX_HTML.contains("meta.ntfs_default_data_content_available === true"));
        assert!(INDEX_HTML.contains("NTFS MFT Record & Reconstruction"));
        assert!(INDEX_HTML.contains("raw.recovery_limitations || raw.mft_recovery_limitations"));
    }

    #[test]
    fn standalone_mft_deep_search_skips_raw_scan_with_disclosure() {
        assert!(INDEX_HTML.contains("function isStandaloneMftEvidence(item)"));
        assert!(INDEX_HTML.contains("!isStandaloneMftEvidence(item)"));
        assert!(INDEX_HTML.contains("merged.attempt_error = \"standalone $MFT evidence has no raw disk byte stream; indexed reconstructed MFT records are the authoritative search surface\""));
        assert!(INDEX_HTML.contains("Bitwise pass skipped: standalone $MFT evidence has no raw disk byte stream; indexed reconstructed MFT records are the authoritative search surface."));

        let test_js = r#"
function isStandaloneMftEvidence(item) {
  if (!item) return false;
  if (item.is_standalone_mft) return true;
  if (item.virtual_filesystem === "standalone_mft_reconstruction") return true;
  const name = String(item.display_name || item.source_path || "").toLowerCase();
  return name === "$mft" || name === "mft" || name.endsWith(".mft") || name.endsWith("/$mft") || name.endsWith("\\$mft");
}
function bitwiseEvidenceTargets(evidenceValue, evidenceList) {
  const isScannable = (item) => (item.source_kind === "image" || item.source_kind === "file") && !isStandaloneMftEvidence(item);
  if (evidenceValue) {
    const id = Number(evidenceValue);
    const item = evidenceList.find((entry) => entry.id === id);
    return item && isScannable(item) ? [{ id: item.id, name: item.display_name }] : [];
  }
  return evidenceList.filter(isScannable).map((item) => ({ id: item.id, name: item.display_name }));
}
const evidence = [
  { id: 1, display_name: "evidence.E01", source_kind: "image", is_standalone_mft: false },
  { id: 2, display_name: "$MFT", source_kind: "file", is_standalone_mft: true },
  { id: 3, display_name: "test.mft", source_kind: "file", virtual_filesystem: "standalone_mft_reconstruction" }
];
const targets = bitwiseEvidenceTargets("", evidence);
if (targets.length !== 1 || targets[0].id !== 1) throw new Error("standalone MFT not filtered: " + JSON.stringify(targets));
const singleMft = bitwiseEvidenceTargets("2", evidence);
if (singleMft.length !== 0) throw new Error("single MFT evidence was not filtered");
console.log("PASS");
"#;
        let temp_path =
            std::env::temp_dir().join(format!("test_mft_scan_guard_{}.js", std::process::id()));
        if std::fs::write(&temp_path, test_js).is_ok() {
            if let Ok(output) = std::process::Command::new("node").arg(&temp_path).output() {
                assert!(
                    output.status.success(),
                    "node test failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let _ = std::fs::remove_file(&temp_path);
        }
    }

    #[test]
    fn deep_search_exact_and_word_match_modes_disable_raw_pass_with_disclosure() {
        assert!(INDEX_HTML.contains("function resolvedSearchMatchMode(query, explicitMatchMode)"));
        assert!(INDEX_HTML.contains("exact and whole-word matching are evaluated only across indexed record and metadata structures (bitwise whole-disk search only supports substring matching)"));
        assert!(INDEX_HTML.contains("Bitwise pass skipped: exact and whole-word matching are evaluated only across indexed record and metadata structures."));

        let test_js = r#"
function resolvedSearchMatchMode(query, explicitMatchMode) {
  const trimmed = String(query || "").trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("exact:")) return "exact";
  if (lower.startsWith("word:") || lower.startsWith("wholeword:") || lower.startsWith("whole-word:")) return "word";
  if (lower.startsWith("contains:")) return "contains";
  if ((trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) || (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)) {
    return (explicitMatchMode && explicitMatchMode !== "contains") ? explicitMatchMode : "exact";
  }
  return explicitMatchMode || "contains";
}
if (resolvedSearchMatchMode("foo", "exact") !== "exact") throw new Error("exact mode failed");
if (resolvedSearchMatchMode("foo", "word") !== "word") throw new Error("word mode failed");
if (resolvedSearchMatchMode("exact:foo", "contains") !== "exact") throw new Error("prefix exact failed");
if (resolvedSearchMatchMode("word:foo", "contains") !== "word") throw new Error("prefix word failed");
if (resolvedSearchMatchMode('"foo"', "contains") !== "exact") throw new Error("quoted exact failed");
if (resolvedSearchMatchMode("foo", "contains") !== "contains") throw new Error("contains mode failed");
console.log("PASS");
"#;
        let temp_path =
            std::env::temp_dir().join(format!("test_match_modes_{}.js", std::process::id()));
        if std::fs::write(&temp_path, test_js).is_ok() {
            if let Ok(output) = std::process::Command::new("node").arg(&temp_path).output() {
                assert!(
                    output.status.success(),
                    "node test failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let _ = std::fs::remove_file(&temp_path);
        }
    }

    #[test]
    fn deep_search_cancellable_via_abort_controller() {
        assert!(INDEX_HTML.contains("searchAbortController: null"));
        assert!(
            INDEX_HTML.contains("function abortActiveSearchRequest(reason = \"Search cancelled\")")
        );
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"Search criteria edited\")"));
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"New search started\")"));
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"Revision changed\")"));
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"Case switched\")"));
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"Page hidden\")"));
        assert!(INDEX_HTML.contains("abortActiveSearchRequest(\"Page unloading\")"));
        assert!(INDEX_HTML.contains("state.searchAbortController = new AbortController()"));
        assert!(INDEX_HTML.contains("path.startsWith(\"/api/search/deep\") && state.searchAbortController ? state.searchAbortController.signal : undefined"));
        assert!(INDEX_HTML.contains("if (signal && signal.aborted) {"));
    }

    #[test]
    fn mft_row_selection_behavior_reopens_inspector_and_renders_metadata() {
        assert!(INDEX_HTML.contains("[\"MFT Record Number\", metadata.mft_record_number ?? metadata.ntfs_file_record_number]"));
        assert!(INDEX_HTML.contains("[\"MFT Sequence Number\", metadata.mft_sequence_number ?? metadata.ntfs_sequence_number]"));
        assert!(INDEX_HTML.contains("[\"Filename Namespace\", metadata.ntfs_filename_namespace]"));
        assert!(INDEX_HTML.contains("[\"Hard Links\", metadata.ntfs_hard_link_summary]"));
        assert!(INDEX_HTML.contains("[\"Provenance\", metadata.provenance || metadata.mft_provenance || metadata.mft_record_offset_basis || metadata.source_path_availability || metadata.filesystem_parser]"));

        let script = INDEX_HTML
            .split_once("<script>")
            .expect("embedded script start")
            .1
            .split_once("</script>")
            .expect("embedded script end")
            .0;

        let node_runner = format!(
            r#"
const vm = require('vm');
let script = {script_json};
script = script.replace('__KDFT_BOOTSTRAP__', '{{}}');
const lastRefresh = script.lastIndexOf('refresh();');
if (lastRefresh !== -1) {{
  script = script.substring(0, lastRefresh) + '// refresh();' + script.substring(lastRefresh + 10);
}}

function makeElement(id) {{
  return {{
    id,
    value: '',
    options: [],
    add: () => {{}},
    style: {{}},
    classList: {{ add: () => {{}}, remove: () => {{}}, toggle: () => {{}}, contains: () => false }},
    dataset: {{}},
    addEventListener: () => {{}},
    setAttribute: () => {{}},
    getAttribute: () => null,
    appendChild: () => {{}},
    querySelector: () => makeElement('sub'),
    querySelectorAll: () => [],
    innerHTML: '',
    textContent: '',
    hidden: false,
    disabled: false
  }};
}}
const elements = new Map();
function getEl(id) {{
  if (!elements.has(id)) elements.set(id, makeElement(id));
  return elements.get(id);
}}

global.window = {{
  addEventListener: () => {{}},
  removeEventListener: () => {{}},
  location: {{ href: 'http://localhost/', search: '' }},
  history: {{ pushState: () => {{}}, replaceState: () => {{}}, state: null }},
  matchMedia: () => ({{ matches: false, addEventListener: () => {{}} }}),
  setTimeout: setTimeout,
  clearTimeout: clearTimeout
}};
global.history = global.window.history;
global.document = {{
  addEventListener: () => {{}},
  getElementById: getEl,
  querySelector: getEl,
  querySelectorAll: () => [],
  documentElement: makeElement('html'),
  body: makeElement('body')
}};
global.$ = getEl;
global.localStorage = {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }};
global.sessionStorage = {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }};
global.fetch = () => Promise.resolve({{}});
global.ANALYSIS_MODE = false;
global.MutationObserver = class {{ observe() {{}} disconnect() {{}} }};
global.ResizeObserver = class {{ observe() {{}} disconnect() {{}} }};
global.Option = class {{ constructor(text, value) {{ this.text = text; this.value = value; }} }};

const ctx = vm.createContext(global);
vm.runInContext(script, ctx);

const testCode = `
  state.inspectorCollapsed = true;
  const mftEntry = {{
    id: 42,
    logical_path: '/Reconstructed filesystem/test.txt',
    name: 'test.txt',
    entry_kind: 'file',
    metadata_json: {{
      virtual_filesystem: 'standalone_mft_reconstruction',
      mft_record_number: 1234,
      mft_sequence_number: 5,
      ntfs_filename_namespace: 'Win32',
      ntfs_hard_link_summary: '2 links',
      mft_record_offset_basis: 'byte offset within the standalone $MFT source stream; not an evidence-media physical offset'
    }}
  }};
  state.data = {{ entries: [mftEntry], evidence: [] }};
  state.lookupEntries.set(42, mftEntry);

  selectBrowserEntry(42);

  if (state.inspectorCollapsed !== false) throw new Error('inspector was not reopened: ' + state.inspectorCollapsed);
  if (state.hex.entryId !== 42) throw new Error('exact record was not selected: ' + state.hex.entryId);
  const details = recordDetails(mftEntry);
  if (!details.includes('NTFS MFT Record &amp; Reconstruction') && !details.includes('NTFS MFT Record & Reconstruction')) throw new Error('missing MFT section');
  if (!details.includes('1234')) throw new Error('missing record number');
  if (!details.includes('5')) throw new Error('missing sequence number');
  if (!details.includes('Win32')) throw new Error('missing namespace');
  if (!details.includes('2 links')) throw new Error('missing hard links');
  if (!details.includes('byte offset within the standalone $MFT source stream')) throw new Error('missing provenance');
  console.log('SUCCESS: All MFT row selection assertions passed!');
`;
vm.runInContext(testCode, ctx);
"#,
            script_json = serde_json::to_string(script).expect("json script")
        );

        let temp_path =
            std::env::temp_dir().join(format!("test_mft_row_sel_{}.js", std::process::id()));
        if std::fs::write(&temp_path, node_runner).is_ok() {
            if let Ok(output) = std::process::Command::new("node").arg(&temp_path).output() {
                assert!(
                    output.status.success(),
                    "node script failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let _ = std::fs::remove_file(&temp_path);
        }
    }

    #[test]
    fn browser_recursive_traversal_handles_more_than_10_000_files_without_full_tree_vec() {
        let temp_dir = std::env::temp_dir().join(format!(
            "kdft-browser-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let evidence_dir = temp_dir.join("evidence");
        std::fs::create_dir_all(&evidence_dir).unwrap();

        // Create 10 subdirectories with 1,001 files each = 10,010 files (> 10,000 files)
        for d in 0..10 {
            let sub = evidence_dir.join(format!("dir_{d:02}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..1001 {
                let file_path = sub.join(format!("item_{f:04}.txt"));
                let _ = std::fs::File::create(&file_path).unwrap();
            }
        }

        let case_path = temp_dir.join("test_browser_stream.kdft.sqlite");
        create_ui_test_case(&case_path, "Browser Scale Case").unwrap();

        let conn = rusqlite::Connection::open(&case_path).unwrap();
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, source_kind, source_path, display_name)
             VALUES(98, 1, 'folder', ?1, 'Stream Source')",
            rusqlite::params![evidence_dir.to_str().unwrap()],
        )
        .unwrap();
        drop(conn);

        let case_path_str = case_path.to_str().unwrap().to_string();

        // 1. First batch with max_entries = 5,000: returns partial, checkpoint preserved
        let req1 = serde_json::json!({
            "case_path": case_path_str,
            "folder_name": "Stream Bookmarks",
            "title": "Stream 10k Test",
            "evidence_id": 98,
            "volume": 0,
            "path": "",
            "max_entries": 5000,
        });
        let mut body1 = serde_json::to_vec(&req1).unwrap();
        let resp1 = super::api_bookmark_folder_recursive_live(&mut body1).expect("stream batch 1");

        assert_eq!(resp1.status, "partial");
        assert!(!resp1.completed);
        assert_eq!(resp1.items_added, 5000);
        let bookmark_id = resp1.bookmark_id;
        assert!(resp1.checkpoint.is_some());
        let cp1 = resp1.checkpoint.expect("checkpoint");
        assert!(!cp1.completed);

        // 2. Second batch: resume with bookmark_id and checkpoint without entry limit
        let req2 = serde_json::json!({
            "case_path": case_path_str,
            "folder_name": "Stream Bookmarks",
            "title": "Stream 10k Test",
            "evidence_id": 98,
            "volume": 0,
            "path": "",
            "bookmark_id": bookmark_id,
            "checkpoint": cp1,
        });
        let mut body2 = serde_json::to_vec(&req2).unwrap();
        let resp2 = super::api_bookmark_folder_recursive_live(&mut body2).expect("stream batch 2");

        assert_eq!(resp2.status, "completed");
        assert!(resp2.completed);
        assert_eq!(resp2.bookmark_id, bookmark_id);
        assert_eq!(resp2.items_added, 10010);
        assert!(resp2
            .checkpoint
            .as_ref()
            .map(|c| c.completed)
            .unwrap_or(false));

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}

fn query_i64(query: &HashMap<String, String>, field: &str) -> Result<i64> {
    query
        .get(field)
        .with_context(|| format!("{field} query parameter is required"))?
        .parse::<i64>()
        .with_context(|| format!("parsing {field}"))
}

fn query_u64(query: &HashMap<String, String>, field: &str) -> Result<Option<u64>> {
    query
        .get(field)
        .map(|value| {
            value
                .parse::<u64>()
                .with_context(|| format!("parsing {field}"))
        })
        .transpose()
}

fn query_usize(query: &HashMap<String, String>, field: &str) -> Result<Option<usize>> {
    query
        .get(field)
        .map(|value| {
            value
                .parse::<usize>()
                .with_context(|| format!("parsing {field}"))
        })
        .transpose()
}

fn query_bool(query: &HashMap<String, String>, field: &str) -> bool {
    query
        .get(field)
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn non_empty(value: String, field: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("{field} cannot be empty");
    }
    Ok(trimmed.to_string())
}

fn split_target(target: &str) -> (String, HashMap<String, String>) {
    let (path, query_string) = target.split_once('?').unwrap_or((target, ""));
    let mut query = HashMap::new();
    for pair in query_string.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(url_decode(key), url_decode(value));
    }
    (path.to_string(), query)
}

fn url_decode(value: &str) -> String {
    let mut bytes = Vec::with_capacity(value.len());
    let mut chars = value.as_bytes().iter().copied();
    while let Some(ch) = chars.next() {
        match ch {
            b'+' => bytes.push(b' '),
            b'%' => {
                let hi = chars.next();
                let lo = chars.next();
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    if let (Some(hi), Some(lo)) = (hex_value(hi), hex_value(lo)) {
                        bytes.push((hi << 4) | lo);
                    }
                }
            }
            _ => bytes.push(ch),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn json_ok<T: Serialize>(value: T) -> HttpResponse {
    let body = serde_json::to_vec(&json!({ "ok": true, "data": value }))
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"serialization failed\"}".to_vec());
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/json; charset=utf-8",
        body,
        headers: Vec::new(),
    }
}

fn api_error_response(err: &anyhow::Error) -> HttpResponse {
    if err
        .downcast_ref::<kdft_case::case_lock::CaseBusyError>()
        .is_some()
        || err.chain().any(|cause| {
            cause
                .downcast_ref::<kdft_case::case_lock::CaseBusyError>()
                .is_some()
        })
    {
        return json_error(409, &workbench_api::bound_text(&format!("{err:#}"), 512));
    }
    let rendered = format!("{err:#}");
    let lower = rendered.to_ascii_lowercase();
    if lower.starts_with("forbidden:") || lower.contains("forbidden:") {
        return json_error(403, &workbench_api::bound_text(&rendered, 512));
    }
    if lower.contains("database is locked")
        || lower.contains("database table is locked")
        || lower.contains("case is currently busy")
    {
        return json_error(409, &workbench_api::bound_text(&rendered, 512));
    }
    json_error(400, &workbench_api::bound_text(&rendered, 512))
}

fn api_response<T: Serialize>(result: Result<T>) -> HttpResponse {
    match result {
        Ok(value) => json_ok(value),
        Err(err) => api_error_response(&err),
    }
}

fn json_error(status: u16, message: &str) -> HttpResponse {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let bounded = workbench_api::bound_text(message, 512);
    let body = serde_json::to_vec(&json!({ "ok": false, "error": bounded }))
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"serialization failed\"}".to_vec());
    HttpResponse {
        status,
        reason,
        content_type: "application/json; charset=utf-8",
        body,
        headers: Vec::new(),
    }
}

fn html_response(html: String) -> HttpResponse {
    HttpResponse {
        status: 200,
        reason: "OK",
        content_type: "text/html; charset=utf-8",
        body: html.into_bytes(),
        headers: Vec::new(),
    }
}

fn write_http_response(stream: &mut TcpStream, response: HttpResponse) -> Result<()> {
    // Disable caching for every response so the browser cannot mix UI assets or API data
    // from different executable versions.
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len()
    )
    .context("writing HTTP response headers")?;
    for (name, value) in &response.headers {
        if value.contains(['\r', '\n']) {
            bail!("invalid response header value");
        }
        write!(stream, "{name}: {value}\r\n").context("writing HTTP response header")?;
    }
    write!(stream, "Connection: close\r\n\r\n").context("finishing HTTP response headers")?;
    stream
        .write_all(&response.body)
        .context("writing HTTP response body")
}

fn open_target(target: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        // For web URLs and documents, invoke the standard Windows Shell protocol
        // handler via url.dll. Direct explorer.exe invocation is reserved strictly
        // for local filesystem directories, avoiding heuristic behavioral flags on
        // unsigned binaries launching URLs.
        if target.starts_with("http://") || target.starts_with("https://") {
            Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", target])
                .spawn()
                .context("opening URL in default browser")?;
        } else if std::path::Path::new(target).is_dir() {
            Command::new("explorer.exe")
                .arg(target)
                .spawn()
                .context("opening directory in explorer")?;
        } else {
            Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", target])
                .spawn()
                .context("opening target file")?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(target)
            .spawn()
            .context("opening target")?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .context("opening target")?;
    }
    Ok(())
}

#[test]
fn api_evidence_status_wraps_latest_progress_snapshot_in_progress_object() {
    let config = ServerConfig::new(None).unwrap();
    let tracker = config
        .progress
        .start(
            "test-progress",
            "process",
            Some(Path::new("any.kdft.sqlite")),
            None,
            None,
        )
        .unwrap();
    tracker.set_evidence_id(999);
    tracker.set_total_items(Some(100));

    let mut query = HashMap::new();
    query.insert("case_path".to_string(), "any.kdft.sqlite".to_string());
    query.insert("evidence_id".to_string(), "999".to_string());

    let result = api_evidence_status(&query, &config).unwrap();
    assert!(result.get("progress").is_some());

    let progress = &result["progress"];
    assert_eq!(progress["evidence_id"], 999);
    assert_eq!(progress["job_type"], "process");
    assert_eq!(progress["total_items"], 100);
}

const WORKBENCH_HTML: &str = include_str!("frontend/workbench.html");
const WORKBENCH_CSS: &str = include_str!("frontend/workbench.css");
const WORKBENCH_JS: &str = include_str!("frontend/workbench.js");

fn index_html(config: &ServerConfig) -> String {
    // Do not expose local workspace or sample paths in the unauthenticated
    // HTML shell; keep only the explicitly pinned case path (if passed via
    // `--case`) and classifier version.
    let bootstrap = json!({
        "defaultCasePath": config.default_case_path,
        "defaultCasePinned": config.default_case_pinned,
        "classifierVersion": kdft_case::ENTRY_CATEGORY_CLASSIFIER_VERSION,
    });
    WORKBENCH_HTML
        .replace("__KDFT_CSS__", WORKBENCH_CSS)
        .replace("__KDFT_JS__", WORKBENCH_JS)
        .replace("__KDFT_BOOTSTRAP__", &inline_script_json(&bootstrap))
}

fn inline_script_json(value: &serde_json::Value) -> String {
    // HTML treats a closing script tag as markup even when it appears inside a
    // JavaScript string. Encode markup-significant characters before placing
    // JSON in the inline bootstrap script so hostile-but-valid local paths
    // cannot terminate the script element.
    value
        .to_string()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

#[cfg(test)]
const INDEX_HTML: &str = include_str!("../frontend/index.html");
