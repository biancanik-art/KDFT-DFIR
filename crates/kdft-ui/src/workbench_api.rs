#![forbid(unsafe_code)]

//! Desktop-parity local browser workbench API handlers backed directly by
//! `kdft-case` and `kdft-desktop-core` (zero duplicated parsers).
//!
//! Security and forensic invariants:
//! - Every read-only handler opens the case strictly read-only (`open_existing_case_read_only`),
//!   leaving both current and legacy cases byte-for-byte unchanged with no WAL/SHM/joblock sidecars.
//! - Processing executes asynchronously on a background thread outside the HTTP request
//!   thread, enforcing cross-process `CaseJobLock` (`409 Conflict` when busy) and safe
//!   cooperative cancellation.
//! - Synthetic parsed records never trigger direct byte reads or red read errors; instead
//!   they disclose the synthetic nature and link to the verified source entry when persisted.
//! - Secret fields (AWS credentials, tokens, browser passwords, BitLocker keys) are never
//!   returned in JSON, HTML, CSV exports, manifests, or diagnostics.

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use kdft_case::case_lock::{CaseBusyError, CaseJobLock};
use kdft_case::progress::{
    with_job_progress, JobProgressSnapshot, JobProgressState, JobProgressTracker,
};
use kdft_case::{
    active_case_id, case_info, case_mutation_generation, deep_search_page_read_only,
    filesystem_entry_by_id, filesystem_entry_count, list_evidence, open_existing_case_read_only,
    sha256_file_hex, AtomicOutput, CategoryEntryCursor, DeepSearchCursor, DeepSearchOptions,
    SearchMatchMode,
};
use kdft_desktop_core::artifacts::{
    resolve_artifact_source_reference, ArtifactExportFilters, ArtifactPageQuery, ArtifactRow,
    NativeArtifactService, DEFAULT_ARTIFACTS_PAGE_SIZE, MAX_ARTIFACTS_PAGE_SIZE,
};
use kdft_desktop_core::browse::{
    NativeBrowseService, DEFAULT_DIRECTORY_PAGE_SIZE, MAX_DIRECTORY_PAGE_SIZE,
};
use kdft_desktop_core::bytes::{
    BoundedByteRequest, ByteSourceNamespace, EvidenceIntegrityRequest, NativeByteService,
    MAX_BOUNDED_BYTE_READ,
};
use kdft_desktop_core::collected_triage_export::NativeCollectedTriageExportService;
use kdft_desktop_core::evtx::{EvtxCsvExportOptions, NativeEvtxExportService};
use kdft_desktop_core::linux_cloud::{LinuxCloudCsvExportOptions, NativeLinuxCloudExportService};
use kdft_desktop_core::performance_export::NativePerformanceExportService;
use kdft_desktop_core::processing::{
    reconcile_orphaned_jobs_in_case, NativeProcessingService, ProcessingPreset,
    ProcessorGroupSelection, VolumeInclusion, VolumeRole,
};
use kdft_desktop_core::registry::{NativeRegistryExportService, RegistryCsvExportOptions};
use kdft_desktop_core::reports::NativeReportService;
use kdft_desktop_core::timeline::{
    NativeTimelineService, TimelineQuery, DEFAULT_TIMELINE_PAGE_SIZE, MAX_TIMELINE_PAGE_SIZE,
};
use kdft_desktop_core::{ArtifactDetailQuery, BackendCommand, BackendResponse, DesktopBackend};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_RETAINED_WORKBENCH_JOBS: usize = 64;
const MAX_TEXT_PREVIEW_BYTES: usize = 32 * 1024;
const MAX_STRINGS_SCAN_BYTES: usize = 32 * 1024;
const MAX_STRINGS_RETURNED: usize = 250;
const MAX_EXPORT_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_GENERIC_CSV_EXPORT_ROWS: usize = 250_000;

pub(crate) fn generic_export_limit_would_truncate(
    exported: usize,
    row_index: usize,
    page_len: usize,
    page_has_more: bool,
) -> bool {
    exported >= MAX_GENERIC_CSV_EXPORT_ROWS && (page_has_more || row_index + 1 < page_len)
}

static JOB_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Async Workbench Job Manager
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub(crate) struct WorkbenchJobStatus {
    pub job_token: String,
    pub case_path: String,
    pub evidence_id: i64,
    pub preset: String,
    pub status: String,
    pub job_id: Option<i64>,
    pub entries_indexed: usize,
    pub cancelled: bool,
    pub truncated: bool,
    pub partial: bool,
    pub completed_with_diagnostics: bool,
    pub unknown_total: bool,
    pub stall_disclosure: String,
    pub started_at_utc: String,
    pub finished_at_utc: Option<String>,
    pub case_generation: Option<i64>,
    pub error: Option<String>,
    pub progress: JobProgressSnapshot,
    pub stage_summaries: Vec<String>,
}

struct WorkbenchJobEntry {
    job_token: String,
    case_path: PathBuf,
    evidence_id: i64,
    preset: String,
    started_at_utc: String,
    tracker: JobProgressTracker,
    outcome: Mutex<WorkbenchJobOutcome>,
}

struct WorkbenchJobOutcome {
    status: String,
    job_id: Option<i64>,
    entries_indexed: usize,
    cancelled: bool,
    truncated: bool,
    partial: bool,
    completed_with_diagnostics: bool,
    finished_at_utc: Option<String>,
    error: Option<String>,
    stage_summaries: Vec<String>,
}

#[derive(Default)]
pub(crate) struct WorkbenchJobManager {
    inner: Mutex<WorkbenchJobManagerInner>,
}

#[derive(Default)]
struct WorkbenchJobManagerInner {
    jobs: HashMap<String, Arc<WorkbenchJobEntry>>,
    order: VecDeque<String>,
}

impl WorkbenchJobManager {
    pub(crate) fn start_job(&self, request: StartProcessRequest) -> Result<Value> {
        let case_path = super::request_path(&request.case_path, "case_path")?;
        if CaseJobLock::is_actively_held(&case_path) {
            let owner = CaseJobLock::inspect_owner(&case_path);
            return Err(CaseBusyError::from_owner(case_path, owner).into());
        }

        let (preset, processors) = resolve_workbench_preset_and_processors(
            request.preset.as_deref(),
            request.processors.as_ref(),
        )?;
        let mut config =
            NativeProcessingService::inspect_evidence(&case_path, request.evidence_id, None)?;
        apply_volume_selection(
            &mut config.volumes,
            &request.selected_volumes,
            request.all_browsable_volumes.unwrap_or(false),
        )?;
        config.preset = preset;
        config.processors = processors.clone();
        config.max_entries = request.max_entries.unwrap_or(0);

        let seq = JOB_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let job_token = format!("wb-{}-{}-{}", std::process::id(), request.evidence_id, seq);
        let tracker = JobProgressTracker::new(job_token.clone(), "forensic_analysis", None);
        tracker.set_evidence_id(request.evidence_id);
        let started_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        let entry = Arc::new(WorkbenchJobEntry {
            job_token: job_token.clone(),
            case_path: case_path.clone(),
            evidence_id: request.evidence_id,
            preset: preset.as_str().to_string(),
            started_at_utc: started_at_utc.clone(),
            tracker: tracker.clone(),
            outcome: Mutex::new(WorkbenchJobOutcome {
                status: "running".to_string(),
                job_id: None,
                entries_indexed: 0,
                cancelled: false,
                truncated: false,
                partial: false,
                completed_with_diagnostics: false,
                finished_at_utc: None,
                error: None,
                stage_summaries: Vec::new(),
            }),
        });

        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("workbench job manager lock poisoned"))?;
            guard.jobs.insert(job_token.clone(), Arc::clone(&entry));
            guard.order.push_back(job_token.clone());
            while guard.order.len() > MAX_RETAINED_WORKBENCH_JOBS {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.jobs.remove(&oldest);
                }
            }
        }

        let dedup = deduplicate_physical_targets(&config.volumes);
        let worker_entry = Arc::clone(&entry);
        let worker_case_path = case_path.clone();
        let worker_tracker = tracker;
        std::thread::Builder::new()
            .name(format!("kdft-ui-job-{seq}"))
            .spawn(move || {
                let res = with_job_progress(&worker_tracker, || {
                    NativeProcessingService::execute_analysis(&config, &worker_tracker, None)
                });
                let finished_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
                let mut outcome = match worker_entry.outcome.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                outcome.finished_at_utc = Some(finished_at);
                match res {
                    Ok(analyzed) => {
                        outcome.job_id = Some(analyzed.job_id);
                        outcome.entries_indexed = analyzed.entries_indexed;
                        outcome.cancelled = analyzed.cancelled;
                        outcome.truncated = analyzed.truncated;
                        outcome.partial = analyzed.partial;
                        outcome.completed_with_diagnostics = analyzed.completed_with_diagnostics;
                        outcome.stage_summaries = analyzed.stage_summaries;
                        outcome.status = if analyzed.cancelled {
                            "cancelled".to_string()
                        } else if analyzed.truncated {
                            "truncated".to_string()
                        } else if analyzed.completed_with_diagnostics || analyzed.partial {
                            "completed_with_diagnostics".to_string()
                        } else {
                            "completed".to_string()
                        };
                    }
                    Err(err) => {
                        worker_tracker.record_error(None);
                        worker_tracker.finish(JobProgressState::Failed);
                        let snap = worker_tracker.snapshot();
                        if let Some(job_id) = snap.job_id {
                            let _ = kdft_case::record_job_progress_summary(
                                &worker_case_path,
                                job_id,
                                &snap,
                            );
                        }
                        outcome.status = "failed".to_string();
                        outcome.error = Some(bound_text(&format!("{err:#}"), 512));
                    }
                }
            })
            .context("spawning workbench background processing worker")?;

        Ok(json!({
            "job_token": job_token,
            "evidence_id": request.evidence_id,
            "preset": preset.as_str(),
            "status": "running",
            "started_at_utc": started_at_utc,
            "deduplicated_physical_targets": dedup,
        }))
    }

    pub(crate) fn status(&self, job_token: &str) -> Result<WorkbenchJobStatus> {
        let entry = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("workbench job manager lock poisoned"))?;
            guard
                .jobs
                .get(job_token)
                .cloned()
                .with_context(|| format!("workbench job '{job_token}' was not found"))?
        };
        let progress = entry.tracker.snapshot();
        let outcome = entry
            .outcome
            .lock()
            .map_err(|_| anyhow::anyhow!("workbench job outcome lock poisoned"))?;
        let unknown_total = progress.total_items.is_none();
        let stall_disclosure = if outcome.status != "running" {
            format!("Terminal state: {}", outcome.status)
        } else if progress.elapsed_ms > 15_000 && progress.processed_items == 0 {
            "Active I/O or slow read in progress (waiting for first terminal candidate; not yet confirmed stalled)".to_string()
        } else if unknown_total {
            "Active traversal (total candidates unknown until pass completes; percentage withheld)"
                .to_string()
        } else {
            "Healthy active progress".to_string()
        };
        let case_generation = case_mutation_generation(&entry.case_path).ok();
        Ok(WorkbenchJobStatus {
            job_token: entry.job_token.clone(),
            case_path: entry.case_path.to_string_lossy().into_owned(),
            evidence_id: entry.evidence_id,
            preset: entry.preset.clone(),
            status: outcome.status.clone(),
            job_id: outcome.job_id.or(progress.job_id),
            entries_indexed: outcome.entries_indexed,
            cancelled: outcome.cancelled,
            truncated: outcome.truncated,
            partial: outcome.partial,
            completed_with_diagnostics: outcome.completed_with_diagnostics,
            unknown_total,
            stall_disclosure,
            started_at_utc: entry.started_at_utc.clone(),
            finished_at_utc: outcome.finished_at_utc.clone(),
            case_generation,
            error: outcome.error.clone(),
            progress,
            stage_summaries: outcome.stage_summaries.clone(),
        })
    }

    pub(crate) fn cancel(&self, job_token: &str) -> Result<Value> {
        let entry = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("workbench job manager lock poisoned"))?;
            guard
                .jobs
                .get(job_token)
                .cloned()
                .with_context(|| format!("workbench job '{job_token}' was not found"))?
        };
        entry.tracker.request_cancellation();
        Ok(json!({ "job_token": job_token, "accepted": true }))
    }
}

// ---------------------------------------------------------------------------
// Case Summary & Orphan Reconciliation
// ---------------------------------------------------------------------------

pub(crate) fn api_wb_case_summary(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let info = case_info(&case_path)?;
    let evidence = list_evidence(&case_path)?;
    let entry_count = filesystem_entry_count(&case_path)?;
    let generation = case_mutation_generation(&case_path)?;
    let conn = open_existing_case_read_only(&case_path, 2_000)?;
    let application_id: i64 = conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .unwrap_or(0);
    let legacy_unmarked = application_id == 0;

    let mut running_jobs = Vec::new();
    let mut incomplete_jobs = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, evidence_id, job_type, status, started_at, finished_at, error
         FROM evidence_jobs
         ORDER BY id DESC
         LIMIT 50",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "evidence_id": r.get::<_, Option<i64>>(1)?,
                "job_type": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?,
                "started_at": r.get::<_, Option<String>>(4)?,
                "finished_at": r.get::<_, Option<String>>(5)?,
                "error": r.get::<_, Option<String>>(6)?.map(|e| bound_text(&e, 256)),
            }))
        }) {
            for row in rows.flatten() {
                let st = row["status"].as_str().unwrap_or("");
                if matches!(st, "running" | "active" | "cancelrequested") {
                    running_jobs.push(row);
                } else if matches!(
                    st,
                    "interrupted" | "partial" | "truncated" | "cancelled" | "canceled" | "failed"
                ) {
                    incomplete_jobs.push(row);
                }
            }
        }
    }
    drop(conn);

    let lock_active = CaseJobLock::is_actively_held(&case_path);
    let lock_owner = if lock_active {
        CaseJobLock::inspect_owner(&case_path)
    } else {
        None
    };

    Ok(json!({
        "case": info,
        "evidence": evidence,
        "entry_count": entry_count,
        "case_generation": generation,
        "legacy_application_id_zero": legacy_unmarked,
        "case_lock_active": lock_active,
        "case_lock_owner": lock_owner,
        "running_jobs": running_jobs,
        "incomplete_jobs": incomplete_jobs,
        "needs_reconciliation": !running_jobs.is_empty() && !lock_active,
    }))
}

#[derive(Deserialize)]
struct CaseOnlyRequest {
    case_path: String,
}

pub(crate) fn api_wb_case_reconcile(body: &mut [u8]) -> Result<Value> {
    let req: CaseOnlyRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let lock_active = CaseJobLock::is_actively_held(&case_path);
    let reconciled = reconcile_orphaned_jobs_in_case(&case_path)?;
    Ok(json!({
        "reconciled_jobs": reconciled,
        "skipped_due_to_live_lock": lock_active && reconciled == 0,
    }))
}

// ---------------------------------------------------------------------------
// Evidence Volumes, Processing Plan, Integrity, & History
// ---------------------------------------------------------------------------

pub(crate) fn api_wb_evidence_volumes(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let evidence_id = required_i64(query, "evidence_id")?;
    let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)?;
    let browse_volumes =
        NativeBrowseService::list_volumes(&case_path, evidence_id).unwrap_or_default();
    let dedup = deduplicate_physical_targets(&config.volumes);
    Ok(json!({
        "evidence_id": config.evidence_id,
        "source_kind": config.source_kind,
        "volume_count": config.volumes.len(),
        "volumes": config.volumes,
        "browse_volumes": browse_volumes,
        "deduplicated_physical_targets": dedup,
        "lvm_disclosure": "Selecting one or more LVM logical volumes processes their proven parent physical-volume partition geometry without duplicate targets. Direct physical/media offsets for LVM logical bytes remain unavailable unless exact extent mapping is proven.",
    }))
}

#[derive(Deserialize)]
pub(crate) struct PlanRequest {
    case_path: String,
    evidence_id: i64,
    preset: Option<String>,
    processors: Option<ProcessorGroupSelection>,
    #[serde(default)]
    selected_volumes: Vec<usize>,
    all_browsable_volumes: Option<bool>,
}

pub(crate) fn api_wb_process_plan(body: &mut [u8]) -> Result<Value> {
    let req: PlanRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let (preset, processors) =
        resolve_workbench_preset_and_processors(req.preset.as_deref(), req.processors.as_ref())?;
    let mut config = NativeProcessingService::inspect_evidence(&case_path, req.evidence_id, None)?;
    apply_volume_selection(
        &mut config.volumes,
        &req.selected_volumes,
        req.all_browsable_volumes.unwrap_or(false),
    )?;
    let dedup = deduplicate_physical_targets(&config.volumes);
    let has_lvm_lv = config
        .volumes
        .iter()
        .any(|v| v.role == VolumeRole::LvmLogicalVolume);
    let mut limitations = Vec::new();
    if has_lvm_lv {
        limitations.push(
            "LVM logical volumes report logical offsets; physical/media offsets remain unavailable unless exact extent mapping is proven."
                .to_string(),
        );
    }
    if config
        .volumes
        .iter()
        .any(|v| v.filesystem.to_ascii_lowercase().contains("btrfs"))
    {
        limitations.push(
            "Single-device Btrfs volumes report honest logical file offsets; physical offsets are unavailable for CoW/compressed/sparse data."
                .to_string(),
        );
    }
    // Shared-catalog truthfulness: reserved groups without an engine stage
    // are disclosed as not implemented instead of silently omitted.
    for entry in kdft_desktop_core::PROCESSOR_CATALOG
        .iter()
        .filter(|entry| !entry.implemented)
    {
        limitations.push(format!(
            "{} is not implemented in this build and will not run.",
            entry.label
        ));
    }
    Ok(json!({
        "read_only": true,
        "evidence_id": config.evidence_id,
        "source_kind": config.source_kind,
        "preset": preset.as_str(),
        "preset_label": preset.label(),
        "scope_summary": preset.scope_summary(),
        "processors": processors,
        "volumes": config.volumes,
        "deduplicated_physical_targets": dedup,
        "limitations": limitations,
    }))
}

#[derive(Deserialize)]
pub(crate) struct StartProcessRequest {
    pub case_path: String,
    pub evidence_id: i64,
    pub preset: Option<String>,
    pub processors: Option<ProcessorGroupSelection>,
    #[serde(default)]
    pub selected_volumes: Vec<usize>,
    pub all_browsable_volumes: Option<bool>,
    pub max_entries: Option<usize>,
}

#[derive(Deserialize)]
struct CancelWorkbenchJobRequest {
    job_token: String,
}

pub(crate) fn api_wb_process_cancel(body: &mut [u8], jobs: &WorkbenchJobManager) -> Result<Value> {
    let req: CancelWorkbenchJobRequest = super::parse_json_body(&mut body.to_vec())?;
    jobs.cancel(&req.job_token)
}

pub(crate) fn api_wb_process_history(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let job_id = query
        .get("job_id")
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse::<i64>().context("invalid job_id"))
        .transpose()?;
    let conn = open_existing_case_read_only(&case_path, 2_000)?;
    let mut stmt = conn.prepare(
        "SELECT id, evidence_id, job_type, status, started_at, finished_at, error
         FROM evidence_jobs
         ORDER BY id DESC
         LIMIT 50",
    )?;
    let recent_jobs: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "evidence_id": r.get::<_, Option<i64>>(1)?,
                "job_type": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?,
                "started_at": r.get::<_, Option<String>>(4)?,
                "finished_at": r.get::<_, Option<String>>(5)?,
                "error": r.get::<_, Option<String>>(6)?.map(|e| bound_text(&e, 256)),
            }))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    drop(conn);

    let perf_summary =
        NativePerformanceExportService::summarize_job_performance(&case_path, job_id).ok();
    Ok(json!({
        "recent_jobs": recent_jobs,
        "latest_performance": perf_summary,
    }))
}

#[derive(Deserialize)]
struct IntegrityRequest {
    case_path: String,
    evidence_id: i64,
    expected_sha256: Option<String>,
}

pub(crate) fn api_wb_evidence_integrity(body: &mut [u8]) -> Result<Value> {
    let req: IntegrityRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let report = NativeByteService::verify_evidence_integrity(
        &EvidenceIntegrityRequest {
            case_path,
            evidence_id: req.evidence_id,
            expected_sha256: req.expected_sha256,
            is_defer: false,
            is_skip: false,
            skip_reason: None,
        },
        None,
        None,
    )?;
    Ok(serde_json::to_value(report)?)
}

// ---------------------------------------------------------------------------
// Browse (Unified Shared NativeBrowseService)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct BrowseDirRequest {
    case_path: String,
    evidence_id: i64,
    #[serde(default)]
    volume_index: usize,
    #[serde(default, alias = "path")]
    dir_path: String,
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
}

pub(crate) fn api_wb_browse_dir(body: &mut [u8]) -> Result<Value> {
    let req: BrowseDirRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let limit = req
        .limit
        .unwrap_or(DEFAULT_DIRECTORY_PAGE_SIZE)
        .clamp(1, MAX_DIRECTORY_PAGE_SIZE);
    let page = NativeBrowseService::read_directory_page(
        &case_path,
        req.evidence_id,
        req.volume_index,
        &req.dir_path,
        req.offset,
        limit,
        None,
    )?;
    Ok(serde_json::to_value(page)?)
}

// ---------------------------------------------------------------------------
// Artifacts Taxonomy, Normalized Pages (EVTX / Registry / Browser / Linux / AWS), & CSV Export
// ---------------------------------------------------------------------------

pub(crate) fn api_wb_artifacts_tree(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let evidence_id = optional_i64(query, "evidence_id")?;
    let request_id = query
        .get("request_id")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let snapshot =
        NativeArtifactService::get_category_tree_snapshot(&case_path, evidence_id, request_id)?;
    Ok(serde_json::to_value(snapshot)?)
}

#[derive(Deserialize)]
struct ArtifactsPageRequest {
    case_path: String,
    evidence_id: Option<i64>,
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    category_main: String,
    category_sub: Option<String>,
    name_filter: Option<String>,
    extension_filter: Option<String>,
    entry_type_filter: Option<String>,
    #[serde(default)]
    deleted_only: bool,
    date_from_utc: Option<String>,
    date_to_utc: Option<String>,
    cursor: Option<CategoryEntryCursor>,
    limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct EnrichedArtifactRow {
    #[serde(flatten)]
    base: ArtifactRow,
    is_synthetic_record: bool,
    // Extended EVTX columns
    evtx_task: Option<String>,
    evtx_opcode: Option<String>,
    evtx_keywords: Option<String>,
    evtx_process_id: Option<String>,
    evtx_thread_id: Option<String>,
    evtx_activity_id: Option<String>,
    evtx_event_data_summary: Option<String>,
    evtx_source_path: Option<String>,
    // Extended Registry columns
    registry_user_sid: Option<String>,
    registry_artifact_interpretation: Option<String>,
    // Extended Browser columns
    browser_title: Option<String>,
    browser_referrer: Option<String>,
    browser_download_target: Option<String>,
    browser_download_state: Option<String>,
    browser_cookie_host: Option<String>,
    browser_cookie_name: Option<String>,
    browser_search_term: Option<String>,
    // Extended Linux/AWS columns
    linux_source_path: Option<String>,
    aws_service: Option<String>,
    aws_account_or_profile: Option<String>,
    aws_region: Option<String>,
    aws_event_or_finding: Option<String>,
    aws_secrets_withheld: bool,
}

pub(crate) fn api_wb_artifacts_page(body: &mut [u8]) -> Result<Value> {
    let req: ArtifactsPageRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let limit = req
        .limit
        .unwrap_or(DEFAULT_ARTIFACTS_PAGE_SIZE)
        .clamp(1, MAX_ARTIFACTS_PAGE_SIZE);
    let snapshot = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
        case_path: case_path.clone(),
        evidence_id: req.evidence_id,
        request_id: req.request_id,
        category_main: req.category_main,
        category_sub: req.category_sub,
        name_filter: req.name_filter,
        extension_filter: req.extension_filter,
        entry_type_filter: req.entry_type_filter,
        deleted_only: req.deleted_only,
        date_from_utc: req.date_from_utc,
        date_to_utc: req.date_to_utc,
        cursor: req.cursor,
        limit,
    })?;

    // Batch-load bounded metadata JSON strictly read-only for the returned page rows
    // so EVTX / Registry / Browser / Linux / AWS specialized columns are populated
    // without secret exposure.
    let meta_map = load_page_metadata_map(&case_path, &snapshot.rows)?;
    let enriched: Vec<EnrichedArtifactRow> = snapshot
        .rows
        .into_iter()
        .map(|row| {
            let meta = meta_map.get(&row.id);
            enrich_artifact_row(row, meta)
        })
        .collect();

    Ok(json!({
        "request_id": snapshot.request_id,
        "case_generation": snapshot.case_generation,
        "evidence_id": snapshot.evidence_id,
        "category_main": snapshot.category_main,
        "category_sub": snapshot.category_sub,
        "rows": enriched,
        "total_in_category": snapshot.total_in_category,
        "total_matching": snapshot.total_matching,
        "limit": snapshot.limit,
        "next_cursor": snapshot.next_cursor,
        "has_more": snapshot.has_more,
    }))
}

#[derive(Deserialize)]
struct ArtifactCsvExportRequest {
    case_path: String,
    evidence_id: Option<i64>,
    #[serde(default)]
    family: String,
    #[serde(default)]
    category_main: String,
    category_sub: Option<String>,
    name_filter: Option<String>,
    extension_filter: Option<String>,
    entry_type_filter: Option<String>,
    #[serde(default)]
    deleted_only: bool,
    date_from_utc: Option<String>,
    date_to_utc: Option<String>,
    destination: String,
}

pub(crate) fn api_wb_artifacts_export_csv(
    body: &mut [u8],
    config: &super::ServerConfig,
) -> Result<Value> {
    let req: ArtifactCsvExportRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let destination = super::request_path(&req.destination, "destination")?;
    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating export directory {}", parent.display()))?;
    }

    let family_lower = req.family.trim().to_ascii_lowercase();
    let case_generation = case_mutation_generation(&case_path).unwrap_or(0);

    let (csv_path, manifest_path, row_count, mode) = match family_lower.as_str() {
        "evtx" => {
            // Validate identity without running migration-capable case_info.
            let identity = open_existing_case_read_only(&case_path, 2_000)?;
            let case_id = active_case_id(&identity)?;
            if let Some(evidence_id) = req.evidence_id {
                let exists: bool = identity.query_row(
                    "SELECT EXISTS(SELECT 1 FROM evidence_sources WHERE case_id = ?1 AND id = ?2)",
                    rusqlite::params![case_id, evidence_id],
                    |row| row.get(0),
                )?;
                if !exists {
                    bail!("Requested evidence source does not exist in this case");
                }
            }
            drop(identity);
            let res = NativeEvtxExportService::export_normalized_csv_prepared_filtered(
                &case_path,
                &destination,
                &EvtxCsvExportOptions {
                    evidence_id: req.evidence_id,
                    ..EvtxCsvExportOptions::default()
                },
                &ArtifactExportFilters {
                    category_main: req.category_main.clone(),
                    category_sub: req.category_sub.clone(),
                    name_filter: req.name_filter.clone(),
                    extension_filter: req.extension_filter.clone(),
                    entry_type_filter: req.entry_type_filter.clone(),
                    deleted_only: req.deleted_only,
                    date_from_utc: req.date_from_utc.clone(),
                    date_to_utc: req.date_to_utc.clone(),
                },
            )?;
            (
                res.destination.clone(),
                res.manifest_path.clone(),
                res.rows_exported,
                "native_evtx",
            )
        }
        "registry" => {
            let res = NativeRegistryExportService::export_normalized_csv_filtered(
                &case_path,
                &destination,
                &RegistryCsvExportOptions {
                    evidence_id: req.evidence_id,
                    ..RegistryCsvExportOptions::default()
                },
                &ArtifactExportFilters {
                    category_main: req.category_main.clone(),
                    category_sub: req.category_sub.clone(),
                    name_filter: req.name_filter.clone(),
                    extension_filter: req.extension_filter.clone(),
                    entry_type_filter: req.entry_type_filter.clone(),
                    deleted_only: req.deleted_only,
                    date_from_utc: req.date_from_utc.clone(),
                    date_to_utc: req.date_to_utc.clone(),
                },
            )?;
            (
                res.destination.clone(),
                res.manifest_path.clone(),
                res.rows_exported,
                "native_registry",
            )
        }
        "linux" | "aws" | "linux_aws" => {
            // Export exactly the visible-table filter/scope: family narrows
            // the category when the examiner picked Linux or AWS, while the
            // request's category/subcategory/name/date/deleted filters apply
            // unchanged and are validated by the shared export service.
            let category_main = match family_lower.as_str() {
                "linux" => Some("Linux Artifacts".to_string()),
                "aws" => Some("AWS Cloud Artifacts".to_string()),
                _ => {
                    let trimmed = req.category_main.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                }
            };
            let res = NativeLinuxCloudExportService::export_normalized_csv(
                &case_path,
                &destination,
                &LinuxCloudCsvExportOptions {
                    evidence_id: req.evidence_id,
                    category_main,
                    category_sub: req.category_sub.clone(),
                    name_filter: req.name_filter.clone(),
                    extension_filter: req.extension_filter.clone(),
                    entry_type_filter: req.entry_type_filter.clone(),
                    date_from_utc: req.date_from_utc.clone(),
                    date_to_utc: req.date_to_utc.clone(),
                    deleted_only: req.deleted_only,
                },
            )?;
            (
                res.destination.clone(),
                res.manifest_path.clone(),
                res.rows_exported,
                "native_linux_aws",
            )
        }
        "collected_triage" => {
            let ev_id = req
                .evidence_id
                .context("evidence_id is required for collected_triage bundle CSV export")?;
            let res = NativeCollectedTriageExportService::export_bundle_csvs(
                &case_path,
                ev_id,
                &destination,
            )?;
            if let Ok(mut reg) = config.exported_reports.lock() {
                for p in [
                    &res.manifest_csv,
                    &res.windows_artifacts_csv,
                    &res.browser_activity_csv,
                    &res.provenance_index_csv,
                ] {
                    if let Ok(canon) = fs::canonicalize(p) {
                        reg.insert(canon);
                    }
                }
            }
            return Ok(json!({
                "mode": "native_collected_triage_bundle",
                "export": res,
                "case_generation": case_generation,
                "secrets_withheld": true,
            }));
        }
        _ => {
            // Bounded streaming keyset CSV export of all matching rows in the selected category.
            let mut out = AtomicOutput::create(&destination)?;
            out.write_all(b"\xEF\xBB\xBF")?;
            write_csv_line(
                &mut out,
                &[
                    "entry_id",
                    "evidence_id",
                    "category_main",
                    "category_sub",
                    "artifact_kind",
                    "display_name",
                    "logical_path",
                    "entry_kind",
                    "size_bytes",
                    "created_at",
                    "modified_at",
                    "is_deleted",
                    "exec_time_utc",
                    "exec_target",
                    "exec_arguments",
                    "exec_context",
                    "browser_family",
                    "browser_profile",
                    "browser_url",
                    "visit_time_utc",
                    "cache_http_status_code",
                    "source_entry_id",
                    "source_logical_path",
                    "summary",
                ],
            )?;

            let mut cursor: Option<CategoryEntryCursor> = None;
            let mut exported = 0_usize;
            let mut export_would_truncate = false;
            loop {
                let page =
                    NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
                        case_path: case_path.clone(),
                        evidence_id: req.evidence_id,
                        request_id: 0,
                        category_main: req.category_main.clone(),
                        category_sub: req.category_sub.clone(),
                        name_filter: req.name_filter.clone(),
                        extension_filter: req.extension_filter.clone(),
                        entry_type_filter: req.entry_type_filter.clone(),
                        deleted_only: req.deleted_only,
                        date_from_utc: req.date_from_utc.clone(),
                        date_to_utc: req.date_to_utc.clone(),
                        cursor: cursor.clone(),
                        limit: 500,
                    })?;
                if page.rows.is_empty() {
                    break;
                }
                for (row_index, row) in page.rows.iter().enumerate() {
                    let summary = row
                        .evtx_payload_preview
                        .as_deref()
                        .or(row.registry_decoded_summary.as_deref())
                        .or(row.value_preview.as_deref())
                        .or(row.exec_details_source.as_deref())
                        .or(row.browser_url.as_deref())
                        .or(row.linux_details_source.as_deref())
                        .unwrap_or("");
                    let eid = row.id.to_string();
                    let evid = row.evidence_id.to_string();
                    let sz = row.size_bytes.map(|v| v.to_string()).unwrap_or_default();
                    let del = row.is_deleted.to_string();
                    let src_id = row
                        .source_entry_id
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    write_csv_line(
                        &mut out,
                        &[
                            &eid,
                            &evid,
                            &row.category_main,
                            &row.category_sub,
                            row.artifact_kind.as_deref().unwrap_or(""),
                            &row.display_name,
                            &row.logical_path,
                            &row.entry_kind,
                            &sz,
                            row.created_at.as_deref().unwrap_or(""),
                            row.modified_at.as_deref().unwrap_or(""),
                            &del,
                            row.exec_time_utc.as_deref().unwrap_or(""),
                            row.exec_target.as_deref().unwrap_or(""),
                            row.exec_arguments.as_deref().unwrap_or(""),
                            row.exec_context.as_deref().unwrap_or(""),
                            row.browser_family.as_deref().unwrap_or(""),
                            row.browser_profile.as_deref().unwrap_or(""),
                            row.browser_url.as_deref().unwrap_or(""),
                            row.visit_time_utc
                                .as_deref()
                                .or(row.cache_created_utc.as_deref())
                                .unwrap_or(""),
                            row.cache_http_status_code.as_deref().unwrap_or(""),
                            &src_id,
                            row.source_logical_path.as_deref().unwrap_or(""),
                            summary,
                        ],
                    )?;
                    exported += 1;
                    if exported >= MAX_GENERIC_CSV_EXPORT_ROWS {
                        export_would_truncate = generic_export_limit_would_truncate(
                            exported,
                            row_index,
                            page.rows.len(),
                            page.has_more,
                        );
                        break;
                    }
                }
                if exported >= MAX_GENERIC_CSV_EXPORT_ROWS || !page.has_more {
                    break;
                }
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            if export_would_truncate {
                bail!(
                    "matching artifact export exceeds the safe single-CSV limit of {} rows; narrow the filters or use a bounded/batched export so the result cannot be mistaken for complete",
                    MAX_GENERIC_CSV_EXPORT_ROWS
                );
            }
            out.commit()?;
            let manifest = write_companion_manifest(
                &destination,
                if req.category_main.is_empty() {
                    "all_artifacts"
                } else {
                    &req.category_main
                },
                exported as u64,
                case_generation,
                req.evidence_id,
                json!({
                    "category_main": req.category_main,
                    "category_sub": req.category_sub,
                    "name_filter": req.name_filter,
                    "extension_filter": req.extension_filter,
                    "entry_type_filter": req.entry_type_filter,
                    "deleted_only": req.deleted_only,
                    "date_from_utc": req.date_from_utc,
                    "date_to_utc": req.date_to_utc,
                }),
            )?;
            (
                destination.clone(),
                manifest,
                exported as u64,
                "streaming_category_csv",
            )
        }
    };

    register_approved_export(config, &csv_path);
    register_approved_export(config, &manifest_path);
    let csv_sha256 = sha256_file_hex(&csv_path)?;

    Ok(json!({
        "mode": mode,
        "destination": csv_path,
        "manifest_path": manifest_path,
        "rows_exported": row_count,
        "csv_sha256": csv_sha256,
        "case_generation": case_generation,
        "secrets_withheld": true,
    }))
}

// ---------------------------------------------------------------------------
// Forensic Lower Pane: Bytes (Hex/ASCII), Text Preview, Strings, Properties
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct WorkbenchBytesRequest {
    case_path: String,
    evidence_id: i64,
    entry_id: Option<i64>,
    /// Original parsed finding retained when following its source link.
    source_record_entry_id: Option<i64>,
    expected_generation: Option<i64>,
    #[serde(default)]
    volume_index: usize,
    logical_path: Option<String>,
    #[serde(default)]
    raw_media: bool,
    #[serde(default)]
    offset: u64,
    length: Option<usize>,
}

pub(crate) fn api_wb_bytes_read(body: &mut [u8]) -> Result<Value> {
    let mut req: WorkbenchBytesRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;

    // Check for synthetic parsed records BEFORE attempting any byte read so
    // synthetic rows never produce a red Read Error.
    if let Some(synthetic) = prepare_workbench_byte_request(&case_path, &mut req)? {
        return Ok(synthetic);
    }

    let length = req.length.unwrap_or(512).clamp(1, MAX_BOUNDED_BYTE_READ);
    let namespace = if req.raw_media {
        ByteSourceNamespace::AbsoluteDecodedMedia
    } else {
        ByteSourceNamespace::LogicalFile
    };
    let byte_req = BoundedByteRequest {
        request_id: 0,
        case_path,
        evidence_id: req.evidence_id,
        volume_index: req.volume_index,
        volume_identity: None,
        path: req.logical_path,
        entry_id: req.entry_id,
        mapping_entry_id: req.entry_id,
        raw_media: req.raw_media,
        namespace,
        offset: req.offset,
        length,
    };
    let res = NativeByteService::read_bytes(&byte_req, None)?;
    ensure_byte_request_generation(&byte_req.case_path, req.expected_generation)?;
    let hex_string: String = res.bytes.iter().map(|b| format!("{b:02x}")).collect();
    let physical_available = res.absolute_media_offset.is_some();
    let coordinate_disclosure = if physical_available {
        format!(
            "Proven decoded-media offset 0x{:X} (partition start {}).",
            res.absolute_media_offset.unwrap_or(0),
            res.partition_start
                .map(|p| format!("0x{p:X}"))
                .unwrap_or_else(|| "n/a".to_string())
        )
    } else {
        "Physical / decoded-media offset unavailable (not fabricated for LVM, Btrfs, compressed, sparse, or folder-backed logical bytes).".to_string()
    };

    Ok(json!({
        "byte_stream_available": true,
        "reader_label": res.reader_label,
        "namespace": res.namespace.label(),
        "requested_offset": res.requested_offset,
        "returned_offset": res.returned_offset,
        "byte_count": res.bytes.len(),
        "bytes": res.bytes,
        "hex": hex_string,
        "total_logical_size": res.total_logical_size,
        "eof": res.eof,
        "partition_start": res.partition_start,
        "filesystem_offset": res.filesystem_offset,
        "absolute_media_offset": res.absolute_media_offset,
        "ntfs_file_record_size": res.ntfs_file_record_size,
        "provenance": res.provenance,
        "coordinate_disclosure": coordinate_disclosure,
        "warnings": res.warnings,
        "case_generation": req.expected_generation,
    }))
}

pub(crate) fn api_wb_bytes_text_preview(body: &mut [u8]) -> Result<Value> {
    let mut req: WorkbenchBytesRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    if let Some(synthetic) = prepare_workbench_byte_request(&case_path, &mut req)? {
        return Ok(synthetic);
    }
    req.length = Some(
        req.length
            .unwrap_or(16 * 1024)
            .clamp(1, MAX_TEXT_PREVIEW_BYTES),
    );
    let byte_req = BoundedByteRequest {
        request_id: 0,
        case_path,
        evidence_id: req.evidence_id,
        volume_index: req.volume_index,
        volume_identity: None,
        path: req.logical_path,
        entry_id: req.entry_id,
        mapping_entry_id: req.entry_id,
        raw_media: req.raw_media,
        namespace: if req.raw_media {
            ByteSourceNamespace::AbsoluteDecodedMedia
        } else {
            ByteSourceNamespace::LogicalFile
        },
        offset: req.offset,
        length: req.length.unwrap_or(16 * 1024),
    };
    let res = NativeByteService::read_bytes(&byte_req, None)?;
    ensure_byte_request_generation(&byte_req.case_path, req.expected_generation)?;
    let (encoding, text, binary_likely) = decode_bounded_text_preview(&res.bytes);
    Ok(json!({
        "byte_stream_available": true,
        "offset": res.returned_offset,
        "bytes_scanned": res.bytes.len(),
        "total_logical_size": res.total_logical_size,
        "encoding": encoding,
        "binary_likely": binary_likely,
        "truncated": res.total_logical_size.is_some_and(|tot| res.returned_offset.saturating_add(res.bytes.len() as u64) < tot),
        "text": text,
        "provenance": res.provenance,
        "case_generation": req.expected_generation,
    }))
}

pub(crate) fn api_wb_bytes_strings(body: &mut [u8]) -> Result<Value> {
    let mut req: WorkbenchBytesRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    if let Some(synthetic) = prepare_workbench_byte_request(&case_path, &mut req)? {
        return Ok(synthetic);
    }
    req.length = Some(
        req.length
            .unwrap_or(MAX_STRINGS_SCAN_BYTES)
            .clamp(1, MAX_STRINGS_SCAN_BYTES),
    );
    let byte_req = BoundedByteRequest {
        request_id: 0,
        case_path,
        evidence_id: req.evidence_id,
        volume_index: req.volume_index,
        volume_identity: None,
        path: req.logical_path,
        entry_id: req.entry_id,
        mapping_entry_id: req.entry_id,
        raw_media: req.raw_media,
        namespace: if req.raw_media {
            ByteSourceNamespace::AbsoluteDecodedMedia
        } else {
            ByteSourceNamespace::LogicalFile
        },
        offset: req.offset,
        length: req.length.unwrap_or(MAX_STRINGS_SCAN_BYTES),
    };
    let res = NativeByteService::read_bytes(&byte_req, None)?;
    ensure_byte_request_generation(&byte_req.case_path, req.expected_generation)?;
    let strings = extract_bounded_strings(&res.bytes, res.returned_offset, 4, MAX_STRINGS_RETURNED);
    Ok(json!({
        "byte_stream_available": true,
        "offset": res.returned_offset,
        "bytes_scanned": res.bytes.len(),
        "total_logical_size": res.total_logical_size,
        "strings": strings,
        "provenance": res.provenance,
        "case_generation": req.expected_generation,
    }))
}

pub(crate) fn api_wb_entry_detail(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let entry_id = required_i64(query, "entry_id")?;
    let expected_generation = query
        .get("expected_generation")
        .map(|value| value.parse::<i64>().context("invalid expected_generation"))
        .transpose()?
        .unwrap_or(case_mutation_generation(&case_path)?);
    let entry = filesystem_entry_by_id(&case_path, entry_id)?
        .context("selected artifact is unavailable; refresh the case")?;
    let evidence_id = query
        .get("evidence_id")
        .map(|value| value.parse::<i64>().context("invalid evidence_id"))
        .transpose()?
        .unwrap_or(entry.evidence_id);
    let source = resolve_artifact_source_reference(
        &case_path,
        entry_id,
        evidence_id,
        Some(expected_generation),
    )?;
    let backend = DesktopBackend::open(&case_path)?;
    match backend.dispatch(BackendCommand::ArtifactDetail {
        query: ArtifactDetailQuery {
            entry_id,
            expected_generation,
        },
    }) {
        BackendResponse::ArtifactDetail { detail } => {
            ensure_byte_request_generation(&case_path, Some(expected_generation))?;
            let mut response = serde_json::to_value(source)?;
            response["detail"] = serde_json::to_value(detail)?;
            response["is_synthetic_record"] = json!(is_synthetic_entry(&entry));
            Ok(response)
        }
        BackendResponse::Error { message, .. } => bail!("{message}"),
        _ => bail!("unexpected backend response for artifact detail"),
    }
}

// ---------------------------------------------------------------------------
// Search (Strictly Read-Only Deep Search)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct WorkbenchDeepSearchRequest {
    case_path: String,
    query: String,
    evidence_id: Option<i64>,
    include_content: Option<bool>,
    max_results: Option<usize>,
    max_file_bytes: Option<u64>,
    category: Option<String>,
    file_types: Option<String>,
    match_mode: Option<SearchMatchMode>,
    cursor: Option<DeepSearchCursor>,
}

pub(crate) fn api_wb_search_deep(body: &mut [u8]) -> Result<Value> {
    let req: WorkbenchDeepSearchRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let page_size = req.max_results.unwrap_or(150).clamp(1, 500);
    let page = deep_search_page_read_only(
        &case_path,
        DeepSearchOptions {
            query: req.query,
            evidence_id: req.evidence_id,
            include_content: req.include_content.unwrap_or(true),
            max_results: page_size,
            max_file_bytes: req.max_file_bytes.unwrap_or(64 * 1024),
            category: req.category.filter(|s| !s.trim().is_empty()),
            file_types: req
                .file_types
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty()),
            match_mode: req.match_mode,
            from_utc: None,
            to_utc: None,
            exclude_undated: false,
        },
        req.cursor,
        page_size,
    )?;
    Ok(json!({
        "results": page.results,
        "next_cursor": page.next_cursor,
        "complete": page.complete,
        "page_size": page.page_size,
        "coverage": page.coverage,
        "raw_sectors_disclosure": "Deep Search searches indexed filenames, paths, captured content heads, and persisted parser text only. Unindexed raw disk sectors and unallocated media are NOT searched.",
    }))
}

// ---------------------------------------------------------------------------
// Timeline (Strictly Read-Only Query, Facets, & Full-Match CSV Export)
// ---------------------------------------------------------------------------

pub(crate) fn api_wb_timeline_facets(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let evidence_id = optional_i64(query, "evidence_id")?;
    let facets = NativeTimelineService::list_timeline_facets_read_only(&case_path, evidence_id)?;
    Ok(serde_json::to_value(facets)?)
}

#[derive(Deserialize)]
struct WorkbenchTimelineQueryRequest {
    case_path: String,
    evidence_id: Option<i64>,
    from_utc: Option<String>,
    to_utc: Option<String>,
    category_filter: Option<String>,
    timestamp_type_filter: Option<String>,
    text_filter: Option<String>,
    #[serde(default)]
    page: usize,
    page_size: Option<usize>,
}

pub(crate) fn api_wb_timeline_query(body: &mut [u8]) -> Result<Value> {
    let req: WorkbenchTimelineQueryRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let page_size = req
        .page_size
        .unwrap_or(DEFAULT_TIMELINE_PAGE_SIZE)
        .clamp(1, MAX_TIMELINE_PAGE_SIZE);
    let page = NativeTimelineService::query_timeline_read_only(&TimelineQuery {
        case_path,
        evidence_id: req.evidence_id,
        from_utc: req.from_utc.filter(|s| !s.trim().is_empty()),
        to_utc: req.to_utc.filter(|s| !s.trim().is_empty()),
        category_filter: req.category_filter.filter(|s| !s.trim().is_empty()),
        timestamp_type_filter: req.timestamp_type_filter.filter(|s| !s.trim().is_empty()),
        text_filter: req.text_filter.filter(|s| !s.trim().is_empty()),
        page: req.page,
        page_size,
    })?;
    Ok(serde_json::to_value(page)?)
}

#[derive(Deserialize)]
struct WorkbenchTimelineExportRequest {
    case_path: String,
    evidence_id: Option<i64>,
    from_utc: Option<String>,
    to_utc: Option<String>,
    category_filter: Option<String>,
    timestamp_type_filter: Option<String>,
    text_filter: Option<String>,
    destination: String,
}

pub(crate) fn api_wb_timeline_export_csv(
    body: &mut [u8],
    config: &super::ServerConfig,
) -> Result<Value> {
    let req: WorkbenchTimelineExportRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let destination = super::request_path(&req.destination, "destination")?;
    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating timeline export directory {}", parent.display()))?;
    }
    let exported = NativeTimelineService::export_timeline_csv_read_only(
        &TimelineQuery {
            case_path: case_path.clone(),
            evidence_id: req.evidence_id,
            from_utc: req.from_utc.clone().filter(|s| !s.trim().is_empty()),
            to_utc: req.to_utc.clone().filter(|s| !s.trim().is_empty()),
            category_filter: req.category_filter.clone().filter(|s| !s.trim().is_empty()),
            timestamp_type_filter: req
                .timestamp_type_filter
                .clone()
                .filter(|s| !s.trim().is_empty()),
            text_filter: req.text_filter.clone().filter(|s| !s.trim().is_empty()),
            page: 0,
            page_size: MAX_TIMELINE_PAGE_SIZE,
        },
        &destination,
    )?;
    let case_generation = case_mutation_generation(&case_path).unwrap_or(0);
    let manifest = write_companion_manifest(
        &destination,
        "timeline",
        exported.rows_exported as u64,
        case_generation,
        req.evidence_id,
        json!({
            "from_utc": req.from_utc,
            "to_utc": req.to_utc,
            "category_filter": req.category_filter,
            "timestamp_type_filter": req.timestamp_type_filter,
            "text_filter": req.text_filter,
        }),
    )?;
    register_approved_export(config, &destination);
    register_approved_export(config, &manifest);
    let csv_sha256 = sha256_file_hex(&destination)?;
    Ok(json!({
        "destination": exported.destination,
        "manifest_path": manifest,
        "rows_exported": exported.rows_exported,
        "total_matching": exported.total_matching,
        "exported_at_utc": exported.exported_at_utc,
        "csv_sha256": csv_sha256,
        "case_generation": case_generation,
    }))
}

// ---------------------------------------------------------------------------
// Reports Preview & Export + Approved-Export-Only Download
// ---------------------------------------------------------------------------

pub(crate) fn api_wb_reports_preview(query: &HashMap<String, String>) -> Result<Value> {
    let case_path = required_case_path(query)?;
    let preview = NativeReportService::generate_preview(&case_path)?;
    Ok(serde_json::to_value(preview)?)
}

#[derive(Deserialize)]
struct WorkbenchReportExportRequest {
    case_path: String,
    destination: String,
    examiner: Option<String>,
}

pub(crate) fn api_wb_reports_export(
    body: &mut [u8],
    config: &super::ServerConfig,
) -> Result<Value> {
    let req: WorkbenchReportExportRequest = super::parse_json_body(&mut body.to_vec())?;
    let case_path = super::request_path(&req.case_path, "case_path")?;
    let destination = super::request_path(&req.destination, "destination")?;
    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating report directory {}", parent.display()))?;
    }
    let exported_path =
        NativeReportService::export_report(&case_path, &destination, req.examiner.as_deref())?;
    register_approved_export(config, &exported_path);
    let sha = sha256_file_hex(&exported_path)?;
    Ok(json!({
        "destination": exported_path,
        "sha256": sha,
        "exported_at_utc": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    }))
}

pub(crate) fn api_wb_export_download(
    query: &HashMap<String, String>,
    config: &super::ServerConfig,
) -> Result<(&'static str, String, Vec<u8>)> {
    let raw_path = query
        .get("path")
        .map(String::as_str)
        .context("path query parameter is required")?;
    let requested = super::request_path(raw_path, "path")?;
    let canonical = fs::canonicalize(&requested)
        .with_context(|| format!("approved export not found: {}", requested.display()))?;
    let approved = config
        .exported_reports
        .lock()
        .map(|set| set.contains(&canonical))
        .unwrap_or(false);
    if !approved {
        bail!("forbidden: path is not an approved KDFT export registered in this session");
    }
    let meta = fs::metadata(&canonical)?;
    if meta.len() > MAX_EXPORT_DOWNLOAD_BYTES {
        bail!("approved export exceeds download bound ({MAX_EXPORT_DOWNLOAD_BYTES} bytes)");
    }
    let bytes = fs::read(&canonical)?;
    let file_name = canonical
        .file_name()
        .map(|n| {
            n.to_string_lossy()
                .replace(['"', '\r', '\n', '\\', '/'], "_")
        })
        .unwrap_or_else(|| "export.dat".to_string());
    let content_type = match canonical
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("csv") => "text/csv; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        _ => "application/octet-stream",
    };
    Ok((content_type, file_name, bytes))
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn required_case_path(query: &HashMap<String, String>) -> Result<PathBuf> {
    query
        .get("case_path")
        .map(String::as_str)
        .context("case_path query parameter is required")
        .and_then(|v| super::request_path(v, "case_path"))
}

fn required_i64(query: &HashMap<String, String>, key: &str) -> Result<i64> {
    query
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .with_context(|| format!("{key} query parameter is required"))?
        .parse::<i64>()
        .with_context(|| format!("{key} must be an integer"))
}

fn optional_i64(query: &HashMap<String, String>, key: &str) -> Result<Option<i64>> {
    query
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<i64>()
                .with_context(|| format!("{key} must be an integer"))
        })
        .transpose()
}

pub(crate) fn bound_text(text: &str, max_chars: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut chars = cleaned.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}... [truncated]")
    } else {
        head
    }
}

fn resolve_workbench_preset_and_processors(
    preset_str: Option<&str>,
    explicit: Option<&ProcessorGroupSelection>,
) -> Result<(ProcessingPreset, ProcessorGroupSelection)> {
    // One shared contract with Desktop and CLI: canonical preset names via
    // ProcessingPreset::from_name, the canonical default (Full Forensic
    // Analysis — the same default Desktop and CLI use) when unnamed, and
    // resolve_preset_selection's truthful Custom relabelling when an
    // explicit selection differs from the named preset.
    let preset = match preset_str {
        Some(value) => ProcessingPreset::from_name(value)?,
        None => ProcessingPreset::default(),
    };
    Ok(kdft_desktop_core::resolve_preset_selection(
        preset, explicit,
    ))
}

fn apply_volume_selection(
    volumes: &mut [VolumeInclusion],
    selected: &[usize],
    all_browsable: bool,
) -> Result<()> {
    if selected.is_empty() && !all_browsable {
        return Ok(());
    }
    if all_browsable {
        for v in volumes.iter_mut() {
            v.included = v.browsable && !v.is_locked_bitlocker();
        }
        return Ok(());
    }
    let known: BTreeSet<usize> = volumes.iter().map(|v| v.volume_index).collect();
    for idx in selected {
        if !known.contains(idx) {
            bail!("invalid volume index {idx}; discovered indices are {known:?}");
        }
    }
    let chosen: BTreeSet<usize> = selected.iter().copied().collect();
    for v in volumes.iter_mut() {
        v.included = chosen.contains(&v.volume_index);
    }
    Ok(())
}

type PhysicalTargetKey = (u64, u64);
type PhysicalTargetGroup = (Option<usize>, String, Vec<usize>);

fn deduplicate_physical_targets(volumes: &[VolumeInclusion]) -> Vec<Value> {
    let mut grouped: HashMap<PhysicalTargetKey, PhysicalTargetGroup> = HashMap::new();
    for v in volumes.iter().filter(|v| v.included) {
        let (start, size, role_label) = match (&v.role, &v.lvm) {
            (VolumeRole::LvmLogicalVolume, Some(lvm)) => (
                lvm.parent_partition_start_offset,
                lvm.parent_partition_size_bytes,
                "lvm_parent_pv_geometry",
            ),
            (VolumeRole::LvmPhysicalVolume, _) => {
                (v.start_offset, v.size_bytes, "lvm_pv_container")
            }
            _ => (v.start_offset, v.size_bytes, "physical_partition"),
        };
        let entry = grouped.entry((start, size)).or_insert_with(|| {
            (
                v.partition_number_one_based,
                role_label.to_string(),
                Vec::new(),
            )
        });
        entry.2.push(v.volume_index);
    }
    let mut targets: Vec<Value> = grouped
        .into_iter()
        .map(
            |((start_offset, size_bytes), (part_num, target_role, mut indices))| {
                indices.sort_unstable();
                json!({
                    "partition_number_one_based": part_num,
                    "start_offset": start_offset,
                    "size_bytes": size_bytes,
                    "target_role": target_role,
                    "source_volume_indices": indices,
                })
            },
        )
        .collect();
    targets.sort_by_key(|t| t["start_offset"].as_u64().unwrap_or(0));
    targets
}

fn is_synthetic_entry(entry: &kdft_case::FilesystemEntry) -> bool {
    entry.entry_kind == "record"
        || entry.logical_path.starts_with("/Parsed Artifacts/")
        || entry.logical_path.starts_with("/Windows Artifacts/")
        || entry
            .metadata_json
            .get("synthetic_record")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || entry
            .metadata_json
            .get("windows_artifact_derived")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || entry
            .metadata_json
            .get("linux_cloud_derived")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
}

fn ensure_byte_request_generation(case_path: &Path, expected: Option<i64>) -> Result<()> {
    if expected
        .is_some_and(|generation| case_mutation_generation(case_path).ok() != Some(generation))
    {
        bail!("Artifact selection is stale; refresh the case before opening source bytes");
    }
    Ok(())
}

fn prepare_workbench_byte_request(
    case_path: &Path,
    req: &mut WorkbenchBytesRequest,
) -> Result<Option<Value>> {
    let Some(entry_id) = req.entry_id else {
        if req.source_record_entry_id.is_some() {
            bail!("A parsed source reference requires an indexed source entry");
        }
        ensure_byte_request_generation(case_path, req.expected_generation)?;
        return Ok(None);
    };
    let selected_id = req.source_record_entry_id.unwrap_or(entry_id);
    let source = resolve_artifact_source_reference(
        case_path,
        selected_id,
        req.evidence_id,
        req.expected_generation,
    )?;
    req.expected_generation = Some(source.case_generation);
    if req.source_record_entry_id.is_some() {
        if req.raw_media || source.source_entry_id != Some(entry_id) {
            bail!("Parsed source reference is unverified or no longer targets this evidence file; refresh the artifact selection");
        }
        req.logical_path = source.source_logical_path;
        req.volume_index = source.source_volume_index.unwrap_or(0);
        return Ok(None);
    }
    let entry = filesystem_entry_by_id(case_path, entry_id)?
        .context("selected artifact is unavailable; refresh the case")?;
    if !is_synthetic_entry(&entry) {
        return Ok(None);
    }
    let mut response = serde_json::to_value(source)?;
    response["byte_stream_available"] = json!(false);
    response["is_synthetic_record"] = json!(true);
    response["message"] = json!("Parsed record has no independent byte stream. Open its verified original logical source file; record coordinates are never media/container coordinates.");
    Ok(Some(response))
}

fn load_page_metadata_map(case_path: &Path, rows: &[ArtifactRow]) -> Result<HashMap<i64, Value>> {
    let mut map = HashMap::with_capacity(rows.len());
    if rows.is_empty() {
        return Ok(map);
    }
    let conn = open_existing_case_read_only(case_path, 2_000)?;
    let _ = active_case_id(&conn)?;
    let mut stmt = conn.prepare("SELECT metadata_json FROM filesystem_entries WHERE id = ?1")?;
    for row in rows {
        if let Ok(raw) = stmt.query_row([row.id], |r| r.get::<_, String>(0)) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                map.insert(row.id, val);
            }
        }
    }
    Ok(map)
}

fn meta_str(meta: Option<&Value>, keys: &[&str]) -> Option<String> {
    let m = meta?;
    for key in keys {
        if let Some(v) = m.get(*key) {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(bound_text(t, 256));
                }
            } else if v.is_number() || v.is_boolean() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn enrich_artifact_row(mut row: ArtifactRow, meta: Option<&Value>) -> EnrichedArtifactRow {
    // Canonical System fields always win, including an explicit null. Legacy
    // aliases are display compatibility only when the canonical key is absent;
    // they never fabricate record coordinates or modify persisted metadata.
    let legacy = |canonical: &str, aliases: &[&str]| -> Option<String> {
        if meta.is_some_and(|metadata| metadata.get(canonical).is_none()) {
            meta_str(meta, aliases)
        } else {
            None
        }
    };
    row.evtx_record_id = row
        .evtx_record_id
        .or_else(|| legacy("evtx_record_id", &["record_id", "event_record_id"]));
    row.evtx_provider = row
        .evtx_provider
        .or_else(|| legacy("evtx_provider", &["evtx_provider_name", "provider"]));
    row.evtx_computer = row
        .evtx_computer
        .or_else(|| legacy("evtx_computer", &["evtx_computer_name", "computer"]));
    row.evtx_channel = row
        .evtx_channel
        .or_else(|| legacy("evtx_channel", &["channel"]));
    row.evtx_event_id = row
        .evtx_event_id
        .or_else(|| legacy("evtx_event_id", &["event_id"]));
    row.evtx_level = row.evtx_level.or_else(|| legacy("evtx_level", &["level"]));
    row.evtx_user = row
        .evtx_user
        .or_else(|| legacy("evtx_user", &["user", "user_sid"]));
    let is_synthetic = row.entry_kind == "record"
        || row.logical_path.starts_with("/Parsed Artifacts/")
        || row.logical_path.starts_with("/Windows Artifacts/")
        || meta
            .and_then(|m| {
                m.get("linux_cloud_derived")
                    .or_else(|| m.get("windows_artifact_derived"))
                    .and_then(|v| v.as_bool())
            })
            .unwrap_or(false);

    let norm_fields = meta.and_then(|m| m.get("normalized_fields"));
    let meta_or_norm = |keys: &[&str]| -> Option<String> {
        meta_str(meta, keys).or_else(|| meta_str(norm_fields, keys))
    };

    let event_data_summary = meta.and_then(|m| {
        m.get("evtx_event_data")
            .or_else(|| m.get("evtx_fields"))
            .or_else(|| m.get("event_data"))
            .and_then(|v| v.as_object())
            .map(|obj| {
                obj.iter()
                    .take(8)
                    .filter(|(k, _)| !is_secret_key_name(k))
                    .map(|(k, v)| {
                        let vs = v
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string());
                        format!("{k}={}", bound_text(&vs, 80))
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty())
    });

    let aws_secrets_withheld = meta
        .and_then(|m| {
            m.get("secrets_withheld")
                .or_else(|| m.get("aws_credentials_withheld"))
                .and_then(|v| v.as_bool())
                .or_else(|| {
                    (m.get("sensitive_value_disclosure").and_then(|v| v.as_str())
                        == Some("withheld"))
                    .then_some(true)
                })
        })
        .unwrap_or(false);

    EnrichedArtifactRow {
        is_synthetic_record: is_synthetic,
        evtx_task: meta_str(meta, &["evtx_task", "task"]),
        evtx_opcode: meta_str(meta, &["evtx_opcode", "opcode"]),
        evtx_keywords: meta_str(meta, &["evtx_keywords", "keywords"]),
        evtx_process_id: meta_str(meta, &["evtx_process_id", "process_id", "pid"]),
        evtx_thread_id: meta_str(meta, &["evtx_thread_id", "thread_id", "tid"]),
        evtx_activity_id: meta_str(meta, &["evtx_activity_id", "activity_id", "correlation_id"]),
        evtx_event_data_summary: event_data_summary,
        evtx_source_path: meta_str(
            meta,
            &[
                "evtx_source_path",
                "source_logical_path_exact",
                "source_path_exact",
                "source_logical_path",
                "source_path",
            ],
        ),
        registry_user_sid: meta_str(meta, &["registry_user_sid", "user_sid", "sid"]),
        registry_artifact_interpretation: meta_str(
            meta,
            &[
                "registry_artifact_label",
                "artifact_interpretation",
                "registry_decoded_summary",
            ],
        ),
        browser_title: meta_str(meta, &["title", "page_title", "bookmark_title"]),
        browser_referrer: meta_str(meta, &["referrer", "referrer_url"]),
        browser_download_target: meta_str(
            meta,
            &["target_path", "download_target", "current_path"],
        ),
        browser_download_state: meta_str(meta, &["download_state", "state"]),
        browser_cookie_host: meta_str(meta, &["host_key", "cookie_host", "domain"]),
        browser_cookie_name: meta_str(meta, &["cookie_name"]),
        browser_search_term: meta_str(meta, &["search_term", "term"]),
        linux_source_path: meta_or_norm(&[
            "linux_source_path",
            "source_path_exact",
            "source_log",
            "source_path",
        ]),
        aws_service: meta_or_norm(&["aws_service", "event_source", "interface_id"]),
        aws_account_or_profile: meta_or_norm(&[
            "aws_account_id",
            "account_id",
            "identity_arn",
            "aws_profile",
            "profile",
            "profile_name",
        ]),
        aws_region: meta_or_norm(&["aws_region", "region"]),
        aws_event_or_finding: meta_or_norm(&[
            "aws_event_name",
            "event_name",
            "finding_type",
            "action",
        ]),
        aws_secrets_withheld,
        base: row,
    }
}

fn is_secret_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("recovery_key")
        || lower.contains("cookie_value")
}

fn decode_bounded_text_preview(bytes: &[u8]) -> (&'static str, String, bool) {
    if bytes.is_empty() {
        return ("empty", String::new(), false);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return ("UTF-16LE (BOM)", String::from_utf16_lossy(&units), false);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return ("UTF-16BE (BOM)", String::from_utf16_lossy(&units), false);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let nul_count = slice.iter().filter(|&&b| b == 0).count();
    let binary_likely = nul_count > slice.len() / 10;
    if let Ok(utf8) = std::str::from_utf8(slice) {
        let enc = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            "UTF-8 (BOM)"
        } else {
            "UTF-8"
        };
        return (enc, utf8.to_string(), binary_likely);
    }
    (
        "UTF-8 (lossy)",
        String::from_utf8_lossy(slice).into_owned(),
        binary_likely,
    )
}

fn extract_bounded_strings(
    bytes: &[u8],
    base_offset: u64,
    min_len: usize,
    max_items: usize,
) -> Vec<Value> {
    let mut out = Vec::new();
    // 1. ASCII printable runs
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            if idx - s >= min_len {
                let text = String::from_utf8_lossy(&bytes[s..idx]).into_owned();
                out.push(json!({
                    "offset": base_offset.saturating_add(s as u64),
                    "encoding": "ASCII",
                    "length": idx - s,
                    "value": bound_text(&text, 256),
                }));
                if out.len() >= max_items {
                    return out;
                }
            }
        }
    }
    if let Some(s) = start {
        if bytes.len() - s >= min_len && out.len() < max_items {
            let text = String::from_utf8_lossy(&bytes[s..]).into_owned();
            out.push(json!({
                "offset": base_offset.saturating_add(s as u64),
                "encoding": "ASCII",
                "length": bytes.len() - s,
                "value": bound_text(&text, 256),
            }));
        }
    }

    // 2. UTF-16LE printable ASCII runs
    let mut i = 0_usize;
    while i + 1 < bytes.len() && out.len() < max_items {
        let mut run = Vec::new();
        let run_start = i;
        while i + 1 < bytes.len() {
            let lo = bytes[i];
            let hi = bytes[i + 1];
            if hi == 0 && ((0x20..=0x7E).contains(&lo) || lo == b'\t') {
                run.push(lo);
                i += 2;
            } else {
                break;
            }
        }
        if run.len() >= min_len {
            let text = String::from_utf8_lossy(&run).into_owned();
            out.push(json!({
                "offset": base_offset.saturating_add(run_start as u64),
                "encoding": "UTF-16LE",
                "length": run.len() * 2,
                "value": bound_text(&text, 256),
            }));
        } else {
            i = run_start + 1;
        }
    }
    out.sort_by_key(|v| v["offset"].as_u64().unwrap_or(0));
    out.truncate(max_items);
    out
}

fn write_csv_line(out: &mut impl Write, fields: &[&str]) -> Result<()> {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"\"")?;
        for ch in field.chars() {
            if ch == '"' {
                out.write_all(b"\"\"")?;
            } else {
                let mut buf = [0_u8; 4];
                out.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
            }
        }
        out.write_all(b"\"")?;
    }
    out.write_all(b"\r\n")?;
    Ok(())
}

fn write_companion_manifest(
    csv_path: &Path,
    family: &str,
    row_count: u64,
    case_generation: i64,
    evidence_id: Option<i64>,
    filters: Value,
) -> Result<PathBuf> {
    let manifest_path = PathBuf::from(format!("{}.manifest.json", csv_path.display()));
    let csv_sha256 = sha256_file_hex(csv_path)?;
    let payload = json!({
        "schema": "kdft.ui.export-manifest.v1",
        "exported_at_utc": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        "family": family,
        "csv_file": csv_path.file_name().map(|n| n.to_string_lossy().into_owned()),
        "csv_sha256": csv_sha256,
        "row_count": row_count,
        "case_generation": case_generation,
        "evidence_id": evidence_id,
        "filters": filters,
        "secrets_withheld": true,
    });
    let mut out = AtomicOutput::create(&manifest_path)?;
    out.write_all(serde_json::to_string_pretty(&payload)?.as_bytes())?;
    out.commit()?;
    Ok(manifest_path)
}

fn register_approved_export(config: &super::ServerConfig, path: &Path) {
    if let Ok(canon) = fs::canonicalize(path) {
        if let Ok(mut reg) = config.exported_reports.lock() {
            reg.insert(canon);
        }
    }
}
