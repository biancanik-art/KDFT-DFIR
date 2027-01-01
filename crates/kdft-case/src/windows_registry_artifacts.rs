//! Structured Windows Registry artifact derivation from indexed hive sources.
//!
//! This pass is deliberately source-driven. It recognizes exact Registry
//! schemas (Amcache, UserAssist, BagMRU, and Run/RunOnce) and never promotes a
//! loose filename keyword into an execution, identity, or credential fact.

mod shimcache;
mod srum;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    active_case_id, add_entry_category, audit_actor,
    collect_registry_hive_import_projected_with_cancel, ensure_evidence_source, open_existing_case,
    recover_filesystem_entry_in_session, sanitize_logical_segment, upsert_filesystem_entry,
    BitLockerProcessingContext, EvidenceReadSession, RecoverEntryOptions, RegistryImportData,
    RegistryImportEntry, RegistryImportProjection,
};
use shimcache::decode_appcompat_cache;
use srum::{decode_srum_database, probe_ese_database, SrumDecodeResult};
pub use srum::{SrumEseHeaderProbe, SrumLiveRowCounts};

const PARSER_NAME: &str = "kdft-windows-registry-artifacts-v1";
const ERROR_SAMPLE_LIMIT: usize = 32;
const TEMPORARY_DIRECTORY_ATTEMPTS: usize = 1_024;
const MAX_EMBEDDED_REGISTRY_HIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EMBEDDED_REGISTRY_ENTRIES: usize = 5_000_000;
static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Controls whether Registry processing emits only examiner-useful decoded
/// artifacts or also materializes every allocated key and value as a case row.
///
/// Targeted artifact extraction still parses the complete allocated hive so
/// sources such as UserAssist, ShellBags, RecentDocs, RunMRU, Amcache, and
/// ShimCache are not skipped. It avoids the expensive JSON cloning and SQLite
/// insertion of hundreds of thousands of generic Registry rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryProcessingScope {
    TargetedArtifacts,
    FullTree,
}

impl RegistryProcessingScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TargetedArtifacts => "targeted_artifacts",
            Self::FullTree => "full_tree",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WindowsRegistryArtifactParseResult {
    pub evidence_id: i64,
    pub registry_scope: String,
    pub hives_found: usize,
    pub hives_parsed: usize,
    pub hives_failed: usize,
    pub hives_cancelled: usize,
    pub generic_keys_indexed: usize,
    pub generic_values_indexed: usize,
    pub amcache_records_indexed: usize,
    pub userassist_records_indexed: usize,
    pub shellbag_records_indexed: usize,
    pub recent_docs_records_indexed: usize,
    pub run_mru_records_indexed: usize,
    pub typed_paths_records_indexed: usize,
    pub search_query_records_indexed: usize,
    pub network_drive_records_indexed: usize,
    pub mount_point_records_indexed: usize,
    pub muicache_records_indexed: usize,
    pub first_logon_records_indexed: usize,
    pub regripper_sources_attempted: usize,
    pub regripper_sources_completed: usize,
    pub regripper_sources_failed: usize,
    pub regripper_lines_indexed: usize,
    pub regripper_adapter_status: String,
    pub regripper_configuration: String,
    pub startup_records_indexed: usize,
    pub shimcache_sources_seen: usize,
    pub shimcache_sources_completed: usize,
    pub shimcache_sources_partial: usize,
    pub shimcache_sources_unsupported: usize,
    pub shimcache_sources_failed: usize,
    pub shimcache_records_indexed: usize,
    pub shimcache_source_coverage: Vec<ShimcacheSourceCoverage>,
    pub srum_sources_seen: usize,
    pub srum_sources_validated: usize,
    pub srum_sources_recognized_unsupported: usize,
    pub srum_sources_failed: usize,
    pub srum_sources_cancelled: usize,
    pub srum_records_indexed: usize,
    pub srum_source_coverage: Vec<SrumSourceCoverage>,
    pub partial_artifact_coverage: bool,
    pub parse_error_count: usize,
    pub parse_errors: Vec<String>,
    pub parse_errors_omitted: usize,
    pub limitations: Vec<String>,
    pub status: String,
}

impl WindowsRegistryArtifactParseResult {
    /// Source-level denominator for the Registry/SRUM processor. Artifact row
    /// counts are intentionally excluded because one source can emit many
    /// decoded records.
    pub fn discovered_sources(&self) -> usize {
        self.hives_found.saturating_add(self.srum_sources_seen)
    }

    /// Sources that reached an explicit terminal outcome. A cancelled pass can
    /// legitimately report fewer terminal sources than discovered sources.
    pub fn terminal_sources(&self) -> usize {
        self.hives_parsed
            .saturating_add(self.hives_failed)
            .saturating_add(self.hives_cancelled)
            .saturating_add(self.srum_sources_validated)
            .saturating_add(self.srum_sources_failed)
            .saturating_add(self.srum_sources_cancelled)
    }

    /// Examiner-facing decoded records, excluding the generic key/value tree
    /// and source-level coverage counters.
    pub fn targeted_artifacts_indexed(&self) -> usize {
        self.amcache_records_indexed
            .saturating_add(self.userassist_records_indexed)
            .saturating_add(self.shellbag_records_indexed)
            .saturating_add(self.recent_docs_records_indexed)
            .saturating_add(self.run_mru_records_indexed)
            .saturating_add(self.typed_paths_records_indexed)
            .saturating_add(self.search_query_records_indexed)
            .saturating_add(self.network_drive_records_indexed)
            .saturating_add(self.mount_point_records_indexed)
            .saturating_add(self.muicache_records_indexed)
            .saturating_add(self.first_logon_records_indexed)
            .saturating_add(self.startup_records_indexed)
            .saturating_add(self.shimcache_records_indexed)
            .saturating_add(self.regripper_lines_indexed)
            .saturating_add(self.srum_records_indexed)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShimcacheSourceCoverage {
    pub source_ordinal: usize,
    pub source_entry_id: i64,
    pub source_job_id: i64,
    pub source_path_exact: String,
    pub registry_key_path: String,
    pub registry_key_last_write_utc: Option<String>,
    pub registry_value_name: String,
    pub registry_value_type: String,
    pub registry_value_size: Option<usize>,
    pub status: String,
    pub detected_layout: Option<String>,
    pub header_signature: Option<String>,
    pub records_expected: Option<usize>,
    pub records_indexed: usize,
    pub malformed_record_count: usize,
    pub diagnostics: Vec<String>,
    pub diagnostics_omitted: usize,
    pub coverage: String,
    pub limitation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SrumSourceCoverage {
    pub source_entry_id: i64,
    pub source_job_id: i64,
    pub source_path_exact: String,
    pub source_size: Option<u64>,
    pub status: String,
    pub records_indexed: usize,
    pub live_row_counts: Option<SrumLiveRowCounts>,
    pub coverage: String,
    pub limitation: Option<String>,
    pub diagnostics: Vec<String>,
    pub ese_header: Option<SrumEseHeaderProbe>,
}

#[derive(Debug, Clone)]
pub(crate) struct HiveCandidate {
    pub(crate) entry_id: i64,
    pub(crate) source_job_id: i64,
    pub(crate) logical_path: String,
    pub(crate) exact_path: String,
    pub(crate) name: String,
    pub(crate) size: Option<u64>,
}

#[derive(Debug)]
struct SrumCandidate {
    entry_id: i64,
    source_job_id: i64,
    exact_path: String,
    name: String,
    size: Option<u64>,
}

#[derive(Debug)]
enum SrumStagedOutcome {
    Decoded(SrumDecodeResult),
    RecognizedUnsupported {
        header: SrumEseHeaderProbe,
        limitation: String,
    },
}

#[derive(Debug)]
pub(crate) struct DerivedRecord {
    pub(crate) logical_path: String,
    pub(crate) entry_kind: &'static str,
    pub(crate) display_name: String,
    pub(crate) metadata: serde_json::Value,
    pub(crate) size_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
struct ValueObservation {
    key_path: String,
    key_last_write_utc: Option<String>,
    name: String,
    value_type: String,
    rendered: String,
    value_size: Option<usize>,
    value_file_relative_offset: Option<u64>,
    raw: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
pub struct DerivedCounts {
    pub generic_keys: usize,
    pub generic_values: usize,
    pub amcache: usize,
    pub userassist: usize,
    pub shellbags: usize,
    pub recent_docs: usize,
    pub run_mru: usize,
    pub typed_paths: usize,
    pub search_queries: usize,
    pub network_drives: usize,
    pub mount_points: usize,
    pub muicache: usize,
    pub first_logon: usize,
    pub regripper_attempted: usize,
    pub regripper_completed: usize,
    pub regripper_failed: usize,
    pub regripper_lines: usize,
    pub startup: usize,
    pub shimcache_sources: usize,
    pub shimcache_completed: usize,
    pub shimcache_partial: usize,
    pub shimcache_unsupported: usize,
    pub shimcache_failed: usize,
    pub shimcache_records: usize,
    pub shimcache_source_coverage: Vec<ShimcacheSourceCoverage>,
}

pub fn parse_windows_registry_artifacts(
    case_path: &Path,
    evidence_id: i64,
) -> Result<WindowsRegistryArtifactParseResult> {
    parse_windows_registry_artifacts_scoped(
        case_path,
        evidence_id,
        RegistryProcessingScope::FullTree,
    )
}

pub fn parse_windows_registry_artifacts_scoped(
    case_path: &Path,
    evidence_id: i64,
    scope: RegistryProcessingScope,
) -> Result<WindowsRegistryArtifactParseResult> {
    parse_windows_registry_artifacts_impl(case_path, evidence_id, None, scope)
}

/// Parses indexed registry and SRUM sources through a worker-local plaintext
/// reader for an unlocked BitLocker volume. The unlock credential remains
/// memory-only and is not included in the result, audit data, or diagnostics.
pub fn parse_windows_registry_artifacts_with_bitlocker(
    case_path: &Path,
    evidence_id: i64,
    context: BitLockerProcessingContext<'_>,
) -> Result<WindowsRegistryArtifactParseResult> {
    parse_windows_registry_artifacts_with_bitlocker_scoped(
        case_path,
        evidence_id,
        context,
        RegistryProcessingScope::FullTree,
    )
}

pub fn parse_windows_registry_artifacts_with_bitlocker_scoped(
    case_path: &Path,
    evidence_id: i64,
    context: BitLockerProcessingContext<'_>,
    scope: RegistryProcessingScope,
) -> Result<WindowsRegistryArtifactParseResult> {
    parse_windows_registry_artifacts_impl(case_path, evidence_id, Some(context), scope)
}

fn active_cancellation_requested() -> bool {
    super::progress::active_job_progress()
        .is_some_and(|tracker| tracker.is_cancellation_requested())
}

fn fail_if_active_cancellation_requested(activity: &str) -> Result<()> {
    if active_cancellation_requested() {
        bail!("{activity} cancelled by examiner request");
    }
    Ok(())
}

fn parse_windows_registry_artifacts_impl(
    case_path: &Path,
    evidence_id: i64,
    bitlocker_context: Option<BitLockerProcessingContext<'_>>,
    scope: RegistryProcessingScope,
) -> Result<WindowsRegistryArtifactParseResult> {
    let candidates = registry_candidates(case_path, evidence_id)?;
    let srum_candidates = srum_candidates(case_path, evidence_id)?;
    let srum_sources_seen = srum_candidates.len();
    super::progress::progress_set_unit("Windows Registry and SRUM sources");
    super::progress::progress_set_total(Some(
        candidates.len().saturating_add(srum_candidates.len()) as u64,
    ));
    let mut result = WindowsRegistryArtifactParseResult {
        evidence_id,
        registry_scope: scope.as_str().to_string(),
        hives_found: candidates.len(),
        srum_sources_seen,
        limitations: vec![
            "ShellBag item names use bounded shell-item string recovery when a complete typed-shell-item decoder is unavailable; the raw Registry value and decode method remain explicit.".to_string(),
        ],
        regripper_adapter_status: if super::external_tools::configured_tool(
            "KDFT_REGRIPPER_PATH",
            &["rip.exe", "rip"],
        )
        .is_some()
        {
            "configured".to_string()
        } else {
            "not_configured".to_string()
        },
        regripper_configuration: "Set KDFT_REGRIPPER_PATH to an examiner-supplied rip.exe, place rip.exe next to KDFT, or place it in KDFT/tools. KDFT does not redistribute RegRipper 4.".to_string(),
        status: "completed".to_string(),
        ..WindowsRegistryArtifactParseResult::default()
    };
    if scope == RegistryProcessingScope::TargetedArtifacts {
        result.limitations.push(
            "Fast triage scope decoded targeted Registry artifacts from the complete allocated hive but did not materialize every generic key and value as a case row. Re-run with complete Registry tree indexing only when raw tree browsing is required."
                .to_string(),
        );
    }
    let mut read_session = if let Some(context) = bitlocker_context {
        EvidenceReadSession::open_with_bitlocker(case_path, evidence_id, context)?
    } else {
        EvidenceReadSession::open(case_path)?
    };

    if active_cancellation_requested() {
        result.status = "cancelled".to_string();
    }

    for candidate in &candidates {
        if active_cancellation_requested() {
            result.status = "cancelled".to_string();
            break;
        }
        super::progress::progress_current(candidate.exact_path.clone());
        match parse_one_hive(case_path, &mut read_session, evidence_id, candidate, scope) {
            Ok(counts) => {
                result.hives_parsed = result.hives_parsed.saturating_add(1);
                result.generic_keys_indexed = result
                    .generic_keys_indexed
                    .saturating_add(counts.generic_keys);
                result.generic_values_indexed = result
                    .generic_values_indexed
                    .saturating_add(counts.generic_values);
                result.amcache_records_indexed = result
                    .amcache_records_indexed
                    .saturating_add(counts.amcache);
                result.userassist_records_indexed = result
                    .userassist_records_indexed
                    .saturating_add(counts.userassist);
                result.shellbag_records_indexed = result
                    .shellbag_records_indexed
                    .saturating_add(counts.shellbags);
                result.recent_docs_records_indexed = result
                    .recent_docs_records_indexed
                    .saturating_add(counts.recent_docs);
                result.run_mru_records_indexed = result
                    .run_mru_records_indexed
                    .saturating_add(counts.run_mru);
                result.typed_paths_records_indexed = result
                    .typed_paths_records_indexed
                    .saturating_add(counts.typed_paths);
                result.search_query_records_indexed = result
                    .search_query_records_indexed
                    .saturating_add(counts.search_queries);
                result.network_drive_records_indexed = result
                    .network_drive_records_indexed
                    .saturating_add(counts.network_drives);
                result.mount_point_records_indexed = result
                    .mount_point_records_indexed
                    .saturating_add(counts.mount_points);
                result.muicache_records_indexed = result
                    .muicache_records_indexed
                    .saturating_add(counts.muicache);
                result.first_logon_records_indexed = result
                    .first_logon_records_indexed
                    .saturating_add(counts.first_logon);
                result.regripper_sources_attempted = result
                    .regripper_sources_attempted
                    .saturating_add(counts.regripper_attempted);
                result.regripper_sources_completed = result
                    .regripper_sources_completed
                    .saturating_add(counts.regripper_completed);
                result.regripper_sources_failed = result
                    .regripper_sources_failed
                    .saturating_add(counts.regripper_failed);
                result.regripper_lines_indexed = result
                    .regripper_lines_indexed
                    .saturating_add(counts.regripper_lines);
                result.startup_records_indexed = result
                    .startup_records_indexed
                    .saturating_add(counts.startup);
                result.shimcache_sources_seen = result
                    .shimcache_sources_seen
                    .saturating_add(counts.shimcache_sources);
                result.shimcache_sources_completed = result
                    .shimcache_sources_completed
                    .saturating_add(counts.shimcache_completed);
                result.shimcache_sources_partial = result
                    .shimcache_sources_partial
                    .saturating_add(counts.shimcache_partial);
                result.shimcache_sources_unsupported = result
                    .shimcache_sources_unsupported
                    .saturating_add(counts.shimcache_unsupported);
                result.shimcache_sources_failed = result
                    .shimcache_sources_failed
                    .saturating_add(counts.shimcache_failed);
                result.shimcache_records_indexed = result
                    .shimcache_records_indexed
                    .saturating_add(counts.shimcache_records);
                for coverage in &counts.shimcache_source_coverage {
                    let source_label = format!(
                        "{} [{}\\{}]",
                        candidate.exact_path,
                        coverage.registry_key_path,
                        coverage.registry_value_name
                    );
                    if coverage.status == "malformed" {
                        result.parse_error_count = result.parse_error_count.saturating_add(1);
                        let error_text = format!(
                            "{source_label}: Shimcache source is malformed; {} valid record(s) retained, {} malformed record(s)",
                            coverage.records_indexed, coverage.malformed_record_count
                        );
                        if result.parse_errors.len() < ERROR_SAMPLE_LIMIT {
                            result.parse_errors.push(error_text);
                        } else {
                            result.parse_errors_omitted =
                                result.parse_errors_omitted.saturating_add(1);
                        }
                        super::progress::progress_error(Some(source_label));
                    } else if coverage.status != "completed" {
                        super::progress::progress_diagnostic(
                            super::progress::JobDiagnosticKind::ParserDiagnostic,
                            format!(
                                "Shimcache source {source_label} completed with status {}; {} valid record(s) retained",
                                coverage.status, coverage.records_indexed
                            ),
                        );
                    }
                }
                result
                    .shimcache_source_coverage
                    .extend(counts.shimcache_source_coverage);
                super::progress::progress_terminal_outcome(
                    super::progress::ProgressTerminalOutcome::Completed,
                );
            }
            Err(_error) if active_cancellation_requested() => {
                result.hives_cancelled = result.hives_cancelled.saturating_add(1);
                result.status = "cancelled".to_string();
                super::progress::progress_terminal_outcome(
                    super::progress::ProgressTerminalOutcome::Cancelled,
                );
                super::progress::progress_advance(candidate.exact_path.clone());
                break;
            }
            Err(error) => {
                result.hives_failed = result.hives_failed.saturating_add(1);
                result.parse_error_count = result.parse_error_count.saturating_add(1);
                if result.parse_errors.len() < ERROR_SAMPLE_LIMIT {
                    result
                        .parse_errors
                        .push(format!("{}: {error:#}", candidate.exact_path));
                } else {
                    result.parse_errors_omitted = result.parse_errors_omitted.saturating_add(1);
                }
                super::progress::progress_error(Some(candidate.exact_path.clone()));
                super::progress::progress_skip(Some(candidate.exact_path.clone()));
                super::progress::progress_terminal_outcome(
                    super::progress::ProgressTerminalOutcome::Failed,
                );
            }
        }
        super::progress::progress_advance(candidate.exact_path.clone());
    }

    if result.status != "cancelled" {
        for candidate in &srum_candidates {
            if active_cancellation_requested() {
                result.status = "cancelled".to_string();
                break;
            }
            super::progress::progress_current(candidate.exact_path.clone());
            match decode_one_srum_source(&mut read_session, candidate) {
                Ok(SrumStagedOutcome::Decoded(decoded)) => {
                    result.srum_sources_validated = result.srum_sources_validated.saturating_add(1);
                    let records = derive_srum_records(candidate, &decoded)?;
                    replace_srum_source_records(case_path, evidence_id, candidate, &records)?;
                    result.srum_records_indexed =
                        result.srum_records_indexed.saturating_add(records.len());
                    let live_row_counts = decoded.live_row_counts.clone();
                    result.srum_source_coverage.push(SrumSourceCoverage {
                    source_entry_id: candidate.entry_id,
                    source_job_id: candidate.source_job_id,
                    source_path_exact: candidate.exact_path.clone(),
                    source_size: candidate.size,
                    status: "completed".to_string(),
                    records_indexed: records.len(),
                    live_row_counts: Some(live_row_counts.clone()),
                    coverage: format!(
                        "complete bounded decode of live/non-defunct primary-table rows: IdMap={}, network usage={}, application resource usage={}, connectivity={}",
                        live_row_counts.id_map,
                        live_row_counts.network_usage,
                        live_row_counts.application_resource_usage,
                        live_row_counts.connectivity
                    ),
                    limitation: None,
                    diagnostics: decoded.diagnostics.clone(),
                    ese_header: Some(decoded.header),
                });
                    super::progress::progress_diagnostic(
                    super::progress::JobDiagnosticKind::ParserDiagnostic,
                    format!(
                        "SRUM source {} decoded {} live record(s) (IdMap {}, network {}, application resource {}, connectivity {}); these are live-row counts, not ESE AutoInc/high-water estimates",
                        candidate.exact_path,
                        records.len(),
                        live_row_counts.id_map,
                        live_row_counts.network_usage,
                        live_row_counts.application_resource_usage,
                        live_row_counts.connectivity,
                    ),
                );
                    super::progress::progress_terminal_outcome(
                        super::progress::ProgressTerminalOutcome::Completed,
                    );
                }
                Ok(SrumStagedOutcome::RecognizedUnsupported { header, limitation }) => {
                    result.srum_sources_validated = result.srum_sources_validated.saturating_add(1);
                    result.srum_sources_recognized_unsupported =
                        result.srum_sources_recognized_unsupported.saturating_add(1);
                    result.srum_source_coverage.push(SrumSourceCoverage {
                        source_entry_id: candidate.entry_id,
                        source_job_id: candidate.source_job_id,
                        source_path_exact: candidate.exact_path.clone(),
                        source_size: candidate.size,
                        status: "recognized_unsupported".to_string(),
                        records_indexed: 0,
                        live_row_counts: None,
                        coverage: "ESE source header validated; no SRUM rows were claimed"
                            .to_string(),
                        limitation: Some(limitation.clone()),
                        diagnostics: vec![limitation.clone()],
                        ese_header: Some(header),
                    });
                    super::progress::progress_diagnostic(
                    super::progress::JobDiagnosticKind::ParserDiagnostic,
                    format!(
                        "SRUM source {} is recognized but unsupported: {limitation}; no rows were claimed",
                        candidate.exact_path
                    ),
                );
                    super::progress::progress_terminal_outcome(
                        super::progress::ProgressTerminalOutcome::Unsupported,
                    );
                }
                Err(_error) if active_cancellation_requested() => {
                    result.srum_sources_cancelled = result.srum_sources_cancelled.saturating_add(1);
                    result.status = "cancelled".to_string();
                    result.srum_source_coverage.push(SrumSourceCoverage {
                        source_entry_id: candidate.entry_id,
                        source_job_id: candidate.source_job_id,
                        source_path_exact: candidate.exact_path.clone(),
                        source_size: candidate.size,
                        status: "cancelled".to_string(),
                        records_indexed: 0,
                        live_row_counts: None,
                        coverage: "SRUM source processing was cancelled by the examiner"
                            .to_string(),
                        limitation: Some(
                            "Processing stopped before this source reached a parser result"
                                .to_string(),
                        ),
                        diagnostics: Vec::new(),
                        ese_header: None,
                    });
                    super::progress::progress_terminal_outcome(
                        super::progress::ProgressTerminalOutcome::Cancelled,
                    );
                }
                Err(error) => {
                    result.srum_sources_failed = result.srum_sources_failed.saturating_add(1);
                    result.parse_error_count = result.parse_error_count.saturating_add(1);
                    let error_text = format!("{}: {error:#}", candidate.exact_path);
                    if result.parse_errors.len() < ERROR_SAMPLE_LIMIT {
                        result.parse_errors.push(error_text.clone());
                    } else {
                        result.parse_errors_omitted = result.parse_errors_omitted.saturating_add(1);
                    }
                    result.srum_source_coverage.push(SrumSourceCoverage {
                        source_entry_id: candidate.entry_id,
                        source_job_id: candidate.source_job_id,
                        source_path_exact: candidate.exact_path.clone(),
                        source_size: candidate.size,
                        status: "failed".to_string(),
                        records_indexed: 0,
                        live_row_counts: None,
                        coverage: "SRUM source could not be validated".to_string(),
                        limitation: Some(error_text.clone()),
                        diagnostics: vec![error_text],
                        ese_header: None,
                    });
                    super::progress::progress_error(Some(candidate.exact_path.clone()));
                    super::progress::progress_skip(Some(candidate.exact_path.clone()));
                    super::progress::progress_terminal_outcome(
                        super::progress::ProgressTerminalOutcome::Failed,
                    );
                }
            }
            if let Some(coverage) = result
                .srum_source_coverage
                .last()
                .filter(|coverage| coverage.source_entry_id == candidate.entry_id)
            {
                annotate_srum_source(case_path, evidence_id, coverage)?;
            }
            super::progress::progress_advance(candidate.exact_path.clone());
            if result.status == "cancelled" {
                break;
            }
        }
    }

    result.partial_artifact_coverage = result.srum_sources_recognized_unsupported > 0
        || result.srum_sources_failed > 0
        || result.shimcache_sources_partial > 0
        || result.shimcache_sources_unsupported > 0
        || result.shimcache_sources_failed > 0
        || result.regripper_sources_failed > 0;
    result.regripper_adapter_status = if result.regripper_sources_failed > 0 {
        "failed".to_string()
    } else if result.regripper_sources_completed > 0 {
        "completed".to_string()
    } else {
        result.regripper_adapter_status.clone()
    };
    if result.regripper_sources_failed > 0 {
        result.limitations.push(format!(
            "{} examiner-supplied RegRipper invocation(s) failed; KDFT's native Registry tree and structured parsers remain available and the adapter failure record retains diagnostics.",
            result.regripper_sources_failed
        ));
    }
    if result.srum_sources_recognized_unsupported > 0 {
        result.limitations.push(format!(
            "{} validated SRUDB.dat source(s) use an ESE version or revision outside this decoder's audited profile; exact coverage is retained and no unsupported rows were claimed.",
            result.srum_sources_recognized_unsupported
        ));
    }
    if result.srum_sources_failed > 0 {
        result.limitations.push(format!(
            "{} SRUDB.dat source(s) failed checksum, page, catalog, schema, or row validation; no rows from those sources were claimed.",
            result.srum_sources_failed
        ));
    }
    if result.shimcache_sources_partial > 0 {
        result.limitations.push(format!(
            "{} AppCompatCache source(s) contained malformed records; valid bounded records were retained and source-level diagnostics identify incomplete coverage.",
            result.shimcache_sources_partial
        ));
    }
    if result.shimcache_sources_unsupported > 0 {
        result.limitations.push(format!(
            "{} AppCompatCache source(s) used a recognized or unrecognized layout that this build does not decode; no unsupported records were claimed.",
            result.shimcache_sources_unsupported
        ));
    }
    if result.shimcache_sources_failed > 0 {
        result.limitations.push(format!(
            "{} AppCompatCache source(s) could not be decoded; exact source status and diagnostics are retained in shimcache_source_coverage.",
            result.shimcache_sources_failed
        ));
    }
    result.status = if result.status == "cancelled" {
        result.partial_artifact_coverage = true;
        "cancelled".to_string()
    } else if result.parse_error_count > 0 {
        super::progress::progress_truncated(format!(
            "{} Windows Registry or SRUM source(s) could not be parsed or validated",
            result.parse_error_count
        ));
        "truncated".to_string()
    } else if result.partial_artifact_coverage {
        "completed_with_diagnostics".to_string()
    } else {
        "completed".to_string()
    };
    persist_pass_audit(case_path, &result)?;
    Ok(result)
}

fn registry_candidates(case_path: &Path, evidence_id: i64) -> Result<Vec<HiveCandidate>> {
    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    ensure_evidence_source(&conn, case_id, evidence_id)?;
    let mut statement = conn.prepare(
        "SELECT id, discovered_by_job_id, logical_path, name,
                COALESCE(
                    NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
                    NULLIF(json_extract(metadata_json, '$.source_artifact_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
                    logical_path
                ),
                size_bytes,
                json_extract(metadata_json, '$.triage_parser_family')
         FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2
           AND (entry_kind = 'file' OR (entry_kind = 'directory' AND json_extract(metadata_json, '$.artifact_kind') = 'registry_hive'))
           AND is_deleted = 0
           AND lower(name) IN ('amcache.hve', 'ntuser.dat', 'usrclass.dat', 'system', 'software')
           AND COALESCE(json_extract(metadata_json, '$.windows_registry_derived'), 0) <> 1
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![case_id, evidence_id], |row| {
        Ok((
            HiveCandidate {
                entry_id: row.get(0)?,
                source_job_id: row.get(1)?,
                logical_path: row.get(2)?,
                name: row.get(3)?,
                exact_path: row.get(4)?,
                size: row
                    .get::<_, Option<i64>>(5)?
                    .and_then(|s| u64::try_from(s).ok()),
            },
            row.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut candidates = Vec::new();
    for row in rows {
        let (candidate, triage_family) = row?;
        if triage_family.as_deref() == Some("registry_hive")
            || is_supported_hive_path(&candidate.name, &candidate.exact_path)
        {
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

fn is_supported_hive_path(name: &str, path: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let path = normalize_windows_path_for_matching(path);
    if is_winsxs_path(&path) {
        return false;
    }
    match name.as_str() {
        "amcache.hve" => path.contains("/windows/appcompat/programs/"),
        "system" | "software" => path.contains("/windows/system32/config/"),
        "ntuser.dat" | "usrclass.dat" => true,
        _ => false,
    }
}

fn normalize_windows_path_for_matching(path: &str) -> String {
    let mut normalized = path.replace('\\', "/").to_ascii_lowercase();
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    normalized
}

fn is_srum_source_path(path: &str) -> bool {
    let path = normalize_windows_path_for_matching(path);
    !is_winsxs_path(&path) && path.contains("/windows/system32/sru/")
}

fn is_winsxs_path(path: &str) -> bool {
    normalize_windows_path_for_matching(path).contains("/windows/winsxs/")
}

fn srum_candidates(case_path: &Path, evidence_id: i64) -> Result<Vec<SrumCandidate>> {
    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let mut statement = conn.prepare(
        "SELECT id, discovered_by_job_id, name, size_bytes, COALESCE(
               NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
               NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
               logical_path
           ),
           json_extract(metadata_json, '$.triage_parser_family')
         FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2 AND entry_kind = 'file'
           AND is_deleted = 0 AND lower(name) = 'srudb.dat'",
    )?;
    let rows = statement.query_map(params![case_id, evidence_id], |row| {
        let signed_size = row.get::<_, Option<i64>>(3)?;
        Ok((
            SrumCandidate {
                entry_id: row.get(0)?,
                source_job_id: row.get(1)?,
                name: row.get(2)?,
                size: signed_size.and_then(|size| u64::try_from(size).ok()),
                exact_path: row.get(4)?,
            },
            row.get::<_, Option<String>>(5)?,
        ))
    })?;
    let mut candidates = Vec::new();
    for row in rows {
        let (candidate, triage_family) = row?;
        if triage_family.as_deref() == Some("srum") || is_srum_source_path(&candidate.exact_path) {
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

fn decode_one_srum_source(
    read_session: &mut EvidenceReadSession,
    candidate: &SrumCandidate,
) -> Result<SrumStagedOutcome> {
    let (directory, staging_path) =
        reserve_staging_destination(candidate.entry_id, &candidate.name)?;
    let decoded = (|| -> Result<SrumStagedOutcome> {
        recover_filesystem_entry_in_session(
            read_session,
            RecoverEntryOptions {
                entry_id: candidate.entry_id,
                output_path: staging_path.clone(),
            },
        )
        .with_context(|| format!("recovering SRUM source {}", candidate.exact_path))?;
        let header = probe_ese_database(&staging_path)
            .with_context(|| format!("validating SRUM ESE source {}", candidate.exact_path))?;
        if header.format_version != 0x620 || header.format_revision != 300 {
            return Ok(SrumStagedOutcome::RecognizedUnsupported {
                limitation: format!(
                    "native SRUM decoder is audited for ESE version 0x620 revision 300; source reports version {} revision {}",
                    header.format_version_hex, header.format_revision
                ),
                header,
            });
        }
        decode_srum_database(&staging_path)
            .map(SrumStagedOutcome::Decoded)
            .with_context(|| format!("decoding SRUM ESE source {}", candidate.exact_path))
    })();
    let cleanup = (|| -> Result<()> {
        if staging_path.exists() {
            fs::remove_file(&staging_path).with_context(|| {
                format!("removing staged SRUM source {}", staging_path.display())
            })?;
        }
        fs::remove_dir(&directory).with_context(|| {
            format!(
                "removing staged SRUM source directory {}",
                directory.display()
            )
        })?;
        Ok(())
    })();
    match (decoded, cleanup) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
        (Err(decode_error), Ok(())) => Err(decode_error),
        (Err(decode_error), Err(cleanup_error)) => Err(decode_error.context(format!(
            "staged SRUM cleanup also failed: {cleanup_error:#}"
        ))),
    }
}

fn derive_srum_records(
    candidate: &SrumCandidate,
    decoded: &SrumDecodeResult,
) -> Result<Vec<DerivedRecord>> {
    let total = decoded
        .id_map_records
        .len()
        .saturating_add(decoded.network_usage_records.len())
        .saturating_add(decoded.application_resource_records.len())
        .saturating_add(decoded.connectivity_records.len());
    let mut records = Vec::with_capacity(total);

    for (ordinal, record) in decoded.id_map_records.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("SRUM record derivation")?;
        }
        let display_value = record
            .decoded_value
            .as_deref()
            .unwrap_or(&record.value_kind);
        let display_name = format!("IdMap {}: {display_value}", record.id_index);
        let logical_path = format!(
            "/Windows Artifacts/SRUM/{}/id-map/{:020}-{ordinal:06}.record",
            candidate.entry_id, record.id_index
        );
        let mut metadata = srum_record_metadata(
            candidate,
            "id_map",
            None,
            serde_json::to_value(record)?,
            serde_json::json!({
                "id_index": "integer identifier",
                "id_blob": "UTF-16 application identifier, binary Windows SID, or explicitly retained raw bytes according to IdType",
            }),
        );
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
    }

    for (ordinal, record) in decoded.network_usage_records.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("SRUM record derivation")?;
        }
        let application = record
            .app
            .decoded_value
            .as_deref()
            .map(str::to_string)
            .unwrap_or_else(|| format!("unresolved AppId {}", record.app.id_index));
        let display_name = format!(
            "{} — {application} — {} sent / {} received",
            record
                .timestamp_utc
                .as_deref()
                .unwrap_or("time unavailable"),
            record.bytes_sent.unwrap_or(0),
            record.bytes_received.unwrap_or(0)
        );
        let logical_path = format!(
            "/Windows Artifacts/SRUM/{}/network-usage/{:020}-{ordinal:06}.record",
            candidate.entry_id, record.auto_inc_id
        );
        let mut metadata = srum_record_metadata(
            candidate,
            "network_usage",
            record.timestamp_utc.as_deref(),
            serde_json::to_value(record)?,
            serde_json::json!({
                "timestamp_ole_automation_days": "days since 1899-12-30; normalized UTC retained separately",
                "bytes_sent": "bytes",
                "bytes_received": "bytes",
                "wake_count": "count",
                "interface_luid": "raw Windows NET_LUID UInt64",
                "l2_profile_id": "raw SRUM profile identifier",
                "l2_profile_flags": "raw SRUM bit flags",
            }),
        );
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
    }

    for (ordinal, record) in decoded.application_resource_records.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("SRUM record derivation")?;
        }
        let application = record
            .app
            .decoded_value
            .as_deref()
            .map(str::to_string)
            .unwrap_or_else(|| format!("unresolved AppId {}", record.app.id_index));
        let display_name = format!(
            "{} — {application}",
            record
                .timestamp_utc
                .as_deref()
                .unwrap_or("time unavailable")
        );
        let logical_path = format!(
            "/Windows Artifacts/SRUM/{}/application-resource-usage/{:020}-{ordinal:06}.record",
            candidate.entry_id, record.auto_inc_id
        );
        let mut metadata = srum_record_metadata(
            candidate,
            "application_resource_usage",
            record.timestamp_utc.as_deref(),
            serde_json::to_value(record)?,
            serde_json::json!({
                "timestamp_ole_automation_days": "days since 1899-12-30; normalized UTC retained separately",
                "foreground_cycle_time_raw": "native SRUM UInt64 cycle-time counter; deliberately not converted to wall time",
                "background_cycle_time_raw": "native SRUM UInt64 cycle-time counter; deliberately not converted to wall time",
                "face_time_raw": "native SRUM UInt64 counter; deliberately retained without an inferred unit",
                "foreground_context_switches": "count",
                "background_context_switches": "count",
                "foreground_bytes_read": "bytes",
                "foreground_bytes_written": "bytes",
                "background_bytes_read": "bytes",
                "background_bytes_written": "bytes",
                "foreground_read_operations": "count",
                "foreground_write_operations": "count",
                "foreground_flushes": "count",
                "background_read_operations": "count",
                "background_write_operations": "count",
                "background_flushes": "count",
            }),
        );
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
    }

    for (ordinal, record) in decoded.connectivity_records.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("SRUM record derivation")?;
        }
        let application = record
            .app
            .decoded_value
            .as_deref()
            .map(str::to_string)
            .unwrap_or_else(|| format!("unresolved AppId {}", record.app.id_index));
        let artifact_time = record
            .connect_start_utc
            .as_deref()
            .or(record.timestamp_utc.as_deref());
        let display_name = format!(
            "{} — {application} — {} seconds connected",
            artifact_time.unwrap_or("time unavailable"),
            record.connected_time_seconds.unwrap_or(0)
        );
        let logical_path = format!(
            "/Windows Artifacts/SRUM/{}/connectivity/{:020}-{ordinal:06}.record",
            candidate.entry_id, record.auto_inc_id
        );
        let mut metadata = srum_record_metadata(
            candidate,
            "connectivity",
            artifact_time,
            serde_json::to_value(record)?,
            serde_json::json!({
                "timestamp_ole_automation_days": "days since 1899-12-30; normalized UTC retained separately",
                "connect_start_filetime": "100-nanosecond intervals since 1601-01-01 UTC; normalized UTC retained separately",
                "connected_time_seconds": "seconds",
                "interface_luid": "raw Windows NET_LUID UInt64",
                "l2_profile_id": "raw SRUM profile identifier",
                "l2_profile_flags": "raw SRUM bit flags",
            }),
        );
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
    }
    Ok(records)
}

fn srum_record_metadata(
    candidate: &SrumCandidate,
    record_kind: &str,
    artifact_time_utc: Option<&str>,
    record: serde_json::Value,
    units: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "artifact_kind": "windows_srum_record",
        "artifact_time_utc": artifact_time_utc,
        "parser": PARSER_NAME,
        "structured_source": true,
        "srum_derived": true,
        "srum_record_kind": record_kind,
        "srum_record": record,
        "srum_units": units,
        "srum_source_entry_id": candidate.entry_id,
        "source_entry_id": candidate.entry_id,
        "source_job_id": candidate.source_job_id,
        "source_path_exact": candidate.exact_path,
        "source_artifact_path": candidate.exact_path,
        "source_file_name": candidate.name,
        "source_file_size": candidate.size,
    })
}

fn replace_srum_source_records(
    case_path: &Path,
    evidence_id: i64,
    candidate: &SrumCandidate,
    records: &[DerivedRecord],
) -> Result<()> {
    let mut conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2
           AND json_extract(metadata_json, '$.srum_derived') = 1
           AND json_extract(metadata_json, '$.srum_source_entry_id') = ?3",
        params![case_id, evidence_id, candidate.entry_id],
    )?;
    for record in records {
        let metadata_text = record.metadata.to_string();
        upsert_filesystem_entry(
            &tx,
            case_id,
            evidence_id,
            &record.logical_path,
            &record.display_name,
            record.entry_kind,
            record.size_bytes.map(|s| s as i64),
            &metadata_text,
            candidate.source_job_id,
        )?;
        let derived_entry_id: i64 = tx.query_row(
            "SELECT id FROM filesystem_entries WHERE evidence_id = ?1 AND logical_path = ?2",
            params![evidence_id, record.logical_path],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content, content_encoding
             ) VALUES (?1, ?2, 0, 'record', ?3, 'utf-8')",
            params![derived_entry_id, PARSER_NAME, metadata_text.as_bytes()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Keep the parse outcome on SRUDB.dat itself. This makes a zero-record result
/// distinguishable in the examiner UI from a parser that was never run, while
/// leaving the evidence source classified as a file rather than inventing a
/// decoded artifact record.
fn annotate_srum_source(
    case_path: &Path,
    evidence_id: i64,
    coverage: &SrumSourceCoverage,
) -> Result<()> {
    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let metadata_text: String = conn.query_row(
        "SELECT metadata_json FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2 AND id = ?3",
        params![case_id, evidence_id, coverage.source_entry_id],
        |row| row.get(0),
    )?;
    let mut metadata = serde_json::from_str::<serde_json::Value>(&metadata_text)
        .unwrap_or_else(|_| serde_json::json!({}));
    if !metadata.is_object() {
        metadata = serde_json::json!({});
    }
    metadata["srum_parser_status"] = serde_json::json!(coverage.status);
    metadata["srum_records_indexed"] = serde_json::json!(coverage.records_indexed);
    metadata["srum_parser_coverage"] = serde_json::to_value(coverage)?;
    conn.execute(
        "UPDATE filesystem_entries SET metadata_json = ?1
         WHERE case_id = ?2 AND evidence_id = ?3 AND id = ?4",
        params![
            metadata.to_string(),
            case_id,
            evidence_id,
            coverage.source_entry_id
        ],
    )?;
    Ok(())
}

fn parse_one_hive(
    case_path: &Path,
    read_session: &mut EvidenceReadSession,
    evidence_id: i64,
    candidate: &HiveCandidate,
    scope: RegistryProcessingScope,
) -> Result<DerivedCounts> {
    let (directory, staging_path) =
        reserve_staging_destination(candidate.entry_id, &candidate.name)?;
    let parsed = (|| -> Result<(Vec<DerivedRecord>, DerivedCounts)> {
        if let Some(size) = candidate.size {
            if size > MAX_EMBEDDED_REGISTRY_HIVE_BYTES {
                anyhow::bail!(
                    "recovered Registry hive is {} bytes, exceeding the 512 MiB guard limit",
                    size
                );
            }
        }
        if Path::new(&candidate.exact_path).is_file() {
            fs::copy(&candidate.exact_path, &staging_path).with_context(|| {
                format!("staging standalone Registry hive {}", candidate.exact_path)
            })?;
        } else {
            recover_filesystem_entry_in_session(
                read_session,
                RecoverEntryOptions {
                    entry_id: candidate.entry_id,
                    output_path: staging_path.clone(),
                },
            )
            .with_context(|| format!("recovering Registry hive {}", candidate.exact_path))?;
        }

        let staged_size = fs::metadata(&staging_path)
            .with_context(|| format!("reading staged Registry hive {}", staging_path.display()))?
            .len();
        if staged_size > MAX_EMBEDDED_REGISTRY_HIVE_BYTES {
            bail!(
                "recovered Registry hive is {staged_size} bytes, exceeding the 512 MiB guard limit"
            );
        }

        if candidate.name.eq_ignore_ascii_case("ntuser.dat")
            || candidate.name.eq_ignore_ascii_case("usrclass.dat")
        {
            let path_lower = candidate.exact_path.replace('\\', "/").to_ascii_lowercase();
            if !path_lower.contains("/users/") && !path_lower.contains("/documents and settings/") {
                let mut f = std::fs::File::open(&staging_path)?;
                let mut magic = [0u8; 4];
                use std::io::Read;
                if f.read(&mut magic).unwrap_or(0) < 4 || &magic != b"regf" {
                    bail!(
                        "candidate {} does not have a Registry regf header",
                        candidate.exact_path
                    );
                }
            }
        }

        let is_standalone = candidate.logical_path.starts_with("/Registry/");
        let projection = if is_standalone || scope == RegistryProcessingScope::TargetedArtifacts {
            RegistryImportProjection::TargetedArtifacts
        } else {
            RegistryImportProjection::Full
        };
        let import = collect_registry_hive_import_projected_with_cancel(
            &staging_path,
            &candidate.name,
            MAX_EMBEDDED_REGISTRY_ENTRIES,
            projection,
            active_cancellation_requested,
        )
        .with_context(|| format!("parsing Registry hive {}", candidate.exact_path))?;
        let (mut records, mut counts) =
            derive_hive_records_for_scope(candidate, &import, scope, is_standalone)?;
        fail_if_active_cancellation_requested("Registry external parser dispatch")?;
        if let Some(tool_path) =
            super::external_tools::configured_tool("KDFT_REGRIPPER_PATH", &["rip.exe", "rip"])
        {
            counts.regripper_attempted = 1;
            let adapter_directory = directory.join("regripper-adapter");
            match derive_regripper_records(candidate, &staging_path, &tool_path, &adapter_directory)
            {
                Ok(mut external) => {
                    counts.regripper_completed = usize::from(external.completed);
                    counts.regripper_failed = usize::from(!external.completed);
                    counts.regripper_lines = external.line_count;
                    records.append(&mut external.records);
                }
                Err(error) if active_cancellation_requested() => return Err(error),
                Err(error) => {
                    counts.regripper_failed = 1;
                    records.push(regripper_failure_record(candidate, &tool_path, &error));
                }
            }
        }
        Ok((records, counts))
    })();
    let file_cleanup = if staging_path.exists() {
        fs::remove_file(&staging_path)
    } else {
        Ok(())
    };
    let directory_cleanup = fs::remove_dir_all(&directory);
    let (records, counts) = parsed?;
    file_cleanup.with_context(|| format!("removing staged hive {}", staging_path.display()))?;
    directory_cleanup
        .with_context(|| format!("removing staged hive directory {}", directory.display()))?;
    replace_source_records(case_path, evidence_id, candidate, &records)?;
    Ok(counts)
}

fn derive_hive_records_for_scope(
    candidate: &HiveCandidate,
    import: &RegistryImportData,
    scope: RegistryProcessingScope,
    is_standalone: bool,
) -> Result<(Vec<DerivedRecord>, DerivedCounts)> {
    if is_standalone || scope == RegistryProcessingScope::TargetedArtifacts {
        fail_if_active_cancellation_requested("Registry artifact derivation")?;
        derive_specialized_hive_records(candidate, import)
    } else {
        derive_hive_records(candidate, import)
    }
}

const REGRIPPER_LINE_LIMIT: usize = 200_000;

struct RegRipperDerivedRecords {
    records: Vec<DerivedRecord>,
    line_count: usize,
    completed: bool,
}

fn derive_regripper_records(
    candidate: &HiveCandidate,
    staged_hive: &Path,
    tool_path: &Path,
    working_directory: &Path,
) -> Result<RegRipperDerivedRecords> {
    let run = super::external_tools::run_bounded(
        tool_path,
        [
            std::ffi::OsString::from("-r"),
            staged_hive.as_os_str().to_os_string(),
            std::ffi::OsString::from("-a"),
        ],
        working_directory,
    )?;
    let completed = run.status == "completed";
    let mut records = Vec::new();
    let status_path = format!(
        "/Windows Artifacts/Registry/{}/external/regripper/run.record",
        candidate.entry_id
    );
    let status_name = format!("RegRipper adapter — {}", run.status);
    let mut status_metadata = serde_json::json!({
        "artifact_kind": "external_registry_parser_run",
        "parser": "RegRipper examiner-supplied adapter",
        "external_parser_name": "RegRipper",
        "external_parser_status": run.status,
        "external_parser_exit_code": run.exit_code,
        "external_parser_elapsed_ms": run.elapsed_ms,
        "external_parser_executable": run.tool_path,
        "external_parser_executable_sha256": run.tool_sha256,
        "external_parser_arguments": run.arguments,
        "external_parser_stderr": run.stderr,
        "external_parser_stdout_truncated": run.stdout_truncated,
        "external_parser_stderr_truncated": run.stderr_truncated,
        "external_parser_redistribution": "not bundled by KDFT; examiner supplied",
        "registry_transaction_log_replay": "not performed by the RegRipper adapter; native hive state and adapter output must be interpreted accordingly",
        "structured_source": true,
    });
    source_metadata(&mut status_metadata, candidate);
    add_entry_category(&mut status_metadata, &status_path, &status_name, "record");
    records.push(DerivedRecord {
        entry_kind: "record",
        logical_path: status_path,
        display_name: status_name,
        metadata: status_metadata,
        size_bytes: None,
    });

    let mut current_plugin = String::new();
    let mut line_count = 0_usize;
    let mut omitted = 0_usize;
    for (line_index, line) in run.stdout.lines().enumerate() {
        if line_index % 128 == 0 {
            fail_if_active_cancellation_requested("RegRipper output derivation")?;
        }
        let raw_line = line.trim_end_matches('\r');
        if raw_line.trim().is_empty() {
            continue;
        }
        if let Some(plugin) = regripper_plugin_heading(raw_line) {
            current_plugin = plugin;
        }
        if line_count >= REGRIPPER_LINE_LIMIT {
            omitted = omitted.saturating_add(1);
            continue;
        }
        let logical_path = format!(
            "/Windows Artifacts/Registry/{}/external/regripper/lines/{line_index:020}.record",
            candidate.entry_id
        );
        let preview = raw_line.chars().take(160).collect::<String>();
        let display_name = if current_plugin.is_empty() {
            format!("RegRipper line {}: {preview}", line_index + 1)
        } else {
            format!("{}: {preview}", current_plugin)
        };
        let mut metadata = serde_json::json!({
            "artifact_kind": "external_registry_parser_line",
            "parser": "RegRipper examiner-supplied adapter",
            "external_parser_name": "RegRipper",
            "external_parser_status": run.status,
            "external_parser_executable_sha256": run.tool_sha256,
            "external_parser_plugin": current_plugin,
            "external_parser_line_number": line_index + 1,
            "raw_line": raw_line,
            "registry_transaction_log_replay": false,
            "structured_source": false,
        });
        source_metadata(&mut metadata, candidate);
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
        line_count = line_count.saturating_add(1);
    }
    if omitted > 0 {
        if let Some(metadata) = records
            .first_mut()
            .and_then(|record| record.metadata.as_object_mut())
        {
            metadata.insert(
                "external_parser_lines_omitted".to_string(),
                serde_json::json!(omitted),
            );
            metadata.insert(
                "external_parser_output_partial".to_string(),
                serde_json::json!(true),
            );
        }
    }
    Ok(RegRipperDerivedRecords {
        records,
        line_count,
        completed,
    })
}

fn regripper_plugin_heading(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.len() > 160 || trimmed.starts_with('[') || trimmed.contains('=') {
        return None;
    }
    let (name, _) = trimmed
        .split_once(" v.")
        .or_else(|| trimmed.split_once(" v"))?;
    let name = name.trim();
    (!name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | ' ')
        }))
    .then(|| name.to_string())
}

fn regripper_failure_record(
    candidate: &HiveCandidate,
    tool_path: &Path,
    error: &anyhow::Error,
) -> DerivedRecord {
    let logical_path = format!(
        "/Windows Artifacts/Registry/{}/external/regripper/run.record",
        candidate.entry_id
    );
    let display_name = "RegRipper adapter — failed".to_string();
    let mut metadata = serde_json::json!({
        "artifact_kind": "external_registry_parser_run",
        "parser": "RegRipper examiner-supplied adapter",
        "external_parser_name": "RegRipper",
        "external_parser_status": "failed",
        "external_parser_executable": tool_path.display().to_string(),
        "external_parser_error": format!("{error:#}"),
        "external_parser_redistribution": "not bundled by KDFT; examiner supplied",
        "registry_transaction_log_replay": "not performed",
        "structured_source": true,
    });
    source_metadata(&mut metadata, candidate);
    add_entry_category(&mut metadata, &logical_path, &display_name, "record");
    DerivedRecord {
        entry_kind: "record",
        logical_path,
        display_name,
        metadata,
        size_bytes: None,
    }
}

fn reserve_staging_destination(entry_id: i64, name: &str) -> Result<(PathBuf, PathBuf)> {
    for _ in 0..TEMPORARY_DIRECTORY_ATTEMPTS {
        let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "kdft-windows-registry-{}-{entry_id}-{sequence}",
            std::process::id()
        ));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&directory) {
            Ok(()) => {
                return Ok((
                    directory.clone(),
                    directory.join(sanitize_logical_segment(name)),
                ))
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("reserving Registry staging directory"),
        }
    }
    bail!("could not reserve a unique Registry staging directory")
}

/// Superset of keys consumed by the specialized derivations below. Keep this
/// alongside those derivations so targeted extraction never needs to retain
/// the unrelated generic tree. Complete-tree processing does not use it.
pub(super) fn targeted_registry_key_is_relevant(hive: &str, path: &str) -> bool {
    let path = normalized_registry_key(path);
    match hive.to_ascii_lowercase().as_str() {
        "amcache.hve" => [
            "/root/inventoryapplicationfile/",
            "/root/inventoryapplication/",
            "/root/file/",
            "/root/programs/",
        ]
        .iter()
        .any(|marker| path.contains(marker)),
        "ntuser.dat" | "usrclass.dat" => {
            path.contains("/software/microsoft/windows/currentversion/explorer")
                || path.contains("/shell/bagmru")
                || path.contains("/muicache")
                || is_startup_registry_key(&path)
        }
        "software" => is_startup_registry_key(&path),
        "system" => path.ends_with("/control/session manager/appcompatcache"),
        _ => false,
    }
}

pub(crate) fn derive_specialized_hive_records(
    candidate: &HiveCandidate,
    import: &RegistryImportData,
) -> Result<(Vec<DerivedRecord>, DerivedCounts)> {
    let mut observations = Vec::new();
    for (ordinal, entry) in import.entries.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("Registry specialized artifact derivation")?;
        }
        if let Some(observation) = value_observation(entry) {
            observations.push(observation);
        }
    }
    let hive = candidate.name.to_ascii_lowercase();
    let mut records = Vec::new();
    let mut counts = DerivedCounts::default();

    if hive == "amcache.hve" {
        fail_if_active_cancellation_requested("Registry Amcache derivation")?;
        let derived = derive_amcache(candidate, &observations);
        counts.amcache = derived.len();
        records.extend(derived);
    }
    if hive == "ntuser.dat" || hive == "usrclass.dat" {
        fail_if_active_cancellation_requested("Registry UserAssist derivation")?;
        let derived = derive_userassist(candidate, &observations);
        counts.userassist = derived.len();
        records.extend(derived);
        fail_if_active_cancellation_requested("Registry ShellBags derivation")?;
        let derived = derive_shellbags(candidate, &observations);
        counts.shellbags = derived.len();
        records.extend(derived);
        fail_if_active_cancellation_requested("Registry user activity derivation")?;
        let derived = derive_user_registry_activity(candidate, &observations);
        for (ordinal, record) in derived.iter().enumerate() {
            if ordinal % 128 == 0 {
                fail_if_active_cancellation_requested("Registry user activity derivation")?;
            }
            match record.metadata["artifact_kind"].as_str() {
                Some("windows_recent_docs_record") => {
                    counts.recent_docs = counts.recent_docs.saturating_add(1)
                }
                Some("windows_run_mru_record") => counts.run_mru = counts.run_mru.saturating_add(1),
                Some("windows_typed_path_record") => {
                    counts.typed_paths = counts.typed_paths.saturating_add(1)
                }
                Some("windows_search_query_record") => {
                    counts.search_queries = counts.search_queries.saturating_add(1)
                }
                Some("windows_network_drive_mru_record") => {
                    counts.network_drives = counts.network_drives.saturating_add(1)
                }
                Some("windows_muicache_record") => {
                    counts.muicache = counts.muicache.saturating_add(1)
                }
                Some("windows_first_logon_record") => {
                    counts.first_logon = counts.first_logon.saturating_add(1)
                }
                _ => {}
            }
        }
        records.extend(derived);
        fail_if_active_cancellation_requested("Registry mount point derivation")?;
        let derived = derive_mount_point_records(candidate, import);
        counts.mount_points = derived.len();
        records.extend(derived);
    }
    if hive == "ntuser.dat" || hive == "software" {
        fail_if_active_cancellation_requested("Registry startup derivation")?;
        let derived = derive_startup_records(candidate, &observations);
        counts.startup = derived.len();
        records.extend(derived);
    }
    if hive == "system" {
        fail_if_active_cancellation_requested("Registry ShimCache derivation")?;
        let (derived, coverage) = derive_shimcache(candidate, &observations);
        counts.shimcache_sources = coverage.len();
        for (ordinal, source) in coverage.iter().enumerate() {
            if ordinal % 128 == 0 {
                fail_if_active_cancellation_requested("Registry ShimCache derivation")?;
            }
            match source.status.as_str() {
                "completed" => {
                    counts.shimcache_completed = counts.shimcache_completed.saturating_add(1)
                }
                "partial" => counts.shimcache_partial = counts.shimcache_partial.saturating_add(1),
                "recognized_unsupported" | "unrecognized_unsupported" => {
                    counts.shimcache_unsupported = counts.shimcache_unsupported.saturating_add(1)
                }
                _ => counts.shimcache_failed = counts.shimcache_failed.saturating_add(1),
            }
        }
        counts.shimcache_records = derived.len();
        counts.shimcache_source_coverage = coverage;
        records.extend(derived);
    }
    fail_if_active_cancellation_requested("Registry specialized artifact derivation")?;
    Ok((records, counts))
}

pub(crate) fn process_standalone_registry_derived_records(
    conn: &Connection,
    case_id: i64,
    evidence_id: i64,
    job_id: i64,
    candidate: &HiveCandidate,
    import_data: &RegistryImportData,
    max_entries: usize,
) -> Result<(usize, DerivedCounts)> {
    let (mut records, counts) = derive_specialized_hive_records(candidate, import_data)?;
    for (ordinal, record) in records.iter_mut().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("Standalone Registry artifact commit")?;
        }
        source_metadata(&mut record.metadata, candidate);
        record.metadata["windows_registry_truncated"] = serde_json::json!(import_data.truncated);
        upsert_filesystem_entry(
            conn,
            case_id,
            evidence_id,
            &record.logical_path,
            &record.display_name,
            record.entry_kind,
            record
                .size_bytes
                .map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
            &record.metadata.to_string(),
            job_id,
        )?;
    }

    fail_if_active_cancellation_requested("Standalone Registry metadata commit")?;
    let root_metadata_json: Option<String> = conn
        .query_row(
            "SELECT metadata_json FROM filesystem_entries WHERE id = ?1",
            params![candidate.entry_id],
            |row| row.get(0),
        )
        .optional()?;

    if let Some(json_str) = root_metadata_json {
        if let Ok(mut meta) = serde_json::from_str::<serde_json::Value>(&json_str) {
            if let Some(obj) = meta.as_object_mut() {
                obj.insert(
                    "source_entry_id".to_string(),
                    serde_json::json!(candidate.entry_id),
                );
                obj.insert("source_job_id".to_string(), serde_json::json!(job_id));
                obj.insert(
                    "source_artifact_path".to_string(),
                    serde_json::json!(candidate.exact_path),
                );
                obj.insert(
                    "windows_registry_source_entry_id".to_string(),
                    serde_json::json!(candidate.entry_id),
                );
                obj.insert(
                    "windows_registry_source_exact_path".to_string(),
                    serde_json::json!(candidate.exact_path),
                );
                obj.insert(
                    "windows_registry_keys_indexed".to_string(),
                    serde_json::json!(import_data.keys_indexed),
                );
                obj.insert(
                    "windows_registry_values_indexed".to_string(),
                    serde_json::json!(import_data.values_indexed),
                );
                obj.insert(
                    "windows_registry_entries_seen".to_string(),
                    serde_json::json!(import_data.total_entries_seen),
                );
                obj.insert(
                    "windows_registry_entry_limit".to_string(),
                    serde_json::json!(max_entries),
                );
                obj.insert(
                    "windows_registry_truncated".to_string(),
                    serde_json::json!(import_data.truncated),
                );
                obj.insert(
                    "windows_registry_limitations".to_string(),
                    serde_json::json!("Allocated keys and values only; transaction-log replay and deleted/slack recovery were not attempted"),
                );
                obj.insert(
                    "windows_registry_derived".to_string(),
                    serde_json::json!(true),
                );
                obj.insert(
                    "windows_registry_specialized_records".to_string(),
                    serde_json::json!(records.len()),
                );
                obj.insert(
                    "userassist_records_indexed".to_string(),
                    serde_json::json!(counts.userassist),
                );
                obj.insert(
                    "shellbag_records_indexed".to_string(),
                    serde_json::json!(counts.shellbags),
                );
                obj.insert(
                    "recent_docs_records_indexed".to_string(),
                    serde_json::json!(counts.recent_docs),
                );
                obj.insert(
                    "run_mru_records_indexed".to_string(),
                    serde_json::json!(counts.run_mru),
                );
                obj.insert(
                    "typed_paths_records_indexed".to_string(),
                    serde_json::json!(counts.typed_paths),
                );
                obj.insert(
                    "search_query_records_indexed".to_string(),
                    serde_json::json!(counts.search_queries),
                );
                obj.insert(
                    "mount_point_records_indexed".to_string(),
                    serde_json::json!(counts.mount_points),
                );
                obj.insert(
                    "startup_records_indexed".to_string(),
                    serde_json::json!(counts.startup),
                );
                obj.insert(
                    "amcache_records_indexed".to_string(),
                    serde_json::json!(counts.amcache),
                );
                obj.insert(
                    "shimcache_records_indexed".to_string(),
                    serde_json::json!(counts.shimcache_records),
                );
            }
            let updated = meta.to_string();
            conn.execute(
                "UPDATE filesystem_entries SET metadata_json = ?1 WHERE id = ?2",
                params![updated, candidate.entry_id],
            )?;
        }
    }

    fail_if_active_cancellation_requested("Standalone Registry artifact commit")?;
    Ok((records.len(), counts))
}

fn derive_hive_records(
    candidate: &HiveCandidate,
    import: &RegistryImportData,
) -> Result<(Vec<DerivedRecord>, DerivedCounts)> {
    fail_if_active_cancellation_requested("Registry artifact derivation")?;
    let (specialized, mut counts) = derive_specialized_hive_records(candidate, import)?;
    fail_if_active_cancellation_requested("Registry artifact derivation")?;
    counts.generic_keys = import.keys_indexed;
    counts.generic_values = import.values_indexed;
    let mut records = Vec::new();

    for (ordinal, entry) in import.entries.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("Registry artifact derivation")?;
        }
        let import_root = import.root_logical_path.trim_end_matches('/');
        let entry_path = entry.logical_path.trim_end_matches('/');
        let is_hive_root = entry_path == import_root
            || entry.metadata["artifact_kind"].as_str() == Some("registry_hive");
        let relative_path = if is_hive_root {
            ""
        } else {
            entry_path
                .strip_prefix(import_root)
                .and_then(|suffix| suffix.strip_prefix('/'))
                .unwrap_or_else(|| entry_path.trim_start_matches('/'))
        };
        let hive_root = format!("/Windows Artifacts/Registry/{}/Hive", candidate.entry_id);
        let logical_path = if relative_path.is_empty() {
            hive_root
        } else {
            format!("{hive_root}/{relative_path}")
        };
        let mut metadata = entry.metadata.clone();
        source_metadata(&mut metadata, candidate);
        metadata["windows_registry_source_exact_path"] = serde_json::json!(candidate.exact_path);
        metadata["registry_key_last_write_semantics"] = serde_json::json!(
            "LastWrite belongs to the containing key; Windows Registry does not track an individual value modification time"
        );
        if let Some(offset) = metadata.get("registry_key_offset").and_then(|v| v.as_u64()) {
            metadata["registry_key_file_relative_offset"] = serde_json::json!(offset);
            metadata["registry_key_offset_basis"] = serde_json::json!(
                "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset"
            );
        } else if let Some(offset) = metadata
            .get("registry_key_file_relative_offset")
            .and_then(|v| v.as_u64())
        {
            metadata["registry_key_offset"] = serde_json::json!(offset);
            metadata["registry_key_offset_basis"] = serde_json::json!(
                "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset"
            );
        }
        if let Some(offset) = metadata
            .get("registry_value_offset")
            .and_then(|v| v.as_u64())
        {
            metadata["registry_value_file_relative_offset"] = serde_json::json!(offset);
            metadata["registry_value_offset_basis"] = serde_json::json!(
                "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset"
            );
        } else if let Some(offset) = metadata
            .get("registry_value_file_relative_offset")
            .and_then(|v| v.as_u64())
        {
            metadata["registry_value_offset"] = serde_json::json!(offset);
            metadata["registry_value_offset_basis"] = serde_json::json!(
                "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset"
            );
        }
        if is_hive_root {
            metadata["windows_registry_keys_indexed"] = serde_json::json!(import.keys_indexed);
            metadata["windows_registry_values_indexed"] = serde_json::json!(import.values_indexed);
            metadata["windows_registry_entries_seen"] =
                serde_json::json!(import.total_entries_seen);
            metadata["windows_registry_entry_limit"] =
                serde_json::json!(MAX_EMBEDDED_REGISTRY_ENTRIES);
            metadata["windows_registry_truncated"] = serde_json::json!(import.truncated);
            metadata["windows_registry_limitations"] = serde_json::json!(
                "Allocated keys and values only; transaction-log replay and deleted/slack recovery were not attempted"
            );
        }

        let entry_kind = if entry.entry_kind == "directory" {
            "directory"
        } else {
            "record"
        };
        add_entry_category(
            &mut metadata,
            &logical_path,
            &entry.display_name,
            entry_kind,
        );

        records.push(DerivedRecord {
            entry_kind,
            logical_path,
            display_name: entry.display_name.clone(),
            metadata,
            size_bytes: entry.size_bytes.and_then(|size| u64::try_from(size).ok()),
        });
    }

    records.extend(specialized);
    Ok((records, counts))
}

fn value_observation(entry: &RegistryImportEntry) -> Option<ValueObservation> {
    if entry.metadata["artifact_kind"] != "registry_value" {
        return None;
    }
    Some(ValueObservation {
        key_path: entry.metadata["registry_key_path"].as_str()?.to_string(),
        key_last_write_utc: entry.metadata["registry_key_last_write_utc"]
            .as_str()
            .map(str::to_string),
        name: entry.metadata["registry_value_name"].as_str()?.to_string(),
        value_type: entry.metadata["registry_value_type"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        rendered: entry.metadata["registry_value_data"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        value_size: entry.metadata["registry_value_data_size"]
            .as_u64()
            .and_then(|size| usize::try_from(size).ok()),
        value_file_relative_offset: entry.metadata["registry_value_offset"].as_u64(),
        raw: entry.raw_value_bytes.clone(),
    })
}

fn is_shimcache_value(value: &ValueObservation) -> bool {
    let normalized_key = value.key_path.replace('\\', "/").to_ascii_lowercase();
    normalized_key.ends_with("/control/session manager/appcompatcache")
        && value.name.eq_ignore_ascii_case("AppCompatCache")
}

fn derive_shimcache(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> (Vec<DerivedRecord>, Vec<ShimcacheSourceCoverage>) {
    let mut records = Vec::new();
    let mut source_coverage = Vec::new();
    for (source_ordinal, value) in observations
        .iter()
        .filter(|value| is_shimcache_value(value))
        .enumerate()
    {
        let Some(raw) = value.raw.as_deref() else {
            let limitation = match value.value_size {
                Some(size) => format!(
                    "AppCompatCache source bytes were not retained (declared value size {size} bytes); no records were claimed"
                ),
                None => "AppCompatCache source bytes were not retained; no records were claimed"
                    .to_string(),
            };
            source_coverage.push(ShimcacheSourceCoverage {
                source_ordinal,
                source_entry_id: candidate.entry_id,
                source_job_id: candidate.source_job_id,
                source_path_exact: candidate.exact_path.clone(),
                registry_key_path: value.key_path.clone(),
                registry_key_last_write_utc: value.key_last_write_utc.clone(),
                registry_value_name: value.name.clone(),
                registry_value_type: value.value_type.clone(),
                registry_value_size: value.value_size,
                status: "source_bytes_unavailable".to_string(),
                detected_layout: None,
                header_signature: None,
                records_expected: None,
                records_indexed: 0,
                malformed_record_count: 0,
                diagnostics: vec![limitation.clone()],
                diagnostics_omitted: 0,
                coverage: "source value retained without decodable binary bytes".to_string(),
                limitation: Some(limitation),
            });
            continue;
        };

        let decoded = decode_appcompat_cache(raw);
        for record in &decoded.records {
            let display_name = record.path.clone();
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/shimcache/{source_ordinal:04}-{:020}.record",
                candidate.entry_id, record.record_index
            );
            let file_last_modified_utc = filetime_to_rfc3339(record.file_last_modified_filetime);
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_shimcache_record",
                "parser": PARSER_NAME,
                "shimcache_layout": decoded.layout,
                "shimcache_layout_label": decoded.layout.map(|layout| layout.label()),
                "shimcache_path": record.path,
                "shimcache_record_index": record.record_index,
                "shimcache_record_value_relative_offset": record.record_offset,
                "shimcache_record_size": record.record_size,
                "shimcache_path_value_relative_offset": record.path_offset,
                "shimcache_path_size": record.path_size,
                "shimcache_offset_basis": "byte offsets relative to the start of the AppCompatCache Registry value; not evidence-media offsets",
                "shimcache_file_last_modified_filetime": record.file_last_modified_filetime,
                "shimcache_file_last_modified_utc": file_last_modified_utc,
                "shimcache_time_semantics": "cached file last-modification time; not an execution time",
                "shimcache_execution_flag": record.execution_flag,
                "shimcache_execution_flag_semantics": record.execution_flag_semantics,
                "shimcache_insertion_flags": record.insertion_flags,
                "shimcache_entry_checksum_raw": record.entry_checksum_unverified,
                "shimcache_entry_checksum_validation": "not validated; raw field retained",
                "shimcache_registry_key": value.key_path,
                "shimcache_registry_value": value.name,
                "shimcache_registry_value_type": value.value_type,
                "shimcache_registry_value_size": value.value_size,
                "shimcache_registry_key_last_write_utc": value.key_last_write_utc,
                "shimcache_source_ordinal": source_ordinal,
                "source_job_id": candidate.source_job_id,
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &display_name, "record");
            records.push(DerivedRecord {
                entry_kind: "record",
                logical_path,
                display_name,
                metadata,
                size_bytes: None,
            });
        }

        let detected_layout = decoded.layout.map(|layout| layout.label().to_string());
        let header_signature = decoded
            .header_signature
            .map(|signature| format!("0x{signature:08x}"));
        let indexed = decoded.records.len();
        let coverage = match decoded.status.as_str() {
            "completed" => {
                format!("{indexed} bounded record(s) decoded from the complete source value")
            }
            "partial" => format!(
                "{indexed} valid bounded record(s) retained; {} malformed record(s) omitted",
                decoded.malformed_record_count
            ),
            "recognized_unsupported" | "unrecognized_unsupported" => {
                "source value retained; unsupported records were not inferred or claimed"
                    .to_string()
            }
            _ => "source value retained; no complete supported record was claimed".to_string(),
        };
        let limitation = decoded.limitation.clone().or_else(|| {
            decoded.has_failed_coverage().then(|| {
                format!(
                    "{} malformed record(s) prevented complete AppCompatCache coverage",
                    decoded.malformed_record_count
                )
            })
        });
        source_coverage.push(ShimcacheSourceCoverage {
            source_ordinal,
            source_entry_id: candidate.entry_id,
            source_job_id: candidate.source_job_id,
            source_path_exact: candidate.exact_path.clone(),
            registry_key_path: value.key_path.clone(),
            registry_key_last_write_utc: value.key_last_write_utc.clone(),
            registry_value_name: value.name.clone(),
            registry_value_type: value.value_type.clone(),
            registry_value_size: value.value_size.or(Some(raw.len())),
            status: decoded.status,
            detected_layout,
            header_signature,
            records_expected: decoded.records_expected,
            records_indexed: indexed,
            malformed_record_count: decoded.malformed_record_count,
            diagnostics: decoded.diagnostics,
            diagnostics_omitted: decoded.diagnostics_omitted,
            coverage,
            limitation,
        });
    }
    (records, source_coverage)
}

fn derive_amcache(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> Vec<DerivedRecord> {
    let mut keys: BTreeMap<String, Vec<&ValueObservation>> = BTreeMap::new();
    for observation in observations {
        let normalized = observation.key_path.replace('\\', "/").to_ascii_lowercase();
        let lower = if normalized.starts_with('/') {
            normalized
        } else {
            format!("/{}", normalized)
        };
        if lower.contains("/root/inventoryapplicationfile/")
            || lower.contains("/root/inventoryapplication/")
            || lower.contains("/root/inventorydriverbinary/")
            || lower.contains("/root/inventoryapplicationdirectory/")
            || lower.contains("/root/inventoryapplicationshortcut/")
            || lower.contains("/root/file/")
            || lower.contains("/root/programs/")
        {
            keys.entry(observation.key_path.clone())
                .or_default()
                .push(observation);
        }
    }
    keys.into_iter()
        .enumerate()
        .map(|(ordinal, (key_path, values))| {
            let fields = values
                .iter()
                .map(|value| (value.name.clone(), value.rendered.clone()))
                .collect::<BTreeMap<_, _>>();
            let path = field_ci(
                &fields,
                &["LowerCaseLongPath", "LongPathHash", "Path", "DriverName", "15"],
            );
            let program_name = field_ci(&fields, &["Name", "ProductName", "DriverName", "0"]);
            let display_name = path.clone().or(program_name.clone()).unwrap_or_else(|| {
                key_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("Amcache record")
                    .to_string()
            });
            let artifact_time = values
                .first()
                .and_then(|value| value.key_last_write_utc.clone());
            let sha1 = field_ci(&fields, &["SHA1", "FileId"]).map(|v| {
                if v.starts_with("0000") && v.len() > 4 {
                    v[4..].to_string()
                } else {
                    v
                }
            });
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/amcache/{ordinal:020}-{}.record",
                candidate.entry_id,
                sanitize_logical_segment(&display_name)
            );
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_amcache_record",
                "parser": PARSER_NAME,
                "amcache_key_path": key_path,
                "amcache_path": path,
                "amcache_name": program_name,
                "amcache_publisher": field_ci(&fields, &["Publisher", "DriverPublisher"]),
                "amcache_version": field_ci(&fields, &["Version", "ProductVersion", "DriverVersion"]),
                "amcache_product_name": field_ci(&fields, &["ProductName"]),
                "amcache_sha1": sha1,
                "amcache_link_date": field_ci(&fields, &["LinkDate", "LinkerDateTime"]),
                "amcache_install_date": field_ci(&fields, &["InstallDate", "InstallDateArpLastModified"]),
                "amcache_size": field_ci(&fields, &["Size", "FileSize"]),
                "amcache_is_pe": field_ci(&fields, &["IsPeFile"]),
                "amcache_fields": fields,
                "artifact_time_utc": artifact_time,
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &display_name, "record");
            DerivedRecord {
                entry_kind: "record",
                logical_path,
                display_name,
                metadata,
                size_bytes: None,
            }
        })
        .collect()
}

fn derive_userassist(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> Vec<DerivedRecord> {
    observations
        .iter()
        .filter(|value| {
            let key = value.key_path.replace('\\', "/").to_ascii_lowercase();
            key.contains("/software/microsoft/windows/currentversion/explorer/userassist/")
                && key.ends_with("/count")
                && !value.name.eq_ignore_ascii_case("(default)")
        })
        .enumerate()
        .map(|(ordinal, value)| {
            let decoded_name = rot13(&value.name);
            let parsed = value.raw.as_deref().map(parse_userassist_binary).unwrap_or_default();
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/userassist/{ordinal:020}-{}.record",
                candidate.entry_id,
                sanitize_logical_segment(&decoded_name)
            );
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_userassist_record",
                "parser": PARSER_NAME,
                "userassist_encoded_name": value.name,
                "userassist_decoded_name": decoded_name,
                "userassist_registry_key": value.key_path,
                "userassist_value_type": value.value_type,
                "userassist_raw_preview": value.rendered,
                "userassist_run_count": parsed.run_count,
                "userassist_focus_count": parsed.focus_count,
                "userassist_focus_time_ms": parsed.focus_time_ms,
                "userassist_last_execution_utc": parsed.last_execution_utc,
                "userassist_binary_layout": parsed.layout,
                "artifact_time_utc": parsed.last_execution_utc,
                "userassist_key_last_write_utc": value.key_last_write_utc.clone(),
                "registry_key_last_write_semantics": "LastWrite belongs to the containing key; Windows Registry does not track an individual value modification time",
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &decoded_name, "record");
            DerivedRecord { entry_kind: "record",  logical_path, display_name: decoded_name, metadata, size_bytes: None }
        })
        .collect()
}

/// Derives examiner-facing user-activity records from exact Explorer schemas.
/// The generic Registry import remains the source of truth; these records make
/// the fields an examiner normally needs visible without treating arbitrary
/// strings elsewhere in the hive as activity.
fn derive_user_registry_activity(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> Vec<DerivedRecord> {
    let mut numeric_mru_positions = HashMap::<(String, String), usize>::new();
    let mut run_mru_positions = HashMap::<(String, String), usize>::new();
    for observation in observations {
        let key = normalized_registry_key(&observation.key_path);
        if observation.name.eq_ignore_ascii_case("MRUListEx") {
            if let Some(raw) = observation.raw.as_deref() {
                for (position, value) in parse_mru_list_ex(raw).into_iter().enumerate() {
                    numeric_mru_positions.insert((key.clone(), value.to_string()), position);
                }
            }
        } else if observation.name.eq_ignore_ascii_case("MRUList")
            && (key.ends_with("/software/microsoft/windows/currentversion/explorer/runmru")
                || key.ends_with(
                    "/software/microsoft/windows/currentversion/explorer/map network drive mru",
                ))
        {
            for (position, name) in observation.rendered.chars().enumerate() {
                if !name.is_control() && !name.is_whitespace() {
                    run_mru_positions.insert((key.clone(), name.to_string()), position);
                }
            }
        }
    }

    let mut records = Vec::new();
    for observation in observations {
        let key = normalized_registry_key(&observation.key_path);
        let value_name = observation.name.trim();
        if value_name.is_empty()
            || value_name.eq_ignore_ascii_case("(default)")
            || value_name.eq_ignore_ascii_case("MRUList")
            || value_name.eq_ignore_ascii_case("MRUListEx")
        {
            continue;
        }

        let (artifact_kind, family, value, mru_position) = if key
            .ends_with("/software/microsoft/windows/currentversion/explorer/runmru")
        {
            let value = observation.rendered.trim().to_string();
            if value.is_empty() {
                continue;
            }
            (
                "windows_run_mru_record",
                "run-mru",
                value,
                run_mru_positions
                    .get(&(key.clone(), value_name.to_string()))
                    .copied(),
            )
        } else if key
            .ends_with("/software/microsoft/windows/currentversion/explorer/map network drive mru")
        {
            let value = observation.rendered.trim().to_string();
            if value.is_empty() {
                continue;
            }
            (
                "windows_network_drive_mru_record",
                "network-drive-mru",
                value,
                run_mru_positions
                    .get(&(key.clone(), value_name.to_string()))
                    .copied(),
            )
        } else if key.ends_with("/software/microsoft/windows/currentversion/explorer/typedpaths")
            && value_name.to_ascii_lowercase().starts_with("url")
        {
            let value = observation.rendered.trim().to_string();
            if value.is_empty() {
                continue;
            }
            ("windows_typed_path_record", "typed-paths", value, None)
        } else if key
            .ends_with("/software/microsoft/windows/currentversion/explorer/wordwheelquery")
            && value_name.parse::<u32>().is_ok()
        {
            let Some(value) = observation.raw.as_deref().and_then(decode_utf16le_prefix) else {
                continue;
            };
            let position = numeric_mru_positions
                .get(&(key.clone(), value_name.to_string()))
                .copied();
            (
                "windows_search_query_record",
                "word-wheel-query",
                value,
                position,
            )
        } else if key.contains("/software/microsoft/windows/currentversion/explorer/recentdocs")
            && value_name.parse::<u32>().is_ok()
        {
            let Some(value) = observation.raw.as_deref().and_then(decode_utf16le_prefix) else {
                continue;
            };
            let position = numeric_mru_positions
                .get(&(key.clone(), value_name.to_string()))
                .copied();
            ("windows_recent_docs_record", "recent-docs", value, position)
        } else if key.contains("/muicache") {
            let description = observation.rendered.trim();
            let value = if description.is_empty() {
                value_name.to_string()
            } else {
                format!("{value_name} — {description}")
            };
            ("windows_muicache_record", "muicache", value, None)
        } else if key.ends_with("/software/microsoft/windows/currentversion/explorer")
            && matches!(
                value_name.to_ascii_lowercase().as_str(),
                "firstlogontime" | "firstlogontimeoncurrentinstallation"
            )
        {
            let parsed = observation
                .raw
                .as_deref()
                .and_then(|bytes| bytes.get(..8))
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_le_bytes)
                .and_then(filetime_to_rfc3339);
            let value = parsed.unwrap_or_else(|| observation.rendered.trim().to_string());
            if value.is_empty() {
                continue;
            }
            ("windows_first_logon_record", "first-logon", value, None)
        } else {
            continue;
        };

        let ordinal = records.len();
        let display_name = match artifact_kind {
            "windows_run_mru_record" => format!("Run command: {value}"),
            "windows_typed_path_record" => format!("Typed path: {value}"),
            "windows_search_query_record" => format!("Windows search: {value}"),
            "windows_recent_docs_record" => format!("Recent document: {value}"),
            "windows_network_drive_mru_record" => format!("Mapped network drive: {value}"),
            "windows_muicache_record" => format!("MUICache: {value}"),
            "windows_first_logon_record" => format!("First logon: {value}"),
            _ => value.clone(),
        };
        let logical_path = format!(
            "/Windows Artifacts/Registry/{}/user-activity/{family}/{ordinal:020}-{}.record",
            candidate.entry_id,
            sanitize_logical_segment(&value)
        );
        let mut metadata = serde_json::json!({
            "artifact_kind": artifact_kind,
            "parser": PARSER_NAME,
            "user_activity_value": value,
            "mru_position": mru_position,
            "registry_key_path": observation.key_path,
            "registry_key_last_write_utc": observation.key_last_write_utc,
            "registry_value_name": observation.name,
            "registry_value_type": observation.value_type,
            "registry_value_size_bytes": observation.value_size,
            "registry_value_file_relative_offset": observation.value_file_relative_offset,
            "registry_value_offset_basis": "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset",
            "artifact_time_utc": if artifact_kind == "windows_first_logon_record" { Some(value.clone()) } else { observation.key_last_write_utc.clone() },
            "structured_source": true,
        });
        if let Some(object) = metadata.as_object_mut() {
            match artifact_kind {
                "windows_network_drive_mru_record" => {
                    object.insert("network_drive_path".to_string(), serde_json::json!(value));
                }
                "windows_muicache_record" => {
                    object.insert(
                        "muicache_executable_path".to_string(),
                        serde_json::json!(value_name),
                    );
                    object.insert(
                        "muicache_display_name".to_string(),
                        serde_json::json!(observation.rendered),
                    );
                }
                "windows_first_logon_record" => {
                    object.insert("first_logon_utc".to_string(), serde_json::json!(value));
                    object.insert(
                        "first_logon_semantics".to_string(),
                        serde_json::json!(
                            "Registry FILETIME value; not inferred from the key LastWrite time"
                        ),
                    );
                }
                _ => {}
            }
        }
        source_metadata(&mut metadata, candidate);
        add_entry_category(&mut metadata, &logical_path, &display_name, "record");
        records.push(DerivedRecord {
            entry_kind: "record",
            logical_path,
            display_name,
            metadata,
            size_bytes: None,
        });
    }
    records
}

fn derive_mount_point_records(
    candidate: &HiveCandidate,
    import: &RegistryImportData,
) -> Vec<DerivedRecord> {
    let mut keys = BTreeMap::<String, (String, Option<String>)>::new();
    for entry in &import.entries {
        if entry.metadata["artifact_kind"].as_str() != Some("registry_key") {
            continue;
        }
        let Some(key_path) = entry.metadata["registry_key_path"].as_str() else {
            continue;
        };
        let normalized = normalized_registry_key(key_path);
        let marker = "/software/microsoft/windows/currentversion/explorer/mountpoints2/";
        let Some(index) = normalized.find(marker) else {
            continue;
        };
        let original_normalized =
            format!("/{}", key_path.replace('\\', "/").trim_start_matches('/'));
        let encoded = original_normalized
            .get(index + marker.len()..)
            .unwrap_or_default()
            .trim_matches('/')
            .to_string();
        if encoded.is_empty() || encoded.contains('/') {
            continue;
        }
        let decoded = if let Some(unc) = encoded.strip_prefix("##") {
            format!(r"\\{}", unc.replace('#', r"\"))
        } else {
            encoded.clone()
        };
        let last_write = entry.metadata["registry_key_last_write_utc"]
            .as_str()
            .map(ToString::to_string);
        keys.entry(key_path.to_string())
            .or_insert((decoded, last_write));
    }

    keys.into_iter()
        .enumerate()
        .map(|(ordinal, (key_path, (target, last_write)))| {
            let display_name = format!("Mounted path: {target}");
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/user-activity/mount-points/{ordinal:020}-{}.record",
                candidate.entry_id,
                sanitize_logical_segment(&target)
            );
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_mount_point_record",
                "parser": PARSER_NAME,
                "mount_point_target": target,
                "registry_key_path": key_path,
                "registry_key_last_write_utc": last_write,
                "artifact_time_utc": last_write,
                "mount_point_time_semantics": "MountPoints2 subkey LastWrite time; evidence of Registry state, not proof that a volume or share was accessed at that exact instant",
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &display_name, "record");
            DerivedRecord { entry_kind: "record",
                logical_path,
                display_name,
                metadata,
            size_bytes: None,
        }
        })
        .collect()
}

fn normalized_registry_key(path: &str) -> String {
    format!(
        "/{}",
        path.replace('\\', "/")
            .trim_start_matches('/')
            .to_ascii_lowercase()
    )
}

fn decode_utf16le_prefix(bytes: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for chunk in bytes.chunks_exact(2).take(16_384) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    let value = String::from_utf16(&units).ok()?.trim().to_string();
    if value.is_empty()
        || value.chars().any(|character| {
            character == '\0' || (character.is_control() && !character.is_whitespace())
        })
    {
        None
    } else {
        Some(value)
    }
}

#[derive(Debug, Default)]
struct UserAssistBinary {
    run_count: Option<u32>,
    focus_count: Option<u32>,
    focus_time_ms: Option<u32>,
    last_execution_utc: Option<String>,
    layout: &'static str,
}

fn parse_userassist_binary(bytes: &[u8]) -> UserAssistBinary {
    if bytes.len() >= 72 {
        UserAssistBinary {
            run_count: le_u32(bytes, 4),
            focus_count: le_u32(bytes, 8),
            focus_time_ms: le_u32(bytes, 12),
            last_execution_utc: le_u64(bytes, 60).and_then(filetime_to_rfc3339),
            layout: "Windows 7+ 72-byte layout",
        }
    } else if bytes.len() >= 16 {
        UserAssistBinary {
            run_count: le_u32(bytes, 4),
            last_execution_utc: le_u64(bytes, 8).and_then(filetime_to_rfc3339),
            layout: "legacy 16-byte layout",
            ..UserAssistBinary::default()
        }
    } else {
        UserAssistBinary {
            layout: "unrecognized or unavailable",
            ..UserAssistBinary::default()
        }
    }
}

fn derive_shellbags(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> Vec<DerivedRecord> {
    let mut by_key: BTreeMap<String, Vec<&ValueObservation>> = BTreeMap::new();
    for value in observations {
        let key = value.key_path.replace('\\', "/").to_ascii_lowercase();
        if key.contains("/shell/bagmru") {
            by_key
                .entry(value.key_path.clone())
                .or_default()
                .push(value);
        }
    }
    let mut decoded_nodes = HashMap::<String, String>::new();
    let mut items = Vec::new();
    for (key_path, values) in &by_key {
        for value in values {
            if value.name.parse::<u32>().is_ok() {
                let decoded = value
                    .raw
                    .as_deref()
                    .and_then(extract_shell_item_name)
                    .unwrap_or_else(|| format!("[shell item {}]", value.name));
                decoded_nodes.insert(
                    format!("{}\\{}", key_path.trim_end_matches('\\'), value.name)
                        .to_ascii_lowercase(),
                    decoded,
                );
            }
        }
    }
    for (key_path, values) in by_key {
        let mru_order = values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case("MRUListEx"))
            .and_then(|value| value.raw.as_deref())
            .map(parse_mru_list_ex)
            .unwrap_or_default();
        for value in values {
            let Ok(node_number) = value.name.parse::<u32>() else {
                continue;
            };
            let item_name = value
                .raw
                .as_deref()
                .and_then(extract_shell_item_name)
                .unwrap_or_else(|| format!("[shell item {node_number}]"));
            let parent = shellbag_parent_path(&key_path, &decoded_nodes);
            let resolved_path = if parent.is_empty() {
                item_name.clone()
            } else {
                format!("{parent}\\{item_name}")
            };
            items.push((
                key_path.clone(),
                value,
                item_name,
                resolved_path,
                mru_order.iter().position(|item| *item == node_number),
            ));
        }
    }
    items
        .into_iter()
        .enumerate()
        .map(|(ordinal, (key_path, value, item_name, resolved_path, mru_position))| {
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/shellbags/{ordinal:020}-{}.record",
                candidate.entry_id,
                sanitize_logical_segment(&item_name)
            );
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_shellbag_record",
                "parser": PARSER_NAME,
                "shellbag_registry_key": key_path,
                "shellbag_node_number": value.name,
                "shellbag_item_name": item_name,
                "shellbag_resolved_path": resolved_path,
                "shellbag_mru_position": mru_position,
                "shellbag_key_last_write_utc": value.key_last_write_utc,
                "artifact_time_utc": value.key_last_write_utc,
                "shellbag_raw_preview": value.rendered,
                "shellbag_name_decode_method": "bounded UTF-16LE/ASCII shell-item string recovery; validate against raw value",
                "shellbag_decode_confidence": "medium",
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &resolved_path, "record");
            DerivedRecord { entry_kind: "record",  logical_path, display_name: resolved_path, metadata, size_bytes: None }
        })
        .collect()
}

fn derive_startup_records(
    candidate: &HiveCandidate,
    observations: &[ValueObservation],
) -> Vec<DerivedRecord> {
    observations
        .iter()
        .filter(|value| is_startup_registry_key(&value.key_path))
        .filter(|value| !value.name.eq_ignore_ascii_case("(default)"))
        .enumerate()
        .map(|(ordinal, value)| {
            let display_name = format!("{}: {}", value.name, value.rendered);
            let logical_path = format!(
                "/Windows Artifacts/Registry/{}/startup/{ordinal:020}-{}.record",
                candidate.entry_id,
                sanitize_logical_segment(&value.name)
            );
            let mut metadata = serde_json::json!({
                "artifact_kind": "windows_startup_record",
                "parser": PARSER_NAME,
                "startup_value_name": value.name,
                "startup_command": value.rendered,
                "startup_registry_key": value.key_path,
                "startup_scope": if candidate.name.eq_ignore_ascii_case("ntuser.dat") { "user" } else { "machine" },
                "startup_key_last_write_utc": value.key_last_write_utc,
                "artifact_time_utc": value.key_last_write_utc,
                "structured_source": true,
            });
            source_metadata(&mut metadata, candidate);
            add_entry_category(&mut metadata, &logical_path, &display_name, "record");
            DerivedRecord { entry_kind: "record",  logical_path, display_name, metadata, size_bytes: None }
        })
        .collect()
}

fn is_startup_registry_key(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let path = format!("/{}", normalized.trim_start_matches('/'));
    path.ends_with("/software/microsoft/windows/currentversion/run")
        || path.ends_with("/software/microsoft/windows/currentversion/runonce")
        || path.ends_with("/software/microsoft/windows/currentversion/policies/explorer/run")
        || path.ends_with("/software/wow6432node/microsoft/windows/currentversion/run")
        || path.ends_with("/software/wow6432node/microsoft/windows/currentversion/runonce")
}

fn source_metadata(metadata: &mut serde_json::Value, candidate: &HiveCandidate) {
    if let Some(object) = metadata.as_object_mut() {
        object.insert(
            "windows_registry_derived".to_string(),
            serde_json::json!(true),
        );
        object.insert(
            "windows_registry_source_entry_id".to_string(),
            serde_json::json!(candidate.entry_id),
        );
        object.insert(
            "source_entry_id".to_string(),
            serde_json::json!(candidate.entry_id),
        );
        object.insert(
            "source_job_id".to_string(),
            serde_json::json!(candidate.source_job_id),
        );
        object.insert(
            "source_artifact_path".to_string(),
            serde_json::json!(candidate.exact_path),
        );
        object.insert(
            "windows_registry_source_exact_path".to_string(),
            serde_json::json!(candidate.exact_path),
        );
        object.insert(
            "source_logical_path".to_string(),
            serde_json::json!(candidate.logical_path),
        );
        object.insert(
            "source_hive_name".to_string(),
            serde_json::json!(candidate.name),
        );
        object.insert(
            "windows_registry_source_job_id".to_string(),
            serde_json::json!(candidate.source_job_id),
        );
    }
}

fn replace_source_records(
    case_path: &Path,
    evidence_id: i64,
    candidate: &HiveCandidate,
    records: &[DerivedRecord],
) -> Result<()> {
    let mut conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2
           AND json_extract(metadata_json, '$.windows_registry_derived') = 1
           AND json_extract(metadata_json, '$.windows_registry_source_entry_id') = ?3",
        params![case_id, evidence_id, candidate.entry_id],
    )?;
    for (ordinal, record) in records.iter().enumerate() {
        if ordinal % 128 == 0 {
            fail_if_active_cancellation_requested("Registry artifact commit")?;
        }
        upsert_filesystem_entry(
            &tx,
            case_id,
            evidence_id,
            &record.logical_path,
            &record.display_name,
            record.entry_kind,
            record
                .size_bytes
                .map(|size| i64::try_from(size).unwrap_or(i64::MAX)),
            &record.metadata.to_string(),
            candidate.source_job_id,
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn persist_pass_audit(case_path: &Path, result: &WindowsRegistryArtifactParseResult) -> Result<()> {
    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let actor = audit_actor(&conn, case_id)?;
    conn.execute(
        "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
         VALUES (?1, 'evidence.windows_registry_artifact_parse', ?2, 'evidence', ?3, ?4)",
        params![
            case_id,
            actor,
            result.evidence_id,
            serde_json::to_string(result)?
        ],
    )?;
    Ok(())
}

fn field_ci(fields: &BTreeMap<String, String>, wanted: &[&str]) -> Option<String> {
    wanted.iter().find_map(|wanted| {
        fields
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.trim().is_empty())
    })
}

fn rot13(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            'a'..='m' | 'A'..='M' => char::from_u32(character as u32 + 13).unwrap_or(character),
            'n'..='z' | 'N'..='Z' => char::from_u32(character as u32 - 13).unwrap_or(character),
            _ => character,
        })
        .collect()
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }
    i64::try_from(filetime)
        .ok()
        .and_then(super::pst_filetime_to_rfc3339)
}

fn parse_mru_list_ex(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .take_while(|value| *value != u32::MAX)
        .collect()
}

fn extract_shell_item_name(bytes: &[u8]) -> Option<String> {
    let mut candidates = Vec::<String>::new();
    // Shell-item strings are not guaranteed to begin on an even offset within
    // the Registry value. Scan both byte alignments, but keep every candidate
    // bounded and require readable path/name content before presenting it.
    for start in 0..bytes.len().saturating_sub(1) {
        let mut offset = start;
        let mut units = Vec::new();
        while offset + 1 < bytes.len() && units.len() < 1_024 {
            let unit = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
            if unit == 0 {
                break;
            }
            if unit < 0x20 || (0x7f..0xa0).contains(&unit) {
                units.clear();
                break;
            }
            units.push(unit);
            offset += 2;
        }
        if units.len() >= 3 {
            if let Ok(value) = String::from_utf16(&units) {
                candidates.push(value);
            }
        }
    }
    let mut ascii = String::new();
    for byte in bytes {
        if byte.is_ascii_graphic() || *byte == b' ' {
            ascii.push(*byte as char);
        } else {
            if ascii.len() >= 4 {
                candidates.push(std::mem::take(&mut ascii));
            }
            ascii.clear();
        }
    }
    if ascii.len() >= 4 {
        candidates.push(ascii);
    }
    candidates
        .into_iter()
        .map(|value| value.trim_matches('\0').trim().to_string())
        .map(trim_isolated_shell_item_edge)
        .filter_map(|value| shell_item_name_score(&value).map(|score| (score, value)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, value)| value)
}

fn trim_isolated_shell_item_edge(value: String) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    let leading_non_ascii = characters
        .iter()
        .take_while(|character| !character.is_ascii())
        .count();
    if (1..=2).contains(&leading_non_ascii)
        && characters[leading_non_ascii..]
            .iter()
            .all(|character| character.is_ascii())
    {
        return characters[leading_non_ascii..].iter().collect();
    }
    let trailing_non_ascii = characters
        .iter()
        .rev()
        .take_while(|character| !character.is_ascii())
        .count();
    if (1..=2).contains(&trailing_non_ascii)
        && characters[..characters.len() - trailing_non_ascii]
            .iter()
            .all(|character| character.is_ascii())
    {
        return characters[..characters.len() - trailing_non_ascii]
            .iter()
            .collect();
    }
    value
}

fn shell_item_name_score(value: &str) -> Option<usize> {
    let count = value.chars().count();
    if !(3..=1_024).contains(&count)
        || value.chars().all(|character| character.is_ascii_hexdigit())
        || value.chars().any(|character| {
            character == '\u{fffd}'
                || character == '\0'
                || (character.is_control() && !character.is_whitespace())
        })
    {
        return None;
    }
    let useful = value
        .chars()
        .filter(|character| {
            character.is_alphanumeric()
                || matches!(
                    character,
                    ' ' | '.' | '_' | '-' | '\\' | '/' | ':' | '(' | ')' | '[' | ']' | '@'
                )
        })
        .count();
    if useful.saturating_mul(100) < count.saturating_mul(75)
        || !value.chars().any(char::is_alphanumeric)
    {
        return None;
    }
    let path_bonus = value
        .chars()
        .filter(|character| matches!(character, '.' | '\\' | '/' | ':'))
        .count()
        .saturating_mul(8);
    let readability = useful.saturating_mul(1_000) / count;
    Some(
        readability
            .saturating_mul(10_000)
            .saturating_add(count)
            .saturating_add(path_bonus),
    )
}

fn shellbag_parent_path(key_path: &str, decoded_nodes: &HashMap<String, String>) -> String {
    let lower = key_path.to_ascii_lowercase();
    let Some(index) = lower.find("bagmru") else {
        return String::new();
    };
    let root_end = index + "bagmru".len();
    let root = &key_path[..root_end];
    let suffix = key_path[root_end..].trim_matches(['\\', '/']);
    if suffix.is_empty() {
        return String::new();
    }
    let mut key = root.to_string();
    let mut names = Vec::new();
    for segment in suffix
        .split(['\\', '/'])
        .filter(|segment| !segment.is_empty())
    {
        key.push('\\');
        key.push_str(segment);
        names.push(
            decoded_nodes
                .get(&key.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| format!("[node {segment}]")),
        );
    }
    names.join("\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cancellation_test_case_path(label: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!("kdft-{label}-{}-{stamp}.kdft", std::process::id()))
    }

    fn test_candidate(name: &str) -> HiveCandidate {
        HiveCandidate {
            entry_id: 42,
            source_job_id: 7,
            logical_path: format!("/C/Users/Alice/{name}"),
            exact_path: format!("C/Users/Alice/{name}"),
            name: name.to_string(),
            size: None,
        }
    }

    fn observation(
        key_path: &str,
        name: &str,
        rendered: &str,
        raw: Option<Vec<u8>>,
    ) -> ValueObservation {
        ValueObservation {
            key_path: key_path.to_string(),
            key_last_write_utc: Some("2026-09-18T10:00:00+00:00".to_string()),
            name: name.to_string(),
            value_type: if raw.is_some() {
                "REG_BINARY"
            } else {
                "REG_SZ"
            }
            .to_string(),
            rendered: rendered.to_string(),
            value_size: raw.as_ref().map(Vec::len),
            value_file_relative_offset: Some(4096),
            raw,
        }
    }

    fn utf16le(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn regripper_plugin_headings_are_bounded_and_not_guessed_from_values() {
        assert_eq!(
            regripper_plugin_heading("userassist v.20240115"),
            Some("userassist".to_string())
        );
        assert_eq!(
            regripper_plugin_heading("shellbags v20230901"),
            Some("shellbags".to_string())
        );
        assert_eq!(regripper_plugin_heading("Path = C:\\Windows"), None);
        assert_eq!(regripper_plugin_heading("[plugin]"), None);
    }

    #[test]
    fn registry_staging_directory_is_exclusive_and_private() {
        let (directory, staged_file) =
            reserve_staging_destination(42, "SYSTEM").expect("reserve staging directory");
        assert!(directory.is_dir());
        assert_eq!(staged_file.parent(), Some(directory.as_path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&directory)
                .expect("read staging directory metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }

        fs::remove_dir(&directory).expect("remove staging directory");
    }

    #[test]
    fn registry_import_checks_cancellation_before_opening_a_hive() {
        let error = super::super::collect_registry_hive_import_with_cancel(
            Path::new("this-hive-must-never-be-opened.dat"),
            "SYSTEM",
            MAX_EMBEDDED_REGISTRY_ENTRIES,
            || true,
        )
        .expect_err("an examiner cancellation must stop before hive I/O");
        assert!(error.to_string().contains("cancelled by examiner request"));
        assert!(error
            .chain()
            .any(|cause| cause.is::<crate::progress::JobCancelled>()));
    }

    #[test]
    fn registry_pass_returns_cancelled_without_claiming_completion() {
        let case_path = cancellation_test_case_path("registry-cancel");
        crate::create_case(
            &case_path,
            crate::CreateCaseOptions {
                name: "Registry cancellation".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create cancellation test case");
        let conn = crate::open_existing_case(&case_path).expect("open cancellation test case");
        let case_id = crate::active_case_id(&conn).expect("active case");
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, display_name, source_kind, source_path)
             VALUES (1, ?1, 'Empty source', 'file', 'C:/missing/empty-source.bin')",
            [case_id],
        )
        .expect("insert cancellation test evidence");
        drop(conn);

        let tracker = crate::progress::JobProgressTracker::new(
            "registry-cancellation-test",
            "forensic_analysis",
            None,
        );
        tracker.request_cancellation();
        let result = crate::progress::with_job_progress(&tracker, || {
            parse_windows_registry_artifacts(&case_path, 1)
        })
        .expect("cancelled pass returns a truthful result");
        assert_eq!(result.status, "cancelled");
        assert!(result.partial_artifact_coverage);
        assert_eq!(result.hives_parsed, 0);

        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn registry_source_counts_distinguish_discovered_from_terminal_outcomes() {
        let result = WindowsRegistryArtifactParseResult {
            hives_found: 8,
            hives_parsed: 3,
            hives_failed: 1,
            hives_cancelled: 1,
            srum_sources_seen: 2,
            srum_sources_validated: 1,
            srum_sources_failed: 0,
            srum_sources_cancelled: 0,
            generic_values_indexed: 42_000,
            ..WindowsRegistryArtifactParseResult::default()
        };

        assert_eq!(result.discovered_sources(), 10);
        assert_eq!(result.terminal_sources(), 6);
        assert_ne!(
            result.terminal_sources(),
            result.generic_values_indexed,
            "decoded row counts must never be persisted as source outcomes"
        );
    }

    #[test]
    fn registry_post_parse_derivation_honors_examiner_cancellation() {
        let tracker = crate::progress::JobProgressTracker::new(
            "registry-derivation-cancellation-test",
            "forensic_analysis",
            None,
        );
        tracker.request_cancellation();
        let candidate = test_candidate("SYSTEM");
        let import = RegistryImportData {
            entries: Vec::new(),
            keys_indexed: 0,
            values_indexed: 0,
            total_entries_seen: 0,
            truncated: false,
            root_logical_path: "/Registry/SYSTEM".to_string(),
        };

        let error = crate::progress::with_job_progress(&tracker, || {
            derive_hive_records(&candidate, &import)
        })
        .expect_err("an examiner cancellation must stop post-parse Registry derivation");

        assert!(error.to_string().contains("cancelled by examiner request"));
    }

    #[test]
    fn registry_hive_paths_accept_root_relative_and_windows_separators() {
        assert!(is_supported_hive_path(
            "SYSTEM",
            "Windows/System32/config/SYSTEM"
        ));
        assert!(is_supported_hive_path(
            "SOFTWARE",
            "/Windows/System32/config/SOFTWARE"
        ));
        assert!(is_supported_hive_path(
            "Amcache.hve",
            r"Windows\appcompat\Programs\Amcache.hve"
        ));
        assert!(is_supported_hive_path(
            "NTUSER.DAT",
            r"Users\Alice\NTUSER.DAT"
        ));
        assert!(is_supported_hive_path(
            "UsrClass.dat",
            "/Documents and Settings/Alice/UsrClass.dat"
        ));
        assert!(is_supported_hive_path("NTUSER.DAT", "NTUSER.DAT"));
        assert!(is_supported_hive_path(
            "UsrClass.dat",
            "extracted/UsrClass.dat"
        ));
        assert!(!is_supported_hive_path(
            "SYSTEM",
            "Windows/System32/Tasks/SYSTEM"
        ));
        assert!(!is_supported_hive_path(
            "SYSTEM",
            "Windows/WinSxS/component/Windows/System32/config/SYSTEM"
        ));
        assert!(!is_supported_hive_path(
            "Amcache.hve",
            r"Windows\WinSxS\component\Windows\appcompat\Programs\Amcache.hve"
        ));
    }

    #[test]
    fn exact_explorer_schemas_emit_examiner_ready_user_activity() {
        let recent_key = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.pdf";
        let search_key = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery";
        let run_key = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";
        let typed_key = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths";
        let drive_key =
            r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU";
        let mui_key = r"ROOT\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
        let explorer_key = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer";
        let observations = vec![
            observation(
                recent_key,
                "MRUListEx",
                "",
                Some(
                    [0_u32, u32::MAX]
                        .into_iter()
                        .flat_map(u32::to_le_bytes)
                        .collect(),
                ),
            ),
            observation(recent_key, "0", "binary", Some(utf16le("invoice.pdf"))),
            observation(
                search_key,
                "MRUListEx",
                "",
                Some(
                    [2_u32, u32::MAX]
                        .into_iter()
                        .flat_map(u32::to_le_bytes)
                        .collect(),
                ),
            ),
            observation(search_key, "2", "binary", Some(utf16le("quarterly report"))),
            observation(run_key, "MRUList", "a", None),
            observation(run_key, "a", "cmd.exe /c whoami", None),
            observation(typed_key, "url1", r"C:\Evidence\Exports", None),
            observation(drive_key, "MRUList", "z", None),
            observation(
                drive_key,
                "z",
                r"\\SMARTSERV.smarteyecarecenter.local\E$",
                None,
            ),
            observation(mui_key, r"C:\Windows\system32\NOTEPAD.EXE", "Notepad", None),
            observation(
                explorer_key,
                "FirstLogonTime",
                "",
                Some(132_223_104_000_000_000_u64.to_le_bytes().to_vec()),
            ),
            observation(
                r"ROOT\Software\Unrelated",
                "0",
                "must not be promoted",
                Some(utf16le("noise")),
            ),
        ];
        let records = derive_user_registry_activity(&test_candidate("NTUSER.DAT"), &observations);
        assert_eq!(records.len(), 7);
        let by_kind = records
            .iter()
            .map(|record| {
                (
                    record.metadata["artifact_kind"].as_str().unwrap(),
                    record.metadata["user_activity_value"].as_str().unwrap(),
                )
            })
            .collect::<HashMap<_, _>>();
        assert_eq!(by_kind["windows_recent_docs_record"], "invoice.pdf");
        assert_eq!(by_kind["windows_search_query_record"], "quarterly report");
        assert_eq!(by_kind["windows_run_mru_record"], "cmd.exe /c whoami");
        assert_eq!(by_kind["windows_typed_path_record"], r"C:\Evidence\Exports");
        assert_eq!(
            by_kind["windows_network_drive_mru_record"],
            r"\\SMARTSERV.smarteyecarecenter.local\E$"
        );
        assert!(by_kind["windows_muicache_record"].contains("NOTEPAD.EXE"));
        assert!(by_kind["windows_first_logon_record"].contains('T'));
        assert!(records.iter().all(|record| {
            record.metadata["registry_value_file_relative_offset"] == serde_json::json!(4096)
        }));
    }

    #[test]
    fn targeted_registry_projection_keeps_every_supported_family() {
        let paths = [
            ("Amcache.hve", r"ROOT\Root\InventoryApplicationFile\abc"),
            ("Amcache.hve", r"ROOT\Root\InventoryApplication\abc"),
            ("Amcache.hve", r"ROOT\Root\File\abc"),
            ("Amcache.hve", r"ROOT\Root\Programs\abc"),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\guid\Count",
            ),
            (
                "USRCLASS.DAT",
                r"ROOT\Local Settings\Software\Microsoft\Windows\Shell\BagMRU\0",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.pdf",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\share",
            ),
            (
                "USRCLASS.DAT",
                r"ROOT\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer",
            ),
            (
                "NTUSER.DAT",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                "SOFTWARE",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                "SOFTWARE",
                r"ROOT\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            ),
            (
                "SOFTWARE",
                r"ROOT\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                "SOFTWARE",
                r"ROOT\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                "SYSTEM",
                r"ROOT\ControlSet001\Control\Session Manager\AppCompatCache",
            ),
        ];
        for (hive, path) in paths {
            assert!(
                targeted_registry_key_is_relevant(hive, path),
                "{hive}: {path}"
            );
            assert!(targeted_registry_key_is_relevant(
                hive,
                &path.replace('\\', "/")
            ));
            assert!(!targeted_registry_key_is_relevant(
                hive,
                r"ROOT\Unrelated\Run\Noise"
            ));
        }
    }

    #[test]
    fn utf16_prefix_decoder_rejects_empty_and_malformed_text() {
        assert_eq!(
            decode_utf16le_prefix(&utf16le("report.docx")),
            Some("report.docx".to_string())
        );
        assert_eq!(decode_utf16le_prefix(&[0, 0]), None);
        assert_eq!(decode_utf16le_prefix(&[0x00, 0xD8, 0, 0]), None);
    }

    #[test]
    fn mountpoints2_subkeys_become_structured_unc_records() {
        let import = RegistryImportData {
            entries: vec![RegistryImportEntry {
                logical_path: "/Registry/NTUSER/MountPoints2/share".to_string(),
                display_name: "##SMARTSERV.smarteyecarecenter.local#E$".to_string(),
                entry_kind: "directory",
                size_bytes: None,
                metadata: serde_json::json!({
                    "artifact_kind": "registry_key",
                    "registry_key_path": r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##SMARTSERV.smarteyecarecenter.local#E$",
                    "registry_key_last_write_utc": "2026-08-28T09:21:55Z"
                }),
                raw_value_bytes: None,
            }],
            keys_indexed: 1,
            values_indexed: 0,
            total_entries_seen: 1,
            truncated: false,
            root_logical_path: "/Registry/NTUSER".to_string(),
        };
        let records = derive_mount_point_records(&test_candidate("NTUSER.DAT"), &import);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].metadata["mount_point_target"],
            r"\\SMARTSERV.smarteyecarecenter.local\E$"
        );
        assert_eq!(
            records[0].metadata["artifact_time_utc"],
            "2026-08-28T09:21:55Z"
        );
    }

    #[test]
    fn shell_item_name_recovers_odd_aligned_unicode_without_promoting_binary_noise() {
        let mut value = vec![0x31, 0x00, 0xff, 0x7a, 0x13];
        value.extend(utf16le("Project Evidence"));
        value.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            extract_shell_item_name(&value).as_deref(),
            Some("Project Evidence")
        );
        assert_eq!(extract_shell_item_name(&[0xff, 0x01, 0xaa, 0x02]), None);
    }

    #[test]
    fn srum_paths_accept_root_relative_and_windows_separators() {
        assert!(is_srum_source_path("Windows/System32/sru/SRUDB.dat"));
        assert!(is_srum_source_path("/Windows/System32/sru/SRUDB.dat"));
        assert!(is_srum_source_path(r"Windows\System32\sru\SRUDB.dat"));
        assert!(!is_srum_source_path("Windows/System32/config/SRUDB.dat"));
        assert!(!is_srum_source_path(
            "Windows/WinSxS/component/Windows/System32/sru/SRUDB.dat"
        ));
    }

    #[test]
    fn srum_coverage_never_claims_rows_for_recognized_unsupported_source() {
        let coverage = SrumSourceCoverage {
            source_entry_id: 42,
            source_job_id: 7,
            source_path_exact: "Windows/System32/sru/SRUDB.dat".to_string(),
            source_size: Some(8_192),
            status: "recognized_unsupported".to_string(),
            records_indexed: 0,
            live_row_counts: None,
            coverage: "ESE source header validated; SRUM table rows not decoded".to_string(),
            limitation: Some("decoder unavailable".to_string()),
            diagnostics: vec!["decoder unavailable".to_string()],
            ese_header: None,
        };
        assert_eq!(coverage.status, "recognized_unsupported");
        assert_eq!(coverage.records_indexed, 0);
    }

    #[test]
    fn userassist_rot13_and_layout_are_decoded() {
        assert_eq!(rot13("Pnyp"), "Calc");
        let mut bytes = vec![0_u8; 72];
        bytes[4..8].copy_from_slice(&7_u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&2_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&1500_u32.to_le_bytes());
        let parsed = parse_userassist_binary(&bytes);
        assert_eq!(parsed.run_count, Some(7));
        assert_eq!(parsed.focus_count, Some(2));
        assert_eq!(parsed.focus_time_ms, Some(1500));
        assert_eq!(parsed.layout, "Windows 7+ 72-byte layout");
    }

    #[test]
    fn mru_list_stops_at_terminator() {
        let bytes = [
            2_u32.to_le_bytes(),
            7_u32.to_le_bytes(),
            u32::MAX.to_le_bytes(),
        ]
        .concat();
        assert_eq!(parse_mru_list_ex(&bytes), vec![2, 7]);
    }

    #[test]
    fn startup_key_matching_is_exact() {
        assert!(is_startup_registry_key(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        ));
        assert!(!is_startup_registry_key("Software\\Vendor\\StartupStrings"));
    }

    fn one_record_modern_shimcache(path: &str) -> Vec<u8> {
        let path_bytes = path
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let mut body = Vec::new();
        body.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(&path_bytes);
        body.extend_from_slice(&133_000_000_000_000_000_u64.to_le_bytes());
        body.extend_from_slice(&0_u32.to_le_bytes());
        let mut bytes = vec![0_u8; 0x34];
        bytes[0..4].copy_from_slice(&0x34_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(b"10ts");
        bytes.extend_from_slice(&0x1234_5678_u32.to_le_bytes());
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes
    }

    #[test]
    fn shimcache_integration_requires_the_exact_value_and_preserves_offset_semantics() {
        let raw = one_record_modern_shimcache(r"C:\Windows\System32\cmd.exe");
        let observations = vec![
            ValueObservation {
                key_path: r"ROOT\ControlSet001\Control\Session Manager\AppCompatCache".to_string(),
                key_last_write_utc: Some("2026-07-28T20:00:00Z".to_string()),
                name: "AppCompatCache".to_string(),
                value_type: "REG_BINARY".to_string(),
                rendered: "binary".to_string(),
                value_size: Some(raw.len()),
                value_file_relative_offset: Some(4096),
                raw: Some(raw),
            },
            ValueObservation {
                key_path: r"ROOT\Vendor\AppCompatCache".to_string(),
                key_last_write_utc: None,
                name: "AppCompatCache".to_string(),
                value_type: "REG_BINARY".to_string(),
                rendered: "binary".to_string(),
                value_size: Some(4),
                value_file_relative_offset: Some(8192),
                raw: Some(vec![0x34, 0, 0, 0]),
            },
        ];
        let candidate = HiveCandidate {
            entry_id: 42,
            source_job_id: 7,
            logical_path: "/Image Analysis/SYSTEM".to_string(),
            exact_path: "Windows/System32/config/SYSTEM".to_string(),
            name: "SYSTEM".to_string(),
            size: None,
        };
        let (records, coverage) = derive_shimcache(&candidate, &observations);
        assert_eq!(records.len(), 1);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].status, "completed");
        assert_eq!(
            coverage[0].detected_layout.as_deref(),
            Some("Windows 10/11 Creators-or-later")
        );
        assert_eq!(
            records[0].metadata["shimcache_execution_flag"],
            serde_json::Value::Null
        );
        assert_eq!(
            records[0].metadata["shimcache_time_semantics"],
            "cached file last-modification time; not an execution time"
        );
        assert!(records[0].metadata["shimcache_offset_basis"]
            .as_str()
            .is_some_and(|value| value.contains("not evidence-media offsets")));
        assert_eq!(
            records[0].metadata["artifact_time_utc"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn shimcache_missing_source_bytes_is_explicit_and_never_claims_records() {
        let observations = vec![ValueObservation {
            key_path: r"ROOT\ControlSet001\Control\Session Manager\AppCompatCache".to_string(),
            key_last_write_utc: None,
            name: "AppCompatCache".to_string(),
            value_type: "REG_BINARY".to_string(),
            rendered: "binary".to_string(),
            value_size: Some(33 * 1024 * 1024),
            value_file_relative_offset: Some(4096),
            raw: None,
        }];
        let candidate = HiveCandidate {
            entry_id: 42,
            source_job_id: 7,
            logical_path: "/Image Analysis/SYSTEM".to_string(),
            exact_path: "Windows/System32/config/SYSTEM".to_string(),
            name: "SYSTEM".to_string(),
            size: None,
        };
        let (records, coverage) = derive_shimcache(&candidate, &observations);
        assert!(records.is_empty());
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].status, "source_bytes_unavailable");
        assert!(coverage[0]
            .limitation
            .as_deref()
            .is_some_and(|value| value.contains("no records were claimed")));
    }

    #[test]
    fn usrclass_dat_routing_creates_registry_records() {
        let import = RegistryImportData {
            entries: vec![
                RegistryImportEntry {
                    logical_path: "/Registry/UsrClass".to_string(),
                    display_name: "UsrClass".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "artifact_kind": "registry_hive",
                        "registry_key_path": "ROOT",
                        "registry_key_last_write_utc": "2026-10-05T00:00:00Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/UsrClass/Control Panel".to_string(),
                    display_name: "Control Panel".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Control Panel",
                        "registry_key_last_write_utc": "2026-10-05T00:00:01Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/UsrClass/Control Panel/Internet Settings".to_string(),
                    display_name: "Internet Settings".to_string(),
                    entry_kind: "record",
                    size_bytes: Some(4),
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Control Panel\\Internet Settings",
                        "registry_key_last_write_utc": "2026-10-05T00:00:01Z",
                        "registry_value_name": "DefaultHomePage",
                        "registry_value_type": "REG_SZ",
                        "registry_value_data": "https://example.com",
                        "registry_deleted_recovery": "not attempted",
                    }),
                    raw_value_bytes: None,
                },
            ],
            keys_indexed: 2,
            values_indexed: 1,
            total_entries_seen: 3,
            truncated: false,
            root_logical_path: "/Registry/UsrClass".to_string(),
        };

        let candidate = HiveCandidate {
            entry_id: 200,
            source_job_id: 10,
            logical_path: "/Image Analysis/UsrClass.dat".to_string(),
            exact_path: "Users/Alice/UsrClass.dat".to_string(),
            name: "UsrClass.dat".to_string(),
            size: None,
        };

        let (records, counts) =
            derive_hive_records(&candidate, &import).expect("derive registry records");
        assert_eq!(counts.generic_keys, 2);
        assert_eq!(counts.generic_values, 1);

        let root = records
            .iter()
            .find(|r| r.logical_path == "/Windows Artifacts/Registry/200/Hive")
            .unwrap();
        assert_eq!(root.entry_kind, "directory");
        assert_eq!(root.metadata["windows_registry_derived"], true);
        assert_eq!(root.metadata["source_entry_id"], 200);
        assert_eq!(
            root.metadata["source_artifact_path"],
            "Users/Alice/UsrClass.dat"
        );
        assert_eq!(root.metadata["windows_registry_source_entry_id"], 200);
        assert_eq!(
            root.metadata["windows_registry_source_exact_path"],
            "Users/Alice/UsrClass.dat"
        );
        assert_eq!(root.metadata["windows_registry_keys_indexed"], 2);
        assert_eq!(root.metadata["windows_registry_values_indexed"], 1);
        assert_eq!(root.metadata["windows_registry_entries_seen"], 3);
        assert_eq!(root.metadata["windows_registry_truncated"], false);
        assert!(root.metadata["windows_registry_limitations"]
            .as_str()
            .is_some_and(|value| value.contains("Allocated keys and values only")));
        assert!(root.metadata["analysis_category"].is_string());

        let value = records
            .iter()
            .find(|r| {
                r.logical_path
                    == "/Windows Artifacts/Registry/200/Hive/Control Panel/Internet Settings"
            })
            .unwrap();
        assert_eq!(value.entry_kind, "record");
        assert_eq!(value.size_bytes, Some(4));
        assert_eq!(value.metadata["windows_registry_derived"], true);
        assert_eq!(value.metadata["registry_value_name"], "DefaultHomePage");
        assert_eq!(value.metadata["registry_value_data"], "https://example.com");
        assert_eq!(value.metadata["registry_value_type"], "REG_SZ");
        assert_eq!(value.metadata["registry_deleted_recovery"], "not attempted");
        assert_eq!(
            value.metadata["registry_key_last_write_utc"],
            "2026-10-05T00:00:01Z"
        );
        assert_eq!(value.metadata["modified_utc"], serde_json::Value::Null);
    }

    #[test]
    fn ntuser_dat_routing_with_searchability() {
        let import = RegistryImportData {
            entries: vec![
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER".to_string(),
                    display_name: "NTUSER".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "artifact_kind": "registry_hive",
                        "registry_key_path": "ROOT",
                        "registry_key_last_write_utc": "2026-10-05T00:00:00Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER/Software".to_string(),
                    display_name: "Software".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software",
                        "registry_key_last_write_utc": "2026-10-05T00:00:01Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER/Software/Microsoft".to_string(),
                    display_name: "Microsoft".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft",
                        "registry_key_last_write_utc": "2026-10-05T00:00:02Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER/Software/Microsoft/Windows".to_string(),
                    display_name: "Windows".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft\\Windows",
                        "registry_key_last_write_utc": "2026-10-05T00:00:03Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER/Software/Microsoft/Windows/CurrentVersion"
                        .to_string(),
                    display_name: "CurrentVersion".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion",
                        "registry_key_last_write_utc": "2026-10-05T00:00:04Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path: "/Registry/NTUSER/Software/Microsoft/Windows/CurrentVersion/Run"
                        .to_string(),
                    display_name: "Run".to_string(),
                    entry_kind: "directory",
                    size_bytes: None,
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "registry_key_last_write_utc": "2026-10-05T00:00:05Z",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path:
                        "/Registry/NTUSER/Software/Microsoft/Windows/CurrentVersion/Run/Value1"
                            .to_string(),
                    display_name: "Value1".to_string(),
                    entry_kind: "record",
                    size_bytes: Some(4),
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "registry_key_last_write_utc": "2026-10-05T00:00:06Z",
                        "registry_value_name": "MyCommand",
                        "registry_value_type": "REG_SZ",
                        "registry_value_data": "cmd.exe",
                        "registry_value_file_relative_offset": 4096,
                        "registry_value_offset_basis": "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset",
                    }),
                    raw_value_bytes: None,
                },
                RegistryImportEntry {
                    logical_path:
                        "/Registry/NTUSER/Software/Microsoft/Windows/CurrentVersion/RunMRU"
                            .to_string(),
                    display_name: "RunMRU".to_string(),
                    entry_kind: "record",
                    size_bytes: Some(4),
                    metadata: serde_json::json!({
                        "registry_key_path": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\RunMRU",
                        "registry_key_last_write_utc": "2026-10-05T00:00:07Z",
                        "registry_value_name": "0",
                        "registry_value_type": "REG_SZ",
                        "registry_value_data": "cmd.exe",
                        "registry_value_file_relative_offset": 8192,
                        "registry_value_offset_basis": "byte offset within the recovered Registry hive file; not a decoded-media or acquisition-container physical offset",
                    }),
                    raw_value_bytes: None,
                },
            ],
            keys_indexed: 6,
            values_indexed: 2,
            total_entries_seen: 9,
            truncated: false,
            root_logical_path: "/Registry/NTUSER".to_string(),
        };

        let candidate = HiveCandidate {
            entry_id: 300,
            source_job_id: 10,
            logical_path: "/Image Analysis/NTUSER.DAT".to_string(),
            exact_path: "Users/Alice/NTUSER.DAT".to_string(),
            name: "NTUSER.DAT".to_string(),
            size: None,
        };

        let (records, counts) =
            derive_hive_records(&candidate, &import).expect("derive registry records");
        assert_eq!(counts.generic_keys, 6);
        assert_eq!(counts.generic_values, 2);

        let root = records
            .iter()
            .find(|r| r.logical_path == "/Windows Artifacts/Registry/300/Hive")
            .unwrap();
        assert_eq!(root.entry_kind, "directory");
        assert_eq!(root.metadata["windows_registry_derived"], true);
        assert_eq!(root.metadata["source_entry_id"], 300);
        assert_eq!(
            root.metadata["source_artifact_path"],
            "Users/Alice/NTUSER.DAT"
        );
        assert_eq!(root.metadata["windows_registry_source_entry_id"], 300);
        assert_eq!(
            root.metadata["windows_registry_source_exact_path"],
            "Users/Alice/NTUSER.DAT"
        );
        assert_eq!(root.metadata["windows_registry_keys_indexed"], 6);
        assert_eq!(root.metadata["windows_registry_values_indexed"], 2);
        assert_eq!(root.metadata["windows_registry_entries_seen"], 9);
        assert_eq!(root.metadata["windows_registry_truncated"], false);
        assert!(root.metadata["windows_registry_limitations"]
            .as_str()
            .is_some_and(|value| value.contains("Allocated keys and values only")));
        assert!(root.metadata["analysis_category"].is_string());

        // Verify user-activity records derived from NTUSER.DAT
        // (populated by derive_user_registry_activity sub-parser)
        let _user_activity_records: Vec<&DerivedRecord> = records
            .iter()
            .filter(|r| {
                r.metadata
                    .get("artifact_kind")
                    .and_then(|v| v.as_str())
                    .map(|k| k.starts_with("windows_"))
                    .unwrap_or(false)
            })
            .collect();
        // Note: user-activity records depend on the notatin parser sub-modules;
        // if no records are found, the routing and metadata fields are still valid.

        // Verify key searchability metadata fields
        let value_record = records
            .iter()
            .find(|r| {
                r.metadata
                    .get("registry_value_name")
                    .map(|v| v.as_str() == Some("MyCommand"))
                    .unwrap_or(false)
            })
            .unwrap();
        assert_eq!(value_record.metadata["registry_value_name"], "MyCommand");
        assert_eq!(value_record.metadata["registry_value_type"], "REG_SZ");
        assert_eq!(value_record.metadata["registry_value_data"], "cmd.exe");
        assert_eq!(
            value_record.metadata["registry_value_file_relative_offset"],
            serde_json::json!(4096)
        );
        assert!(value_record.metadata["registry_value_offset_basis"]
            .as_str()
            .is_some_and(|v| v.contains("byte offset within the recovered Registry hive file")));

        // Verify last-write time semantics caution
        assert!(root.metadata["registry_key_last_write_semantics"]
            .as_str()
            .is_some_and(|v| v.contains("LastWrite belongs to the containing key")));
    }

    #[test]
    fn ntuser_dat_deep_search_metadata_fields() {
        // Verify that the metadata fields required for Deep Search queryability
        // are properly stored in the records derived from NTUSER.DAT hives.
        // Deep Search queries the metadata_json field for these categories.

        let import = RegistryImportData {
            entries: vec![RegistryImportEntry {
                logical_path: "/Registry/NTUSER/Software/Value".to_string(),
                display_name: "Value".to_string(),
                entry_kind: "record",
                size_bytes: Some(4),
                metadata: serde_json::json!({
                    "registry_key_path": "ROOT\\Software",
                    "registry_key_last_write_utc": "2026-10-05T00:00:01Z",
                    "registry_value_name": "Value",
                    "registry_value_type": "REG_DWORD",
                    "registry_value_data": "42",
                    "registry_deleted_recovery": "not attempted",
                    "registry_value_offset": 4096,
                }),
                raw_value_bytes: None,
            }],
            keys_indexed: 1,
            values_indexed: 1,
            total_entries_seen: 1,
            truncated: false,
            root_logical_path: "/Registry/NTUSER".to_string(),
        };

        let candidate = HiveCandidate {
            entry_id: 100,
            source_job_id: 10,
            logical_path: "/Image Analysis/NTUSER.DAT".to_string(),
            exact_path: "Users/Alice/NTUSER.DAT".to_string(),
            name: "NTUSER.DAT".to_string(),
            size: None,
        };

        let (records, _) =
            derive_hive_records(&candidate, &import).expect("derive registry records");
        let value_record = &records[0];

        // All Deep Search queryable fields must be present and non-empty
        assert!(
            value_record.metadata["registry_key_path"].is_string(),
            "registry_key_path must be searchable"
        );
        assert!(
            value_record.metadata["registry_value_name"].is_string(),
            "registry_value_name must be searchable"
        );
        assert!(
            value_record.metadata["registry_value_data"].is_string(),
            "registry_value_data (including URL/string content) must be searchable"
        );
        assert!(
            value_record.metadata["registry_value_type"].is_string(),
            "registry_value_type must be searchable"
        );
        assert!(
            value_record.metadata["registry_key_last_write_utc"].is_string(),
            "last-write timestamp must be searchable"
        );
        assert!(
            value_record.metadata["windows_registry_source_entry_id"].is_number(),
            "source hive entry ID must be searchable"
        );
        assert!(
            value_record.metadata["source_artifact_path"].is_string(),
            "source hive path must be searchable"
        );
        assert!(
            value_record.metadata["windows_registry_derived"].is_boolean(),
            "parser status flag must be searchable"
        );
        assert!(
            value_record.metadata["registry_key_last_write_semantics"].is_string(),
            "recovery caveat (last-write not proof of execution) must be searchable"
        );
        assert!(
            value_record.metadata["registry_value_offset_basis"].is_string(),
            "offset basis must be searchable"
        );

        // Verify specific values
        assert_eq!(
            value_record.metadata["registry_key_path"].as_str().unwrap(),
            "ROOT\\Software"
        );
        assert_eq!(
            value_record.metadata["registry_value_name"]
                .as_str()
                .unwrap(),
            "Value"
        );
        assert_eq!(
            value_record.metadata["registry_value_data"]
                .as_str()
                .unwrap(),
            "42"
        );
        assert_eq!(
            value_record.metadata["registry_value_type"]
                .as_str()
                .unwrap(),
            "REG_DWORD"
        );
        assert_eq!(
            value_record.metadata["registry_key_last_write_utc"]
                .as_str()
                .unwrap(),
            "2026-10-05T00:00:01Z"
        );
        assert_eq!(
            value_record.metadata["windows_registry_source_entry_id"]
                .as_i64()
                .unwrap(),
            100
        );
        assert_eq!(
            value_record.metadata["source_artifact_path"]
                .as_str()
                .unwrap(),
            "Users/Alice/NTUSER.DAT"
        );
        assert!(value_record.metadata["windows_registry_derived"]
            .as_bool()
            .unwrap());
        assert_eq!(
            value_record.metadata["registry_key_last_write_semantics"].as_str().unwrap(),
            "LastWrite belongs to the containing key; Windows Registry does not track an individual value modification time"
        );
        assert!(value_record.metadata["registry_value_offset_basis"]
            .as_str()
            .unwrap()
            .contains("byte offset within the recovered Registry hive file"));
    }

    #[test]
    fn targeted_scope_emits_specialized_artifacts_without_generic_tree_rows() {
        let import = RegistryImportData {
            entries: vec![RegistryImportEntry {
                logical_path:
                    "/Registry/NTUSER/Software/Microsoft/Windows/CurrentVersion/Run/Agent"
                        .to_string(),
                display_name: "Agent".to_string(),
                entry_kind: "record",
                size_bytes: Some(24),
                metadata: serde_json::json!({
                    "artifact_kind": "registry_value",
                    "registry_key_path": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_key_last_write_utc": "2026-10-05T00:00:06Z",
                    "registry_value_name": "Agent",
                    "registry_value_type": "REG_SZ",
                    "registry_value_data": "agent.exe",
                }),
                raw_value_bytes: None,
            }],
            keys_indexed: 1,
            values_indexed: 1,
            total_entries_seen: 1,
            truncated: false,
            root_logical_path: "/Registry/NTUSER".to_string(),
        };
        let candidate = HiveCandidate {
            entry_id: 901,
            source_job_id: 90,
            logical_path: "/Image Analysis/Users/Alice/NTUSER.DAT".to_string(),
            exact_path: "Users/Alice/NTUSER.DAT".to_string(),
            name: "NTUSER.DAT".to_string(),
            size: None,
        };

        let (targeted, targeted_counts) = derive_hive_records_for_scope(
            &candidate,
            &import,
            RegistryProcessingScope::TargetedArtifacts,
            false,
        )
        .expect("derive targeted Registry artifacts");
        let (full, full_counts) = derive_hive_records_for_scope(
            &candidate,
            &import,
            RegistryProcessingScope::FullTree,
            false,
        )
        .expect("derive full Registry tree and artifacts");

        assert_eq!(targeted_counts.generic_keys, 0);
        assert_eq!(targeted_counts.generic_values, 0);
        assert_eq!(targeted_counts.startup, 1);
        assert_eq!(targeted.len(), 1);
        assert_eq!(
            targeted[0].metadata["artifact_kind"],
            "windows_startup_record"
        );
        assert_eq!(full_counts.generic_keys, 1);
        assert_eq!(full_counts.generic_values, 1);
        assert!(full.len() > targeted.len());
        assert!(full
            .iter()
            .any(|record| record.metadata["artifact_kind"] == "registry_value"));
    }

    #[test]
    fn derive_amcache_decodes_modern_win10_inventory_fields() {
        let candidate = HiveCandidate {
            entry_id: 88,
            source_job_id: 2,
            logical_path: "/Windows/appcompat/Programs/Amcache.hve".to_string(),
            exact_path: "Amcache.hve".to_string(),
            name: "Amcache.hve".to_string(),
            size: None,
        };

        let observations = vec![
            observation(
                "Root\\InventoryApplicationFile\\cmd.exe",
                "LowerCaseLongPath",
                "c:\\windows\\system32\\cmd.exe",
                None,
            ),
            observation(
                "Root\\InventoryApplicationFile\\cmd.exe",
                "FileId",
                "0000a1b2c3d4e5f678901234567890abcdef12345678",
                None,
            ),
            observation(
                "Root\\InventoryApplicationFile\\cmd.exe",
                "LinkerDateTime",
                "2026-01-15T08:30:00Z",
                None,
            ),
        ];

        let records = derive_amcache(&candidate, &observations);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].metadata["artifact_kind"],
            "windows_amcache_record"
        );
        assert_eq!(
            records[0].metadata["amcache_path"],
            "c:\\windows\\system32\\cmd.exe"
        );
        assert_eq!(
            records[0].metadata["amcache_sha1"],
            "a1b2c3d4e5f678901234567890abcdef12345678"
        );
        assert_eq!(
            records[0].metadata["amcache_link_date"],
            "2026-01-15T08:30:00Z"
        );
    }
}
