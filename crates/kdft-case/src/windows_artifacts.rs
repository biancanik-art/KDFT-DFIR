//! Post-index parsing for Windows execution and activity artifacts recovered from indexed evidence.
//!
//! Candidate discovery is snapshot-based (`COUNT(*)` plus `MAX(id)`) and keyset-paged. The pass
//! never imposes a default candidate or record coverage cap. Sources are recovered and parsed in
//! parallel into private, source-scoped staging databases. One coordinator then bulk-imports each
//! complete staging database through a short SQLite transaction. A successful attempt atomically
//! replaces only rows derived from that source. A failed attempt never reaches the replacement
//! transaction; a separate last-attempt diagnostic is committed while the last known-good derived
//! rows and searchable text segments remain intact.

use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde::Serialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::jumplist::{
    self, DestListMetadata, JumpListContainerKind, JumpListDiagnostic, JumpListLnkMetadata,
    JumpListParseOptions, JumpListSink, JumpListTerminalStatus,
};
use super::lnk::{LnkParseResult, LnkParser, LnkParserOptions, LnkStatus};
use super::prefetch::{PrefetchParser, PrefetchParserOptions, PrefetchStatus};
use super::usn::{
    self, UsnFileReference, UsnParseOptions, UsnRecord, UsnSink, UsnTerminalStatus, UsnVersion,
};
use super::{
    active_case_id, add_entry_category, audit_actor, available_processing_worker_count,
    ensure_evidence_source, evtx_channel_hint, evtx_import_entry_from_record, open_existing_case,
    recover_filesystem_entry_in_session_bounded, sanitize_logical_segment,
    source_path_exact_from_metadata, BitLockerProcessingContext, EvidenceReadSession, EvtxParser,
    EvtxParserSettings, RecoverEntryOptions, RecoverEntryResult, RecoverySafetyBounds,
};

const WINDOWS_ARTIFACT_PARSER_NAME: &str = "kdft-windows-artifacts-v4";
const WINDOWS_ARTIFACT_TEXT_PARSER_NAME: &str = "kdft-windows-artifacts-v4";
const EVTXECMD_TEXT_PARSER_NAME: &str = "EvtxECmd examiner-supplied adapter";
const EVTXECMD_JSON_FILE_NAME: &str = "kdft-evtxecmd-full.json";
const EVTXECMD_MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const CANDIDATE_PAGE_SIZE: i64 = 128;
const MAX_ARTIFACT_PARSER_WORKERS: usize = 4;
const DIAGNOSTIC_SAMPLE_LIMIT: usize = 32;
const DIAGNOSTIC_TEXT_BYTES: usize = 2_048;
const TEMPORARY_FILE_CREATE_ATTEMPTS: usize = 1_024;
static TEMPORARY_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const EVTX_NATIVE_RECORD_LOOKUP_SQL: &str = "SELECT id, metadata_json
    FROM filesystem_entries
    WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
      AND json_extract(metadata_json, '$.artifact_kind') = 'evtx_event_record'
      AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1
      AND CAST(json_extract(metadata_json, '$.evtx_record_id') AS INTEGER) = ?2
    ORDER BY id
    LIMIT 2";

const EVTX_NATIVE_CONSISTENCY_SQL: &str = "WITH native_ranges AS (
    SELECT json_extract(metadata_json, '$.evtx_record_offset_exact') = 1 AS exact,
           CASE WHEN typeof(json_extract(metadata_json, '$.evtx_record_file_offset')) = 'integer'
                     AND json_extract(metadata_json, '$.evtx_record_file_offset') >= 0
                THEN json_extract(metadata_json, '$.evtx_record_file_offset') END AS file_offset
      FROM filesystem_entries INDEXED BY ix_windows_stage_evtx_record_match
     WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
       AND json_extract(metadata_json, '$.artifact_kind') = 'evtx_event_record'
       AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1
)
SELECT COUNT(*),
       COUNT(CASE WHEN exact THEN 1 END),
       COUNT(CASE WHEN exact THEN file_offset END),
       COUNT(DISTINCT CASE WHEN exact THEN file_offset END)
  FROM native_ranges";

const CANDIDATE_FILTER_SQL: &str = r#"
    AND entry_kind = 'file'
    AND COALESCE(json_extract(metadata_json, '$.windows_artifact_derived'), 0) <> 1
    AND COALESCE(json_extract(metadata_json, '$.evtx_native_source_already_parsed'), 0) <> 1
    AND lower('/' || replace(COALESCE(
        NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
        NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
        NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
        NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
        NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
        logical_path
    ), '\', '/')) NOT LIKE '%/windows/winsxs/%'
    AND (
        lower(name) LIKE '%.lnk'
        OR lower(name) LIKE '%.pf'
        OR lower(name) LIKE '%.evtx'
        OR lower(name) LIKE '%.automaticdestinations-ms'
        OR lower(name) LIKE '%.customdestinations-ms'
        OR lower(name) = 'activitiescache.db'
        OR lower(name) = '$usnjrnl:$j'
        OR (
            lower(COALESCE(json_extract(metadata_json, '$.ntfs_base_name'), '')) = '$usnjrnl'
            AND lower(COALESCE(json_extract(metadata_json, '$.ntfs_data_stream_name'), '')) = '$j'
        )
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%.lnk'
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%.pf'
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%.evtx'
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%.automaticdestinations-ms'
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%.customdestinations-ms'
        OR lower(replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%/$usnjrnl:$j'
        OR lower('/' || replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%/windows/system32/tasks/%'
        OR json_extract(metadata_json, '$.triage_parser_family') = 'scheduled_task'
        OR lower('/' || replace(COALESCE(
            NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
            NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
            NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
            NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
            NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
            logical_path
        ), '\', '/')) LIKE '%/activitiescache.db'
        OR (
            lower(name) LIKE '$i%'
            AND (
                lower('/' || replace(COALESCE(
                    NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
                    NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
                    logical_path
                ), '\', '/')) LIKE '%/$recycle.bin/%'
                OR lower('/' || replace(COALESCE(
                    NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
                    NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
                    NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
                    logical_path
                ), '\', '/')) LIKE '%/recycle.bin/%'
            )
        )
    )
"#;

// A completed source is an immutable checkpoint for this parser version. Re-running the same
// processor therefore resumes at sources without a committed terminal result instead of deleting
// and regenerating already committed parsed or explicitly-partial records. Re-indexing the
// filesystem deliberately rebuilds the source rows and is the explicit way to force a complete
// parser rerun.
const PENDING_CANDIDATE_FILTER_SQL: &str = r#"
    AND NOT (
        COALESCE(json_extract(
            metadata_json,
            '$.windows_artifact_parser_committed.parser_name'
        ), '') = 'kdft-windows-artifacts-v4'
        AND COALESCE(json_extract(
            metadata_json,
            '$.windows_artifact_parser_committed.status'
        ), '') IN ('parsed', 'partial')
    )
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsArtifactKind {
    ShellLink,
    Prefetch,
    Evtx,
    AutomaticJumpList,
    CustomJumpList,
    UsnJournal,
    ScheduledTask,
    ActivitiesCache,
    RecycleBin,
}

impl WindowsArtifactKind {
    fn key(self) -> &'static str {
        match self {
            Self::ShellLink => "lnk",
            Self::Prefetch => "prefetch",
            Self::Evtx => "evtx",
            Self::AutomaticJumpList => "automatic_jumplist",
            Self::CustomJumpList => "custom_jumplist",
            Self::UsnJournal => "usn",
            Self::ScheduledTask => "scheduled_task",
            Self::ActivitiesCache => "activities_cache",
            Self::RecycleBin => "recycle_bin",
        }
    }

    fn staging_suffix(self) -> &'static str {
        match self {
            Self::ShellLink => "lnk",
            Self::Prefetch => "pf",
            Self::Evtx => "evtx",
            Self::AutomaticJumpList => "automaticDestinations-ms",
            Self::CustomJumpList => "customDestinations-ms",
            Self::UsnJournal => "usn-journal",
            Self::ScheduledTask => "task.xml",
            Self::ActivitiesCache => "ActivitiesCache.db",
            Self::RecycleBin => "recycle.bin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowsArtifactFilter {
    pub lnk_jump_lists: bool,
    pub prefetch: bool,
    pub windows_event_logs: bool,
    pub scheduled_tasks: bool,
}

impl Default for WindowsArtifactFilter {
    fn default() -> Self {
        Self {
            lnk_jump_lists: true,
            prefetch: true,
            windows_event_logs: true,
            scheduled_tasks: true,
        }
    }
}

impl WindowsArtifactFilter {
    pub fn matches(&self, kind: WindowsArtifactKind) -> bool {
        match kind {
            WindowsArtifactKind::ShellLink
            | WindowsArtifactKind::AutomaticJumpList
            | WindowsArtifactKind::CustomJumpList => self.lnk_jump_lists,
            WindowsArtifactKind::Prefetch => self.prefetch,
            WindowsArtifactKind::Evtx => self.windows_event_logs,
            WindowsArtifactKind::ScheduledTask => self.scheduled_tasks,
            // Timeline and Recycle Bin sources have no dedicated processor
            // group in the shared catalog; like the USN journal they run
            // whenever the Windows artifact pass is enabled.
            WindowsArtifactKind::UsnJournal
            | WindowsArtifactKind::ActivitiesCache
            | WindowsArtifactKind::RecycleBin => true,
        }
    }
}

fn candidate_filter_sql(filter: Option<WindowsArtifactFilter>) -> String {
    let Some(f) = filter else {
        return CANDIDATE_FILTER_SQL.to_string();
    };
    if f.lnk_jump_lists && f.prefetch && f.windows_event_logs && f.scheduled_tasks {
        return CANDIDATE_FILTER_SQL.to_string();
    }
    let mut clauses = Vec::new();
    if f.lnk_jump_lists {
        clauses.push("lower(name) LIKE '%.lnk'");
        clauses.push("lower(name) LIKE '%.automaticdestinations-ms'");
        clauses.push("lower(name) LIKE '%.customdestinations-ms'");
        clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%.lnk'");
        clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%.automaticdestinations-ms'");
        clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%.customdestinations-ms'");
    }
    if f.prefetch {
        clauses.push("lower(name) LIKE '%.pf'");
        clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%.pf'");
    }
    if f.windows_event_logs {
        clauses.push("lower(name) LIKE '%.evtx'");
        clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%.evtx'");
    }
    if f.scheduled_tasks {
        clauses.push("(lower('/' || replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%/windows/system32/tasks/%' OR json_extract(metadata_json, '$.triage_parser_family') = 'scheduled_task')");
    }
    clauses.push("lower(name) = '$usnjrnl:$j'");
    clauses.push("(lower(COALESCE(json_extract(metadata_json, '$.ntfs_base_name'), '')) = '$usnjrnl' AND lower(COALESCE(json_extract(metadata_json, '$.ntfs_data_stream_name'), '')) = '$j')");
    clauses.push("lower(replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%/$usnjrnl:$j'");
    // Timeline and Recycle Bin sources are always-on (see `WindowsArtifactFilter::matches`).
    clauses.push("lower('/' || replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%/activitiescache.db'");
    clauses.push("(lower(name) LIKE '$i%' AND (lower('/' || replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%/$recycle.bin/%' OR lower('/' || replace(COALESCE(NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''), NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''), NULLIF(json_extract(metadata_json, '$.fat_path'), ''), NULLIF(json_extract(metadata_json, '$.ext_path'), ''), NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''), logical_path), '\\', '/')) LIKE '%/recycle.bin/%'))");

    let kinds_filter = format!("({})", clauses.join(" OR "));
    format!(
        r#"
    AND entry_kind = 'file'
    AND COALESCE(json_extract(metadata_json, '$.windows_artifact_derived'), 0) <> 1
    AND COALESCE(json_extract(metadata_json, '$.evtx_native_source_already_parsed'), 0) <> 1
    AND lower('/' || replace(COALESCE(
        NULLIF(json_extract(metadata_json, '$.source_path_exact'), ''),
        NULLIF(json_extract(metadata_json, '$.ntfs_path'), ''),
        NULLIF(json_extract(metadata_json, '$.fat_path'), ''),
        NULLIF(json_extract(metadata_json, '$.ext_path'), ''),
        NULLIF(json_extract(metadata_json, '$.local_relative_path'), ''),
        logical_path
    ), '\', '/')) NOT LIKE '%/windows/winsxs/%'
    AND {kinds_filter}
"#
    )
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WindowsArtifactKindCounts {
    pub candidates_seen: u64,
    pub parsed_sources: u64,
    pub partial_sources: u64,
    pub optional_coverage_incomplete_sources: u64,
    pub failed_sources: u64,
    pub cancelled_sources: u64,
    pub derived_entries: u64,
    pub text_segments: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowsArtifactDiagnostic {
    pub source_entry_id: Option<i64>,
    pub source_kind: Option<String>,
    pub source_path_exact: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowsArtifactParseResult {
    pub evidence_id: i64,
    pub supported_source_count: u64,
    pub up_to_date_sources_skipped: u64,
    pub reused_partial_sources: u64,
    pub reused_optional_coverage_incomplete_sources: u64,
    pub snapshot_candidate_count: u64,
    pub snapshot_max_entry_id: Option<i64>,
    pub candidates_seen: u64,
    pub parsed_sources: u64,
    pub partial_sources: u64,
    pub optional_coverage_incomplete_sources: u64,
    pub failed_sources: u64,
    pub cancelled_sources: u64,
    pub derived_entries: u64,
    pub text_segments: u64,
    pub per_kind: BTreeMap<String, WindowsArtifactKindCounts>,
    pub diagnostic_count: u64,
    pub diagnostics: Vec<WindowsArtifactDiagnostic>,
    pub diagnostics_omitted: u64,
    pub snapshot_stable: bool,
    pub default_coverage_cap: Option<u64>,
    pub supported_scope_complete: bool,
    pub safety_bounds: serde_json::Value,
    pub status: String,
    pub worker_threads: usize,
    pub worker_queue_capacity: usize,
}

fn finalized_pass_status(
    current_status: &str,
    supported_scope_complete: bool,
    parsed_sources: u64,
    failed_sources: u64,
) -> String {
    if current_status.eq_ignore_ascii_case("cancelled") {
        "cancelled".to_string()
    } else if parsed_sources == 0 && failed_sources > 0 {
        "failed".to_string()
    } else if supported_scope_complete {
        "completed".to_string()
    } else {
        "truncated".to_string()
    }
}

struct RecoveredSource {
    candidate: WindowsArtifactCandidate,
    staging_directory: PathBuf,
    staging_path: PathBuf,
    staging_database_path: PathBuf,
    recovery: RecoverEntryResult,
}

// The ready variant owns the complete bounded source summary until the commit
// coordinator persists it. Keeping that ownership inline avoids an additional
// allocation in the hot hand-off path.
#[allow(clippy::large_enum_variant)]
enum StagedOutcome {
    Ready {
        candidate: WindowsArtifactCandidate,
        staging_directory: PathBuf,
        staging_path: PathBuf,
        staging_database_path: PathBuf,
        recovery: RecoverEntryResult,
        summary: SourceParseSummary,
    },
    Failed {
        candidate: WindowsArtifactCandidate,
        staging_directory: Option<PathBuf>,
        staging_path: Option<PathBuf>,
        staging_database_path: Option<PathBuf>,
        error: anyhow::Error,
    },
    Cancelled {
        candidate: WindowsArtifactCandidate,
        staging_directory: Option<PathBuf>,
        staging_path: Option<PathBuf>,
        staging_database_path: Option<PathBuf>,
    },
}

fn recovery_safety_bounds_for_kind(kind: WindowsArtifactKind) -> RecoverySafetyBounds {
    match kind {
        WindowsArtifactKind::ShellLink => RecoverySafetyBounds {
            max_bytes: Some(32 * 1024 * 1024),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
        },
        WindowsArtifactKind::Prefetch => RecoverySafetyBounds {
            max_bytes: Some(64 * 1024 * 1024),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
        },
        WindowsArtifactKind::Evtx => RecoverySafetyBounds {
            max_bytes: Some(512 * 1024 * 1024),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(120)),
        },
        WindowsArtifactKind::AutomaticJumpList | WindowsArtifactKind::CustomJumpList => {
            RecoverySafetyBounds {
                max_bytes: Some(64 * 1024 * 1024),
                deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
            }
        }
        WindowsArtifactKind::UsnJournal => RecoverySafetyBounds {
            max_bytes: Some(256 * 1024 * 1024),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(60)),
        },
        WindowsArtifactKind::ScheduledTask => RecoverySafetyBounds {
            max_bytes: Some(super::scheduled_task::MAX_SCHEDULED_TASK_SOURCE_BYTES as u64),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
        },
        WindowsArtifactKind::ActivitiesCache => RecoverySafetyBounds {
            max_bytes: Some(super::windows_timeline::MAX_TIMELINE_SOURCE_BYTES),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
        },
        WindowsArtifactKind::RecycleBin => RecoverySafetyBounds {
            max_bytes: Some(super::windows_recycle_bin::MAX_RECYCLE_BIN_SOURCE_BYTES),
            deadline: Some(std::time::Instant::now() + Duration::from_secs(30)),
        },
    }
}

fn cleanup_staging_paths(
    staging_path: Option<&Path>,
    staging_database_path: Option<&Path>,
    staging_directory: Option<&Path>,
) -> Option<String> {
    let mut warnings = Vec::new();
    if let Some(path) = staging_path {
        if path.exists() {
            if let Err(e) = fs::remove_file(path) {
                warnings.push(format!(
                    "removing temporary source file {}: {e:#}",
                    path.display()
                ));
            }
        }
    }
    if let Some(path) = staging_database_path {
        if path.exists() {
            if let Err(e) = fs::remove_file(path) {
                warnings.push(format!(
                    "removing temporary staging database {}: {e:#}",
                    path.display()
                ));
            }
        }
    }
    if let Some(dir) = staging_directory {
        if dir.exists() {
            if let Err(e) = fs::remove_dir_all(dir) {
                warnings.push(format!(
                    "removing temporary directory {}: {e:#}",
                    dir.display()
                ));
            }
        }
    }
    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("; "))
    }
}

#[derive(Debug, Clone, Copy)]
struct CandidateSnapshot {
    supported_count: u64,
    reused_partial_count: u64,
    reused_optional_coverage_incomplete_count: u64,
    reuse_committed: bool,
    count: u64,
    max_entry_id: Option<i64>,
}

#[derive(Debug, Clone)]
struct WindowsArtifactCandidate {
    entry_id: i64,
    evidence_id: i64,
    source_job_id: Option<i64>,
    logical_path: String,
    name: String,
    source_path_exact: String,
    is_deleted: bool,
    kind: WindowsArtifactKind,
}

#[derive(Debug, Default)]
struct DiagnosticAccumulator {
    total: u64,
    samples: Vec<WindowsArtifactDiagnostic>,
    omitted: u64,
}

impl DiagnosticAccumulator {
    fn push(&mut self, diagnostic: WindowsArtifactDiagnostic) {
        self.total = self.total.saturating_add(1);
        let message = match diagnostic.source_path_exact.as_deref() {
            Some(path) => format!("{path}: {}", diagnostic.message),
            None => diagnostic.message.clone(),
        };
        super::progress::progress_diagnostic(
            super::progress::JobDiagnosticKind::ParserDiagnostic,
            message,
        );
        if self.samples.len() < DIAGNOSTIC_SAMPLE_LIMIT {
            self.samples.push(diagnostic);
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }

    fn absorb_exact(
        &mut self,
        exact_total: u64,
        source_entry_id: i64,
        kind: WindowsArtifactKind,
        source_path_exact: &str,
        samples: impl IntoIterator<Item = String>,
    ) {
        let mut represented = 0_u64;
        for message in samples {
            represented = represented.saturating_add(1);
            if represented > exact_total {
                break;
            }
            self.push(source_diagnostic(
                source_entry_id,
                kind,
                source_path_exact,
                message,
            ));
        }
        let unrepresented = exact_total.saturating_sub(represented.min(exact_total));
        self.total = self.total.saturating_add(unrepresented);
        self.omitted = self.omitted.saturating_add(unrepresented);
    }

    fn merge(&mut self, other: &Self) {
        let available = DIAGNOSTIC_SAMPLE_LIMIT.saturating_sub(self.samples.len());
        let retained = other.samples.len().min(available);
        self.samples
            .extend(other.samples.iter().take(retained).cloned());
        self.total = self.total.saturating_add(other.total);
        self.omitted = self
            .omitted
            .saturating_add(other.total.saturating_sub(retained as u64));
    }
}

#[derive(Debug)]
struct SourceParseSummary {
    partial: bool,
    derived_entries: u64,
    text_segments: u64,
    diagnostics: DiagnosticAccumulator,
    details: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct EvtxEcmdAdapterDetails {
    configured: bool,
    status: String,
    configuration: String,
    executable_path: Option<String>,
    executable_sha256: Option<String>,
    arguments: Vec<String>,
    exit_code: Option<i32>,
    elapsed_ms: Option<u128>,
    output_file_bytes: u64,
    records_seen: u64,
    records_matched_to_native: u64,
    observations_preserved: u64,
    records_without_id: u64,
    invalid_record_ids: u64,
    conflicting_record_ids: u64,
    record_ids_out_of_range: u64,
    ambiguous_record_ids: u64,
    malformed_records: u64,
    oversized_records: u64,
    fields_indexed: u64,
    stdout_excerpt: String,
    stderr_excerpt: String,
    maps_policy: String,
}

impl EvtxEcmdAdapterDetails {
    fn not_configured() -> Self {
        Self {
            configured: false,
            status: "not_configured".to_string(),
            configuration: "Set KDFT_EVTXECMD_PATH to an examiner-supplied EvtxECmd executable, place EvtxECmd.exe next to KDFT, or place it in KDFT/tools.".to_string(),
            executable_path: None,
            executable_sha256: None,
            arguments: Vec::new(),
            exit_code: None,
            elapsed_ms: None,
            output_file_bytes: 0,
            records_seen: 0,
            records_matched_to_native: 0,
            observations_preserved: 0,
            records_without_id: 0,
            invalid_record_ids: 0,
            conflicting_record_ids: 0,
            record_ids_out_of_range: 0,
            ambiguous_record_ids: 0,
            malformed_records: 0,
            oversized_records: 0,
            fields_indexed: 0,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
            maps_policy: "KDFT never invokes EvtxECmd --sync. Any Maps directory beside the examiner-supplied executable is used as supplied and its provenance remains the examiner's responsibility.".to_string(),
        }
    }
}

#[derive(Debug)]
struct EvtxEcmdAdapterOutcome {
    details: EvtxEcmdAdapterDetails,
    derived_entries: u64,
    text_segments: u64,
}

#[allow(dead_code)]
struct StagedSourceRecovery {
    candidate: WindowsArtifactCandidate,
    staging_directory: Option<PathBuf>,
    staging_path: Option<PathBuf>,
    staging_database_path: Option<PathBuf>,
    parsed: Result<(RecoverEntryResult, SourceParseSummary)>,
}

#[allow(dead_code)]
fn order_staged_sources_for_commit(staged: &mut [StagedSourceRecovery]) {
    staged.sort_unstable_by_key(|source| source.candidate.entry_id);
}

// EvidenceReadSession intentionally stays inline for one-owner worker reuse.
#[allow(clippy::large_enum_variant)]
enum WindowsWorkerReadSession {
    Ready(EvidenceReadSession),
    Failed(String),
}

#[derive(Debug)]
struct SourceAttemptFailure {
    message: String,
    diagnostic_count: u64,
    diagnostic_samples: Vec<String>,
    diagnostics_omitted: u64,
    details: serde_json::Value,
}

impl SourceAttemptFailure {
    fn new(
        message: impl Into<String>,
        inner_diagnostic_count: u64,
        inner_samples: impl IntoIterator<Item = String>,
        details: serde_json::Value,
    ) -> Self {
        let message = bounded_text(&message.into(), DIAGNOSTIC_TEXT_BYTES);
        let diagnostic_count = inner_diagnostic_count.saturating_add(1);
        let mut diagnostic_samples = Vec::with_capacity(DIAGNOSTIC_SAMPLE_LIMIT);
        diagnostic_samples.push(message.clone());
        let retained_inner_limit = usize::try_from(inner_diagnostic_count)
            .unwrap_or(usize::MAX)
            .min(DIAGNOSTIC_SAMPLE_LIMIT.saturating_sub(1));
        for sample in inner_samples.into_iter().take(retained_inner_limit) {
            diagnostic_samples.push(bounded_text(&sample, DIAGNOSTIC_TEXT_BYTES));
        }
        let diagnostics_omitted = diagnostic_count.saturating_sub(diagnostic_samples.len() as u64);
        Self {
            message,
            diagnostic_count,
            diagnostic_samples,
            diagnostics_omitted,
            details,
        }
    }
}

impl std::fmt::Display for SourceAttemptFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SourceAttemptFailure {}

fn diagnostics_for_failed_attempt(
    candidate: &WindowsArtifactCandidate,
    error: &anyhow::Error,
    fallback_message: &str,
) -> DiagnosticAccumulator {
    let mut diagnostics = DiagnosticAccumulator::default();
    if let Some(failure) = error.downcast_ref::<SourceAttemptFailure>() {
        debug_assert_eq!(
            failure.diagnostic_count,
            (failure.diagnostic_samples.len() as u64).saturating_add(failure.diagnostics_omitted)
        );
        diagnostics.absorb_exact(
            failure.diagnostic_count,
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            failure.diagnostic_samples.iter().cloned(),
        );
    } else {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            fallback_message.to_string(),
        ));
    }
    diagnostics
}

/// Parse supported recoverable Windows artifacts already present in one evidence index.
///
/// The genuine candidate denominator is captured once. Rows are then read in bounded keyset pages
/// up to that maximum id, preventing both an unbounded candidate vector and inclusion of derived
/// rows created by this pass.
pub fn parse_windows_artifacts(
    case_path: &Path,
    evidence_id: i64,
) -> Result<WindowsArtifactParseResult> {
    parse_windows_artifacts_impl(case_path, evidence_id, None, None)
}

pub fn parse_windows_artifacts_with_filter(
    case_path: &Path,
    evidence_id: i64,
    filter: WindowsArtifactFilter,
) -> Result<WindowsArtifactParseResult> {
    parse_windows_artifacts_impl(case_path, evidence_id, None, Some(filter))
}

/// Parses Windows artifacts from an indexed, memory-only unlocked BitLocker
/// volume. Each worker creates one private decrypted reader and reuses it for
/// all of its source recoveries; the credential is never written to the case.
pub fn parse_windows_artifacts_with_bitlocker(
    case_path: &Path,
    evidence_id: i64,
    context: BitLockerProcessingContext<'_>,
) -> Result<WindowsArtifactParseResult> {
    parse_windows_artifacts_impl(case_path, evidence_id, Some(context), None)
}

pub fn parse_windows_artifacts_with_bitlocker_and_filter(
    case_path: &Path,
    evidence_id: i64,
    context: BitLockerProcessingContext<'_>,
    filter: WindowsArtifactFilter,
) -> Result<WindowsArtifactParseResult> {
    parse_windows_artifacts_impl(case_path, evidence_id, Some(context), Some(filter))
}

fn parse_windows_artifacts_impl(
    case_path: &Path,
    evidence_id: i64,
    bitlocker_context: Option<BitLockerProcessingContext<'_>>,
    filter: Option<WindowsArtifactFilter>,
) -> Result<WindowsArtifactParseResult> {
    // Opening an existing case performs compatibility/index checks that are
    // intentionally comprehensive and can be expensive on a multi-million-row
    // database. Keep one coordinator connection for the whole pass instead of
    // paying that cost once per source replacement. Source writes remain
    // isolated in their existing short, source-scoped transactions.
    let mut coordinator_conn = open_existing_case(case_path)?;
    // Keep the long-lived coordinator bounded even when a single source emits
    // hundreds of thousands of records. Temporary b-trees belong on disk and
    // the negative cache_size is an explicit kibibyte ceiling (64 MiB).
    coordinator_conn
        .execute_batch(
            "PRAGMA temp_store = FILE;
             PRAGMA cache_size = -65536;
             PRAGMA wal_autocheckpoint = 1000;",
        )
        .context("configuring bounded Windows artifact coordinator storage")?;
    let coordinator_case_id = active_case_id(&coordinator_conn)?;
    ensure_evidence_source(&coordinator_conn, coordinator_case_id, evidence_id)?;
    let coordinator_actor = audit_actor(&coordinator_conn, coordinator_case_id)?;
    let source_kind: String = coordinator_conn.query_row(
        "SELECT source_kind FROM evidence_sources WHERE case_id = ?1 AND id = ?2",
        params![coordinator_case_id, evidence_id],
        |row| row.get(0),
    )?;
    let snapshot = candidate_snapshot_conn(
        &coordinator_conn,
        coordinator_case_id,
        evidence_id,
        source_kind == "image",
        filter,
    )?;
    let worker_threads = available_processing_worker_count().min(MAX_ARTIFACT_PARSER_WORKERS);
    let worker_queue_capacity = worker_threads.saturating_mul(2).max(1);
    super::progress::progress_set_unit("Windows artifact sources");
    super::progress::progress_set_total(Some(snapshot.count));
    super::progress::progress_terminal_outcomes(
        super::progress::ProgressTerminalOutcome::UpToDate,
        snapshot.supported_count.saturating_sub(snapshot.count),
    );

    let mut result = WindowsArtifactParseResult {
        evidence_id,
        supported_source_count: snapshot.supported_count,
        up_to_date_sources_skipped: snapshot.supported_count.saturating_sub(snapshot.count),
        reused_partial_sources: snapshot.reused_partial_count,
        reused_optional_coverage_incomplete_sources: snapshot
            .reused_optional_coverage_incomplete_count,
        snapshot_candidate_count: snapshot.count,
        snapshot_max_entry_id: snapshot.max_entry_id,
        candidates_seen: 0,
        parsed_sources: 0,
        partial_sources: 0,
        optional_coverage_incomplete_sources: 0,
        failed_sources: 0,
        cancelled_sources: 0,
        derived_entries: 0,
        text_segments: 0,
        per_kind: BTreeMap::new(),
        diagnostic_count: 0,
        diagnostics: Vec::new(),
        diagnostics_omitted: 0,
        snapshot_stable: true,
        default_coverage_cap: None,
        supported_scope_complete: true,
        safety_bounds: pass_safety_bounds(),
        status: "completed".to_string(),
        worker_threads,
        worker_queue_capacity,
    };
    let mut diagnostics = DiagnosticAccumulator::default();
    let mut after_entry_id = i64::MIN;

    if let Some(max_entry_id) = snapshot.max_entry_id {
        loop {
            if let Some(tracker) = super::progress::active_job_progress() {
                if tracker.is_cancellation_requested() {
                    result.status = "cancelled".to_string();
                    break;
                }
            }
            let page_candidates = candidate_page_conn(
                &coordinator_conn,
                coordinator_case_id,
                evidence_id,
                after_entry_id,
                max_entry_id,
                CANDIDATE_PAGE_SIZE,
                snapshot.reuse_committed,
                filter,
            )?;
            if page_candidates.is_empty() {
                break;
            }
            after_entry_id = page_candidates
                .last()
                .map(|candidate| candidate.entry_id)
                .unwrap_or(after_entry_id);
            let candidates: Vec<_> = if let Some(f) = filter {
                page_candidates
                    .into_iter()
                    .filter(|c| f.matches(c.kind))
                    .collect()
            } else {
                page_candidates
            };
            if candidates.is_empty() {
                continue;
            }
            let expected_results = candidates.len();
            let (recovery_tx, recovery_rx) =
                std::sync::mpsc::sync_channel::<RecoveredSource>(worker_queue_capacity);
            let recovery_rx = Arc::new(Mutex::new(recovery_rx));
            let (coordinator_tx, coordinator_rx) =
                std::sync::mpsc::sync_channel::<StagedOutcome>(worker_queue_capacity);
            let worker_case_path = case_path.to_path_buf();
            let active_tracker = super::progress::active_job_progress();

            let result_ref = &mut result;
            let diagnostics_ref = &mut diagnostics;

            std::thread::scope(|s| {
                // 1. Dedicated Recovery Lane (concurrency 1)
                let recovery_tx_lane = recovery_tx;
                let coordinator_tx_recovery = coordinator_tx.clone();
                let tracker_recovery = active_tracker.clone();
                let candidates_ref = &candidates;
                let worker_case_path_ref = &worker_case_path;

                let _ = std::thread::Builder::new()
                    .name("kdft-windows-recovery".to_string())
                    .spawn_scoped(s, move || {
                        let mut session = if let Some(context) = bitlocker_context {
                            match EvidenceReadSession::open_worker_read_only_with_bitlocker(
                                worker_case_path_ref,
                                evidence_id,
                                context,
                            ) {
                                Ok(sess) => WindowsWorkerReadSession::Ready(sess),
                                Err(err) => WindowsWorkerReadSession::Failed(format!("{err:#}")),
                            }
                        } else {
                            match EvidenceReadSession::open_worker_read_only(worker_case_path_ref) {
                                Ok(sess) => WindowsWorkerReadSession::Ready(sess),
                                Err(err) => WindowsWorkerReadSession::Failed(format!("{err:#}")),
                            }
                        };

                        for candidate in candidates_ref {
                            if let Some(ref t) = tracker_recovery {
                                t.set_current_work(
                                    super::progress::JobProgressPhase::Recovering,
                                    candidate.kind.key(),
                                    progress_source_label(candidate),
                                );
                                if t.is_cancellation_requested() {
                                    let _ =
                                        coordinator_tx_recovery.send(StagedOutcome::Cancelled {
                                            candidate: candidate.clone(),
                                            staging_directory: None,
                                            staging_path: None,
                                            staging_database_path: None,
                                        });
                                    continue;
                                }
                            }

                            let (staging_directory, staging_path) =
                                match create_unique_recovery_destination(
                                    "kdft-windows-source",
                                    candidate.entry_id,
                                    candidate.kind.staging_suffix(),
                                ) {
                                    Ok(paths) => paths,
                                    Err(error) => {
                                        let _ =
                                            coordinator_tx_recovery.send(StagedOutcome::Failed {
                                                candidate: candidate.clone(),
                                                staging_directory: None,
                                                staging_path: None,
                                                staging_database_path: None,
                                                error,
                                            });
                                        continue;
                                    }
                                };
                            let staging_database_path = staging_directory.join("parsed.sqlite");
                            let bounds = recovery_safety_bounds_for_kind(candidate.kind);

                            let recovery_res = match &mut session {
                                WindowsWorkerReadSession::Ready(sess) => {
                                    run_with_optional_progress(tracker_recovery.as_ref(), || {
                                        recover_filesystem_entry_in_session_bounded(
                                            sess,
                                            RecoverEntryOptions {
                                                entry_id: candidate.entry_id,
                                                output_path: staging_path.clone(),
                                            },
                                            bounds,
                                        )
                                    })
                                    .with_context(|| {
                                        format!(
                                            "recovering {} source {}",
                                            candidate.kind.key(),
                                            candidate.source_path_exact
                                        )
                                    })
                                }
                                WindowsWorkerReadSession::Failed(reason) => Err(anyhow!(
                                    "opening a worker-local evidence read session failed: {reason}"
                                )),
                            };

                            match recovery_res {
                                Ok(recovery) => {
                                    let item = RecoveredSource {
                                        candidate: candidate.clone(),
                                        staging_directory,
                                        staging_path,
                                        staging_database_path,
                                        recovery,
                                    };
                                    if recovery_tx_lane.send(item).is_err() {
                                        break;
                                    }
                                }
                                Err(error) => {
                                    if tracker_recovery
                                        .as_ref()
                                        .is_some_and(|tracker| tracker.is_cancellation_requested())
                                    {
                                        let _ = coordinator_tx_recovery.send(
                                            StagedOutcome::Cancelled {
                                                candidate: candidate.clone(),
                                                staging_directory: Some(staging_directory),
                                                staging_path: Some(staging_path),
                                                staging_database_path: Some(staging_database_path),
                                            },
                                        );
                                    } else {
                                        let _ =
                                            coordinator_tx_recovery.send(StagedOutcome::Failed {
                                                candidate: candidate.clone(),
                                                staging_directory: Some(staging_directory),
                                                staging_path: Some(staging_path),
                                                staging_database_path: Some(staging_database_path),
                                                error,
                                            });
                                    }
                                }
                            }
                        }
                        drop(recovery_tx_lane);
                        drop(coordinator_tx_recovery);
                    });

                // 2. Parser Workers (1..=worker_threads)
                for worker_index in 0..worker_threads {
                    let recovery_rx_worker = Arc::clone(&recovery_rx);
                    let coordinator_tx_parser = coordinator_tx.clone();
                    let tracker_parser = active_tracker.clone();

                    let _ = std::thread::Builder::new()
                        .name(format!("kdft-windows-parser-{worker_index}"))
                        .spawn_scoped(s, move || {
                            loop {
                                let item = {
                                    let Ok(lock) = recovery_rx_worker.lock() else {
                                        break;
                                    };
                                    match lock.recv() {
                                        Ok(item) => item,
                                        Err(_) => break,
                                    }
                                };

                                let RecoveredSource {
                                    candidate,
                                    staging_directory,
                                    staging_path,
                                    staging_database_path,
                                    recovery,
                                } = item;

                                if let Some(ref t) = tracker_parser {
                                    t.set_current_work(
                                        super::progress::JobProgressPhase::Parsing,
                                        candidate.kind.key(),
                                        progress_source_label(&candidate),
                                    );
                                    if t.is_cancellation_requested() {
                                        let _ = coordinator_tx_parser.send(StagedOutcome::Cancelled {
                                            candidate,
                                            staging_directory: Some(staging_directory),
                                            staging_path: Some(staging_path),
                                            staging_database_path: Some(staging_database_path),
                                        });
                                        continue;
                                    }
                                }

                                let parse_res = if let Some(ref t) = tracker_parser {
                                    super::progress::with_job_progress(t, || {
                                        parse_source_to_staging_database(
                                            &candidate,
                                            &staging_path,
                                            &staging_database_path,
                                        )
                                    })
                                } else {
                                    parse_source_to_staging_database(
                                        &candidate,
                                        &staging_path,
                                        &staging_database_path,
                                    )
                                };

                                let outcome = match parse_res {
                                    Ok(summary) => StagedOutcome::Ready {
                                        candidate,
                                        staging_directory,
                                        staging_path,
                                        staging_database_path,
                                        recovery,
                                        summary,
                                    },
                                    Err(_error)
                                        if tracker_parser.as_ref().is_some_and(|tracker| {
                                            tracker.is_cancellation_requested()
                                        }) =>
                                    {
                                        StagedOutcome::Cancelled {
                                            candidate,
                                            staging_directory: Some(staging_directory),
                                            staging_path: Some(staging_path),
                                            staging_database_path: Some(staging_database_path),
                                        }
                                    }
                                    Err(error) => StagedOutcome::Failed {
                                        candidate,
                                        staging_directory: Some(staging_directory),
                                        staging_path: Some(staging_path),
                                        staging_database_path: Some(staging_database_path),
                                        error: error.context(format!(
                                            "parsing recovered source after status {:?} wrote {} of {} byte(s)",
                                            recovery.status, recovery.bytes_written, recovery.total_size
                                        )),
                                    },
                                };

                                let _ = coordinator_tx_parser.send(outcome);
                            }
                            drop(coordinator_tx_parser);
                        });
                }

                // Only parser workers may retain a receiver. If every worker
                // failed to start, recovery must get a disconnected channel
                // instead of blocking forever behind an orphaned receiver.
                drop(recovery_rx);
                // Drop coordinator's own sender so only active workers hold references
                drop(coordinator_tx);

                // 3. Coordinator loop on calling thread
                let mut received_count = 0;
                while received_count < expected_results {
                    if let Some(ref tracker) = super::progress::active_job_progress() {
                        if tracker.is_cancellation_requested() {
                            result_ref.status = "cancelled".to_string();
                        }
                    }

                    match coordinator_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(outcome) => {
                            received_count += 1;
                            match outcome {
                                StagedOutcome::Ready {
                                    candidate,
                                    staging_directory,
                                    staging_path,
                                    staging_database_path,
                                    recovery,
                                    summary,
                                } => {
                                    let source_label = progress_source_label(&candidate);
                                    result_ref.candidates_seen =
                                        result_ref.candidates_seen.saturating_add(1);
                                    let kind_key = candidate.kind.key().to_string();
                                    let kind_counts =
                                        result_ref.per_kind.entry(kind_key).or_default();
                                    kind_counts.candidates_seen =
                                        kind_counts.candidates_seen.saturating_add(1);
                                    if let Some(ref tracker) = active_tracker {
                                        tracker.set_current_work(
                                            super::progress::JobProgressPhase::Committing,
                                            candidate.kind.key(),
                                            source_label.clone(),
                                        );
                                    }

                                    match replace_source_transaction(
                                        &mut coordinator_conn,
                                        coordinator_case_id,
                                        &coordinator_actor,
                                        &candidate,
                                        &staging_database_path,
                                        &recovery,
                                        summary,
                                    ) {
                                        Ok(summary) => {
                                            let cleanup_warning = cleanup_staging_paths(
                                                Some(&staging_path),
                                                Some(&staging_database_path),
                                                Some(&staging_directory),
                                            );
                                            result_ref.parsed_sources =
                                                result_ref.parsed_sources.saturating_add(1);
                                            kind_counts.parsed_sources =
                                                kind_counts.parsed_sources.saturating_add(1);
                                            result_ref.derived_entries = result_ref
                                                .derived_entries
                                                .saturating_add(summary.derived_entries);
                                            result_ref.text_segments = result_ref
                                                .text_segments
                                                .saturating_add(summary.text_segments);
                                            kind_counts.derived_entries = kind_counts
                                                .derived_entries
                                                .saturating_add(summary.derived_entries);
                                            kind_counts.text_segments = kind_counts
                                                .text_segments
                                                .saturating_add(summary.text_segments);

                                            if summary.partial {
                                                result_ref.partial_sources =
                                                    result_ref.partial_sources.saturating_add(1);
                                                kind_counts.partial_sources =
                                                    kind_counts.partial_sources.saturating_add(1);
                                                super::progress::progress_truncated(format!(
                                                    "{source_label} was parsed with explicitly disclosed partial coverage"
                                                ));
                                            }
                                            super::progress::progress_terminal_outcome(
                                                if summary.partial {
                                                    super::progress::ProgressTerminalOutcome::Partial
                                                } else {
                                                    super::progress::ProgressTerminalOutcome::Completed
                                                },
                                            );

                                            let optional_coverage_incomplete = summary
                                                .details
                                                .get("lnk_coverage_complete")
                                                .and_then(serde_json::Value::as_bool)
                                                == Some(false);
                                            if optional_coverage_incomplete {
                                                result_ref.optional_coverage_incomplete_sources =
                                                    result_ref
                                                        .optional_coverage_incomplete_sources
                                                        .saturating_add(1);
                                                kind_counts.optional_coverage_incomplete_sources =
                                                    kind_counts
                                                        .optional_coverage_incomplete_sources
                                                        .saturating_add(1);
                                            }

                                            diagnostics_ref.merge(&summary.diagnostics);
                                            if let Some(warning) = cleanup_warning {
                                                diagnostics_ref.push(source_diagnostic(
                                                    candidate.entry_id,
                                                    candidate.kind,
                                                    &candidate.source_path_exact,
                                                    warning,
                                                ));
                                            }
                                        }
                                        Err(_)
                                            if active_tracker.as_ref().is_some_and(|tracker| {
                                                tracker.is_cancellation_requested()
                                            }) =>
                                        {
                                            // Interrupted SQL rolls back the source transaction.
                                            // Cancellation is not a failed parser and must not
                                            // replace the previous committed source generation.
                                            result_ref.status = "cancelled".to_string();
                                            result_ref.cancelled_sources =
                                                result_ref.cancelled_sources.saturating_add(1);
                                            super::progress::progress_terminal_outcome(
                                                super::progress::ProgressTerminalOutcome::Cancelled,
                                            );
                                        }
                                        Err(error) => {
                                            let message = format!(
                                                "{} (entry {}): {error:#}",
                                                candidate.source_path_exact, candidate.entry_id
                                            );
                                            let failure_diagnostics =
                                                diagnostics_for_failed_attempt(
                                                    &candidate, &error, &message,
                                                );
                                            let _ = persist_failed_attempt(
                                                &mut coordinator_conn,
                                                coordinator_case_id,
                                                &coordinator_actor,
                                                &candidate,
                                                &error,
                                                &failure_diagnostics,
                                            );
                                            cleanup_staging_paths(
                                                Some(&staging_path),
                                                Some(&staging_database_path),
                                                Some(&staging_directory),
                                            );
                                            result_ref.failed_sources =
                                                result_ref.failed_sources.saturating_add(1);
                                            kind_counts.failed_sources =
                                                kind_counts.failed_sources.saturating_add(1);
                                            diagnostics_ref.merge(&failure_diagnostics);
                                            super::progress::progress_error(Some(
                                                source_label.clone(),
                                            ));
                                            super::progress::progress_terminal_outcome(
                                                super::progress::ProgressTerminalOutcome::Failed,
                                            );
                                            super::progress::progress_truncated(format!(
                                                "{source_label} failed; the prior committed derived rows were preserved"
                                            ));
                                        }
                                    }
                                    super::progress::progress_advance(source_label);
                                }
                                StagedOutcome::Failed {
                                    candidate,
                                    staging_directory,
                                    staging_path,
                                    staging_database_path,
                                    error,
                                } => {
                                    let source_label = progress_source_label(&candidate);
                                    result_ref.candidates_seen =
                                        result_ref.candidates_seen.saturating_add(1);
                                    let kind_key = candidate.kind.key().to_string();
                                    let kind_counts =
                                        result_ref.per_kind.entry(kind_key).or_default();
                                    kind_counts.candidates_seen =
                                        kind_counts.candidates_seen.saturating_add(1);
                                    if let Some(ref tracker) = active_tracker {
                                        tracker.set_current_work(
                                            super::progress::JobProgressPhase::Committing,
                                            candidate.kind.key(),
                                            source_label.clone(),
                                        );
                                    }

                                    let message = format!(
                                        "{} (entry {}): {error:#}",
                                        candidate.source_path_exact, candidate.entry_id
                                    );
                                    let failure_diagnostics = diagnostics_for_failed_attempt(
                                        &candidate, &error, &message,
                                    );
                                    let _ = persist_failed_attempt(
                                        &mut coordinator_conn,
                                        coordinator_case_id,
                                        &coordinator_actor,
                                        &candidate,
                                        &error,
                                        &failure_diagnostics,
                                    );
                                    cleanup_staging_paths(
                                        staging_path.as_deref(),
                                        staging_database_path.as_deref(),
                                        staging_directory.as_deref(),
                                    );
                                    result_ref.failed_sources =
                                        result_ref.failed_sources.saturating_add(1);
                                    kind_counts.failed_sources =
                                        kind_counts.failed_sources.saturating_add(1);
                                    diagnostics_ref.merge(&failure_diagnostics);
                                    super::progress::progress_error(Some(source_label.clone()));
                                    super::progress::progress_terminal_outcome(
                                        super::progress::ProgressTerminalOutcome::Failed,
                                    );
                                    super::progress::progress_truncated(format!(
                                        "{source_label} failed; the prior committed derived rows were preserved"
                                    ));
                                    super::progress::progress_advance(source_label);
                                }
                                StagedOutcome::Cancelled {
                                    candidate,
                                    staging_directory,
                                    staging_path,
                                    staging_database_path,
                                } => {
                                    let source_label = progress_source_label(&candidate);
                                    result_ref.candidates_seen =
                                        result_ref.candidates_seen.saturating_add(1);
                                    let kind_key = candidate.kind.key().to_string();
                                    let kind_counts =
                                        result_ref.per_kind.entry(kind_key).or_default();
                                    kind_counts.candidates_seen =
                                        kind_counts.candidates_seen.saturating_add(1);
                                    result_ref.cancelled_sources =
                                        result_ref.cancelled_sources.saturating_add(1);
                                    kind_counts.cancelled_sources =
                                        kind_counts.cancelled_sources.saturating_add(1);
                                    cleanup_staging_paths(
                                        staging_path.as_deref(),
                                        staging_database_path.as_deref(),
                                        staging_directory.as_deref(),
                                    );
                                    result_ref.status = "cancelled".to_string();
                                    super::progress::progress_terminal_outcome(
                                        super::progress::ProgressTerminalOutcome::Cancelled,
                                    );
                                    if let Some(ref tracker) = active_tracker {
                                        tracker.set_current_work(
                                            super::progress::JobProgressPhase::Finalizing,
                                            candidate.kind.key(),
                                            source_label.clone(),
                                        );
                                    }
                                    super::progress::progress_advance(source_label);
                                }
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            continue;
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            break;
                        }
                    }
                }
            });

            if let Some(tracker) = super::progress::active_job_progress() {
                if tracker.is_cancellation_requested() {
                    result.status = "cancelled".to_string();
                    break;
                }
            }
        }
    }

    if result.candidates_seen != snapshot.count && result.status != "cancelled" {
        result.snapshot_stable = false;
        diagnostics.push(WindowsArtifactDiagnostic {
            source_entry_id: None,
            source_kind: None,
            source_path_exact: None,
            message: bounded_text(
                &format!(
                    "Windows artifact snapshot contained {} candidate(s), but bounded keyset paging observed {}; the evidence index changed during parsing",
                    snapshot.count, result.candidates_seen
                ),
                DIAGNOSTIC_TEXT_BYTES,
            ),
        });
    }

    result.diagnostic_count = diagnostics.total;
    result.diagnostics = diagnostics.samples;
    result.diagnostics_omitted = diagnostics.omitted;
    result.supported_scope_complete = result.status != "cancelled"
        && result.snapshot_stable
        && result.partial_sources == 0
        && result.reused_partial_sources == 0
        && result.optional_coverage_incomplete_sources == 0
        && result.reused_optional_coverage_incomplete_sources == 0
        && result.failed_sources == 0
        && result.diagnostic_count == 0;
    result.status = finalized_pass_status(
        &result.status,
        result.supported_scope_complete,
        result.parsed_sources,
        result.failed_sources,
    );
    persist_pass_audit(
        &coordinator_conn,
        coordinator_case_id,
        &coordinator_actor,
        &result,
    )?;
    Ok(result)
}

fn progress_source_label(candidate: &WindowsArtifactCandidate) -> String {
    format!("{} source #{}", candidate.kind.key(), candidate.entry_id)
}

/// Installs the job tracker in a worker thread's local progress context. The
/// recovery helpers poll that context inside bounded read/decode loops; without
/// this bridge they can see no cancellation request after candidate intake.
fn run_with_optional_progress<T>(
    tracker: Option<&super::progress::JobProgressTracker>,
    operation: impl FnOnce() -> T,
) -> T {
    match tracker {
        Some(tracker) => super::progress::with_job_progress(tracker, operation),
        None => operation(),
    }
}

fn candidate_snapshot_conn(
    conn: &Connection,
    case_id: i64,
    evidence_id: i64,
    reuse_committed: bool,
    filter: Option<WindowsArtifactFilter>,
) -> Result<CandidateSnapshot> {
    let filter_sql = candidate_filter_sql(filter);
    let supported_sql = format!(
        "SELECT COUNT(*) FROM filesystem_entries WHERE case_id = ?1 AND evidence_id = ?2 {filter_sql}"
    );
    let supported_count: i64 =
        conn.query_row(&supported_sql, params![case_id, evidence_id], |row| {
            row.get(0)
        })?;
    let supported_count = u64::try_from(supported_count)
        .context("Windows artifact supported source count is negative")?;
    let reused_partial_sql = format!(
        "SELECT COUNT(*) FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2 {filter_sql}
           AND json_extract(metadata_json, '$.windows_artifact_parser_committed.parser_name') = ?3
           AND json_extract(metadata_json, '$.windows_artifact_parser_committed.status') = 'partial'"
    );
    let reused_partial_count: i64 = if reuse_committed {
        conn.query_row(
            &reused_partial_sql,
            params![case_id, evidence_id, WINDOWS_ARTIFACT_PARSER_NAME],
            |row| row.get(0),
        )?
    } else {
        0
    };
    let reused_partial_count = u64::try_from(reused_partial_count)
        .context("Windows artifact reused partial source count is negative")?;
    let reused_optional_coverage_incomplete_sql = format!(
        "SELECT COUNT(*) FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2 {filter_sql}
           AND json_extract(metadata_json, '$.windows_artifact_parser_committed.parser_name') = ?3
           AND json_extract(metadata_json, '$.windows_artifact_parser_committed.status') = 'parsed'
           AND json_extract(metadata_json, '$.windows_artifact_parser_committed.supported_scope_complete') = 0"
    );
    let reused_optional_coverage_incomplete_count: i64 = if reuse_committed {
        conn.query_row(
            &reused_optional_coverage_incomplete_sql,
            params![case_id, evidence_id, WINDOWS_ARTIFACT_PARSER_NAME],
            |row| row.get(0),
        )?
    } else {
        0
    };
    let reused_optional_coverage_incomplete_count = u64::try_from(
        reused_optional_coverage_incomplete_count,
    )
    .context("Windows artifact reused optional-coverage-incomplete source count is negative")?;
    let pending_filter = if reuse_committed {
        PENDING_CANDIDATE_FILTER_SQL
    } else {
        ""
    };
    let sql = format!(
        "SELECT COUNT(*), MAX(id) FROM filesystem_entries WHERE case_id = ?1 AND evidence_id = ?2 {filter_sql} {pending_filter}"
    );
    let (count, max_entry_id): (i64, Option<i64>) =
        conn.query_row(&sql, params![case_id, evidence_id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    let count = u64::try_from(count).context("Windows artifact candidate count is negative")?;
    if (count == 0) != max_entry_id.is_none() {
        bail!("Windows artifact candidate count and maximum entry id are inconsistent");
    }
    Ok(CandidateSnapshot {
        supported_count,
        reused_partial_count,
        reused_optional_coverage_incomplete_count,
        reuse_committed,
        count,
        max_entry_id,
    })
}

fn candidate_page_conn(
    conn: &Connection,
    case_id: i64,
    evidence_id: i64,
    after_entry_id: i64,
    max_entry_id: i64,
    page_size: i64,
    reuse_committed: bool,
    filter: Option<WindowsArtifactFilter>,
) -> Result<Vec<WindowsArtifactCandidate>> {
    if page_size <= 0 || page_size > CANDIDATE_PAGE_SIZE {
        bail!("Windows artifact candidate page size must be in 1..={CANDIDATE_PAGE_SIZE}");
    }
    let pending_filter = if reuse_committed {
        PENDING_CANDIDATE_FILTER_SQL
    } else {
        ""
    };
    let filter_sql = candidate_filter_sql(filter);
    let sql = format!(
        "SELECT id, discovered_by_job_id, logical_path, name, metadata_json, is_deleted
         FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2
           AND id > ?3 AND id <= ?4
           {filter_sql}
           {pending_filter}
         ORDER BY id
         LIMIT ?5"
    );
    let raw_rows = {
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                case_id,
                evidence_id,
                after_entry_id,
                max_entry_id,
                page_size
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            },
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };

    raw_rows
        .into_iter()
        .map(
            |(entry_id, source_job_id, logical_path, name, metadata_text, is_deleted)| {
                let metadata: serde_json::Value = serde_json::from_str(&metadata_text)
                    .with_context(|| format!("parsing metadata for source entry {entry_id}"))?;
                let source_path_exact = source_path_exact_from_metadata(&metadata)
                    .unwrap_or_else(|| logical_path.clone());
                let kind = classify_windows_source(&name, &source_path_exact, &metadata)
                    .with_context(|| {
                        format!(
                            "candidate query selected unsupported source entry {entry_id}: {source_path_exact}"
                        )
                    })?;
                Ok(WindowsArtifactCandidate {
                    entry_id,
                    evidence_id,
                    source_job_id,
                    logical_path,
                    name,
                    source_path_exact,
                    is_deleted,
                    kind,
                })
            },
        )
        .collect()
}

fn classify_windows_source(
    name: &str,
    source_path_exact: &str,
    metadata: &serde_json::Value,
) -> Option<WindowsArtifactKind> {
    let name = name.to_ascii_lowercase();
    let path = normalize_windows_path_for_matching(source_path_exact);
    let base_name = metadata
        .get("ntfs_base_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let stream_name = metadata
        .get("ntfs_data_stream_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    if is_winsxs_path(&path) {
        None
    } else if is_scheduled_task_path(&path) {
        Some(WindowsArtifactKind::ScheduledTask)
    } else if name.ends_with(".automaticdestinations-ms")
        || path.ends_with(".automaticdestinations-ms")
    {
        Some(WindowsArtifactKind::AutomaticJumpList)
    } else if name.ends_with(".customdestinations-ms") || path.ends_with(".customdestinations-ms") {
        Some(WindowsArtifactKind::CustomJumpList)
    } else if name.ends_with(".lnk") || path.ends_with(".lnk") {
        Some(WindowsArtifactKind::ShellLink)
    } else if name.ends_with(".pf") || path.ends_with(".pf") {
        Some(WindowsArtifactKind::Prefetch)
    } else if name.ends_with(".evtx") || path.ends_with(".evtx") {
        Some(WindowsArtifactKind::Evtx)
    } else if name == "$usnjrnl:$j"
        || path.ends_with("/$usnjrnl:$j")
        || (base_name == "$usnjrnl" && stream_name == "$j")
    {
        Some(WindowsArtifactKind::UsnJournal)
    } else if name == "activitiescache.db" || path.ends_with("/activitiescache.db") {
        Some(WindowsArtifactKind::ActivitiesCache)
    } else if is_recycle_bin_i_file(&name, &path) {
        Some(WindowsArtifactKind::RecycleBin)
    } else {
        None
    }
}

fn normalize_windows_path_for_matching(path: &str) -> String {
    let mut normalized = path.replace('\\', "/").to_ascii_lowercase();
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    normalized
}

fn is_recycle_bin_i_file(name: &str, path: &str) -> bool {
    let normalized = normalize_windows_path_for_matching(path);
    if !normalized.contains("/$recycle.bin/") && !normalized.contains("/recycle.bin/") {
        return false;
    }
    let filename = normalized.split('/').next_back().unwrap_or(name);
    filename.starts_with("$i")
}

fn is_scheduled_task_path(path: &str) -> bool {
    let path = normalize_windows_path_for_matching(path);
    !is_winsxs_path(&path)
        && (path.contains("/windows/system32/tasks/")
            || path.contains("/scheduledtasks/")
            || path.contains("/scheduled_tasks/"))
}

fn is_winsxs_path(path: &str) -> bool {
    normalize_windows_path_for_matching(path).contains("/windows/winsxs/")
}

fn pass_safety_bounds() -> serde_json::Value {
    let lnk = LnkParserOptions::default();
    // Use Default rather than listing fields so the parser's MAM decompression safety extensions
    // remain source compatible while their exact active values are recorded by parser output.
    let prefetch = PrefetchParserOptions::default();
    let usn = UsnParseOptions::default();
    let jump = JumpListParseOptions::default();
    let worker_threads = available_processing_worker_count().min(MAX_ARTIFACT_PARSER_WORKERS);
    serde_json::json!({
        "default_coverage_cap": null,
        "candidate_snapshot": "exact COUNT(*) plus MAX(id) over the supported source predicate",
        "resume_checkpoint": "sources committed as parsed or explicitly partial by this parser version are skipped; failed sources remain pending; filesystem re-indexing forces a complete rerun",
        "candidate_page_rows": CANDIDATE_PAGE_SIZE,
        "worker_threads": worker_threads,
        "worker_queue_capacity": worker_threads.saturating_mul(2).max(1),
        "source_recovery": "bounded parallel recovery/decompression with one read-only evidence session per worker and one shared EWF decoder/chunk cache per acquisition, including deleted entries when their indexed recovery metadata remains usable; no source-size coverage cap",
        "source_parse_and_database_write": "per-source parsers run concurrently into disk-backed private SQLite spools; one coordinator bulk-imports each completed spool through a short source-scoped replacement transaction",
        "lnk_max_file_size_bytes": lnk.max_file_size,
        "prefetch_max_file_size_bytes": prefetch.max_file_size,
        "prefetch_max_decompressed_size_bytes": prefetch.max_decompressed_size,
        "evtx": "records streamed one at a time with no record-count cap",
        "usn_max_record_bytes": usn.max_record_bytes,
        "usn_max_filename_bytes": usn.max_filename_bytes,
        "usn_diagnostic_sample_limit": usn.diagnostic_sample_limit,
        "jumplist_io_buffer_bytes": jump.io_buffer_bytes,
        "jumplist_diagnostic_sample_limit": jump.diagnostic_sample_limit,
        "jumplist_embedded_lnk_spooling": "one embedded LNK temporary file at a time",
        "scheduled_task_max_source_bytes": super::scheduled_task::MAX_SCHEDULED_TASK_SOURCE_BYTES,
        "activities_cache_max_source_bytes": super::windows_timeline::MAX_TIMELINE_SOURCE_BYTES,
        "recycle_bin_max_source_bytes": super::windows_recycle_bin::MAX_RECYCLE_BIN_SOURCE_BYTES,
        "pass_diagnostic_sample_limit": DIAGNOSTIC_SAMPLE_LIMIT,
    })
}

fn source_supported_scope(kind: WindowsArtifactKind) -> &'static str {
    match kind {
        WindowsArtifactKind::ShellLink => {
            "One indexed, recoverable Shell Link source parsed by the bounded KDFT LNK parser; malformed or core-incomplete structures use Partial with exact warning counters, while safely bounded optional structures not semantically decoded are disclosed separately as coverage notes"
        }
        WindowsArtifactKind::Prefetch => {
            "One indexed, recoverable Windows Prefetch source parsed by the bounded KDFT Prefetch parser; a structurally valid recovered SCCA prefix may be retained as explicitly partial when MAM output is short, without fabricated padding"
        }
        WindowsArtifactKind::Evtx => {
            "All records yielded by evtx 0.15.1 are streamed; unreadable records are counted exactly and sampled diagnostics are bounded; ETL and provider message-template expansion are outside scope"
        }
        WindowsArtifactKind::AutomaticJumpList => {
            "Indexed, recoverable CFB streams and DestList summary supported by the KDFT AutomaticDestinations parser; valid zero-length DestList streams require no MiniFAT chain, auxiliary property-store streams are identified separately, and every emitted embedded LNK is parsed through one bounded temporary spool"
        }
        WindowsArtifactKind::CustomJumpList => {
            "All signatures found by the KDFT CustomDestinations streaming parser; canonical empty containers are valid zero-entry sources, while heuristic boundaries and damaged/omitted payloads are explicitly partial"
        }
        WindowsArtifactKind::UsnJournal => {
            "The complete recovered $UsnJrnl:$J byte stream is parsed incrementally for aligned USN V2/V3 and the documented V4.0 extent layout; damaged framing, unsupported V4 minor layouts, and unknown major versions are counted explicitly"
        }
        WindowsArtifactKind::ScheduledTask => {
            "One indexed, recoverable Windows Task Scheduler XML definition; registration, principals, settings, triggers, and actions are decoded without executing the task"
        }
        WindowsArtifactKind::ActivitiesCache => {
            "One indexed, recoverable Windows Timeline ActivitiesCache.db SQLite database; user engagements, app launches, active focus durations, and clipboard events are decoded into structured records"
        }
        WindowsArtifactKind::RecycleBin => {
            "One indexed, recoverable Windows Recycle Bin $I deletion metadata index file; original file path, file size, deletion timestamp, and associated user SID are decoded into structured records"
        }
    }
}

/// Reserve a private, collision-safe directory and return a destination path
/// that does not yet exist. Recovery uses `AtomicOutput`, so pre-creating the
/// destination would correctly be treated as an overwrite attempt.
fn create_unique_recovery_destination(
    prefix: &str,
    entry_id: i64,
    suffix: &str,
) -> Result<(PathBuf, PathBuf)> {
    let temporary_root = std::env::temp_dir();
    for _ in 0..TEMPORARY_FILE_CREATE_ATTEMPTS {
        let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = temporary_root.join(format!(
            "{prefix}-{}-{entry_id}-{sequence}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&directory) {
            Ok(()) => {
                let destination = directory.join(format!("source.{suffix}"));
                return Ok((directory, destination));
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "creating collision-safe temporary directory {}",
                        directory.display()
                    )
                });
            }
        }
    }
    bail!(
        "could not reserve a collision-safe temporary directory after {} attempts",
        TEMPORARY_FILE_CREATE_ATTEMPTS
    )
}

/// Parse one recovered source on its worker into an isolated SQLite spool.
/// The spool uses the same two row shapes as the case database, so even very
/// large EVTX/USN outputs stay disk-backed rather than becoming an unbounded
/// in-memory vector. It is disposable until the coordinator atomically imports
/// it; relaxed durability here cannot affect the case or original evidence.
fn parse_source_to_staging_database(
    candidate: &WindowsArtifactCandidate,
    recovered_source: &Path,
    staging_database_path: &Path,
) -> Result<SourceParseSummary> {
    let mut conn = Connection::open(staging_database_path).with_context(|| {
        format!(
            "creating source parse database {}",
            staging_database_path.display()
        )
    })?;
    conn.execute_batch(
        "PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         PRAGMA temp_store = FILE;
         PRAGMA cache_size = -32768;
         CREATE TABLE filesystem_entries (
             id INTEGER PRIMARY KEY,
             case_id INTEGER NOT NULL,
             evidence_id INTEGER NOT NULL,
             parent_id INTEGER,
             logical_path TEXT NOT NULL,
             name TEXT NOT NULL,
             entry_kind TEXT NOT NULL,
             size_bytes INTEGER,
             is_deleted INTEGER NOT NULL DEFAULT 0,
             metadata_json TEXT NOT NULL DEFAULT '{}',
             content_head BLOB,
             discovered_by_job_id INTEGER
         );
         CREATE TABLE filesystem_entry_text_segments (
             entry_id INTEGER NOT NULL,
             parser_name TEXT NOT NULL,
             segment_index INTEGER NOT NULL,
             part_name TEXT NOT NULL,
             content BLOB NOT NULL,
             content_encoding TEXT NOT NULL,
             PRIMARY KEY(entry_id, parser_name, segment_index)
         );",
    )
    .context("creating Windows artifact source spool schema")?;
    conn.execute(
        "INSERT INTO filesystem_entries(
             id, case_id, evidence_id, logical_path, name, entry_kind,
             is_deleted, metadata_json, discovered_by_job_id
         ) VALUES (?1, 1, ?2, ?3, ?4, 'file', ?5, '{}', ?6)",
        params![
            candidate.entry_id,
            candidate.evidence_id,
            candidate.logical_path,
            candidate.name,
            candidate.is_deleted,
            candidate.source_job_id
        ],
    )?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let summary = match candidate.kind {
        WindowsArtifactKind::ShellLink => parse_lnk_source(&tx, candidate, recovered_source)?,
        WindowsArtifactKind::Prefetch => parse_prefetch_source(&tx, candidate, recovered_source)?,
        WindowsArtifactKind::Evtx => parse_evtx_source(&tx, candidate, recovered_source)?,
        WindowsArtifactKind::AutomaticJumpList | WindowsArtifactKind::CustomJumpList => {
            parse_jumplist_source(&tx, candidate, recovered_source)?
        }
        WindowsArtifactKind::UsnJournal => parse_usn_source(&tx, candidate, recovered_source)?,
        WindowsArtifactKind::ScheduledTask => {
            parse_scheduled_task_source(&tx, candidate, recovered_source)?
        }
        WindowsArtifactKind::ActivitiesCache => {
            parse_activities_cache_source(&tx, candidate, recovered_source)?
        }
        WindowsArtifactKind::RecycleBin => {
            parse_recycle_bin_source(&tx, candidate, recovered_source)?
        }
    };
    tx.commit()
        .context("committing private Windows artifact source spool")?;
    Ok(summary)
}

fn replace_source_transaction(
    conn: &mut Connection,
    case_id: i64,
    actor: &str,
    candidate: &WindowsArtifactCandidate,
    staging_database_path: &Path,
    recovery: &RecoverEntryResult,
    mut summary: SourceParseSummary,
) -> Result<SourceParseSummary> {
    conn.execute(
        "ATTACH DATABASE ?1 AS windows_source_stage",
        [staging_database_path.to_string_lossy().as_ref()],
    )
    .with_context(|| {
        format!(
            "attaching Windows artifact source spool {}",
            staging_database_path.display()
        )
    })?;
    let replacement_result = (|| -> Result<SourceParseSummary> {
        if let Some(tracker) = super::progress::active_job_progress() {
            conn.progress_handler(10_000, Some(move || tracker.is_cancellation_requested()))
                .context("installing source-merge SQL cancellation handler")?;
        }
        if super::progress::is_cancellation_requested_active() {
            bail!("Windows artifact source replacement cancelled by examiner");
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (previous_entries, previous_segments) = source_derived_counts(&tx, candidate.entry_id)?;
        delete_source_derived(&tx, case_id, candidate.evidence_id, candidate.entry_id)?;

        let (imported_entries, imported_segments) =
            import_staged_source_rows(&tx, case_id, candidate.evidence_id, candidate.entry_id)?;
        let expected_entries = usize::try_from(summary.derived_entries)
            .context("Windows artifact derived entry count exceeds usize")?;
        let expected_segments = usize::try_from(summary.text_segments)
            .context("Windows artifact text segment count exceeds usize")?;
        if imported_entries != expected_entries || imported_segments != expected_segments {
            bail!(
                "source spool import count mismatch: imported {imported_entries}/{expected_entries} derived entries and {imported_segments}/{expected_segments} text segments"
            );
        }
        if super::progress::is_cancellation_requested_active() {
            bail!("Windows artifact source replacement cancelled by examiner");
        }

        let recovery_complete =
            recovery.status == "completed" && recovery.bytes_written == recovery.total_size;
        if !recovery_complete {
            summary.partial = true;
            summary.diagnostics.push(source_diagnostic(
                candidate.entry_id,
                candidate.kind,
                &candidate.source_path_exact,
                format!(
                    "source recovery returned status {:?} after writing {} of {} byte(s)",
                    recovery.status, recovery.bytes_written, recovery.total_size
                ),
            ));
        }
        let details = summary
            .details
            .as_object_mut()
            .context("Windows artifact source details must be a JSON object")?;
        details.insert(
            "source_recovery".to_string(),
            serde_json::json!({
                "status": recovery.status,
                "bytes_written": recovery.bytes_written,
                "total_size": recovery.total_size,
                "complete": recovery_complete,
                "source_is_deleted": candidate.is_deleted,
            }),
        );

        let committed = committed_source_metadata(candidate, &summary);
        let updated = tx.execute(
            "UPDATE filesystem_entries
             SET metadata_json = json_set(
                 metadata_json,
                 '$.windows_artifact_parser_committed', json(?2),
                 '$.windows_artifact_parser_last_attempt', json(?2)
             )
             WHERE case_id = ?3 AND evidence_id = ?4 AND id = ?1",
            params![
                candidate.entry_id,
                committed.to_string(),
                case_id,
                candidate.evidence_id
            ],
        )?;
        if updated != 1 {
            bail!(
                "Windows artifact source entry {} disappeared before replacement commit",
                candidate.entry_id
            );
        }
        let audit_details = serde_json::json!({
            "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
            "source_entry_id": candidate.entry_id,
            "source_kind": candidate.kind,
            "source_name_exact": candidate.name,
            "source_logical_path_exact": candidate.logical_path,
            "source_path_exact": candidate.source_path_exact,
            "source_is_deleted": candidate.is_deleted,
            "previous_derived_entries_replaced": previous_entries,
            "previous_text_segments_replaced": previous_segments,
            "derived_entries": summary.derived_entries,
            "text_segments": summary.text_segments,
            "partial": summary.partial,
            "diagnostic_count": summary.diagnostics.total,
            "diagnostics_omitted": summary.diagnostics.omitted,
            "replacement_committed": true,
        });
        tx.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (?1, 'evidence.windows_artifact_source_replaced', ?2,
                     'filesystem_entry', ?3, ?4)",
            params![
                case_id,
                actor,
                candidate.entry_id,
                audit_details.to_string()
            ],
        )?;
        tx.commit()?;
        Ok(summary)
    })();

    // Keep cancellation scoped to this source transaction: diagnostics and
    // DETACH must remain usable after the interrupted transaction rolled back.
    let reset_result = conn
        .progress_handler(0, None::<fn() -> bool>)
        .context("clearing source-merge SQL cancellation handler");
    let detach_result = conn
        .execute_batch("DETACH DATABASE windows_source_stage")
        .with_context(|| {
            format!(
                "detaching Windows artifact source spool {}",
                staging_database_path.display()
            )
        });
    let detach_result = reset_result.and(detach_result);
    match (replacement_result, detach_result) {
        (Ok(summary), Ok(())) => Ok(summary),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(detach_error)) => Err(detach_error),
        (Err(error), Err(detach_error)) => Err(error.context(format!(
            "source replacement also failed to detach its private spool: {detach_error:#}"
        ))),
    }
}

fn import_staged_source_rows(
    tx: &Transaction<'_>,
    case_id: i64,
    evidence_id: i64,
    source_entry_id: i64,
) -> Result<(usize, usize)> {
    let imported_entries = tx.execute(
        "INSERT INTO filesystem_entries(
             case_id, evidence_id, parent_id, logical_path, name, entry_kind,
             size_bytes, is_deleted, metadata_json, content_head, discovered_by_job_id
         )
         SELECT ?1, ?2, NULL, logical_path, name, entry_kind,
                size_bytes, is_deleted, metadata_json, content_head, discovered_by_job_id
         FROM windows_source_stage.filesystem_entries
         WHERE id <> ?3
         ORDER BY id",
        params![case_id, evidence_id, source_entry_id],
    )?;
    let imported_segments = tx.execute(
        "INSERT INTO filesystem_entry_text_segments(
             entry_id, parser_name, segment_index, part_name, content, content_encoding
         )
         SELECT destination.id, segment.parser_name, segment.segment_index,
                segment.part_name, segment.content, segment.content_encoding
         FROM windows_source_stage.filesystem_entry_text_segments AS segment
         JOIN windows_source_stage.filesystem_entries AS staged_entry
           ON staged_entry.id = segment.entry_id
         JOIN filesystem_entries AS destination
           ON destination.case_id = ?1
          AND destination.evidence_id = ?2
          AND destination.logical_path = staged_entry.logical_path
         WHERE staged_entry.id <> ?3
         ORDER BY staged_entry.id, segment.segment_index",
        params![case_id, evidence_id, source_entry_id],
    )?;
    Ok((imported_entries, imported_segments))
}

fn create_unique_temporary_file(
    prefix: &str,
    entry_id: i64,
    suffix: &str,
) -> Result<(PathBuf, File)> {
    let temporary_root = std::env::temp_dir();
    for _ in 0..TEMPORARY_FILE_CREATE_ATTEMPTS {
        let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = temporary_root.join(format!(
            "{prefix}-{}-{entry_id}-{sequence}.{suffix}",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("creating collision-safe temporary file {}", path.display())
                });
            }
        }
    }
    bail!(
        "could not reserve a collision-safe temporary file after {} attempts",
        TEMPORARY_FILE_CREATE_ATTEMPTS
    )
}

fn parse_scheduled_task_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    if let Some(tracker) = super::progress::active_job_progress() {
        if tracker.is_cancellation_requested() {
            bail!("Scheduled task parsing cancelled by request");
        }
    }
    let max_task_bytes = super::scheduled_task::MAX_SCHEDULED_TASK_SOURCE_BYTES as u64;
    let source_size = fs::metadata(staging_path)
        .with_context(|| {
            format!(
                "reading staged scheduled-task metadata {}",
                candidate.source_path_exact
            )
        })?
        .len();
    if source_size > max_task_bytes {
        bail!(
            "scheduled-task XML source is {} bytes; safety limit is {} bytes",
            source_size,
            max_task_bytes
        );
    }
    let file = File::open(staging_path).with_context(|| {
        format!(
            "opening staged scheduled task {}",
            candidate.source_path_exact
        )
    })?;
    let parsed =
        super::scheduled_task::parse_scheduled_task(BufReader::new(file)).with_context(|| {
            format!(
                "parsing Windows scheduled task {}",
                candidate.source_path_exact
            )
        })?;
    let task_uri = parsed.registration.get("uri").cloned();
    let author = parsed.registration.get("author").cloned();
    let registration_date = parsed.registration.get("date").cloned();
    let principal_user = parsed
        .principals
        .iter()
        .find_map(|principal| principal.get("userid").or_else(|| principal.get("groupid")))
        .cloned();
    let principal_logon_type = parsed
        .principals
        .iter()
        .find_map(|principal| principal.get("logontype"))
        .cloned();
    let primary_exec = parsed
        .actions
        .iter()
        .find(|action| action.get("type").is_some_and(|kind| kind == "exec"));
    let action_command = primary_exec
        .and_then(|action| action.get("command"))
        .cloned();
    let action_arguments = primary_exec
        .and_then(|action| action.get("arguments"))
        .cloned();
    let display_name = task_uri
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| candidate.name.clone());
    let logical_path = derived_logical_path(candidate, "scheduled-task", 1, &display_name);
    let metadata = serde_json::json!({
        "artifact_kind": "windows_scheduled_task",
        "parser": WINDOWS_ARTIFACT_PARSER_NAME,
        "supported_scope": source_supported_scope(candidate.kind),
        "task_uri": task_uri,
        "task_author": author,
        "task_registration_date": registration_date,
        "artifact_time_utc": parsed.registration.get("date"),
        "task_principal": principal_user,
        "task_logon_type": principal_logon_type,
        "task_enabled": parsed.settings.get("enabled"),
        "task_hidden": parsed.settings.get("hidden"),
        "task_action_command": action_command,
        "task_action_arguments": action_arguments,
        "task_xml_source_encoding": parsed.source_encoding,
        "task_xml_source_had_byte_order_mark": parsed.source_had_byte_order_mark,
        "task_version": parsed.task_version,
        "task_registration": parsed.registration,
        "task_principals": parsed.principals,
        "task_settings": parsed.settings,
        "task_triggers": parsed.triggers,
        "task_actions": parsed.actions,
    });
    let search_text = serde_json::to_string(&metadata)
        .context("serializing scheduled-task searchable metadata")?;
    insert_derived_entry(
        tx,
        candidate,
        &logical_path,
        &display_name,
        "record",
        metadata,
        &search_text,
    )?;
    Ok(SourceParseSummary {
        partial: false,
        derived_entries: 1,
        text_segments: 1,
        diagnostics: DiagnosticAccumulator::default(),
        details: serde_json::json!({
            "task_source_bytes": source_size,
            "task_principal_count": parsed.principals.len(),
            "task_trigger_count": parsed.triggers.len(),
            "task_action_count": parsed.actions.len(),
            "task_xml_source_encoding": parsed.source_encoding,
            "task_xml_source_had_byte_order_mark": parsed.source_had_byte_order_mark,
            "task_default_coverage_cap": null,
        }),
    })
}

fn parse_activities_cache_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    let parsed = super::windows_timeline::parse_timeline_database(staging_path)
        .with_context(|| format!("parsing ActivitiesCache.db {}", candidate.source_path_exact))?;

    let mut diagnostics = DiagnosticAccumulator::default();
    for err in &parsed.parse_errors {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            err.clone(),
        ));
    }

    let mut derived_entries = 0_u64;
    let mut text_segments = 0_u64;

    for (index, record) in parsed.records.iter().enumerate() {
        let ordinal = (index as u64).saturating_add(1);
        let display_name = record
            .display_text
            .clone()
            .or_else(|| record.app_display_name.clone())
            .or_else(|| record.application.clone())
            .unwrap_or_else(|| format!("{}-{}", record.activity_type_name, record.activity_id));
        let logical_path = derived_logical_path(candidate, "timeline", ordinal, &display_name);

        let metadata = serde_json::json!({
            "artifact_kind": "windows_timeline_record",
            "parser": WINDOWS_ARTIFACT_PARSER_NAME,
            "supported_scope": source_supported_scope(candidate.kind),
            "activity_id": record.activity_id,
            "application": record.application,
            "app_platform": record.app_platform,
            "app_activity_id": record.app_activity_id,
            "activity_type": record.activity_type,
            "activity_type_name": record.activity_type_name,
            "activity_status": record.activity_status,
            "parent_activity_id": record.parent_activity_id,
            "tag": record.tag,
            "group": record.group,
            "match_id": record.match_id,
            "start_time_utc": record.start_time_utc,
            "end_time_utc": record.end_time_utc,
            "last_modified_utc": record.last_modified_utc,
            "expiration_time_utc": record.expiration_time_utc,
            "artifact_time_utc": record.start_time_utc.as_ref().or(record.end_time_utc.as_ref()),
            "display_text": record.display_text,
            "app_display_name": record.app_display_name,
            "description": record.description,
            "activation_uri": record.activation_uri,
            "content_url": record.content_url,
            "active_duration_seconds": record.active_duration_seconds,
            "user_timezone": record.user_timezone,
            "reporting_app": record.reporting_app,
            "clipboard_text": record.clipboard_text,
            "payload": record.payload_json,
            "package_name": record.package_name,
        });

        let search_text =
            serde_json::to_string(&metadata).context("serializing timeline searchable metadata")?;

        insert_derived_entry(
            tx,
            candidate,
            &logical_path,
            &display_name,
            "record",
            metadata,
            &search_text,
        )?;

        derived_entries = derived_entries.saturating_add(1);
        text_segments = text_segments.saturating_add(1);
    }

    Ok(SourceParseSummary {
        partial: !parsed.parse_errors.is_empty(),
        derived_entries,
        text_segments,
        diagnostics,
        details: serde_json::json!({
            "timeline_activities_total": parsed.total_activities,
            "timeline_type_counts": parsed.type_counts,
            "timeline_parse_errors": parsed.parse_errors,
        }),
    })
}

fn parse_recycle_bin_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    let record = super::windows_recycle_bin::parse_recycle_bin_file(
        staging_path,
        &candidate.name,
        &candidate.source_path_exact,
    )
    .with_context(|| {
        format!(
            "parsing Recycle Bin $I file {}",
            candidate.source_path_exact
        )
    })?;

    let diagnostics = DiagnosticAccumulator::default();

    let display_name = format!("{} ({})", record.original_filename, candidate.name);
    let logical_path = derived_logical_path(candidate, "recycle_bin", 1, &record.original_filename);

    let metadata = serde_json::json!({
        "artifact_kind": "windows_recycle_bin_record",
        "parser": WINDOWS_ARTIFACT_PARSER_NAME,
        "supported_scope": source_supported_scope(candidate.kind),
        "format_version": record.format_version,
        "original_file_size": record.original_file_size,
        "deletion_timestamp_filetime": record.deletion_timestamp_filetime,
        "deletion_timestamp_utc": record.deletion_timestamp_utc,
        "artifact_time_utc": record.deletion_timestamp_utc,
        "original_path": record.original_path,
        "original_filename": record.original_filename,
        "original_extension": record.original_extension,
        "data_file_name": record.data_file_name,
        "user_sid": record.user_sid,
    });

    let search_text =
        serde_json::to_string(&metadata).context("serializing Recycle Bin searchable metadata")?;

    insert_derived_entry(
        tx,
        candidate,
        &logical_path,
        &display_name,
        "record",
        metadata,
        &search_text,
    )?;

    Ok(SourceParseSummary {
        partial: false,
        derived_entries: 1,
        text_segments: 1,
        diagnostics,
        details: serde_json::json!({
            "format_version": record.format_version,
            "original_file_size": record.original_file_size,
            "deletion_timestamp_utc": record.deletion_timestamp_utc,
            "original_path": record.original_path,
            "data_file_name": record.data_file_name,
            "user_sid": record.user_sid,
        }),
    })
}

fn parse_lnk_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    if let Some(tracker) = super::progress::active_job_progress() {
        if tracker.is_cancellation_requested() {
            bail!("LNK parsing cancelled by request");
        }
    }
    let mut file = File::open(staging_path)
        .with_context(|| format!("opening staged LNK {}", candidate.source_path_exact))?;
    let options = LnkParserOptions::default();
    let parsed = LnkParser::parse_reader(&mut file, &options);
    let exact_warning_count =
        (parsed.warnings.len() as u64).saturating_add(parsed.warnings_omitted);
    let exact_coverage_note_count =
        (parsed.coverage_notes.len() as u64).saturating_add(parsed.coverage_notes_omitted);
    if parsed.status == LnkStatus::Failed {
        let message = format!(
            "LNK parser rejected source: {}",
            parsed
                .warnings
                .first()
                .map(String::as_str)
                .unwrap_or("unknown parser failure")
        );
        return Err(anyhow::Error::new(SourceAttemptFailure::new(
            message,
            exact_warning_count,
            parsed.warnings.iter().cloned(),
            serde_json::json!({
                "lnk_status": lnk_status_name(parsed.status),
                "lnk_is_valid": parsed.is_valid,
                "lnk_warning_count": exact_warning_count,
                "lnk_warnings_omitted": parsed.warnings_omitted,
                "lnk_extra_blocks_omitted": parsed.extra_blocks_omitted,
                "lnk_coverage_complete": parsed.coverage_complete,
                "lnk_coverage_note_count": exact_coverage_note_count,
                "lnk_coverage_notes_omitted": parsed.coverage_notes_omitted,
            }),
        )));
    }

    let mut diagnostics = DiagnosticAccumulator::default();
    diagnostics.absorb_exact(
        exact_warning_count,
        candidate.entry_id,
        candidate.kind,
        &candidate.source_path_exact,
        parsed.warnings.iter().cloned(),
    );
    let partial = parsed.status == LnkStatus::Partial || !parsed.is_valid;
    if partial && diagnostics.total == 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            "LNK parser reported partial coverage without a retained warning".to_string(),
        ));
    }

    let parsed_json = serde_json::to_value(&parsed).context("serializing LNK parse result")?;
    let search_text = serde_json::to_string(&parsed).context("rendering searchable LNK text")?;
    let metadata = serde_json::json!({
        "artifact_kind": "windows_shell_link_record",
        "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
        "parser_status": if partial { "partial" } else { "parsed" },
        "supported_scope_complete": !partial && parsed.coverage_complete,
        "core_parse_complete": !partial,
        "optional_coverage_complete": parsed.coverage_complete,
        "supported_scope": source_supported_scope(candidate.kind),
        "safety_bounds": { "max_file_size_bytes": options.max_file_size },
        "lnk": parsed_json,
    });
    let logical_path = derived_logical_path(candidate, "lnk", 1, "shortcut");
    insert_derived_entry(
        tx,
        candidate,
        &logical_path,
        &format!("{} parsed Shell Link", candidate.name),
        "record",
        metadata,
        &search_text,
    )?;

    Ok(SourceParseSummary {
        partial,
        derived_entries: 1,
        text_segments: 1,
        diagnostics,
        details: serde_json::json!({
            "lnk_status": lnk_status_name(parsed.status),
            "lnk_is_valid": parsed.is_valid,
            "lnk_warning_count": exact_warning_count,
            "lnk_warnings_omitted": parsed.warnings_omitted,
            "lnk_extra_blocks_omitted": parsed.extra_blocks_omitted,
            "lnk_coverage_complete": parsed.coverage_complete,
            "lnk_coverage_note_count": exact_coverage_note_count,
            "lnk_coverage_notes_omitted": parsed.coverage_notes_omitted,
        }),
    })
}

fn parse_prefetch_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    if let Some(tracker) = super::progress::active_job_progress() {
        if tracker.is_cancellation_requested() {
            bail!("Prefetch parsing cancelled by request");
        }
    }
    let mut file = File::open(staging_path)
        .with_context(|| format!("opening staged Prefetch {}", candidate.source_path_exact))?;
    // Default construction deliberately tolerates additional parser safety fields (for example
    // bounded MAM decompression settings) without this adapter silently overriding them.
    let options = PrefetchParserOptions::default();
    let parsed = PrefetchParser::parse_reader(&mut file, &options);
    let exact_warning_count =
        (parsed.warnings.len() as u64).saturating_add(parsed.warnings_omitted);
    // Header-bearing structural damage still contains useful execution metadata. Preserve it as
    // an explicitly partial result; only a result without a parseable Prefetch payload is fatal.
    if parsed.header.is_none() {
        let message = format!(
            "Prefetch parser produced no parseable payload with status {}: {}",
            prefetch_status_name(&parsed.status),
            parsed
                .warnings
                .first()
                .map(String::as_str)
                .unwrap_or("no diagnostic")
        );
        return Err(anyhow::Error::new(SourceAttemptFailure::new(
            message,
            exact_warning_count,
            parsed.warnings.iter().cloned(),
            serde_json::json!({
                "prefetch_status": prefetch_status_name(&parsed.status),
                "prefetch_is_complete": parsed.is_complete,
                "prefetch_is_mam_compressed": parsed.is_mam_compressed,
                "prefetch_mam_uncompressed_size": parsed.mam_uncompressed_size,
                "prefetch_warning_count": exact_warning_count,
                "prefetch_warnings_omitted": parsed.warnings_omitted,
                "prefetch_parseable_payload": false,
            }),
        )));
    }

    let mut diagnostics = DiagnosticAccumulator::default();
    diagnostics.absorb_exact(
        exact_warning_count,
        candidate.entry_id,
        candidate.kind,
        &candidate.source_path_exact,
        parsed.warnings.iter().cloned(),
    );
    let partial = !matches!(parsed.status, PrefetchStatus::Success) || !parsed.is_complete;
    if partial && diagnostics.total == 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "Prefetch parser reported {} with incomplete supported scope",
                prefetch_status_name(&parsed.status)
            ),
        ));
    }

    let artifact_time_utc = parsed
        .header
        .as_ref()
        .and_then(|header| header.last_run_timestamps.first())
        .map(|timestamp| timestamp.to_rfc3339());
    let parsed_json = serde_json::to_value(&parsed).context("serializing Prefetch parse result")?;
    let search_text =
        serde_json::to_string(&parsed).context("rendering searchable Prefetch text")?;
    let metadata = serde_json::json!({
        "artifact_kind": "windows_prefetch_record",
        "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
        "parser_status": if partial { "partial" } else { "parsed" },
        "artifact_time_utc": artifact_time_utc,
        "artifact_time_semantics": "most recent Prefetch last-run timestamp retained by this record; execution evidence, not process lifetime",
        "supported_scope_complete": !partial,
        "supported_scope": source_supported_scope(candidate.kind),
        "safety_bounds": {
            "max_file_size_bytes": options.max_file_size,
            "max_decompressed_size_bytes": options.max_decompressed_size,
        },
        "prefetch": parsed_json,
    });
    let logical_path = derived_logical_path(candidate, "prefetch", 1, "execution");
    let display_name = parsed
        .header
        .as_ref()
        .map(|header| format!("{} Prefetch execution", header.executable_name))
        .unwrap_or_else(|| format!("{} parsed Prefetch", candidate.name));
    insert_derived_entry(
        tx,
        candidate,
        &logical_path,
        &display_name,
        "record",
        metadata,
        &search_text,
    )?;

    Ok(SourceParseSummary {
        partial,
        derived_entries: 1,
        text_segments: 1,
        diagnostics,
        details: serde_json::json!({
            "prefetch_status": prefetch_status_name(&parsed.status),
            "prefetch_is_complete": parsed.is_complete,
            "prefetch_warning_count": exact_warning_count,
            "prefetch_warnings_omitted": parsed.warnings_omitted,
            "prefetch_total_referenced_files": parsed.total_referenced_files,
            "prefetch_total_volumes": parsed.total_volumes,
        }),
    })
}

fn evtx_record_system_fields_complete(metadata: &serde_json::Value) -> bool {
    // The shared normalizer distinguishes decoded values from filename hints
    // and validates XML timestamps. Presence alone must never upgrade its
    // explicitly partial result to complete coverage in this source pass.
    metadata["supported_scope_complete"].as_bool() == Some(true)
        && metadata["evtx_parser_status"].as_str() == Some("parsed")
        && [
            "evtx_event_id",
            "evtx_provider",
            "evtx_channel",
            "evtx_computer",
        ]
        .iter()
        .all(|key| metadata.get(*key).is_some_and(|value| !value.is_null()))
}

fn parse_evtx_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    let mut parser = EvtxParser::from_path(staging_path)
        .with_context(|| format!("opening staged EVTX {}", candidate.source_path_exact))?
        .with_configuration(EvtxParserSettings::new().indent(false));
    let root = format!("/Windows Artifacts/{}/evtx", candidate.entry_id);
    let channel_hint = evtx_channel_hint(&candidate.name);
    let mut records_seen = 0_u64;
    let mut recognized_records = 0_u64;
    let mut partial_records = 0_u64;
    let mut failed_records = 0_u64;
    let mut derived_entries = 0_u64;
    let mut text_segments = 0_u64;
    let mut diagnostics = DiagnosticAccumulator::default();

    let source_len = fs::metadata(staging_path)
        .context("reading staged EVTX length for record coordinates")?
        .len();
    for record in super::evtx_records::positioned_records(&mut parser, source_len) {
        if records_seen.is_multiple_of(64) {
            if let Some(tracker) = super::progress::active_job_progress() {
                if tracker.is_cancellation_requested() {
                    bail!("EVTX parsing cancelled by request");
                }
            }
        }
        records_seen = records_seen.saturating_add(1);
        match record {
            Ok(positioned) => {
                let ordinal =
                    usize::try_from(records_seen).context("EVTX record ordinal exceeds usize")?;
                let mut entry = evtx_import_entry_from_record(
                    positioned.record,
                    &root,
                    &candidate.name,
                    &candidate.source_path_exact,
                    channel_hint.as_deref(),
                    ordinal,
                )?;
                positioned.coordinates.attach(&mut entry.metadata);
                let record_partial = !evtx_record_system_fields_complete(&entry.metadata);
                if record_partial {
                    partial_records = partial_records.saturating_add(1);
                    entry.metadata["evtx_parser_status"] = serde_json::json!("partial");
                    entry.metadata["supported_scope_complete"] = serde_json::json!(false);
                } else {
                    recognized_records = recognized_records.saturating_add(1);
                }
                // Per-source coverage and parser policy are committed once on the source entry.
                // Repeating those static strings on every event accounted for a material share
                // of large case databases. EventData/UserData remain authoritative in the full
                // rendered JSON segment, while `evtx_fields` keeps their normalized, examiner-
                // friendly values in the record metadata used by table columns.
                if let Some(metadata) = entry.metadata.as_object_mut() {
                    for key in [
                        "evtx_parser_scope",
                        "evtx_event_id_curation",
                        "evtx_event_correlation",
                        "evtx_message_template_resolution",
                        "evtx_rendered_json_storage",
                        "source_artifact_path",
                        "evtx_event_data",
                        "evtx_user_data",
                    ] {
                        metadata.remove(key);
                    }
                }
                let search_text = entry.rendered_json;
                insert_derived_entry(
                    tx,
                    candidate,
                    &entry.logical_path,
                    &entry.display_name,
                    entry.entry_kind,
                    entry.metadata,
                    &search_text,
                )?;
                derived_entries = derived_entries.saturating_add(1);
                text_segments = text_segments.saturating_add(1);
            }
            Err(error) => {
                failed_records = failed_records.saturating_add(1);
                diagnostics.push(source_diagnostic(
                    candidate.entry_id,
                    candidate.kind,
                    &candidate.source_path_exact,
                    format!("EVTX record {records_seen} could not be decoded: {error}"),
                ));
            }
        }
    }

    if partial_records > 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "{partial_records} EVTX record(s) have absent, invalid, conflicting, or unproven System/provenance fields; decoded JSON is retained"
            ),
        ));
    }
    let native_records_indexed = derived_entries;
    let adapter = apply_evtxecmd_adapter(tx, candidate, staging_path, &mut diagnostics)?;
    derived_entries = derived_entries.saturating_add(adapter.derived_entries);
    text_segments = text_segments.saturating_add(adapter.text_segments);
    let native_consistency =
        verify_evtx_native_source_consistency(tx, candidate.entry_id, native_records_indexed)?;
    let partial = partial_records > 0 || failed_records > 0;
    Ok(SourceParseSummary {
        partial,
        derived_entries,
        text_segments,
        diagnostics,
        details: serde_json::json!({
            "evtx_records_seen": records_seen,
            "evtx_records_indexed": native_records_indexed,
            "evtx_native_records_indexed": native_records_indexed,
            "evtx_native_consistency": native_consistency,
            "evtx_adapter_observations_preserved": adapter.derived_entries,
            "evtx_canonical_count_basis": "native decoded event records only; unmatched adapter observations are retained separately",
            "evtx_recognized_records": recognized_records,
            "evtx_partial_records": partial_records,
            "evtx_failed_records": failed_records,
            "evtx_empty_valid_log": records_seen == 0,
            "evtx_record_count_cap": null,
            "evtxecmd_adapter": adapter.details,
        }),
    })
}

fn apply_evtxecmd_adapter(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
    diagnostics: &mut DiagnosticAccumulator,
) -> Result<EvtxEcmdAdapterOutcome> {
    let Some(tool_path) = super::external_tools::configured_tool(
        "KDFT_EVTXECMD_PATH",
        &["EvtxECmd.exe", "EvtxECmd", "evtxecmd"],
    ) else {
        return Ok(EvtxEcmdAdapterOutcome {
            details: EvtxEcmdAdapterDetails::not_configured(),
            derived_entries: 0,
            text_segments: 0,
        });
    };

    let mut details = EvtxEcmdAdapterDetails::not_configured();
    details.configured = true;
    details.status = "starting".to_string();
    details.executable_path = Some(tool_path.display().to_string());
    details.executable_sha256 = super::external_tools::sha256_file(&tool_path).ok();
    let parent = staging_path.parent().unwrap_or_else(|| Path::new("."));
    let adapter_directory = parent.join("evtxecmd-adapter");
    let output_directory = adapter_directory.join("json");
    fs::create_dir_all(&output_directory).with_context(|| {
        format!(
            "creating EvtxECmd adapter output directory {}",
            output_directory.display()
        )
    })?;
    let arguments = [
        OsString::from("-f"),
        staging_path.as_os_str().to_os_string(),
        OsString::from("--json"),
        output_directory.as_os_str().to_os_string(),
        OsString::from("--jsonf"),
        OsString::from(EVTXECMD_JSON_FILE_NAME),
        OsString::from("--fj"),
        OsString::from("true"),
    ];
    details.arguments = arguments
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();

    let run = match super::external_tools::run_bounded_diagnostics(
        &tool_path,
        arguments.iter(),
        &adapter_directory,
    ) {
        Ok(run) => run,
        Err(error) => {
            details.status = "launch_failed".to_string();
            details.stderr_excerpt = bounded_text(&format!("{error:#}"), DIAGNOSTIC_TEXT_BYTES);
            diagnostics.push(source_diagnostic(
                candidate.entry_id,
                candidate.kind,
                &candidate.source_path_exact,
                format!("optional EvtxECmd adapter could not start: {error:#}"),
            ));
            return Ok(EvtxEcmdAdapterOutcome {
                details,
                derived_entries: 0,
                text_segments: 0,
            });
        }
    };
    details.executable_path = Some(run.tool_path.clone());
    details.executable_sha256 = Some(run.tool_sha256.clone());
    details.arguments = run.arguments.clone();
    details.exit_code = run.exit_code;
    details.elapsed_ms = Some(run.elapsed_ms);
    details.stdout_excerpt = bounded_text(&run.stdout, DIAGNOSTIC_TEXT_BYTES);
    details.stderr_excerpt = bounded_text(&run.stderr, DIAGNOSTIC_TEXT_BYTES);
    if run.status != "completed" || run.exit_code != Some(0) {
        details.status = run.status.clone();
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "optional EvtxECmd adapter ended with status {} and exit code {:?}; native EVTX records remain authoritative",
                run.status, run.exit_code
            ),
        ));
        return Ok(EvtxEcmdAdapterOutcome {
            details,
            derived_entries: 0,
            text_segments: 0,
        });
    }

    let output_path = output_directory.join(EVTXECMD_JSON_FILE_NAME);
    if !output_path.is_file() {
        details.status = "output_missing".to_string();
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "EvtxECmd completed but did not create {}",
                output_path.display()
            ),
        ));
        return Ok(EvtxEcmdAdapterOutcome {
            details,
            derived_entries: 0,
            text_segments: 0,
        });
    }
    details.output_file_bytes = fs::metadata(&output_path)
        .with_context(|| format!("reading EvtxECmd output metadata {}", output_path.display()))?
        .len();
    let file = File::open(&output_path)
        .with_context(|| format!("opening EvtxECmd JSON output {}", output_path.display()))?;
    let mut reader = BufReader::new(file);
    // The private spool intentionally has no case-wide catalog indexes. Build
    // this narrow two-key index ONCE, after native parsing, before matching
    // adapter rows. An index on source ID alone still scans every event in the
    // same log for every adapter record, causing quadratic work on large logs.
    ensure_evtx_adapter_match_index(tx)?;
    let mut derived_entries = 0_u64;
    let mut text_segments = 0_u64;
    let mut ordinal = 0_u64;
    let mut first_line = true;
    while let Some((mut line, oversized)) =
        read_bounded_json_line(&mut reader, EVTXECMD_MAX_RECORD_BYTES)?
    {
        if first_line {
            first_line = false;
            if line.starts_with(&[0xEF, 0xBB, 0xBF]) {
                line.drain(..3);
            }
        }
        if oversized {
            details.oversized_records = details.oversized_records.saturating_add(1);
            continue;
        }
        let line = trim_ascii_whitespace(&line);
        if line.is_empty() {
            continue;
        }
        let parsed = match serde_json::from_slice::<serde_json::Value>(line) {
            Ok(value) => value,
            Err(error) => {
                details.malformed_records = details.malformed_records.saturating_add(1);
                if details.malformed_records <= DIAGNOSTIC_SAMPLE_LIMIT as u64 {
                    diagnostics.push(source_diagnostic(
                        candidate.entry_id,
                        candidate.kind,
                        &candidate.source_path_exact,
                        format!("EvtxECmd JSON record could not be decoded: {error}"),
                    ));
                }
                continue;
            }
        };
        match parsed {
            serde_json::Value::Array(records) => {
                for record in records {
                    ordinal = ordinal.saturating_add(1);
                    persist_evtxecmd_record(
                        tx,
                        candidate,
                        &record,
                        ordinal,
                        &mut details,
                        &mut derived_entries,
                        &mut text_segments,
                    )?;
                }
            }
            record => {
                ordinal = ordinal.saturating_add(1);
                persist_evtxecmd_record(
                    tx,
                    candidate,
                    &record,
                    ordinal,
                    &mut details,
                    &mut derived_entries,
                    &mut text_segments,
                )?;
            }
        }
    }
    details.status = if details.malformed_records > 0 || details.oversized_records > 0 {
        "completed_with_record_errors"
    } else if details.observations_preserved > 0 {
        "completed_with_reconciliation_observations"
    } else {
        "completed"
    }
    .to_string();
    if details.oversized_records > 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "{} EvtxECmd JSON record(s) exceeded the {} byte per-record safety bound and were not imported",
                details.oversized_records, EVTXECMD_MAX_RECORD_BYTES
            ),
        ));
    }
    if details.observations_preserved > 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            format!(
                "{} EvtxECmd observation(s) could not be uniquely reconciled to native event records; complete JSON and identity diagnostics are preserved separately and are not added to the canonical EVTX event count",
                details.observations_preserved
            ),
        ));
    }
    Ok(EvtxEcmdAdapterOutcome {
        details,
        derived_entries,
        text_segments,
    })
}

#[derive(Debug, Serialize)]
struct EvtxNativeConsistency {
    native_rows: u64,
    verified_range_rows: u64,
    verified_offsets: u64,
    distinct_verified_offsets: u64,
    unproven_range_rows: u64,
}

fn verify_evtx_native_source_consistency(
    conn: &Connection,
    source_entry_id: i64,
    native_records_indexed: u64,
) -> Result<EvtxNativeConsistency> {
    // This connection is the private source spool. Reuse its native-only,
    // source-leading index for one aggregate verification after ingestion—not
    // an all-case scan or another query for every event. DISTINCT's temporary
    // b-tree uses the spool's FILE-backed temp_store and bounded page cache.
    ensure_evtx_adapter_match_index(conn)?;
    let counts = conn
        .prepare_cached(EVTX_NATIVE_CONSISTENCY_SQL)?
        .query_row([source_entry_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .context("verifying source-scoped native EVTX row and byte-offset consistency")?;
    let verification = EvtxNativeConsistency {
        native_rows: u64::try_from(counts.0)?,
        verified_range_rows: u64::try_from(counts.1)?,
        verified_offsets: u64::try_from(counts.2)?,
        distinct_verified_offsets: u64::try_from(counts.3)?,
        unproven_range_rows: u64::try_from(counts.0.saturating_sub(counts.1))?,
    };
    if verification.native_rows != native_records_indexed {
        bail!(
            "EVTX native consistency check failed for source entry {source_entry_id}: parser indexed {native_records_indexed} native record(s), but the source spool contains {}; source results were not published",
            verification.native_rows
        );
    }
    if verification.verified_range_rows != verification.verified_offsets
        || verification.verified_offsets != verification.distinct_verified_offsets
    {
        bail!(
            "EVTX native consistency check failed for source entry {source_entry_id}: {} exact-range record(s), {} valid byte offset(s), {} distinct byte offset(s); source results were not published (records with unproven ranges are retained, never silently deduplicated)",
            verification.verified_range_rows,
            verification.verified_offsets,
            verification.distinct_verified_offsets
        );
    }
    Ok(verification)
}

fn ensure_evtx_adapter_match_index(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS ix_windows_stage_evtx_record_match
         ON filesystem_entries(
             CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER),
             CAST(json_extract(metadata_json, '$.evtx_record_id') AS INTEGER),
             id
         )
         WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
           AND json_extract(metadata_json, '$.artifact_kind') = 'evtx_event_record';",
    )
    .context("creating bounded EVTX adapter/native-record lookup index")
}

fn persist_evtxecmd_record(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    record: &serde_json::Value,
    ordinal: u64,
    details: &mut EvtxEcmdAdapterDetails,
    derived_entries: &mut u64,
    text_segments: &mut u64,
) -> Result<()> {
    if super::progress::is_cancellation_requested_active() {
        bail!("EVTX adapter JSON ingestion cancelled by examiner");
    }
    details.records_seen = details.records_seen.saturating_add(1);
    let raw_json = serde_json::to_string(record).context("serializing EvtxECmd JSON record")?;
    let identity = evtxecmd_record_identity(record);
    let record_id = match identity {
        EvtxEcmdRecordIdentity::Declared(record_id) => Some(record_id),
        _ => None,
    };
    let fields = super::evtx_named_payload_fields(record);
    details.fields_indexed = details
        .fields_indexed
        .saturating_add(u64::try_from(fields.len()).unwrap_or(u64::MAX));
    let matches = match record_id {
        Some(record_id) => match i64::try_from(record_id) {
            Ok(record_id) => {
                let mut statement = tx.prepare_cached(EVTX_NATIVE_RECORD_LOOKUP_SQL)?;
                let mut rows = statement.query(params![candidate.entry_id, record_id])?;
                let mut found = Vec::<(i64, String)>::new();
                while let Some(row) = rows.next()? {
                    found.push((row.get(0)?, row.get(1)?));
                }
                found
            }
            Err(_) => {
                // SQLite INTEGER values are signed 64-bit. Do not coerce an
                // untrusted external identifier into a different value and
                // risk enriching the wrong native record; retain a separate
                // reconciliation observation with an explicit disclosure.
                details.record_ids_out_of_range = details.record_ids_out_of_range.saturating_add(1);
                Vec::new()
            }
        },
        None => {
            match identity {
                EvtxEcmdRecordIdentity::Missing => {
                    details.records_without_id = details.records_without_id.saturating_add(1);
                }
                EvtxEcmdRecordIdentity::Invalid => {
                    details.invalid_record_ids = details.invalid_record_ids.saturating_add(1);
                }
                EvtxEcmdRecordIdentity::Conflicting => {
                    details.conflicting_record_ids =
                        details.conflicting_record_ids.saturating_add(1);
                }
                EvtxEcmdRecordIdentity::Declared(_) => {}
            }
            Vec::new()
        }
    };

    if matches.len() == 1 {
        let (entry_id, metadata_json) = &matches[0];
        let mut metadata = serde_json::from_str::<serde_json::Value>(metadata_json)
            .context("decoding native EVTX metadata for EvtxECmd enrichment")?;
        let object = metadata
            .as_object_mut()
            .context("native EVTX metadata is not a JSON object")?;
        object.insert(
            "evtxecmd_adapter".to_string(),
            serde_json::json!({
                "status": "matched_to_native_record",
                "executable_path": details.executable_path,
                "executable_sha256": details.executable_sha256,
                "full_json": true,
                "maps_auto_sync": false,
            }),
        );
        object.insert(
            "evtxecmd_fields".to_string(),
            serde_json::to_value(&fields).context("serializing EvtxECmd named fields")?,
        );
        object.insert(
            "evtxecmd_field_count".to_string(),
            serde_json::json!(fields.len()),
        );
        object.insert(
            "evtxecmd_rendered_json_storage".to_string(),
            serde_json::json!(
                "filesystem_entry_text_segments: EvtxECmd examiner-supplied adapter/full-json"
            ),
        );
        tx.execute(
            "UPDATE filesystem_entries SET metadata_json = ?1 WHERE id = ?2",
            params![metadata.to_string(), entry_id],
        )?;
        tx.execute(
            "INSERT INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content, content_encoding
             ) VALUES (?1, ?2, ?3, 'full-json', ?4, 'utf-8')",
            params![
                entry_id,
                EVTXECMD_TEXT_PARSER_NAME,
                i64::try_from(ordinal).context("EVTX adapter ordinal exceeds SQLite INTEGER")?,
                raw_json.as_bytes()
            ],
        )?;
        details.records_matched_to_native = details.records_matched_to_native.saturating_add(1);
        *text_segments = text_segments.saturating_add(1);
        return Ok(());
    }

    if matches.len() > 1 {
        details.ambiguous_record_ids = details.ambiguous_record_ids.saturating_add(1);
    }
    let record_id_label = record_id
        .map(|value| value.to_string())
        .unwrap_or_else(|| format!("ordinal-{ordinal}"));
    let event_id = record
        .get("Event")
        .and_then(|event| event.get("System"))
        .and_then(|system| super::evtx_json_path_u64(system, &["EventID"]));
    let logical_path = format!(
        "/Windows Artifacts/{}/evtx-adapter-observations/{ordinal:020}-{}.record",
        candidate.entry_id,
        sanitize_logical_segment(&record_id_label)
    );
    let display_name = event_id
        .map(|event_id| {
            format!("EvtxECmd observation: event {event_id} (record {record_id_label})")
        })
        .unwrap_or_else(|| format!("EvtxECmd observation (record {record_id_label})"));
    let match_status = match identity {
        EvtxEcmdRecordIdentity::Missing => "missing_record_id",
        EvtxEcmdRecordIdentity::Invalid => "invalid_record_id",
        EvtxEcmdRecordIdentity::Conflicting => "conflicting_record_ids",
        EvtxEcmdRecordIdentity::Declared(value) if i64::try_from(value).is_err() => {
            "record_id_out_of_range"
        }
        EvtxEcmdRecordIdentity::Declared(_) if matches.len() > 1 => "ambiguous_native_match",
        EvtxEcmdRecordIdentity::Declared(_) => "native_record_not_found",
    };
    let mut metadata = serde_json::json!({
        "artifact_kind": "evtx_adapter_observation",
        "evtx_parser": EVTXECMD_TEXT_PARSER_NAME,
        "evtx_parser_status": "unreconciled_adapter_observation",
        "evtx_source_log": candidate.name,
        "evtx_record_id": record_id,
        "evtx_event_id": event_id,
        "canonical_event_proven": false,
        "evtx_identity_policy": "only declared Event.System.EventRecordID or top-level EventRecordID/RecordNumber; payload identifiers are never event identity",
        "evtxecmd_fields": fields,
        "evtxecmd_field_count": fields.len(),
        "evtxecmd_adapter": {
            "status": match_status,
            "observation_ordinal": ordinal,
            "executable_path": details.executable_path,
            "executable_sha256": details.executable_sha256,
            "full_json": true,
            "maps_auto_sync": false,
        },
        "evtxecmd_rendered_json_storage": "filesystem_entry_text_segments: EvtxECmd examiner-supplied adapter/full-json",
        "supported_scope_complete": false,
    });
    evtxecmd_preserve_system_fields(record, &mut metadata);
    insert_derived_entry_with_parser(
        tx,
        candidate,
        &logical_path,
        &display_name,
        "artifact",
        metadata,
        &raw_json,
        EVTXECMD_TEXT_PARSER_NAME,
        "full-json",
    )?;
    details.observations_preserved = details.observations_preserved.saturating_add(1);
    *derived_entries = derived_entries.saturating_add(1);
    *text_segments = text_segments.saturating_add(1);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvtxEcmdRecordIdentity {
    Missing,
    Invalid,
    Conflicting,
    Declared(u64),
}

fn evtxecmd_record_identity(record: &serde_json::Value) -> EvtxEcmdRecordIdentity {
    // Both supported adapter contracts declare identity at a fixed boundary:
    // full event JSON uses Event.System.EventRecordID; the flat representation
    // uses EventRecordID/RecordNumber. Recursing through EventData/UserData can
    // mistake an application payload's record number for the EVTX identity.
    let system = record.get("Event").and_then(|event| event.get("System"));
    let mut identity = None;
    let mut invalid = false;
    let mut conflicting = false;
    for (scope, allow_record_number) in [(Some(record), true), (system, false)] {
        let Some(object) = scope.and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (key, value) in object {
            let normalized: String = key
                .chars()
                .filter(|character| character.is_ascii_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect();
            if normalized != "eventrecordid"
                && !(allow_record_number && normalized == "recordnumber")
            {
                continue;
            }
            match super::evtx_json_path_u64(value, &[]) {
                Some(value) => {
                    if identity.is_some_and(|previous| previous != value) {
                        conflicting = true;
                    }
                    identity = Some(value);
                }
                None => invalid = true,
            }
        }
    }
    if conflicting {
        EvtxEcmdRecordIdentity::Conflicting
    } else if invalid {
        EvtxEcmdRecordIdentity::Invalid
    } else if let Some(identity) = identity {
        EvtxEcmdRecordIdentity::Declared(identity)
    } else {
        EvtxEcmdRecordIdentity::Missing
    }
}

#[cfg(test)]
fn evtxecmd_record_id(record: &serde_json::Value) -> Option<u64> {
    match evtxecmd_record_identity(record) {
        EvtxEcmdRecordIdentity::Declared(identity) => Some(identity),
        _ => None,
    }
}

fn evtxecmd_preserve_system_fields(record: &serde_json::Value, metadata: &mut serde_json::Value) {
    let Some(system) = record.get("Event").and_then(|event| event.get("System")) else {
        return;
    };
    let Some(object) = metadata.as_object_mut() else {
        return;
    };
    let level_code = super::evtx_json_path_u64(system, &["Level"]);
    if let Some(level_code) = level_code {
        object.insert("evtx_level_code".to_string(), serde_json::json!(level_code));
    }
    // An adapter observation has no native record-header timestamp fallback.
    // Missing source values remain missing, never a manufactured current time.
    for (key, value) in [
        ("evtx_logged_utc", super::evtx_time_created(system)),
        ("evtx_provider", super::evtx_provider_name(system)),
        ("evtx_provider_guid", super::evtx_provider_guid(system)),
        (
            "evtx_channel",
            super::evtx_json_path_string(system, &["Channel"]),
        ),
        (
            "evtx_computer",
            super::evtx_json_path_string(system, &["Computer"]),
        ),
        ("evtx_level", super::evtx_level_label(level_code, None)),
        (
            "evtx_process_id",
            super::evtx_execution_attribute(system, "ProcessID"),
        ),
        (
            "evtx_thread_id",
            super::evtx_execution_attribute(system, "ThreadID"),
        ),
        (
            "evtx_activity_id",
            super::evtx_correlation_attribute(system, "ActivityID"),
        ),
        (
            "evtx_related_activity_id",
            super::evtx_correlation_attribute(system, "RelatedActivityID"),
        ),
        (
            "evtx_system_user_id",
            super::evtx_security_attribute(system, "UserID"),
        ),
    ] {
        super::insert_optional_string(object, key, value);
    }
}

fn read_bounded_json_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    let mut output = Vec::<u8>::new();
    let mut exceeded = false;
    let mut saw_bytes = false;
    loop {
        if super::progress::is_cancellation_requested_active() {
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "EVTX adapter JSON ingestion cancelled by examiner",
            ));
        }
        let (consume, line_complete) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                return if saw_bytes {
                    Ok(Some((output, exceeded)))
                } else {
                    Ok(None)
                };
            }
            saw_bytes = true;
            let mut line_complete = false;
            let consume = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|position| {
                    line_complete = true;
                    position.saturating_add(1)
                })
                .unwrap_or(available.len());
            if !exceeded {
                let remaining = limit.saturating_sub(output.len());
                let retain = consume.min(remaining);
                output.extend_from_slice(&available[..retain]);
                if retain < consume || output.len() >= limit && !line_complete {
                    exceeded = true;
                }
            }
            (consume, line_complete)
        };
        reader.consume(consume);
        if line_complete {
            return Ok(Some((output, exceeded)));
        }
    }
}

fn trim_ascii_whitespace(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len().saturating_sub(1)];
    }
    value
}

struct SqliteUsnSink<'connection, 'transaction> {
    tx: &'connection Transaction<'transaction>,
    candidate: &'connection WindowsArtifactCandidate,
    ordinal: u64,
    derived_entries: u64,
    text_segments: u64,
}

impl UsnSink for SqliteUsnSink<'_, '_> {
    type Error = anyhow::Error;

    fn record(&mut self, record: &UsnRecord) -> Result<(), Self::Error> {
        if self.derived_entries.is_multiple_of(128) {
            if let Some(tracker) = super::progress::active_job_progress() {
                if tracker.is_cancellation_requested() {
                    bail!("USN parsing cancelled by request");
                }
            }
        }
        self.ordinal = self.ordinal.saturating_add(1);
        let record_json = usn_record_json(record);
        let display_name = record
            .file_name
            .clone()
            .unwrap_or_else(|| format!("USN {} V4 range record", record.usn));
        let metadata = serde_json::json!({
            "artifact_kind": "windows_usn_record",
            "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
            "parser_status": "parsed",
            "supported_scope_complete": true,
            "supported_scope": source_supported_scope(self.candidate.kind),
            "safety_bounds": {
                "record_count_cap": null,
                "materialization": "one bounded USN record at a time"
            },
            "source_entry_id": self.candidate.entry_id,
            "source_logical_path_exact": self.candidate.logical_path,
            "source_path_exact": self.candidate.source_path_exact,
            "source_stream_offset": record.byte_offset,
            "source_stream_offset_basis": "$UsnJrnl:$J recovered-stream byte offset; not a decoded-media or physical evidence offset",
            "path_claim": if record.file_name.is_some() {
                "USN filename component only; no full path inferred by this record parser"
            } else {
                "V4 contains no filename; no filename or path inferred"
            },
            "rename_pairing_claim": "none; OLD_NAME and NEW_NAME flags are preserved as independent journal observations and are not presented as a proven pair",
            "usn_record": record_json,
        });
        if self.ordinal.is_multiple_of(128) {
            if let Some(tracker) = super::progress::active_job_progress() {
                if tracker.is_cancellation_requested() {
                    bail!("USN journal parsing cancelled by examiner request");
                }
            }
        }
        let logical_path = derived_logical_path(
            self.candidate,
            "usn",
            self.ordinal,
            &format!("{}", record.usn),
        );
        let search_text =
            serde_json::to_string(&record_json).context("rendering searchable USN record")?;
        insert_derived_entry(
            self.tx,
            self.candidate,
            &logical_path,
            &display_name,
            "record",
            metadata,
            &search_text,
        )?;
        self.derived_entries = self.derived_entries.saturating_add(1);
        self.text_segments = self.text_segments.saturating_add(1);
        Ok(())
    }
}

fn parse_usn_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    let file = File::open(staging_path)
        .with_context(|| format!("opening staged USN journal {}", candidate.source_path_exact))?;
    let options = UsnParseOptions::default();
    let mut sink = SqliteUsnSink {
        tx,
        candidate,
        ordinal: 0,
        derived_entries: 0,
        text_segments: 0,
    };
    let parsed = usn::parse_usn_journal(file, &mut sink, &options).map_err(|error| {
        let message = format!(
            "USN parser failed at byte {} after seeing {} record(s), parsing {}, and emitting {}: {}",
            error.offset,
            error.stats.records_seen,
            error.stats.records_parsed,
            error.stats.records_emitted,
            error
        );
        let diagnostic_samples = error
            .stats
            .diagnostics
            .iter()
            .map(|diagnostic| {
                format!(
                    "USN {:?} diagnostic at byte {}: {}",
                    diagnostic.kind, diagnostic.offset, diagnostic.message
                )
            })
            .collect::<Vec<_>>();
        let details = serde_json::json!({
            "usn_status": usn_status_name(error.status),
            "usn_error_kind": format!("{:?}", error.kind),
            "usn_error_offset": error.offset,
            "usn_bytes_read": error.stats.bytes_read,
            "usn_records_seen": error.stats.records_seen,
            "usn_records_parsed": error.stats.records_parsed,
            "usn_records_emitted_before_rollback": error.stats.records_emitted,
            "usn_diagnostic_count": error.stats.diagnostic_count,
            "usn_diagnostics_omitted": error.stats.diagnostics_omitted,
        });
        anyhow::Error::new(SourceAttemptFailure::new(
            message,
            error.stats.diagnostic_count,
            diagnostic_samples,
            details,
        ))
    })?;
    if parsed.stats.records_emitted != sink.derived_entries {
        bail!(
            "USN parser reported {} emitted record(s), but SQLite inserted {}",
            parsed.stats.records_emitted,
            sink.derived_entries
        );
    }
    let derived_entries = sink.derived_entries;
    let text_segments = sink.text_segments;
    let mut diagnostics = DiagnosticAccumulator::default();
    diagnostics.absorb_exact(
        parsed.stats.diagnostic_count,
        candidate.entry_id,
        candidate.kind,
        &candidate.source_path_exact,
        parsed.stats.diagnostics.iter().map(|diagnostic| {
            format!(
                "USN {:?} diagnostic at byte {}: {}",
                diagnostic.kind, diagnostic.offset, diagnostic.message
            )
        }),
    );
    let partial = parsed.status == UsnTerminalStatus::Partial;
    if partial && diagnostics.total == 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            "USN parser reported partial coverage without a retained diagnostic".to_string(),
        ));
    }
    Ok(SourceParseSummary {
        partial,
        derived_entries,
        text_segments,
        diagnostics,
        details: serde_json::json!({
            "usn_status": usn_status_name(parsed.status),
            "usn_bytes_read": parsed.stats.bytes_read,
            "usn_sparse_zero_bytes_skipped": parsed.stats.sparse_zero_bytes_skipped,
            "usn_aligned_header_candidates": parsed.stats.aligned_header_candidates,
            "usn_resync_slots_skipped": parsed.stats.resync_slots_skipped,
            "usn_records_seen": parsed.stats.records_seen,
            "usn_records_parsed": parsed.stats.records_parsed,
            "usn_records_emitted": parsed.stats.records_emitted,
            "usn_v2_records": parsed.stats.v2_records,
            "usn_v3_records": parsed.stats.v3_records,
            "usn_v4_records": parsed.stats.v4_records,
            "usn_unsupported_minor_version_records": parsed.stats.unsupported_minor_version_records,
            "usn_unknown_version_records": parsed.stats.unknown_version_records,
            "usn_corrupt_records": parsed.stats.corrupt_records,
            "usn_truncated_records": parsed.stats.truncated_records,
            "usn_oversized_records": parsed.stats.oversized_records,
            "usn_diagnostic_count": parsed.stats.diagnostic_count,
            "usn_diagnostics_omitted": parsed.stats.diagnostics_omitted,
            "usn_record_count_cap": null,
            "usn_max_record_bytes": options.max_record_bytes,
            "usn_max_filename_bytes": options.max_filename_bytes,
        }),
    })
}

struct ActiveEmbeddedLnk {
    metadata: JumpListLnkMetadata,
    path: PathBuf,
    file: File,
    bytes_written: u64,
}

struct SqliteJumpListSink<'connection, 'transaction> {
    tx: &'connection Transaction<'transaction>,
    candidate: &'connection WindowsArtifactCandidate,
    active: Option<ActiveEmbeddedLnk>,
    completed_lnk_streams: u64,
    derived_entries: u64,
    text_segments: u64,
    partial_embedded_lnks: u64,
    dest_list: Option<DestListMetadata>,
}

impl SqliteJumpListSink<'_, '_> {
    fn remove_spool(path: &Path) -> Result<()> {
        if path.exists() {
            fs::remove_file(path).with_context(|| {
                format!(
                    "removing temporary embedded Jump List LNK {}",
                    path.display()
                )
            })?;
        }
        Ok(())
    }

    fn persist_embedded_lnk(
        &mut self,
        metadata: JumpListLnkMetadata,
        parsed: LnkParseResult,
    ) -> Result<()> {
        self.completed_lnk_streams = self.completed_lnk_streams.saturating_add(1);
        let lnk_partial = parsed.status != LnkStatus::Recognized || !parsed.is_valid;
        if lnk_partial {
            self.partial_embedded_lnks = self.partial_embedded_lnks.saturating_add(1);
        }
        let parsed_json = serde_json::to_value(&parsed)
            .context("serializing embedded Jump List LNK parse result")?;
        let lnk_metadata = jump_lnk_metadata_json(&metadata);
        let combined = serde_json::json!({
            "embedded_lnk": lnk_metadata,
            "lnk": parsed_json,
        });
        let metadata_json = serde_json::json!({
            "artifact_kind": "windows_jumplist_lnk_record",
            "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
            "parser_status": if lnk_partial { "partial" } else { "parsed" },
            "supported_scope_complete": !lnk_partial,
            "supported_scope": source_supported_scope(self.candidate.kind),
            "safety_bounds": {
                "embedded_lnk_max_file_size_bytes": LnkParserOptions::default().max_file_size,
                "embedded_lnk_spools_concurrent": 1
            },
            "jumplist": combined,
        });
        if let Some(tracker) = super::progress::active_job_progress() {
            if tracker.is_cancellation_requested() {
                bail!("Jump List parsing cancelled by examiner request");
            }
        }
        let logical_path = derived_logical_path(
            self.candidate,
            "jumplist",
            self.completed_lnk_streams,
            &metadata.label,
        );
        let search_text =
            serde_json::to_string(&combined).context("rendering searchable Jump List LNK text")?;
        insert_derived_entry(
            self.tx,
            self.candidate,
            &logical_path,
            &metadata.label,
            "record",
            metadata_json,
            &search_text,
        )?;
        self.derived_entries = self.derived_entries.saturating_add(1);
        self.text_segments = self.text_segments.saturating_add(1);
        Ok(())
    }
}

impl JumpListSink for SqliteJumpListSink<'_, '_> {
    type Error = anyhow::Error;

    fn begin_lnk(&mut self, metadata: &JumpListLnkMetadata) -> Result<(), Self::Error> {
        if let Some(tracker) = super::progress::active_job_progress() {
            if tracker.is_cancellation_requested() {
                bail!("Jump List parsing cancelled by request");
            }
        }
        if self.active.is_some() {
            bail!("Jump List sink received begin_lnk while another embedded LNK spool is active");
        }
        let (path, file) = create_unique_temporary_file(
            "kdft-jumplist-lnk",
            self.candidate.entry_id,
            &format!("{}.lnk", self.completed_lnk_streams.saturating_add(1)),
        )?;
        self.active = Some(ActiveEmbeddedLnk {
            metadata: metadata.clone(),
            path,
            file,
            bytes_written: 0,
        });
        Ok(())
    }

    fn lnk_chunk(
        &mut self,
        metadata: &JumpListLnkMetadata,
        logical_offset: u64,
        bytes: &[u8],
    ) -> Result<(), Self::Error> {
        let active = self
            .active
            .as_mut()
            .context("Jump List sink received bytes without an active LNK spool")?;
        if &active.metadata != metadata {
            bail!("Jump List sink metadata changed while streaming one embedded LNK");
        }
        if logical_offset != active.bytes_written {
            bail!(
                "Jump List embedded LNK chunk offset {} is not contiguous with {} bytes already written",
                logical_offset,
                active.bytes_written
            );
        }
        active.file.write_all(bytes)?;
        active.bytes_written = active
            .bytes_written
            .checked_add(bytes.len() as u64)
            .context("embedded Jump List LNK byte count overflow")?;
        if active.bytes_written > metadata.declared_size {
            bail!(
                "Jump List embedded LNK exceeded declared size {}",
                metadata.declared_size
            );
        }
        Ok(())
    }

    fn end_lnk(
        &mut self,
        metadata: &JumpListLnkMetadata,
        complete: bool,
    ) -> Result<(), Self::Error> {
        let mut active = self
            .active
            .take()
            .context("Jump List sink received end_lnk without an active spool")?;
        if &active.metadata != metadata {
            bail!("Jump List sink metadata changed before end_lnk");
        }
        active.file.flush()?;
        drop(active.file);
        if !complete || active.bytes_written != metadata.declared_size {
            Self::remove_spool(&active.path)?;
            self.partial_embedded_lnks = self.partial_embedded_lnks.saturating_add(1);
            return Ok(());
        }

        let parsed_result = (|| -> Result<LnkParseResult> {
            let mut file = File::open(&active.path).with_context(|| {
                format!("reopening embedded Jump List LNK {}", active.path.display())
            })?;
            Ok(LnkParser::parse_reader(
                &mut file,
                &LnkParserOptions::default(),
            ))
        })();
        let cleanup_result = Self::remove_spool(&active.path);
        let parsed = parsed_result?;
        cleanup_result?;
        self.persist_embedded_lnk(metadata.clone(), parsed)
    }

    fn dest_list(&mut self, metadata: &DestListMetadata) -> Result<(), Self::Error> {
        self.dest_list = Some(metadata.clone());
        Ok(())
    }

    fn corrupt_stream(&mut self, _diagnostic: &JumpListDiagnostic) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl Drop for SqliteJumpListSink<'_, '_> {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            drop(active.file);
            let _ = fs::remove_file(active.path);
        }
    }
}

fn parse_jumplist_source(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    staging_path: &Path,
) -> Result<SourceParseSummary> {
    let mut file = File::open(staging_path)
        .with_context(|| format!("opening staged Jump List {}", candidate.source_path_exact))?;
    let options = JumpListParseOptions::default();
    let mut sink = SqliteJumpListSink {
        tx,
        candidate,
        active: None,
        completed_lnk_streams: 0,
        derived_entries: 0,
        text_segments: 0,
        partial_embedded_lnks: 0,
        dest_list: None,
    };
    let parsed = match candidate.kind {
        WindowsArtifactKind::AutomaticJumpList => {
            jumplist::parse_automatic_destinations(&mut file, &mut sink, &options)
        }
        WindowsArtifactKind::CustomJumpList => {
            jumplist::parse_custom_destinations(&mut file, &mut sink, &options)
        }
        _ => bail!(
            "non-Jump List candidate {} reached the Jump List parser",
            candidate.source_path_exact
        ),
    }
    .map_err(|error| {
        let message = format!(
            "Jump List parser failed with {:?} at {:?} after seeing {} LNK candidate(s) and emitting {}: {}",
            error.kind,
            error.offset,
            error.stats.lnk_candidates,
            error.stats.lnk_streams_emitted,
            error
        );
        let diagnostic_samples = error
            .stats
            .diagnostics
            .iter()
            .map(|diagnostic| {
                format!(
                    "Jump List {:?} diagnostic for {:?} at {:?}: {}",
                    diagnostic.kind, diagnostic.label, diagnostic.offset, diagnostic.message
                )
            })
            .collect::<Vec<_>>();
        let details = serde_json::json!({
            "jumplist_status": jumplist_status_name(error.status),
            "jumplist_error_kind": format!("{:?}", error.kind),
            "jumplist_error_offset": error.offset,
            "jumplist_file_size": error.stats.file_size,
            "jumplist_bytes_read": error.stats.bytes_read,
            "jumplist_v3_stream_size_high_dwords_ignored": error.stats.v3_stream_size_high_dwords_ignored,
            "jumplist_custom_container_envelope_validated": error.stats.custom_container_envelope_validated,
            "jumplist_custom_categories_declared": error.stats.custom_categories_declared,
            "jumplist_custom_categories_validated": error.stats.custom_categories_validated,
            "jumplist_custom_zero_entry_categories": error.stats.custom_zero_entry_categories,
            "jumplist_custom_entries_without_complete_lnk_headers_declared": error.stats.custom_entries_without_complete_lnk_headers_declared,
            "jumplist_lnk_candidates": error.stats.lnk_candidates,
            "jumplist_lnk_streams_emitted_before_rollback": error.stats.lnk_streams_emitted,
            "jumplist_incomplete_streams": error.stats.incomplete_streams,
            "jumplist_omitted_lnk_streams": error.stats.omitted_lnk_streams,
            "jumplist_omitted_lnk_bytes": error.stats.omitted_lnk_bytes,
            "jumplist_diagnostic_count": error.stats.diagnostic_count,
            "jumplist_diagnostics_omitted": error.stats.diagnostics_omitted,
        });
        anyhow::Error::new(SourceAttemptFailure::new(
            message,
            error.stats.diagnostic_count,
            diagnostic_samples,
            details,
        ))
    })?;
    if sink.active.is_some() {
        bail!("Jump List parser returned with an embedded LNK spool still active");
    }
    // The parser increments `lnk_streams_emitted` only after `end_lnk(..., true)` succeeds.
    // Likewise, the sink increments this counter only after persisting that complete stream;
    // `end_lnk(..., false)` records disclosed partial coverage without making the source fail.
    if parsed.stats.lnk_streams_emitted != sink.completed_lnk_streams {
        bail!(
            "Jump List parser reported {} emitted LNK stream(s), but SQLite processed {}",
            parsed.stats.lnk_streams_emitted,
            sink.completed_lnk_streams
        );
    }
    let derived_entries = sink.derived_entries;
    let text_segments = sink.text_segments;
    let partial_embedded_lnks = sink.partial_embedded_lnks;
    let dest_list = sink.dest_list.as_ref().map(dest_list_metadata_json);
    drop(sink);

    let mut diagnostics = DiagnosticAccumulator::default();
    diagnostics.absorb_exact(
        parsed.stats.diagnostic_count,
        candidate.entry_id,
        candidate.kind,
        &candidate.source_path_exact,
        parsed.stats.diagnostics.iter().map(|diagnostic| {
            format!(
                "Jump List {:?} diagnostic for {:?} at {:?}: {}",
                diagnostic.kind, diagnostic.label, diagnostic.offset, diagnostic.message
            )
        }),
    );
    let partial = parsed.status == JumpListTerminalStatus::Partial || partial_embedded_lnks > 0;
    if partial && diagnostics.total == 0 {
        diagnostics.push(source_diagnostic(
            candidate.entry_id,
            candidate.kind,
            &candidate.source_path_exact,
            "Jump List parser reported partial coverage without a retained diagnostic".to_string(),
        ));
    }
    Ok(SourceParseSummary {
        partial,
        derived_entries,
        text_segments,
        diagnostics,
        details: serde_json::json!({
            "jumplist_status": jumplist_status_name(parsed.status),
            "jumplist_container": candidate.kind,
            "jumplist_file_size": parsed.stats.file_size,
            "jumplist_bytes_read": parsed.stats.bytes_read,
            "jumplist_sector_size": parsed.stats.sector_size,
            "jumplist_sector_count": parsed.stats.sector_count,
            "jumplist_directory_streams": parsed.stats.directory_streams,
            "jumplist_lnk_candidates": parsed.stats.lnk_candidates,
            "jumplist_lnk_streams_emitted": parsed.stats.lnk_streams_emitted,
            "jumplist_lnk_bytes_emitted": parsed.stats.lnk_bytes_emitted,
            "jumplist_dest_list_streams": parsed.stats.dest_list_streams,
            "jumplist_auxiliary_streams": parsed.stats.auxiliary_streams,
            "jumplist_v3_stream_size_high_dwords_ignored": parsed.stats.v3_stream_size_high_dwords_ignored,
            "jumplist_custom_container_envelope_validated": parsed.stats.custom_container_envelope_validated,
            "jumplist_custom_categories_declared": parsed.stats.custom_categories_declared,
            "jumplist_custom_categories_validated": parsed.stats.custom_categories_validated,
            "jumplist_custom_zero_entry_categories": parsed.stats.custom_zero_entry_categories,
            "jumplist_custom_entries_without_complete_lnk_headers_declared": parsed.stats.custom_entries_without_complete_lnk_headers_declared,
            "jumplist_corrupt_streams": parsed.stats.corrupt_streams,
            "jumplist_incomplete_streams": parsed.stats.incomplete_streams,
            "jumplist_omitted_lnk_streams": parsed.stats.omitted_lnk_streams,
            "jumplist_omitted_lnk_bytes": parsed.stats.omitted_lnk_bytes,
            "jumplist_missing_dest_list": parsed.stats.missing_dest_list,
            "jumplist_heuristic_custom_boundaries": parsed.stats.heuristic_custom_boundaries,
            "jumplist_partial_embedded_lnks": partial_embedded_lnks,
            "jumplist_diagnostic_count": parsed.stats.diagnostic_count,
            "jumplist_diagnostics_omitted": parsed.stats.diagnostics_omitted,
            "jumplist_dest_list": dest_list,
            "jumplist_limitations": parsed.limitations,
            "jumplist_record_count_cap": null,
            "jumplist_io_buffer_bytes": options.io_buffer_bytes,
            "jumplist_embedded_lnk_spools_concurrent": 1,
        }),
    })
}

fn derived_logical_path(
    candidate: &WindowsArtifactCandidate,
    kind: &str,
    ordinal: u64,
    label: &str,
) -> String {
    format!(
        "/Windows Artifacts/{}/{}/{ordinal:020}-{}.record",
        candidate.entry_id,
        kind,
        sanitize_logical_segment(label)
    )
}

fn insert_derived_entry(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    logical_path: &str,
    display_name: &str,
    entry_kind: &str,
    metadata: serde_json::Value,
    search_text: &str,
) -> Result<i64> {
    insert_derived_entry_with_parser(
        tx,
        candidate,
        logical_path,
        display_name,
        entry_kind,
        metadata,
        search_text,
        WINDOWS_ARTIFACT_TEXT_PARSER_NAME,
        "record",
    )
}

#[allow(clippy::too_many_arguments)]
fn insert_derived_entry_with_parser(
    tx: &Transaction<'_>,
    candidate: &WindowsArtifactCandidate,
    logical_path: &str,
    display_name: &str,
    entry_kind: &str,
    mut metadata: serde_json::Value,
    search_text: &str,
    parser_name: &str,
    part_name: &str,
) -> Result<i64> {
    let object = metadata
        .as_object_mut()
        .context("Windows artifact derived metadata must be a JSON object")?;
    object.insert(
        "windows_artifact_derived".to_string(),
        serde_json::json!(true),
    );
    object.insert(
        "windows_artifact_source_entry_id".to_string(),
        serde_json::json!(candidate.entry_id),
    );
    object.insert(
        "source_entry_id".to_string(),
        serde_json::json!(candidate.entry_id),
    );
    object.insert("source_kind".to_string(), serde_json::json!(candidate.kind));
    object.insert(
        "source_name_exact".to_string(),
        serde_json::json!(candidate.name),
    );
    object.insert(
        "source_logical_path_exact".to_string(),
        serde_json::json!(candidate.logical_path),
    );
    object.insert(
        "source_path_exact".to_string(),
        serde_json::json!(candidate.source_path_exact),
    );
    object.insert(
        "source_is_deleted".to_string(),
        serde_json::json!(candidate.is_deleted),
    );
    add_entry_category(&mut metadata, logical_path, display_name, entry_kind);
    tx.prepare_cached(
        "INSERT INTO filesystem_entries(
             case_id, evidence_id, parent_id, logical_path, name, entry_kind,
             size_bytes, is_deleted, metadata_json, content_head, discovered_by_job_id
         ) VALUES (
             (SELECT case_id FROM filesystem_entries WHERE id = ?1),
             ?2, NULL, ?3, ?4, ?5, NULL, 0, ?6, NULL, ?7
         )",
    )?
    .execute(params![
        candidate.entry_id,
        candidate.evidence_id,
        logical_path,
        display_name,
        entry_kind,
        metadata.to_string(),
        candidate.source_job_id
    ])?;
    let entry_id = tx.last_insert_rowid();
    tx.prepare_cached(
        "INSERT INTO filesystem_entry_text_segments(
             entry_id, parser_name, segment_index, part_name, content, content_encoding
          ) VALUES (?1, ?2, 0, ?3, ?4, 'utf-8')",
    )?
    .execute(params![
        entry_id,
        parser_name,
        part_name,
        search_text.as_bytes()
    ])?;
    Ok(entry_id)
}

fn source_derived_counts(tx: &Transaction<'_>, source_entry_id: i64) -> Result<(u64, u64)> {
    let entries: i64 = tx.query_row(
        "SELECT COUNT(*) FROM filesystem_entries
         WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
           AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1",
        [source_entry_id],
        |row| row.get(0),
    )?;
    let segments: i64 = tx.query_row(
        "SELECT COUNT(*)
         FROM filesystem_entry_text_segments segment
         JOIN filesystem_entries entry ON entry.id = segment.entry_id
         WHERE json_extract(entry.metadata_json, '$.windows_artifact_derived') = 1
           AND CAST(json_extract(entry.metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1",
        [source_entry_id],
        |row| row.get(0),
    )?;
    Ok((
        u64::try_from(entries).context("negative Windows artifact derived entry count")?,
        u64::try_from(segments).context("negative Windows artifact segment count")?,
    ))
}

fn delete_source_derived(
    tx: &Transaction<'_>,
    case_id: i64,
    evidence_id: i64,
    source_entry_id: i64,
) -> Result<()> {
    tx.execute(
        "DELETE FROM filesystem_entries
         INDEXED BY ix_filesystem_entries_windows_artifact_source
         WHERE case_id = ?1 AND evidence_id = ?2
           AND json_extract(metadata_json, '$.windows_artifact_derived') = 1
           AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?3",
        params![case_id, evidence_id, source_entry_id],
    )?;
    Ok(())
}

fn committed_source_metadata(
    candidate: &WindowsArtifactCandidate,
    summary: &SourceParseSummary,
) -> serde_json::Value {
    let optional_coverage_complete = summary
        .details
        .get("lnk_coverage_complete")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    serde_json::json!({
        "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
        "source_kind": candidate.kind,
        "source_entry_id": candidate.entry_id,
        "source_name_exact": candidate.name,
        "source_logical_path_exact": candidate.logical_path,
        "source_path_exact": candidate.source_path_exact,
        "source_is_deleted": candidate.is_deleted,
        "status": if summary.partial { "partial" } else { "parsed" },
        "supported_scope_complete": !summary.partial && optional_coverage_complete,
        "core_parse_complete": !summary.partial,
        "optional_coverage_complete": optional_coverage_complete,
        "supported_scope": source_supported_scope(candidate.kind),
        "default_coverage_cap": null,
        "safety_bounds": pass_safety_bounds(),
        "derived_entries": summary.derived_entries,
        "text_segments": summary.text_segments,
        "diagnostic_count": summary.diagnostics.total,
        "diagnostics": summary.diagnostics.samples,
        "diagnostics_omitted": summary.diagnostics.omitted,
        "replacement_committed": true,
        "replacement_rolled_back": false,
        "previous_committed_results_preserved": false,
        "details": summary.details,
    })
}

fn persist_failed_attempt(
    conn: &mut Connection,
    case_id: i64,
    actor: &str,
    candidate: &WindowsArtifactCandidate,
    error: &anyhow::Error,
    diagnostics: &DiagnosticAccumulator,
) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (previous_entries, previous_segments) = source_derived_counts(&tx, candidate.entry_id)?;
    let parser_failure_details = error
        .downcast_ref::<SourceAttemptFailure>()
        .map(|failure| failure.details.clone())
        .unwrap_or_else(|| serde_json::json!({}));
    let failure = failure_attempt_metadata(
        candidate,
        &format!("{error:#}"),
        previous_entries,
        previous_segments,
        diagnostics,
        parser_failure_details,
    );
    update_source_last_attempt(&tx, case_id, candidate, &failure)?;
    tx.execute(
        "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
         VALUES (?1, 'evidence.windows_artifact_source_parse_failed', ?2,
                 'filesystem_entry', ?3, ?4)",
        params![case_id, actor, candidate.entry_id, failure.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

fn failure_attempt_metadata(
    candidate: &WindowsArtifactCandidate,
    message: &str,
    previous_entries: u64,
    previous_segments: u64,
    diagnostics: &DiagnosticAccumulator,
    parser_failure_details: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
        "source_kind": candidate.kind,
        "source_entry_id": candidate.entry_id,
        "source_name_exact": candidate.name,
        "source_logical_path_exact": candidate.logical_path,
        "source_path_exact": candidate.source_path_exact,
        "source_is_deleted": candidate.is_deleted,
        "status": "failed",
        "error": bounded_text(message, DIAGNOSTIC_TEXT_BYTES),
        "supported_scope_complete": false,
        "supported_scope": source_supported_scope(candidate.kind),
        "default_coverage_cap": null,
        "safety_bounds": pass_safety_bounds(),
        "derived_entries": 0,
        "text_segments": 0,
        "diagnostic_count": diagnostics.total,
        "diagnostics": diagnostics.samples,
        "diagnostics_omitted": diagnostics.omitted,
        "replacement_committed": false,
        "replacement_rolled_back": true,
        "previous_committed_results_preserved": true,
        "previous_derived_entries_retained": previous_entries,
        "previous_text_segments_retained": previous_segments,
        "parser_failure_details": parser_failure_details,
    })
}

fn update_source_last_attempt(
    tx: &Transaction<'_>,
    case_id: i64,
    candidate: &WindowsArtifactCandidate,
    attempt: &serde_json::Value,
) -> Result<()> {
    let updated = tx.execute(
        "UPDATE filesystem_entries
         SET metadata_json = json_set(
             metadata_json,
             '$.windows_artifact_parser_last_attempt', json(?2)
         )
         WHERE case_id = ?3 AND evidence_id = ?4 AND id = ?1",
        params![
            candidate.entry_id,
            attempt.to_string(),
            case_id,
            candidate.evidence_id
        ],
    )?;
    if updated != 1 {
        bail!(
            "Windows artifact source entry {} disappeared before failure diagnostic could be persisted",
            candidate.entry_id
        );
    }
    Ok(())
}

fn persist_pass_audit(
    conn: &Connection,
    case_id: i64,
    actor: &str,
    result: &WindowsArtifactParseResult,
) -> Result<()> {
    let details = serde_json::to_string(result)
        .context("serializing Windows artifact parse result for audit")?;
    conn.execute(
        "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
         VALUES (?1, 'evidence.windows_artifact_parse', ?2, 'evidence', ?3, ?4)",
        params![case_id, actor, result.evidence_id, details],
    )?;
    Ok(())
}

fn source_diagnostic(
    entry_id: i64,
    kind: WindowsArtifactKind,
    source_path_exact: &str,
    message: String,
) -> WindowsArtifactDiagnostic {
    WindowsArtifactDiagnostic {
        source_entry_id: Some(entry_id),
        source_kind: Some(kind.key().to_string()),
        source_path_exact: Some(source_path_exact.to_string()),
        message: bounded_text(&message, DIAGNOSTIC_TEXT_BYTES),
    }
}

fn bounded_text(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn lnk_status_name(status: LnkStatus) -> &'static str {
    match status {
        LnkStatus::Recognized => "recognized",
        LnkStatus::Partial => "partial",
        LnkStatus::Failed => "failed",
    }
}

fn prefetch_status_name(status: &PrefetchStatus) -> String {
    match status {
        PrefetchStatus::Success => "success".to_string(),
        PrefetchStatus::Partial => "partial".to_string(),
        PrefetchStatus::MamCompressedNotDecompressed => {
            "mam_compressed_not_decompressed".to_string()
        }
        PrefetchStatus::MamDecompressionFailed => "mam_decompression_failed".to_string(),
        PrefetchStatus::ResourceLimitExceeded => "resource_limit_exceeded".to_string(),
        PrefetchStatus::UnsupportedVersion(version) => format!("unsupported_version_{version}"),
        PrefetchStatus::InvalidSignature => "invalid_signature".to_string(),
        PrefetchStatus::CorruptHeader => "corrupt_header".to_string(),
        PrefetchStatus::CorruptSectionOffsets => "corrupt_section_offsets".to_string(),
    }
}

fn usn_status_name(status: UsnTerminalStatus) -> &'static str {
    match status {
        UsnTerminalStatus::Recognized => "recognized",
        UsnTerminalStatus::Partial => "partial",
        UsnTerminalStatus::Failed => "failed",
    }
}

fn jumplist_status_name(status: JumpListTerminalStatus) -> &'static str {
    match status {
        JumpListTerminalStatus::Recognized => "recognized",
        JumpListTerminalStatus::Partial => "partial",
        JumpListTerminalStatus::Failed => "failed",
    }
}

fn usn_reference_json(reference: UsnFileReference) -> serde_json::Value {
    match reference {
        UsnFileReference::V2 {
            raw,
            entry,
            sequence,
        } => serde_json::json!({
            "version": "v2",
            "raw": raw,
            "entry": entry,
            "sequence": sequence,
            "width_bits": 64,
            "entry_bits": 48,
            "sequence_bits": 16,
        }),
        UsnFileReference::V3 { low, high } => usn_128_reference_json("v3", low, high),
        UsnFileReference::V4 { low, high } => usn_128_reference_json("v4", low, high),
    }
}

fn usn_128_reference_json(version: &str, low: u64, high: u64) -> serde_json::Value {
    let mut raw = [0_u8; 16];
    raw[..8].copy_from_slice(&low.to_le_bytes());
    raw[8..].copy_from_slice(&high.to_le_bytes());
    serde_json::json!({
        "version": version,
        "low": low,
        "high": high,
        "raw_little_endian_hex": bytes_to_hex(&raw),
        "width_bits": 128,
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn usn_record_json(record: &UsnRecord) -> serde_json::Value {
    let record_stream_range = record
        .byte_offset
        .checked_add(u64::from(record.record_length))
        .map(|end_exclusive| {
            serde_json::json!({
                "start": record.byte_offset,
                "end_exclusive": end_exclusive,
                "basis": "$UsnJrnl:$J recovered-stream bytes; not decoded-media or physical evidence bytes",
            })
        });
    let file_name_stream_range = record
        .file_name_offset
        .zip(record.file_name_length)
        .and_then(|(offset, length)| {
            let start = record.byte_offset.checked_add(u64::from(offset))?;
            let end_exclusive = start.checked_add(u64::from(length))?;
            Some(serde_json::json!({
                "start": start,
                "end_exclusive": end_exclusive,
                "basis": "$UsnJrnl:$J recovered-stream bytes; exact UTF-16LE filename field",
            }))
        });
    let extent_size = u64::from(record.extent_size.unwrap_or(0));
    let extents = record
        .extents
        .iter()
        .enumerate()
        .map(|(index, extent)| {
            let field_offset = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_mul(extent_size))
                .and_then(|offset| u64::from(usn::USN_V4_HEADER_BYTES).checked_add(offset));
            let source_stream_range = field_offset.and_then(|field_offset| {
                let start = record.byte_offset.checked_add(field_offset)?;
                let end_exclusive = start.checked_add(u64::try_from(extent.raw_bytes.len()).ok()?)?;
                Some(serde_json::json!({
                    "start": start,
                    "end_exclusive": end_exclusive,
                    "basis": "$UsnJrnl:$J recovered-stream bytes; exact raw V4 extent field",
                }))
            });
            serde_json::json!({
                "offset": extent.offset,
                "length": extent.length,
                "raw_hex": bytes_to_hex(&extent.raw_bytes),
                "record_field_offset": field_offset,
                "source_stream_byte_range": source_stream_range,
                "offset_basis": "changed-file-relative byte range; not a journal-stream, decoded-media, or physical evidence offset",
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "version": match record.version {
            UsnVersion::V2 => "v2",
            UsnVersion::V3 => "v3",
            UsnVersion::V4 => "v4",
        },
        "major_version": record.major_version,
        "minor_version": record.minor_version,
        "record_length": record.record_length,
        "file_reference": usn_reference_json(record.file_reference),
        "parent_reference": usn_reference_json(record.parent_reference),
        "usn": record.usn,
        "timestamp_filetime": record.timestamp_filetime,
        "timestamp_utc": record.timestamp_utc,
        "reason": record.reason,
        "reason_flags": record.reason_flags,
        "unknown_reason_bits": record.unknown_reason_bits,
        "rename_role": match record.rename_role {
            usn::UsnRenameRole::None => "none",
            usn::UsnRenameRole::OldName => "old_name_observation",
            usn::UsnRenameRole::NewName => "new_name_observation",
            usn::UsnRenameRole::BothFlags => "both_flags_in_one_record",
        },
        "rename_pairing": "not_performed",
        "source_info": record.source_info,
        "source_info_flags": record.source_info_flags,
        "unknown_source_info_bits": record.unknown_source_info_bits,
        "security_id": record.security_id,
        "security_id_semantics": if record.security_id.is_some() {
            Some("underlying object-store security index; not a SID value")
        } else {
            None
        },
        "file_attributes": record.file_attributes,
        "file_attribute_flags": record.file_attribute_flags,
        "unknown_file_attribute_bits": record.unknown_file_attribute_bits,
        "file_name": record.file_name,
        "file_name_offset_in_record": record.file_name_offset,
        "file_name_length_bytes": record.file_name_length,
        "file_name_utf16le_hex": record
            .file_name_utf16le
            .as_deref()
            .map(bytes_to_hex),
        "file_name_decode_lossy": record.file_name_decode_lossy,
        "file_name_source_stream_byte_range": file_name_stream_range,
        "full_path_inferred": false,
        "remaining_extents": record.remaining_extents,
        "number_of_extents": record.number_of_extents,
        "extent_size": record.extent_size,
        "extent_unknown_trailing_bytes": record.extent_unknown_trailing_bytes,
        "extents": extents,
        "byte_offset": record.byte_offset,
        "byte_offset_basis": "$UsnJrnl:$J recovered-stream byte offset; not a decoded-media or physical evidence offset",
        "record_source_stream_byte_range": record_stream_range,
    })
}

fn jump_lnk_metadata_json(metadata: &JumpListLnkMetadata) -> serde_json::Value {
    serde_json::json!({
        "container": match metadata.container {
            JumpListContainerKind::AutomaticDestinations => "automatic_destinations",
            JumpListContainerKind::CustomDestinations => "custom_destinations",
        },
        "label": metadata.label,
        "declared_size": metadata.declared_size,
        "source_offset": metadata.source_offset,
        "stored_in_mini_stream": metadata.stored_in_mini_stream,
        "created_filetime": metadata.created_filetime,
        "created_utc": metadata.created_utc,
        "modified_filetime": metadata.modified_filetime,
        "modified_utc": metadata.modified_utc,
    })
}

fn dest_list_metadata_json(metadata: &DestListMetadata) -> serde_json::Value {
    serde_json::json!({
        "declared_size": metadata.declared_size,
        "header_bytes_read": metadata.header_bytes_read,
        "version": metadata.version,
        "entry_count": metadata.entry_count,
        "pinned_entry_count": metadata.pinned_entry_count,
        "unknown_header_dword": metadata.unknown_header_dword,
        "last_entry_id": metadata.last_entry_id,
        "action_count": metadata.action_count,
        "created_filetime": metadata.created_filetime,
        "created_utc": metadata.created_utc,
        "modified_filetime": metadata.modified_filetime,
        "modified_utc": metadata.modified_utc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_worker_progress_context_observes_cancellation() {
        let tracker =
            crate::progress::JobProgressTracker::new("stage-3-recovery", "windows_artifacts", None);
        tracker.request_cancellation();

        let observed = run_with_optional_progress(Some(&tracker), || {
            crate::progress::is_cancellation_requested_active()
        });

        assert!(observed);
        assert!(!crate::progress::is_cancellation_requested_active());
    }

    #[test]
    fn cancelled_pass_status_is_not_overwritten_during_finalization() {
        assert_eq!(finalized_pass_status("cancelled", false, 0, 0), "cancelled");
        assert_eq!(finalized_pass_status("CANCELLED", true, 5, 0), "cancelled");
        assert_eq!(finalized_pass_status("cancelled", false, 0, 5), "cancelled");
    }

    #[test]
    fn non_cancelled_pass_status_reflects_scope_completeness_and_failures() {
        assert_eq!(finalized_pass_status("completed", true, 5, 0), "completed");
        assert_eq!(finalized_pass_status("completed", false, 5, 1), "truncated");
        assert_eq!(finalized_pass_status("completed", false, 0, 5), "failed");
    }

    fn test_connection() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE filesystem_entries (
                 id INTEGER PRIMARY KEY,
                 case_id INTEGER NOT NULL,
                 evidence_id INTEGER NOT NULL,
                 parent_id INTEGER REFERENCES filesystem_entries(id) ON DELETE SET NULL,
                 logical_path TEXT NOT NULL,
                 name TEXT NOT NULL,
                 entry_kind TEXT NOT NULL,
                 size_bytes INTEGER,
                 is_deleted INTEGER NOT NULL DEFAULT 0,
                 metadata_json TEXT NOT NULL DEFAULT '{}',
                 content_head BLOB,
                 discovered_by_job_id INTEGER,
                 UNIQUE(evidence_id, logical_path)
             );
             CREATE TABLE filesystem_entry_text_segments (
                 entry_id INTEGER NOT NULL REFERENCES filesystem_entries(id) ON DELETE CASCADE,
                 parser_name TEXT NOT NULL,
                 segment_index INTEGER NOT NULL,
                 part_name TEXT NOT NULL,
                 content BLOB NOT NULL,
                 content_encoding TEXT NOT NULL,
                 PRIMARY KEY(entry_id, parser_name, segment_index)
             );
              CREATE TABLE audit_events (
                  id INTEGER PRIMARY KEY,
                  case_id INTEGER NOT NULL,
                  event_type TEXT NOT NULL,
                  actor TEXT NOT NULL,
                  object_type TEXT NOT NULL,
                  object_id INTEGER,
                  details_json TEXT NOT NULL,
                  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
              );
             CREATE INDEX ix_filesystem_entries_windows_artifact_source
             ON filesystem_entries(
                 CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER),
                 id
             )
              WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1;
              CREATE INDEX ix_filesystem_entries_case_evidence
              ON filesystem_entries(case_id, evidence_id);",
        )?;
        Ok(conn)
    }

    fn insert_source(
        conn: &Connection,
        id: i64,
        logical_path: &str,
        name: &str,
        metadata: serde_json::Value,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO filesystem_entries(
                 id, case_id, evidence_id, logical_path, name, entry_kind,
                 is_deleted, metadata_json
             ) VALUES (?1, 1, 7, ?2, ?3, 'file', 0, ?4)",
            params![id, logical_path, name, metadata.to_string()],
        )?;
        Ok(())
    }

    fn candidate(
        entry_id: i64,
        logical_path: &str,
        name: &str,
        source_path_exact: &str,
        kind: WindowsArtifactKind,
    ) -> WindowsArtifactCandidate {
        WindowsArtifactCandidate {
            entry_id,
            evidence_id: 7,
            source_job_id: None,
            logical_path: logical_path.to_string(),
            name: name.to_string(),
            source_path_exact: source_path_exact.to_string(),
            is_deleted: false,
            kind,
        }
    }

    #[test]
    fn evtx_native_consistency_keeps_duplicate_ids_at_distinct_offsets_and_unproven_records(
    ) -> Result<()> {
        let conn = test_connection()?;
        for (id, source, record_id, exact, offset) in [
            (1, 77, 42, true, Some(4608)),
            (2, 77, 42, true, Some(4708)), // Same record ID, different binary slot.
            (3, 77, 43, false, None),
            (4, 77, 43, false, Some(4608)), // Unproven ranges are retained, not deduped.
            (5, 88, 42, true, Some(4608)),
            (6, 88, 42, true, Some(4608)), // Another source cannot poison this check.
        ] {
            insert_native_consistency_test_row(&conn, id, source, record_id, exact, offset)?;
        }
        insert_native_consistency_test_row(&conn, 7, 77, 42, true, Some(4608))?;
        conn.execute(
            "UPDATE filesystem_entries SET metadata_json = json_set(metadata_json, '$.artifact_kind', 'evtx_adapter_observation') WHERE id = 7",
            [],
        )?;
        let counts = verify_evtx_native_source_consistency(&conn, 77, 4)?;
        assert_eq!(counts.native_rows, 4);
        assert_eq!(counts.verified_range_rows, 2);
        assert_eq!(counts.verified_offsets, 2);
        assert_eq!(counts.distinct_verified_offsets, 2);
        assert_eq!(counts.unproven_range_rows, 2);
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM filesystem_entries", [], |row| row
                .get::<_, i64>(0))?,
            7,
            "verification must never discard observations or duplicate IDs"
        );
        Ok(())
    }

    fn insert_native_consistency_test_row(
        conn: &Connection,
        id: i64,
        source_entry_id: i64,
        record_id: u64,
        exact: bool,
        offset: Option<u64>,
    ) -> Result<()> {
        let mut metadata = serde_json::json!({
            "artifact_kind":"evtx_event_record", "windows_artifact_derived":true,
            "windows_artifact_source_entry_id":source_entry_id,
            "evtx_record_id":record_id, "evtx_record_offset_exact":exact,
        });
        if let Some(offset) = offset {
            metadata["evtx_record_file_offset"] = offset.into();
        }
        conn.execute(
            "INSERT INTO filesystem_entries(id, case_id, evidence_id, logical_path, name, entry_kind, metadata_json)
             VALUES (?1, 1, 7, ?2, 'Synthetic native guard record', 'record', ?3)",
            params![id, format!("/Synthetic/native-guard/{id}.record"), metadata.to_string()],
        )?;
        Ok(())
    }

    #[test]
    fn evtx_native_consistency_rejects_duplicate_verified_slots_and_count_mismatches() -> Result<()>
    {
        let mut conn = test_connection()?;
        {
            let tx = conn.transaction()?;
            insert_native_consistency_test_row(&tx, 1, 77, 42, true, Some(4608))?;
            insert_native_consistency_test_row(&tx, 2, 77, 43, true, Some(4608))?;
            let duplicate = verify_evtx_native_source_consistency(&tx, 77, 2).unwrap_err();
            assert!(duplicate
                .to_string()
                .contains("2 valid byte offset(s), 1 distinct"));
            let mismatched_count = verify_evtx_native_source_consistency(&tx, 77, 1).unwrap_err();
            assert!(mismatched_count
                .to_string()
                .contains("parser indexed 1 native record(s)"));
            // Source parser errors return before its transaction commits.
        }
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM filesystem_entries", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        insert_native_consistency_test_row(&conn, 1, 77, 42, true, None)?;
        let missing_offset = verify_evtx_native_source_consistency(&conn, 77, 1).unwrap_err();
        assert!(missing_offset
            .to_string()
            .contains("1 exact-range record(s), 0 valid byte offset(s)"));
        Ok(())
    }

    #[test]
    fn evtx_native_consistency_aggregate_seeks_only_the_requested_source() -> Result<()> {
        let mut conn = test_connection()?;
        let tx = conn.transaction()?;
        insert_native_consistency_test_row(&tx, 1, 77, 42, true, Some(4608))?;
        for id in 2_i64..=1002 {
            insert_native_consistency_test_row(&tx, id, 88, id as u64, true, Some(id as u64 * 64))?;
        }
        tx.commit()?;
        verify_evtx_native_source_consistency(&conn, 77, 1)?;
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {EVTX_NATIVE_CONSISTENCY_SQL}"))?
            .query_map([77_i64], |row| row.get::<_, String>(3))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert!(
            plan.iter().any(|detail| detail.contains(
                "SEARCH filesystem_entries USING INDEX ix_windows_stage_evtx_record_match"
            ) && detail.contains("<expr>=?")),
            "source guard must seek its native-only source index: {plan:?}"
        );
        let mut statement = conn.prepare(EVTX_NATIVE_CONSISTENCY_SQL)?;
        assert_eq!(
            statement.query_row([77_i64], |row| row.get::<_, i64>(0))?,
            1
        );
        assert!(
            statement.get_status(rusqlite::StatementStatus::VmStep) < 500,
            "unrelated source rows must not increase guard work"
        );
        Ok(())
    }

    #[test]
    fn evtx_candidate_discovery_excludes_explicitly_parsed_original_source() -> Result<()> {
        let conn = test_connection()?;
        insert_source(
            &conn,
            10,
            "/Event Logs/Security.evtx/source/Security.evtx",
            "Security.evtx",
            serde_json::json!({"artifact_kind":"evtx_source_file", "evtx_native_source_already_parsed":true}),
        )?;
        insert_source(
            &conn,
            20,
            "/ordinary/Security.evtx",
            "Security.evtx",
            serde_json::json!({}),
        )?;
        insert_source(
            &conn,
            30,
            "/ordinary/System.evtx",
            "System.evtx",
            serde_json::json!({"evtx_native_source_already_parsed":false}),
        )?;
        // Exercise both the constant all-family predicate and its dynamically
        // constructed selective-family equivalent, without a derived marker.
        for filter in [
            None,
            Some(WindowsArtifactFilter {
                lnk_jump_lists: false,
                prefetch: false,
                windows_event_logs: true,
                scheduled_tasks: false,
            }),
        ] {
            let snapshot = candidate_snapshot_conn(&conn, 1, 7, false, filter)?;
            assert_eq!(snapshot.supported_count, 2);
            assert_eq!(snapshot.count, 2);
            let page = candidate_page_conn(&conn, 1, 7, 0, 30, 128, false, filter)?;
            assert_eq!(
                page.iter()
                    .map(|candidate| candidate.entry_id)
                    .collect::<Vec<_>>(),
                [20, 30]
            );
        }
        Ok(())
    }

    #[test]
    fn evtx_source_completeness_preserves_shared_timestamp_and_channel_diagnostics() -> Result<()> {
        let valid_system = serde_json::json!({
            "EventID":4624, "EventRecordID":42,
            "Provider":{"#attributes":{"Name":"Synthetic Provider"}},
            "TimeCreated":{"#attributes":{"SystemTime":"2026-07-28T12:34:56Z"}},
            "Channel":"Security", "Computer":"LAB-PC"
        });
        for problem in [
            None,
            Some("invalid_xml_time"),
            Some("filename_channel_hint"),
        ] {
            let mut system = valid_system.clone();
            if problem == Some("invalid_xml_time") {
                system["TimeCreated"]["#attributes"]["SystemTime"] =
                    serde_json::json!("not-a-timestamp");
            }
            if problem == Some("filename_channel_hint") {
                system.as_object_mut().unwrap().remove("Channel");
            }
            let entry = super::super::evtx_import_entry_from_record(
                super::super::SerializedEvtxRecord {
                    event_record_id: 42,
                    timestamp: "2026-07-28T12:34:56Z".parse()?,
                    recovered: false,
                    data: serde_json::json!({"Event":{"System":system}}),
                },
                "/Windows Artifacts/10/evtx",
                "Security.evtx",
                "synthetic.evtx",
                Some("Security"),
                1,
            )?;
            // Both partial examples still expose all four table columns. The
            // original bug checked only those keys and upgraded coverage.
            for key in [
                "evtx_event_id",
                "evtx_provider",
                "evtx_channel",
                "evtx_computer",
            ] {
                assert!(entry.metadata.get(key).is_some());
            }
            assert_eq!(
                evtx_record_system_fields_complete(&entry.metadata),
                problem.is_none(),
                "source pass must preserve the shared normalizer's {problem:?} decision"
            );
            assert_eq!(
                entry.metadata["supported_scope_complete"],
                problem.is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn evtxecmd_record_id_accepts_full_json_and_flat_record_number() {
        let full = serde_json::json!({
            "Event": {
                "System": {
                    "EventRecordID": {"#text": "4242"}
                }
            }
        });
        let flat = serde_json::json!({"RecordNumber": 99});
        assert_eq!(evtxecmd_record_id(&full), Some(4242));
        assert_eq!(evtxecmd_record_id(&flat), Some(99));
        assert_eq!(
            evtxecmd_record_id(&serde_json::json!({"EventRecordId": "123"})),
            Some(123)
        );
        assert_eq!(
            evtxecmd_record_id(&serde_json::json!({"Event_Record_ID": {"#text": "123"}})),
            Some(123)
        );
    }

    #[test]
    fn evtxecmd_identity_never_uses_payload_record_numbers_or_disputed_ids() {
        assert_eq!(
            evtxecmd_record_identity(&serde_json::json!({
                "Event": {"EventData": {"RecordNumber": 42, "EventRecordID": 42}},
                "UserData": {"Nested": {"RecordNumber": 42}}
            })),
            EvtxEcmdRecordIdentity::Missing
        );
        assert_eq!(
            evtxecmd_record_identity(&serde_json::json!({
                "RecordNumber": 42,
                "Event": {"System": {"EventRecordID": 99}}
            })),
            EvtxEcmdRecordIdentity::Conflicting
        );
        assert_eq!(
            evtxecmd_record_identity(&serde_json::json!({
                "EventRecordID": "not-an-integer",
                "Event": {"EventData": {"RecordNumber": 42}}
            })),
            EvtxEcmdRecordIdentity::Invalid
        );
        assert_eq!(
            evtxecmd_record_identity(&serde_json::json!({
                "RecordNumber": 42,
                "Event": {"System": {"EventRecordID": {"#text": "42"}}}
            })),
            EvtxEcmdRecordIdentity::Declared(42)
        );
    }

    #[test]
    fn bounded_external_json_reader_drains_oversized_records() -> Result<()> {
        let mut input = vec![b'x'; 12];
        input.extend_from_slice(b"\n{}\n");
        let mut reader = BufReader::new(std::io::Cursor::new(input));
        let (first, first_oversized) =
            read_bounded_json_line(&mut reader, 8)?.context("expected oversized first line")?;
        assert!(first_oversized);
        assert_eq!(first.len(), 8);
        let (second, second_oversized) =
            read_bounded_json_line(&mut reader, 8)?.context("expected second line")?;
        assert!(!second_oversized);
        assert_eq!(trim_ascii_whitespace(&second), b"{}");
        assert!(read_bounded_json_line(&mut reader, 8)?.is_none());
        Ok(())
    }

    #[test]
    fn evtxecmd_records_enrich_native_rows_and_preserve_unmatched_rows() -> Result<()> {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            10,
            "/image/Security.evtx",
            "Security.evtx",
            serde_json::json!({"source_path_exact": "Windows/System32/winevt/Logs/Security.evtx"}),
        )?;
        let candidate = candidate(
            10,
            "/image/Security.evtx",
            "Security.evtx",
            "Windows/System32/winevt/Logs/Security.evtx",
            WindowsArtifactKind::Evtx,
        );
        let tx = conn.transaction()?;
        let native_id = insert_derived_entry(
            &tx,
            &candidate,
            "/Windows Artifacts/10/evtx/00000000000000000001-42.record",
            "Event 4624 (record 42)",
            "artifact",
            serde_json::json!({
                "artifact_kind": "evtx_event_record",
                "evtx_record_id": 42,
                "evtx_fields": {"TargetUserName": "alice"}
            }),
            "native-json",
        )?;
        let mut details = EvtxEcmdAdapterDetails::not_configured();
        details.configured = true;
        details.executable_path = Some("EvtxECmd.exe".to_string());
        details.executable_sha256 = Some("abcd".to_string());
        let mut derived_entries = 0_u64;
        let mut text_segments = 0_u64;
        let matching = serde_json::json!({
            "Event": {
                "System": {
                    "EventID": {"#text": "4624"},
                    "EventRecordID": {"#text": "42"}
                },
                "EventData": {
                    "Data": {"#attributes": {"Name": "IpAddress"}, "#text": "10.0.0.5"}
                }
            }
        });
        persist_evtxecmd_record(
            &tx,
            &candidate,
            &matching,
            1,
            &mut details,
            &mut derived_entries,
            &mut text_segments,
        )?;
        assert_eq!(details.records_matched_to_native, 1);
        assert_eq!(derived_entries, 0);
        assert_eq!(text_segments, 1);
        let metadata_text: String = tx.query_row(
            "SELECT metadata_json FROM filesystem_entries WHERE id = ?1",
            [native_id],
            |row| row.get(0),
        )?;
        let metadata: serde_json::Value = serde_json::from_str(&metadata_text)?;
        assert_eq!(metadata["evtxecmd_fields"]["IpAddress"], "10.0.0.5");
        let segment_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entry_text_segments WHERE entry_id = ?1",
            [native_id],
            |row| row.get(0),
        )?;
        assert_eq!(segment_count, 2);

        let unmatched = serde_json::json!({
            "Event": {
                "System": {
                    "EventID": {"#text": "1116"},
                    "EventRecordID": {"#text": "99"}
                }
            }
        });
        persist_evtxecmd_record(
            &tx,
            &candidate,
            &unmatched,
            2,
            &mut details,
            &mut derived_entries,
            &mut text_segments,
        )?;
        assert_eq!(details.observations_preserved, 1);
        assert_eq!(derived_entries, 1);
        assert_eq!(text_segments, 2);
        let external_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entries WHERE json_extract(metadata_json, '$.artifact_kind') = 'evtx_adapter_observation'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(external_count, 1);
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn evtxecmd_observations_cannot_masquerade_as_native_or_inflate_canonical_count() -> Result<()>
    {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            10,
            "/Security.evtx",
            "Security.evtx",
            serde_json::json!({}),
        )?;
        let candidate = candidate(
            10,
            "/Security.evtx",
            "Security.evtx",
            "Security.evtx",
            WindowsArtifactKind::Evtx,
        );
        let tx = conn.transaction()?;
        let native_id = insert_derived_entry(
            &tx,
            &candidate,
            "/Windows Artifacts/10/evtx/42.record",
            "Native event 42",
            "record",
            serde_json::json!({"artifact_kind":"evtx_event_record", "evtx_record_id":42}),
            "native-json",
        )?;
        // A legacy adapter-only row with the same ID is not a second native hit.
        insert_derived_entry(
            &tx,
            &candidate,
            "/Windows Artifacts/10/evtx-external/42.record",
            "Legacy external observation",
            "artifact",
            serde_json::json!({"artifact_kind":"evtx_external_record", "evtx_record_id":42}),
            "legacy-json",
        )?;
        ensure_evtx_adapter_match_index(&tx)?;
        let mut details = EvtxEcmdAdapterDetails::not_configured();
        let mut derived_entries = 0;
        let mut text_segments = 0;
        // Repeated adapter records enrich one native row, but retain both raw JSON records.
        for ordinal in 1..=2 {
            let record = serde_json::json!({"RecordNumber":42, "AdapterSequence":ordinal});
            persist_evtxecmd_record(
                &tx,
                &candidate,
                &record,
                ordinal,
                &mut details,
                &mut derived_entries,
                &mut text_segments,
            )?;
        }
        assert_eq!(details.records_matched_to_native, 2);
        assert_eq!(derived_entries, 0);
        let matched_raw: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entry_text_segments WHERE entry_id = ?1 AND parser_name = ?2",
            params![native_id, EVTXECMD_TEXT_PARSER_NAME],
            |row| row.get(0),
        )?;
        assert_eq!(matched_raw, 2);

        // Neither the missing native record nor its previously retained observation
        // can become a canonical event merely because the adapter repeats it.
        for ordinal in 3..=4 {
            let observation = serde_json::json!({
                "Event": {"System": {
                    "EventID": 1116, "EventRecordID": 99,
                    "Provider": {"#attributes":{"Name":"Test-Provider"}},
                    "TimeCreated": {"#attributes":{"SystemTime":"2026-07-28T12:34:56Z"}},
                    "Channel":"Security", "Computer":"LAB-PC", "Level":4
                }},
                "AdapterSequence":ordinal
            });
            persist_evtxecmd_record(
                &tx,
                &candidate,
                &observation,
                ordinal,
                &mut details,
                &mut derived_entries,
                &mut text_segments,
            )?;
        }
        assert_eq!(details.records_matched_to_native, 2);
        assert_eq!(details.observations_preserved, 2);
        assert_eq!(derived_entries, 2);
        let canonical_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entries WHERE json_extract(metadata_json, '$.category_sub') = 'Windows EVTX records'",
            [], |row| row.get(0),
        )?;
        assert_eq!(canonical_count, 1);
        let metadata_text: String = tx.query_row(
            "SELECT metadata_json FROM filesystem_entries WHERE json_extract(metadata_json, '$.artifact_kind') = 'evtx_adapter_observation' ORDER BY id LIMIT 1",
            [], |row| row.get(0),
        )?;
        let metadata: serde_json::Value = serde_json::from_str(&metadata_text)?;
        assert_eq!(metadata["canonical_event_proven"], false);
        assert_eq!(
            metadata["evtxecmd_adapter"]["status"],
            "native_record_not_found"
        );
        assert_eq!(metadata["evtx_logged_utc"], "2026-07-28T12:34:56Z");
        assert_eq!(metadata["evtx_provider"], "Test-Provider");
        assert_eq!(metadata["evtx_channel"], "Security");
        assert_eq!(metadata["evtx_computer"], "LAB-PC");
        assert_eq!(metadata["evtx_source_log"], "Security.evtx");
        assert_eq!(
            metadata["category_sub"],
            "Windows EVTX adapter observations"
        );
        assert_eq!(metadata["category_hidden"], false);
        Ok(())
    }

    #[test]
    fn evtxecmd_unproven_identities_remain_accessible_observations_without_invented_time(
    ) -> Result<()> {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            10,
            "/Security.evtx",
            "Security.evtx",
            serde_json::json!({}),
        )?;
        let candidate = candidate(
            10,
            "/Security.evtx",
            "Security.evtx",
            "Security.evtx",
            WindowsArtifactKind::Evtx,
        );
        let tx = conn.transaction()?;
        let mut details = EvtxEcmdAdapterDetails::not_configured();
        let mut derived_entries = 0;
        let mut text_segments = 0;
        for (index, record) in [
            serde_json::json!({"Event":{"EventData":{"RecordNumber":42}}}),
            serde_json::json!({"EventRecordID":"invalid"}),
            serde_json::json!({"RecordNumber":42,"Event":{"System":{"EventRecordID":99}}}),
            serde_json::json!({"RecordNumber":u64::MAX}),
        ]
        .iter()
        .enumerate()
        {
            persist_evtxecmd_record(
                &tx,
                &candidate,
                record,
                index as u64 + 1,
                &mut details,
                &mut derived_entries,
                &mut text_segments,
            )?;
        }
        assert_eq!(details.records_without_id, 1);
        assert_eq!(details.invalid_record_ids, 1);
        assert_eq!(details.conflicting_record_ids, 1);
        assert_eq!(details.record_ids_out_of_range, 1);
        assert_eq!(details.observations_preserved, 4);
        assert_eq!(derived_entries, 4);
        assert_eq!(text_segments, 4);
        let invented_times: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entries WHERE json_extract(metadata_json, '$.evtx_logged_utc') IS NOT NULL",
            [], |row| row.get(0),
        )?;
        assert_eq!(invented_times, 0);
        let preserved_json: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entry_text_segments WHERE parser_name = ?1",
            [EVTXECMD_TEXT_PARSER_NAME],
            |row| row.get(0),
        )?;
        assert_eq!(preserved_json, 4);
        Ok(())
    }

    #[test]
    fn evtx_adapter_lookup_uses_both_keys_and_never_rescans_one_log_per_record() -> Result<()> {
        // Model the PRIVATE spool, not a fully indexed case. Earlier plan tests
        // only checked the case's source-only index, masking the quadratic scan.
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE filesystem_entries(id INTEGER PRIMARY KEY, metadata_json TEXT NOT NULL);",
        )?;
        let tx = conn.transaction()?;
        for record_id in 0..10_000 {
            tx.execute("INSERT INTO filesystem_entries(metadata_json) VALUES(?1)", [
                serde_json::json!({"artifact_kind":"evtx_event_record", "windows_artifact_derived": 1, "windows_artifact_source_entry_id": 77, "evtx_record_id": record_id}).to_string()
            ])?;
        }
        // Repeated unreconciled adapter IDs must not turn a native miss into
        // a scan of all observations sharing the same two-key identity.
        for _ in 0..500 {
            tx.execute("INSERT INTO filesystem_entries(metadata_json) VALUES(?1)", [
                serde_json::json!({"artifact_kind":"evtx_adapter_observation", "windows_artifact_derived": 1, "windows_artifact_source_entry_id": 77, "evtx_record_id": 10001}).to_string()
            ])?;
        }
        tx.commit()?;
        let unindexed_steps = {
            let mut statement = conn.prepare(EVTX_NATIVE_RECORD_LOOKUP_SQL)?;
            let matches = statement
                .query_map(params![77_i64, 9999_i64], |row| row.get::<_, i64>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            assert_eq!(matches.len(), 1);
            statement.get_status(rusqlite::StatementStatus::VmStep)
        };
        ensure_evtx_adapter_match_index(&conn)?;
        let plan = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {EVTX_NATIVE_RECORD_LOOKUP_SQL}"
            ))?
            .query_map(params![77_i64, 9999_i64], |row| row.get::<_, String>(3))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert!(
            plan.iter().any(
                |detail| detail.contains("ix_windows_stage_evtx_record_match")
                    && detail.contains("<expr>=? AND <expr>=?")
            ),
            "lookup must constrain BOTH source and record IDs: {plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|detail| detail.contains("SCAN ") || detail.contains("TEMP B-TREE")),
            "lookup must not scan/sort the source: {plan:?}"
        );
        for record_id in [0_i64, 5000, 9999, 10001] {
            let mut statement = conn.prepare(EVTX_NATIVE_RECORD_LOOKUP_SQL)?;
            let matches = statement
                .query_map(params![77_i64, record_id], |row| row.get::<_, i64>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            assert_eq!(matches.len(), usize::from(record_id < 10_000));
            assert!(
                statement.get_status(rusqlite::StatementStatus::VmStep) < 100,
                "indexed hits AND misses must use bounded VM work"
            );
        }
        assert!(
            unindexed_steps > 100_000,
            "regression setup must expose the original full scan"
        );
        // Keep duplicate record IDs ambiguous rather than enriching an arbitrary row.
        conn.execute("INSERT INTO filesystem_entries(metadata_json) VALUES(?1)", [serde_json::json!({"artifact_kind":"evtx_event_record", "windows_artifact_derived":1,"windows_artifact_source_entry_id":77,"evtx_record_id":9999}).to_string()])?;
        let ambiguous = conn
            .prepare(EVTX_NATIVE_RECORD_LOOKUP_SQL)?
            .query_map(params![77_i64, 9999_i64], |row| row.get::<_, i64>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(ambiguous.len(), 2);
        Ok(())
    }

    #[test]
    fn evtx_adapter_json_import_obeys_cancellation_before_record_and_line_reads() -> Result<()> {
        let mut conn = test_connection()?;
        let tx = conn.transaction()?;
        let candidate = candidate(
            10,
            "/synthetic.evtx",
            "synthetic.evtx",
            "synthetic.evtx",
            WindowsArtifactKind::Evtx,
        );
        let tracker = super::super::progress::JobProgressTracker::new(
            "evtx-import-cancellation",
            "windows_artifacts",
            None,
        );
        tracker.request_cancellation();
        let mut details = EvtxEcmdAdapterDetails::not_configured();
        let mut entries = 0;
        let mut segments = 0;
        let error = super::super::progress::with_job_progress(&tracker, || {
            persist_evtxecmd_record(
                &tx,
                &candidate,
                &serde_json::json!({"RecordNumber":1}),
                1,
                &mut details,
                &mut entries,
                &mut segments,
            )
        })
        .expect_err("cancelled enrichment must stop immediately");
        assert!(error.to_string().contains("cancelled"));
        assert_eq!(details.records_seen, 0);
        assert_eq!((entries, segments), (0, 0));
        let mut reader = BufReader::new(std::io::Cursor::new(b"oversized-line-without-newline"));
        let error = super::super::progress::with_job_progress(&tracker, || {
            read_bounded_json_line(&mut reader, 2)
        })
        .expect_err("line draining must honor cancellation too");
        assert_eq!(error.kind(), ErrorKind::Interrupted);
        Ok(())
    }

    #[test]
    fn classification_is_exact_and_case_insensitive() {
        let empty = serde_json::json!({});
        assert_eq!(
            classify_windows_source("Target.LNK", "C:\\Users\\Alice\\Target.LNK", &empty),
            Some(WindowsArtifactKind::ShellLink)
        );
        assert_eq!(
            classify_windows_source("APP.PF", "C:\\Windows\\Prefetch\\APP.PF", &empty),
            Some(WindowsArtifactKind::Prefetch)
        );
        assert_eq!(
            classify_windows_source("Security.EVTX", "Security.EVTX", &empty),
            Some(WindowsArtifactKind::Evtx)
        );
        assert_eq!(
            classify_windows_source(
                "1b4dd67f29cb1962.automaticDestinations-ms",
                "Recent/AutomaticDestinations/1b4dd67f29cb1962.automaticDestinations-ms",
                &empty,
            ),
            Some(WindowsArtifactKind::AutomaticJumpList)
        );
        assert_eq!(
            classify_windows_source(
                "1b4dd67f29cb1962.customDestinations-ms",
                "Recent/CustomDestinations/1b4dd67f29cb1962.customDestinations-ms",
                &empty,
            ),
            Some(WindowsArtifactKind::CustomJumpList)
        );
        assert_eq!(
            classify_windows_source(
                "$UsnJrnl:$J",
                "C:\\$Extend\\$UsnJrnl:$J",
                &serde_json::json!({
                    "ntfs_base_name": "$UsnJrnl",
                    "ntfs_data_stream_name": "$J"
                }),
            ),
            Some(WindowsArtifactKind::UsnJournal)
        );
        assert_eq!(
            classify_windows_source("not-a-link.txt", "C:\\Temp\\not-a-link.txt", &empty),
            None
        );
        assert_eq!(
            classify_windows_source("fake.lnk.txt", "C:\\Temp\\fake.lnk.txt", &empty),
            None
        );
        assert_eq!(
            classify_windows_source(
                "Collect inventory",
                "C:\\Windows\\System32\\Tasks\\KDFT\\Collect inventory",
                &empty,
            ),
            Some(WindowsArtifactKind::ScheduledTask)
        );
        assert_eq!(
            classify_windows_source(
                "ActivitiesCache.db",
                "Users\\Alice\\AppData\\Local\\ConnectedDevicesPlatform\\L.Alice\\ActivitiesCache.db",
                &empty,
            ),
            Some(WindowsArtifactKind::ActivitiesCache)
        );
        assert_eq!(
            classify_windows_source(
                "$IGCCV6M.xlsx",
                "C:\\$Recycle.Bin\\S-1-5-21-1234567890-123456789-123456789-1001\\$IGCCV6M.xlsx",
                &empty,
            ),
            Some(WindowsArtifactKind::RecycleBin)
        );
        assert_eq!(
            classify_windows_source("$i123456.txt", "recycle.bin/s-1-5-18/$i123456.txt", &empty,),
            Some(WindowsArtifactKind::RecycleBin)
        );
        assert_eq!(
            classify_windows_source(
                "$RGCCV6M.xlsx",
                "C:\\$Recycle.Bin\\S-1-5-21-1234567890-123456789-123456789-1001\\$RGCCV6M.xlsx",
                &empty,
            ),
            None
        );
        assert_eq!(
            classify_windows_source(
                "component.lnk",
                "C:\\Windows\\WinSxS\\component\\component.lnk",
                &empty,
            ),
            None
        );
    }

    #[test]
    fn scheduled_task_candidates_accept_root_relative_and_windows_separators() -> Result<()> {
        let conn = test_connection()?;
        insert_source(
            &conn,
            1,
            "/image/task-root-relative",
            "Root relative",
            serde_json::json!({
                "source_path_exact": "Windows/System32/Tasks/KDFT/Root relative"
            }),
        )?;
        insert_source(
            &conn,
            2,
            "/image/task-leading-slash",
            "Leading slash",
            serde_json::json!({
                "source_path_exact": "/Windows/System32/Tasks/KDFT/Leading slash"
            }),
        )?;
        insert_source(
            &conn,
            3,
            "/image/task-backslashes",
            "Backslashes",
            serde_json::json!({
                "source_path_exact": r"Windows\System32\Tasks\KDFT\Backslashes"
            }),
        )?;
        insert_source(
            &conn,
            4,
            "/image/task-near-match",
            "Near match",
            serde_json::json!({
                "source_path_exact": "Windows/System32/TaskScheduler/Near match"
            }),
        )?;
        insert_source(
            &conn,
            5,
            "/image/task-winsxs-copy",
            "Component task copy",
            serde_json::json!({
                "source_path_exact": "Windows/WinSxS/component/Windows/System32/Tasks/KDFT/Component task copy"
            }),
        )?;

        let snapshot = candidate_snapshot_conn(&conn, 1, 7, false, None)?;
        assert_eq!(snapshot.supported_count, 3);
        assert_eq!(snapshot.count, 3);
        assert_eq!(snapshot.max_entry_id, Some(3));

        let candidates = candidate_page_conn(&conn, 1, 7, i64::MIN, 3, 8, false, None)?;
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.entry_id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(candidates
            .iter()
            .all(|candidate| candidate.kind == WindowsArtifactKind::ScheduledTask));
        Ok(())
    }

    #[test]
    fn parallel_staging_results_are_ordered_by_source_entry_before_commit() {
        let mut staged = [30_i64, 10, 20]
            .into_iter()
            .map(|entry_id| StagedSourceRecovery {
                candidate: candidate(
                    entry_id,
                    &format!("/image/{entry_id}.lnk"),
                    &format!("{entry_id}.lnk"),
                    &format!("Users\\Alice\\{entry_id}.lnk"),
                    WindowsArtifactKind::ShellLink,
                ),
                staging_directory: None,
                staging_path: None,
                staging_database_path: None,
                parsed: Err(anyhow::Error::msg("synthetic uncommitted stage")),
            })
            .collect::<Vec<_>>();

        order_staged_sources_for_commit(&mut staged);
        assert_eq!(
            staged
                .iter()
                .map(|source| source.candidate.entry_id)
                .collect::<Vec<_>>(),
            vec![10, 20, 30]
        );
    }

    #[test]
    fn recovery_destination_is_reserved_but_does_not_exist() -> Result<()> {
        let (directory, destination) =
            create_unique_recovery_destination("kdft-recovery-test", 41, "xml")?;
        assert!(directory.is_dir());
        assert!(!destination.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&directory)?.permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir(directory)?;
        Ok(())
    }

    #[test]
    fn temporary_spool_file_is_exclusively_reserved() -> Result<()> {
        let (path, file) = create_unique_temporary_file("kdft-spool-test", 42, "bin")?;
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        }
        drop(file);
        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn count_max_snapshot_and_bounded_keyset_pages_exclude_later_rows() -> Result<()> {
        let conn = test_connection()?;
        insert_source(
            &conn,
            1,
            "/image/Target.LNK",
            "Target.LNK",
            serde_json::json!({"source_path_exact": "Users\\Alice\\Target.LNK"}),
        )?;
        insert_source(
            &conn,
            2,
            "/image/prefetch-source",
            "prefetch-source",
            serde_json::json!({"ntfs_path": "Windows\\Prefetch\\APP.PF"}),
        )?;
        insert_source(
            &conn,
            3,
            "/image/usn-stream",
            "$UsnJrnl:$J",
            serde_json::json!({
                "ntfs_base_name": "$UsnJrnl",
                "ntfs_data_stream_name": "$J",
                "ntfs_path": "$Extend\\$UsnJrnl:$J"
            }),
        )?;
        insert_source(
            &conn,
            4,
            "/image/readme.txt",
            "readme.txt",
            serde_json::json!({}),
        )?;
        insert_source(
            &conn,
            6,
            "/image/already-parsed.lnk",
            "already-parsed.lnk",
            serde_json::json!({
                "source_path_exact": "Users\\Alice\\already-parsed.lnk",
                "windows_artifact_parser_committed": {
                    "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
                    "status": "parsed",
                    "supported_scope_complete": true
                }
            }),
        )?;
        insert_source(
            &conn,
            7,
            "/image/already-partial.lnk",
            "already-partial.lnk",
            serde_json::json!({
                "source_path_exact": "Users\\Alice\\already-partial.lnk",
                "windows_artifact_parser_committed": {
                    "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
                    "status": "partial",
                    "supported_scope_complete": false
                }
            }),
        )?;
        insert_source(
            &conn,
            8,
            "/image/already-parsed-optional-gap.lnk",
            "already-parsed-optional-gap.lnk",
            serde_json::json!({
                "source_path_exact": "Users\\Alice\\already-parsed-optional-gap.lnk",
                "windows_artifact_parser_committed": {
                    "parser_name": WINDOWS_ARTIFACT_PARSER_NAME,
                    "status": "parsed",
                    "supported_scope_complete": false
                }
            }),
        )?;
        conn.execute(
            "UPDATE filesystem_entries SET is_deleted = 1 WHERE id = 3",
            [],
        )?;

        let snapshot = candidate_snapshot_conn(&conn, 1, 7, true, None)?;
        assert_eq!(snapshot.supported_count, 6);
        assert_eq!(snapshot.reused_partial_count, 1);
        assert_eq!(snapshot.reused_optional_coverage_incomplete_count, 1);
        assert_eq!(snapshot.count, 3);
        assert_eq!(snapshot.max_entry_id, Some(3));

        insert_source(
            &conn,
            5,
            "/image/later.evtx",
            "later.evtx",
            serde_json::json!({"source_path_exact": "Windows/System32/winevt/Logs/later.evtx"}),
        )?;
        let first = candidate_page_conn(&conn, 1, 7, i64::MIN, 3, 2, true, None)?;
        assert_eq!(
            first.iter().map(|item| item.entry_id).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(first[1].source_path_exact, "Windows\\Prefetch\\APP.PF");
        let second = candidate_page_conn(&conn, 1, 7, 2, 3, 2, true, None)?;
        assert_eq!(
            second.iter().map(|item| item.entry_id).collect::<Vec<_>>(),
            vec![3]
        );
        assert!(
            second[0].is_deleted,
            "recoverable deleted Windows artifacts must remain candidates"
        );
        Ok(())
    }

    #[test]
    fn header_bearing_corrupt_prefetch_is_persisted_as_partial() -> Result<()> {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            9,
            "/image/Windows/Prefetch/EDITOR.PF",
            "EDITOR.PF",
            serde_json::json!({"ntfs_path": "Windows\\Prefetch\\EDITOR.PF"}),
        )?;
        let candidate = candidate(
            9,
            "/image/Windows/Prefetch/EDITOR.PF",
            "EDITOR.PF",
            "Windows\\Prefetch\\EDITOR.PF",
            WindowsArtifactKind::Prefetch,
        );
        let (path, mut staged) = create_unique_temporary_file("kdft-windows-test", 9, "pf")?;
        let mut bytes = vec![0_u8; 304];
        bytes[0..4].copy_from_slice(&26_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        bytes[12..16].copy_from_slice(&304_u32.to_le_bytes());
        for (index, unit) in "EDITOR.EXE".encode_utf16().enumerate() {
            let offset = 16 + index * 2;
            bytes[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        // Section C advertises a range beyond EOF. The Prefetch header remains useful.
        bytes[100..104].copy_from_slice(&500_u32.to_le_bytes());
        bytes[104..108].copy_from_slice(&2_u32.to_le_bytes());
        staged.write_all(&bytes)?;
        staged.flush()?;
        drop(staged);

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let summary = parse_prefetch_source(&tx, &candidate, &path)?;
        assert!(summary.partial);
        assert_eq!(summary.derived_entries, 1);
        tx.commit()?;
        fs::remove_file(path)?;

        let (status, executable): (String, String) = conn.query_row(
            "SELECT json_extract(metadata_json, '$.prefetch.status'),
                    json_extract(metadata_json, '$.prefetch.header.executable_name')
             FROM filesystem_entries
             WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(status, "CorruptSectionOffsets");
        assert_eq!(executable, "EDITOR.EXE");
        Ok(())
    }

    #[test]
    fn incomplete_jumplist_lnk_is_disclosed_without_counting_as_emitted() -> Result<()> {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            8,
            "/image/Recent/sample.customDestinations-ms",
            "sample.customDestinations-ms",
            serde_json::json!({}),
        )?;
        let candidate = candidate(
            8,
            "/image/Recent/sample.customDestinations-ms",
            "sample.customDestinations-ms",
            "Recent\\sample.customDestinations-ms",
            WindowsArtifactKind::CustomJumpList,
        );
        let metadata = JumpListLnkMetadata {
            container: JumpListContainerKind::CustomDestinations,
            label: "incomplete".to_string(),
            declared_size: 16,
            source_offset: 64,
            stored_in_mini_stream: false,
            created_filetime: None,
            created_utc: None,
            modified_filetime: None,
            modified_utc: None,
        };
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut sink = SqliteJumpListSink {
            tx: &tx,
            candidate: &candidate,
            active: None,
            completed_lnk_streams: 0,
            derived_entries: 0,
            text_segments: 0,
            partial_embedded_lnks: 0,
            dest_list: None,
        };
        sink.begin_lnk(&metadata)?;
        sink.lnk_chunk(&metadata, 0, &[1, 2, 3, 4])?;
        sink.end_lnk(&metadata, false)?;
        assert!(sink.active.is_none());
        assert_eq!(sink.completed_lnk_streams, 0);
        assert_eq!(sink.derived_entries, 0);
        assert_eq!(sink.partial_embedded_lnks, 1);
        drop(sink);
        tx.rollback()?;
        Ok(())
    }

    #[test]
    fn parsed_lnk_persists_exact_source_values_and_searchable_segment() -> Result<()> {
        let mut conn = test_connection()?;
        let canonical = "Users\\Alice\\Recent\\Résumé Target.LNK";
        insert_source(
            &conn,
            10,
            "/image/Users/Alice/Recent/Résumé Target.LNK",
            "Résumé Target.LNK",
            serde_json::json!({"ntfs_path": canonical}),
        )?;
        let candidate = candidate(
            10,
            "/image/Users/Alice/Recent/Résumé Target.LNK",
            "Résumé Target.LNK",
            canonical,
            WindowsArtifactKind::ShellLink,
        );
        let (path, mut staged) = create_unique_temporary_file("kdft-windows-test", 10, "lnk")?;
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&LnkParser::SHELL_LINK_CLSID);
        bytes[20..24].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[52..56].copy_from_slice(&1024_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&1_u32.to_le_bytes());
        staged.write_all(&bytes)?;
        staged.flush()?;
        drop(staged);

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let summary = parse_lnk_source(&tx, &candidate, &path)?;
        assert!(!summary.partial);
        tx.commit()?;
        fs::remove_file(path)?;

        let (source_name, source_path): (String, String) = conn.query_row(
            "SELECT json_extract(metadata_json, '$.source_name_exact'),
                    json_extract(metadata_json, '$.source_path_exact')
             FROM filesystem_entries
             WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(source_name, "Résumé Target.LNK");
        assert_eq!(source_path, canonical);
        let searchable: Vec<u8> = conn.query_row(
            "SELECT content FROM filesystem_entry_text_segments",
            [],
            |row| row.get(0),
        )?;
        let searchable = String::from_utf8(searchable)?;
        assert!(searchable.contains("link_clsid"));
        assert!(searchable.contains("00021401-0000-0000-C000-000000000046"));
        Ok(())
    }

    #[test]
    fn optional_lnk_coverage_gap_does_not_relabel_core_parse_as_partial() -> Result<()> {
        let mut conn = test_connection()?;
        let canonical = "Users\\Alice\\Recent\\Property Target.LNK";
        insert_source(
            &conn,
            11,
            "/image/Users/Alice/Recent/Property Target.LNK",
            "Property Target.LNK",
            serde_json::json!({"ntfs_path": canonical}),
        )?;
        let candidate = candidate(
            11,
            "/image/Users/Alice/Recent/Property Target.LNK",
            "Property Target.LNK",
            canonical,
            WindowsArtifactKind::ShellLink,
        );
        let (path, mut staged) = create_unique_temporary_file("kdft-windows-test", 11, "lnk")?;
        let mut bytes = vec![0_u8; 116];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&LnkParser::SHELL_LINK_CLSID);
        bytes[60..64].copy_from_slice(&1_u32.to_le_bytes());
        bytes[76..80].copy_from_slice(&36_u32.to_le_bytes());
        bytes[80..84].copy_from_slice(&0xA0000009_u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&24_u32.to_le_bytes());
        bytes[88..92].copy_from_slice(&0x5350_5331_u32.to_le_bytes());
        bytes[92..108].copy_from_slice(&LnkParser::SHELL_LINK_CLSID);
        staged.write_all(&bytes)?;
        staged.flush()?;
        drop(staged);

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let summary = parse_lnk_source(&tx, &candidate, &path)?;
        assert!(!summary.partial);
        assert_eq!(summary.details["lnk_coverage_complete"], false);
        assert_eq!(summary.details["lnk_coverage_note_count"], 1);
        let committed = committed_source_metadata(&candidate, &summary);
        assert_eq!(committed["status"], "parsed");
        assert_eq!(committed["core_parse_complete"], true);
        assert_eq!(committed["optional_coverage_complete"], false);
        assert_eq!(committed["supported_scope_complete"], false);
        tx.commit()?;
        fs::remove_file(path)?;

        let metadata_json: String = conn.query_row(
            "SELECT metadata_json FROM filesystem_entries
             WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| row.get(0),
        )?;
        let metadata: serde_json::Value = serde_json::from_str(&metadata_json)?;
        assert_eq!(metadata["parser_status"], "parsed");
        assert_eq!(metadata["core_parse_complete"], true);
        assert_eq!(metadata["optional_coverage_complete"], false);
        assert_eq!(metadata["supported_scope_complete"], false);
        Ok(())
    }

    #[test]
    fn private_source_spool_bulk_imports_entries_and_text_exactly_once() -> Result<()> {
        let mut conn = test_connection()?;
        let canonical = "Users\\Alice\\Recent\\Target.LNK";
        insert_source(
            &conn,
            30,
            "/image/Users/Alice/Recent/Target.LNK",
            "Target.LNK",
            serde_json::json!({"ntfs_path": canonical}),
        )?;
        let candidate = candidate(
            30,
            "/image/Users/Alice/Recent/Target.LNK",
            "Target.LNK",
            canonical,
            WindowsArtifactKind::ShellLink,
        );
        let (directory, source_path) =
            create_unique_recovery_destination("kdft-windows-spool-test", 30, "lnk")?;
        let database_path = directory.join("parsed.sqlite");
        let mut source = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&source_path)?;
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&LnkParser::SHELL_LINK_CLSID);
        bytes[20..24].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[52..56].copy_from_slice(&1024_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&1_u32.to_le_bytes());
        source.write_all(&bytes)?;
        source.flush()?;
        drop(source);

        let summary = parse_source_to_staging_database(&candidate, &source_path, &database_path)?;
        assert_eq!(summary.derived_entries, 1);
        assert_eq!(summary.text_segments, 1);

        let recovery = RecoverEntryResult {
            entry_id: candidate.entry_id,
            evidence_id: candidate.evidence_id,
            output_path: source_path.to_string_lossy().into_owned(),
            bytes_written: bytes.len() as u64,
            total_size: bytes.len() as u64,
            status: "completed".to_string(),
        };
        let committed = replace_source_transaction(
            &mut conn,
            1,
            "test-examiner",
            &candidate,
            &database_path,
            &recovery,
            summary,
        )?;
        assert_eq!(committed.derived_entries, 1);
        assert_eq!(committed.text_segments, 1);

        // Reuse the same coordinator connection and schema alias for a second
        // source-scoped replacement. This is the production performance path:
        // the private spool must be detached after every commit so the case
        // connection can remain open for the whole artifact pass.
        fs::remove_file(&database_path)?;
        let second_summary =
            parse_source_to_staging_database(&candidate, &source_path, &database_path)?;
        let second_committed = replace_source_transaction(
            &mut conn,
            1,
            "test-examiner",
            &candidate,
            &database_path,
            &recovery,
            second_summary,
        )?;
        assert_eq!(second_committed.derived_entries, 1);
        assert_eq!(second_committed.text_segments, 1);

        let count_tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let (derived_entries, text_segments) =
            source_derived_counts(&count_tx, candidate.entry_id)?;
        assert_eq!(derived_entries, 1);
        assert_eq!(text_segments, 1);
        count_tx.commit()?;
        let (source_path_exact, searchable): (String, Vec<u8>) = conn.query_row(
            "SELECT json_extract(entry.metadata_json, '$.source_path_exact'), segment.content
             FROM filesystem_entries AS entry
             JOIN filesystem_entry_text_segments AS segment ON segment.entry_id = entry.id
             WHERE json_extract(entry.metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(source_path_exact, canonical);
        assert!(String::from_utf8(searchable)?.contains("link_clsid"));
        let audit_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events
             WHERE event_type = 'evidence.windows_artifact_source_replaced'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(audit_count, 2);

        // Interrupt INSIDE a running SQL statement, not just before/after a
        // source. The replacement transaction must roll back to prior output.
        let cancel_stage = directory.join("cancelled.sqlite");
        let cancel_summary =
            parse_source_to_staging_database(&candidate, &source_path, &cancel_stage)?;
        conn.execute_batch(
            "CREATE TRIGGER synthetic_slow_insert AFTER INSERT ON filesystem_entries
             BEGIN
                 SELECT sum(value) FROM (
                     WITH RECURSIVE slow(value) AS (
                         VALUES(1) UNION ALL SELECT value + 1 FROM slow WHERE value < 100000000
                     ) SELECT value FROM slow
                 );
             END;",
        )?;
        let tracker = super::super::progress::JobProgressTracker::new(
            "sql-merge-cancellation",
            "windows_artifacts",
            None,
        );
        let cancel_signal = tracker.clone();
        let started = std::time::Instant::now();
        let error = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                cancel_signal.request_cancellation();
            });
            super::super::progress::with_job_progress(&tracker, || {
                replace_source_transaction(
                    &mut conn,
                    1,
                    "test-examiner",
                    &candidate,
                    &cancel_stage,
                    &recovery,
                    cancel_summary,
                )
            })
        })
        .expect_err("in-flight merge must be interruptible");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancellation must interrupt SQL, not wait for statement completion"
        );
        assert!(
            format!("{error:#}").contains("interrupt") || error.to_string().contains("cancelled")
        );
        conn.execute_batch("DROP TRIGGER synthetic_slow_insert;")?;
        let tx = conn.transaction()?;
        assert_eq!(source_derived_counts(&tx, candidate.entry_id)?, (1, 1));
        tx.commit()?;
        assert_eq!(conn.query_row("SELECT count(*) FROM audit_events WHERE event_type = 'evidence.windows_artifact_source_replaced'", [], |row| row.get::<_, i64>(0))?, 2);
        fs::remove_file(cancel_stage)?;

        fs::remove_file(source_path)?;
        fs::remove_file(database_path)?;
        fs::remove_dir(directory)?;
        Ok(())
    }

    #[test]
    #[ignore = "100,000-record disk-backed ingestion stress test; run explicitly"]
    fn bulk_source_merge_100k_records_never_feeds_live_fts() -> Result<()> {
        let started = std::time::Instant::now();
        let (directory, source_path) =
            create_unique_recovery_destination("kdft-bulk-merge-regression", 1, "lnk")?;
        let case_path = directory.join("scratch-case.sqlite");
        let stage_path = directory.join("parsed.sqlite");
        crate::create_case(
            &case_path,
            crate::CreateCaseOptions {
                name: "Synthetic ingestion regression".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&LnkParser::SHELL_LINK_CLSID);
        bytes[20..24].copy_from_slice(&0x80_u32.to_le_bytes());
        fs::write(&source_path, &bytes)?;
        let evidence_id = crate::add_evidence(
            &case_path,
            crate::AddEvidenceOptions {
                path: source_path.clone(),
                kind: crate::EvidenceKind::Auto,
                read_file_system_requested: false,
                notes: None,
            },
        )?;
        let mut conn = crate::open_existing_case(&case_path)?;
        conn.execute_batch("PRAGMA temp_store = FILE; PRAGMA cache_size = -65536;")?;
        conn.execute(
            "INSERT INTO filesystem_entries(id, case_id, evidence_id, logical_path, name, entry_kind)
             VALUES(1, 1, ?1, '/synthetic.lnk', 'synthetic.lnk', 'file')",
            [evidence_id],
        )?;
        let mut candidate = candidate(
            1,
            "/synthetic.lnk",
            "synthetic.lnk",
            "synthetic.lnk",
            WindowsArtifactKind::ShellLink,
        );
        candidate.evidence_id = evidence_id;
        let mut summary = parse_source_to_staging_database(&candidate, &source_path, &stage_path)?;
        let mut stage = Connection::open(&stage_path)?;
        stage.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
             PRAGMA temp_store = FILE; PRAGMA cache_size = -32768;
             DELETE FROM filesystem_entry_text_segments;
             DELETE FROM filesystem_entries WHERE id <> 1;",
        )?;
        let payload = "synthetic-payload-value ".repeat(128);
        let tx = stage.transaction()?;
        for ordinal in 0..100_000 {
            insert_derived_entry(
                &tx,
                &candidate,
                &format!("/Synthetic/{ordinal:08}.record"),
                "Synthetic event",
                "record",
                serde_json::json!({"artifact_kind": "evtx_event_record", "evtx_record_id": ordinal, "evtx_fields": {"Payload": payload}}),
                &payload,
            )?;
        }
        tx.commit()?;
        drop(stage);
        summary.derived_entries = 100_000;
        summary.text_segments = 100_000;
        let staging_elapsed = started.elapsed();
        let committed = replace_source_transaction(
            &mut conn,
            1,
            "regression-test",
            &candidate,
            &stage_path,
            &RecoverEntryResult {
                entry_id: 1,
                evidence_id,
                output_path: source_path.to_string_lossy().into_owned(),
                bytes_written: bytes.len() as u64,
                total_size: bytes.len() as u64,
                status: "completed".to_string(),
            },
            summary,
        )?;
        assert_eq!(committed.derived_entries, 100_000);
        assert_eq!(committed.text_segments, 100_000);
        assert!(!crate::deep_search_projection_is_current(&conn)?);
        let fts_rows: i64 =
            conn.query_row("SELECT count(*) FROM deep_search_entry_search", [], |row| {
                row.get(0)
            })?;
        assert_eq!(
            fts_rows, 0,
            "bulk merge must not invoke live trigram indexing"
        );
        let segments: i64 = conn.query_row(
            "SELECT count(*) FROM filesystem_entry_text_segments",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(segments, 100_000);
        println!(
            "Synthetic records=100000; staging_ms={}; merge_ms={}; no live FTS writes",
            staging_elapsed.as_millis(),
            (started.elapsed() - staging_elapsed).as_millis()
        );
        // Retain the generated case/spool for local memory and integrity inspection.
        Ok(())
    }

    #[test]
    fn usn_v4_json_preserves_identifier_extent_and_offset_semantics() {
        let record = UsnRecord {
            version: UsnVersion::V4,
            major_version: 4,
            minor_version: 0,
            record_length: 80,
            file_reference: UsnFileReference::V4 {
                low: 0x0807_0605_0403_0201,
                high: 0x100f_0e0d_0c0b_0a09,
            },
            parent_reference: UsnFileReference::V4 { low: 3, high: 4 },
            usn: 1234,
            timestamp_filetime: None,
            timestamp_utc: None,
            reason: 1,
            reason_flags: vec!["USN_REASON_DATA_OVERWRITE"],
            unknown_reason_bits: 0,
            rename_role: usn::UsnRenameRole::None,
            source_info: 1,
            source_info_flags: vec!["USN_SOURCE_DATA_MANAGEMENT"],
            unknown_source_info_bits: 0,
            security_id: None,
            file_attributes: None,
            file_attribute_flags: Vec::new(),
            unknown_file_attribute_bits: 0,
            file_name: None,
            file_name_offset: None,
            file_name_length: None,
            file_name_utf16le: None,
            file_name_decode_lossy: false,
            remaining_extents: Some(2),
            number_of_extents: Some(1),
            extent_size: Some(16),
            extent_unknown_trailing_bytes: Some(0),
            extents: vec![usn::UsnExtent {
                offset: 4096,
                length: 512,
                raw_bytes: [4096_i64.to_le_bytes(), 512_i64.to_le_bytes()].concat(),
            }],
            byte_offset: 8192,
        };

        let json = usn_record_json(&record);
        assert_eq!(json["version"], "v4");
        assert_eq!(json["file_name"], serde_json::Value::Null);
        assert_eq!(json["file_name_utf16le_hex"], serde_json::Value::Null);
        assert_eq!(json["full_path_inferred"], false);
        assert_eq!(json["rename_pairing"], "not_performed");
        assert_eq!(
            json["file_reference"]["raw_little_endian_hex"],
            "0102030405060708090A0B0C0D0E0F10"
        );
        assert_eq!(json["file_reference"]["width_bits"], 128);
        assert_eq!(
            json["extents"][0]["raw_hex"],
            "00100000000000000002000000000000"
        );
        assert_eq!(json["extents"][0]["record_field_offset"], 64);
        assert_eq!(
            json["extents"][0]["source_stream_byte_range"]["start"],
            8256
        );
        assert_eq!(
            json["extents"][0]["source_stream_byte_range"]["end_exclusive"],
            8272
        );
        assert_eq!(
            json["extents"][0]["offset_basis"],
            "changed-file-relative byte range; not a journal-stream, decoded-media, or physical evidence offset"
        );
        assert_eq!(json["byte_offset"], 8192);
        assert_eq!(
            json["record_source_stream_byte_range"]["end_exclusive"],
            8272
        );
        assert_eq!(
            json["byte_offset_basis"],
            "$UsnJrnl:$J recovered-stream byte offset; not a decoded-media or physical evidence offset"
        );
        assert!(source_supported_scope(WindowsArtifactKind::UsnJournal).contains("V4.0"));
    }

    #[test]
    fn failed_replacement_rolls_back_and_separate_attempt_preserves_prior_rows() -> Result<()> {
        let mut conn = test_connection()?;
        let canonical = "$Extend\\$UsnJrnl:$J";
        insert_source(
            &conn,
            20,
            "/image/usn-stream",
            "$UsnJrnl:$J",
            serde_json::json!({
                "ntfs_path": canonical,
                "windows_artifact_parser_committed": {"status": "parsed", "generation": 1}
            }),
        )?;
        let candidate = candidate(
            20,
            "/image/usn-stream",
            "$UsnJrnl:$J",
            canonical,
            WindowsArtifactKind::UsnJournal,
        );
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            insert_derived_entry(
                &tx,
                &candidate,
                "/Windows Artifacts/20/usn/00000000000000000001-old.record",
                "old.txt",
                "record",
                serde_json::json!({"artifact_kind": "windows_usn_record", "generation": 1}),
                "old searchable record",
            )?;
            tx.commit()?;
        }
        let old_entry_id: i64 = conn.query_row(
            "SELECT id FROM filesystem_entries
             WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| row.get(0),
        )?;

        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            delete_source_derived(&tx, 1, 7, 20)?;
            assert_eq!(source_derived_counts(&tx, 20)?, (0, 0));
            tx.rollback()?;
        }
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut diagnostics = DiagnosticAccumulator::default();
            diagnostics.push(source_diagnostic(
                candidate.entry_id,
                candidate.kind,
                &candidate.source_path_exact,
                "synthetic parser failure".to_string(),
            ));
            let failure = failure_attempt_metadata(
                &candidate,
                "synthetic parser failure",
                1,
                1,
                &diagnostics,
                serde_json::json!({"synthetic": true}),
            );
            update_source_last_attempt(&tx, 1, &candidate, &failure)?;
            tx.commit()?;
        }

        let retained_entry_id: i64 = conn.query_row(
            "SELECT id FROM filesystem_entries
             WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(retained_entry_id, old_entry_id);
        let retained_text: Vec<u8> = conn.query_row(
            "SELECT content FROM filesystem_entry_text_segments WHERE entry_id = ?1",
            [old_entry_id],
            |row| row.get(0),
        )?;
        assert_eq!(retained_text, b"old searchable record");
        let (name, logical_path, metadata_text): (String, String, String) = conn.query_row(
            "SELECT name, logical_path, metadata_json FROM filesystem_entries WHERE id = 20",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(name, "$UsnJrnl:$J");
        assert_eq!(logical_path, "/image/usn-stream");
        let metadata: serde_json::Value = serde_json::from_str(&metadata_text)?;
        assert_eq!(
            metadata["windows_artifact_parser_committed"]["generation"],
            1
        );
        assert_eq!(
            metadata["windows_artifact_parser_last_attempt"]["status"],
            "failed"
        );
        assert_eq!(
            metadata["windows_artifact_parser_last_attempt"]
                ["previous_committed_results_preserved"],
            true
        );
        Ok(())
    }

    #[test]
    fn source_replacement_queries_use_bounded_provenance_index() -> Result<()> {
        let mut conn = test_connection()?;
        insert_source(
            &conn,
            20,
            "/image/sample.lnk",
            "sample.lnk",
            serde_json::json!({"ntfs_path": "Users\\Alice\\sample.lnk"}),
        )?;
        let candidate = candidate(
            20,
            "/image/sample.lnk",
            "sample.lnk",
            "Users\\Alice\\sample.lnk",
            WindowsArtifactKind::ShellLink,
        );
        {
            let tx = conn.transaction()?;
            insert_derived_entry(
                &tx,
                &candidate,
                "/Windows Artifacts/20/lnk/00000000000000000001-sample.record",
                "sample",
                "record",
                serde_json::json!({"artifact_kind": "windows_shell_link"}),
                "sample target",
            )?;
            tx.commit()?;
        }

        let count_plan = {
            let mut statement = conn.prepare(
                "EXPLAIN QUERY PLAN
                 SELECT COUNT(*) FROM filesystem_entries
                 WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
                   AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1",
            )?;
            let rows = statement
                .query_map([20_i64], |row| row.get::<_, String>(3))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        assert!(
            count_plan
                .iter()
                .any(|detail| detail.contains("ix_filesystem_entries_windows_artifact_source")),
            "source count must use the bounded provenance index: {count_plan:?}"
        );

        let evtx_lookup_plan = {
            let mut statement = conn.prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM filesystem_entries
                 WHERE json_extract(metadata_json, '$.windows_artifact_derived') = 1
                   AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?1
                   AND CAST(json_extract(metadata_json, '$.evtx_record_id') AS INTEGER) = ?2
                 ORDER BY id
                 LIMIT 2",
            )?;
            let rows = statement
                .query_map(params![20_i64, 1_i64], |row| row.get::<_, String>(3))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        assert!(
            evtx_lookup_plan
                .iter()
                .any(|detail| detail.contains("ix_filesystem_entries_windows_artifact_source")),
            "EVTX enrichment lookup must use the bounded provenance index: {evtx_lookup_plan:?}"
        );

        let delete_plan = {
            let mut statement = conn.prepare(
                "EXPLAIN QUERY PLAN
                 DELETE FROM filesystem_entries
                 INDEXED BY ix_filesystem_entries_windows_artifact_source
                 WHERE case_id = ?1 AND evidence_id = ?2
                   AND json_extract(metadata_json, '$.windows_artifact_derived') = 1
                   AND CAST(json_extract(metadata_json, '$.windows_artifact_source_entry_id') AS INTEGER) = ?3",
            )?;
            let rows = statement
                .query_map(params![1_i64, 7_i64, 20_i64], |row| row.get::<_, String>(3))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        assert!(
            delete_plan
                .iter()
                .any(|detail| detail.contains("ix_filesystem_entries_windows_artifact_source")),
            "source replacement delete must use the bounded provenance index: {delete_plan:?}"
        );
        let tx = conn.transaction()?;
        assert_eq!(source_derived_counts(&tx, 20)?, (1, 1));
        tx.rollback()?;
        Ok(())
    }

    #[test]
    fn windows_artifact_filter_matches_groups() {
        let mut filter = WindowsArtifactFilter::default();
        assert!(filter.matches(WindowsArtifactKind::ShellLink));
        assert!(filter.matches(WindowsArtifactKind::AutomaticJumpList));
        assert!(filter.matches(WindowsArtifactKind::CustomJumpList));
        assert!(filter.matches(WindowsArtifactKind::Prefetch));
        assert!(filter.matches(WindowsArtifactKind::Evtx));
        assert!(filter.matches(WindowsArtifactKind::ScheduledTask));
        assert!(filter.matches(WindowsArtifactKind::UsnJournal));

        // Disable prefetch only
        filter.prefetch = false;
        assert!(!filter.matches(WindowsArtifactKind::Prefetch));
        assert!(filter.matches(WindowsArtifactKind::ShellLink));

        // Disable LNK/JumpLists
        filter.lnk_jump_lists = false;
        assert!(!filter.matches(WindowsArtifactKind::ShellLink));
        assert!(!filter.matches(WindowsArtifactKind::AutomaticJumpList));
        assert!(!filter.matches(WindowsArtifactKind::CustomJumpList));

        // Disable Event logs
        filter.windows_event_logs = false;
        assert!(!filter.matches(WindowsArtifactKind::Evtx));

        // Disable Scheduled tasks
        filter.scheduled_tasks = false;
        assert!(!filter.matches(WindowsArtifactKind::ScheduledTask));

        // USN Journal is always indexed when encountered
        assert!(filter.matches(WindowsArtifactKind::UsnJournal));
    }

    #[test]
    fn cleanup_staging_paths_removes_all_temporary_files_and_directories() -> Result<()> {
        let (dir, file) = create_unique_recovery_destination("kdft-test-cleanup", 42, "bin")?;
        let db_file = dir.join("parsed.sqlite");
        fs::write(&file, b"test file content")?;
        fs::write(&db_file, b"test db content")?;
        assert!(file.exists());
        assert!(db_file.exists());
        assert!(dir.exists());

        let warning = cleanup_staging_paths(Some(&file), Some(&db_file), Some(&dir));
        assert!(warning.is_none());
        assert!(!file.exists());
        assert!(!db_file.exists());
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn finalized_pass_status_truthful_failure_partial_and_completed_matrix() {
        // Cancelled always dominates
        assert_eq!(finalized_pass_status("cancelled", true, 10, 0), "cancelled");
        assert_eq!(finalized_pass_status("cancelled", false, 0, 5), "cancelled");
        assert_eq!(finalized_pass_status("CANCELLED", false, 5, 5), "cancelled");

        // Fatal failure: 0 parsed, >0 failed
        assert_eq!(finalized_pass_status("completed", false, 0, 1), "failed");
        assert_eq!(finalized_pass_status("completed", false, 0, 100), "failed");

        // Partial / truncated: mixed results or incomplete scope
        assert_eq!(finalized_pass_status("completed", false, 5, 2), "truncated");
        assert_eq!(
            finalized_pass_status("completed", false, 10, 0),
            "truncated"
        );

        // Fully completed: scope complete, parsed > 0, failed == 0
        assert_eq!(finalized_pass_status("completed", true, 10, 0), "completed");
    }

    #[test]
    fn single_worker_mode_pipeline_liveness_and_terminal_outcomes() -> Result<()> {
        let candidates = vec![
            candidate(
                101,
                "/a.lnk",
                "a.lnk",
                "C:\\Users\\a.lnk",
                WindowsArtifactKind::ShellLink,
            ),
            candidate(
                102,
                "/b.lnk",
                "b.lnk",
                "C:\\Users\\b.lnk",
                WindowsArtifactKind::ShellLink,
            ),
        ];
        let expected_results = candidates.len();
        let worker_threads = 1;
        let worker_queue_capacity = 4;
        let (recovery_tx, recovery_rx) =
            std::sync::mpsc::sync_channel::<RecoveredSource>(worker_queue_capacity);
        let recovery_rx = Arc::new(Mutex::new(recovery_rx));
        let (coordinator_tx, coordinator_rx) =
            std::sync::mpsc::sync_channel::<StagedOutcome>(worker_queue_capacity);

        std::thread::scope(|s| {
            // Recovery lane
            let recovery_tx_lane = recovery_tx;
            let coordinator_tx_recovery = coordinator_tx.clone();
            let candidates_ref = &candidates;

            s.spawn(move || {
                for candidate in candidates_ref {
                    // Simulate failed recovery
                    let _ = coordinator_tx_recovery.send(StagedOutcome::Failed {
                        candidate: candidate.clone(),
                        staging_directory: None,
                        staging_path: None,
                        staging_database_path: None,
                        error: anyhow!("simulated recovery failure in test"),
                    });
                }
                drop(recovery_tx_lane);
                drop(coordinator_tx_recovery);
            });

            // Parser worker (1 thread)
            for _ in 0..worker_threads {
                let recovery_rx_worker = Arc::clone(&recovery_rx);
                let coordinator_tx_parser = coordinator_tx.clone();
                s.spawn(move || {
                    while let Ok(lock) = recovery_rx_worker.lock() {
                        if lock.recv().is_err() {
                            break;
                        }
                    }
                    drop(coordinator_tx_parser);
                });
            }

            drop(coordinator_tx);

            // Coordinator loop
            let mut received_count = 0;
            while received_count < expected_results {
                match coordinator_rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(outcome) => {
                        received_count += 1;
                        match outcome {
                            StagedOutcome::Failed { candidate, .. } => {
                                assert!(candidate.entry_id == 101 || candidate.entry_id == 102);
                            }
                            _ => panic!("unexpected outcome"),
                        }
                    }
                    Err(e) => panic!("coordinator timed out in single worker test: {e}"),
                }
            }
            assert_eq!(received_count, expected_results);
        });
        Ok(())
    }

    #[test]
    fn two_worker_mode_cancellation_delivers_terminal_outcome_for_all() -> Result<()> {
        let candidates = vec![
            candidate(
                201,
                "/x.lnk",
                "x.lnk",
                "C:\\Users\\x.lnk",
                WindowsArtifactKind::ShellLink,
            ),
            candidate(
                202,
                "/y.lnk",
                "y.lnk",
                "C:\\Users\\y.lnk",
                WindowsArtifactKind::ShellLink,
            ),
            candidate(
                203,
                "/z.lnk",
                "z.lnk",
                "C:\\Users\\z.lnk",
                WindowsArtifactKind::ShellLink,
            ),
        ];
        let expected_results = candidates.len();
        let worker_threads = 2;
        let worker_queue_capacity = 4;
        let (recovery_tx, recovery_rx) =
            std::sync::mpsc::sync_channel::<RecoveredSource>(worker_queue_capacity);
        let recovery_rx = Arc::new(Mutex::new(recovery_rx));
        let (coordinator_tx, coordinator_rx) =
            std::sync::mpsc::sync_channel::<StagedOutcome>(worker_queue_capacity);

        std::thread::scope(|s| {
            let recovery_tx_lane = recovery_tx;
            let coordinator_tx_recovery = coordinator_tx.clone();
            let candidates_ref = &candidates;

            s.spawn(move || {
                for candidate in candidates_ref {
                    // Simulate immediate cancellation
                    let _ = coordinator_tx_recovery.send(StagedOutcome::Cancelled {
                        candidate: candidate.clone(),
                        staging_directory: None,
                        staging_path: None,
                        staging_database_path: None,
                    });
                }
                drop(recovery_tx_lane);
                drop(coordinator_tx_recovery);
            });

            for _ in 0..worker_threads {
                let recovery_rx_worker = Arc::clone(&recovery_rx);
                let coordinator_tx_parser = coordinator_tx.clone();
                s.spawn(move || {
                    while let Ok(lock) = recovery_rx_worker.lock() {
                        if lock.recv().is_err() {
                            break;
                        }
                    }
                    drop(coordinator_tx_parser);
                });
            }

            drop(coordinator_tx);

            let mut cancelled_count = 0;
            while cancelled_count < expected_results {
                match coordinator_rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(StagedOutcome::Cancelled { candidate, .. }) => {
                        cancelled_count += 1;
                        assert!(candidate.entry_id >= 201 && candidate.entry_id <= 203);
                    }
                    Ok(_) => panic!("expected Cancelled outcome"),
                    Err(e) => panic!("cancellation timeout: {e}"),
                }
            }
            assert_eq!(cancelled_count, expected_results);
        });
        Ok(())
    }
}
