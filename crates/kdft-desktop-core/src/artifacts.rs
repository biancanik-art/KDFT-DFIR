#![forbid(unsafe_code)]

//! Native artifact category query and keyset pagination service.
//!
//! Provides SQL-backed, bounded pagination across categorized forensic entries
//! without full-table vectors or silent truncation.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use kdft_case::{
    active_case_id, list_entries_by_category_filtered, open_existing_case,
    open_existing_case_read_only, read_case_generation, CategoryCount, CategoryEntryCursor,
    CategoryEntryFilters,
};
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const ARTIFACT_TIME_FIELD_KEYS: &[&str] = &[
    "artifact_time_utc",
    "email_date",
    "visit_time_utc",
    "last_visit_time_utc",
    "last_access_time_utc",
    "first_used_utc",
    "last_used_utc",
    "date_added_utc",
    "date_last_used_utc",
    "start_time_utc",
    "end_time_utc",
    "date_created_utc",
    "time_created_utc",
    "time_last_used_utc",
    "creation_utc",
    "last_access_utc",
    "last_accessed_utc",
    "expires_utc",
    "expiry_utc",
    "last_modified_utc",
    "created_utc",
    "accessed_utc",
    "modified_utc",
    "mft_modified_utc",
    "registry_key_last_write_utc",
    "evtx_logged_utc",
    "userassist_last_execution_utc",
    "shimcache_file_last_modified_utc",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactExportFilters {
    pub category_main: String,
    pub category_sub: Option<String>,
    pub name_filter: Option<String>,
    pub extension_filter: Option<String>,
    pub entry_type_filter: Option<String>,
    pub deleted_only: bool,
    pub date_from_utc: Option<String>,
    pub date_to_utc: Option<String>,
}

pub(crate) struct CompiledArtifactExportFilters<'a> {
    filters: &'a ArtifactExportFilters,
    name: String,
    name_normalized: String,
    extension: String,
    entry_type: String,
    from_nanos: Option<i128>,
    to_nanos: Option<i128>,
}

impl<'a> CompiledArtifactExportFilters<'a> {
    pub(crate) fn new(filters: &'a ArtifactExportFilters) -> Result<Self> {
        let name = filters
            .name_filter
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        let extension = filters
            .extension_filter
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        let entry_type = filters
            .entry_type_filter
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        let parse_bound = |label: &str, value: Option<&str>| -> Result<Option<i128>> {
            let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
                return Ok(None);
            };
            forensic_timestamp_nanos(value).map(Some).ok_or_else(|| {
                anyhow::anyhow!("invalid {label} timestamp; use RFC3339/UTC date-time")
            })
        };
        let from_nanos = parse_bound("from", filters.date_from_utc.as_deref())?;
        let to_nanos = parse_bound("to", filters.date_to_utc.as_deref())?;
        if from_nanos.zip(to_nanos).is_some_and(|(from, to)| from > to) {
            bail!("artifact export from timestamp is later than to timestamp");
        }
        Ok(Self {
            filters,
            name_normalized: name.replace('\\', "/"),
            name,
            extension,
            entry_type,
            from_nanos,
            to_nanos,
        })
    }

    pub(crate) fn matches(
        &self,
        name: &str,
        logical_path: &str,
        entry_kind: &str,
        is_deleted: bool,
        metadata: &serde_json::Value,
    ) -> bool {
        let category_main = metadata
            .get("category_main")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Uncategorized");
        if !self.filters.category_main.trim().is_empty()
            && category_main != self.filters.category_main.trim()
        {
            return false;
        }
        if let Some(expected) = self.filters.category_sub.as_deref().map(str::trim) {
            let actual = metadata
                .get("category_sub")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if actual != expected {
                return false;
            }
        }
        if self.filters.deleted_only && !is_deleted {
            return false;
        }
        // SQLite's built-in lower() folds ASCII only. Match that same rule
        // here so list pages and CSV exports cannot disagree for Unicode names.
        let lower_name = name.to_ascii_lowercase();
        let lower_path = logical_path.to_ascii_lowercase();
        if !self.name.is_empty()
            && !lower_name.contains(&self.name)
            && !lower_name.contains(&self.name_normalized)
            && !lower_path.contains(&self.name)
            && !lower_path
                .replace('\\', "/")
                .contains(&self.name_normalized)
        {
            return false;
        }
        if !self.extension.is_empty() {
            let metadata_extension = metadata
                .get("file_extension")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if !metadata_extension.contains(&self.extension)
                && !lower_name.contains(&format!(".{}", self.extension))
            {
                return false;
            }
        }
        if !self.entry_type.is_empty() {
            let artifact_kind = metadata
                .get("artifact_kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let category_detail = metadata
                .get("category_detail")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if !entry_kind.to_ascii_lowercase().contains(&self.entry_type)
                && !artifact_kind.contains(&self.entry_type)
                && !category_detail.contains(&self.entry_type)
            {
                return false;
            }
        }
        if self.from_nanos.is_some() || self.to_nanos.is_some() {
            let matches_time = ARTIFACT_TIME_FIELD_KEYS.iter().any(|key| {
                let Some(raw) = metadata.get(*key).and_then(serde_json::Value::as_str) else {
                    return false;
                };
                let Some(value) = forensic_timestamp_nanos(raw) else {
                    return false;
                };
                self.from_nanos.is_none_or(|from| value >= from)
                    && self.to_nanos.is_none_or(|to| value <= to)
            });
            if !matches_time {
                return false;
            }
        }
        true
    }
}

fn forensic_timestamp_nanos(raw: &str) -> Option<i128> {
    // i64 nanoseconds exclude valid EVTX/FILETIME dates before 1677 or after
    // 2262. Split seconds/fraction into i128 to preserve the entire date range
    // and 100 ns evidence precision without rounding either bound.
    let exact = |value: DateTime<Utc>| {
        i128::from(value.timestamp()) * 1_000_000_000 + i128::from(value.timestamp_subsec_nanos())
    };
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|value| exact(value.with_timezone(&Utc)))
        .or_else(|| {
            NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f")
                .ok()
                .map(|value| exact(value.and_utc()))
        })
        .or_else(|| {
            NaiveDate::parse_from_str(raw, "%Y-%m-%d")
                .ok()
                .and_then(|value| value.and_hms_micro_opt(0, 0, 0, 0))
                .map(|value| exact(DateTime::<Utc>::from_naive_utc_and_offset(value, Utc)))
        })
}

pub const DEFAULT_ARTIFACTS_PAGE_SIZE: usize = 100;
pub const MAX_ARTIFACTS_PAGE_SIZE: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCategoryNode {
    pub id: String,
    pub label: String,
    pub main_category: String,
    pub sub_category: Option<String>,
    pub count: i64,
    pub children: Vec<ArtifactCategoryNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCategoryTreeSnapshot {
    pub request_id: u64,
    pub case_generation: i64,
    pub evidence_id: Option<i64>,
    pub total_records: i64,
    pub tree: Vec<ArtifactCategoryNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPageSnapshot {
    pub request_id: u64,
    pub case_generation: i64,
    pub evidence_id: Option<i64>,
    pub category_main: String,
    pub category_sub: Option<String>,
    pub rows: Vec<ArtifactRow>,
    pub total_in_category: i64,
    pub total_matching: Option<i64>,
    pub limit: usize,
    pub next_cursor: Option<CategoryEntryCursor>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPageQuery {
    pub case_path: PathBuf,
    pub evidence_id: Option<i64>,
    #[serde(default)]
    pub request_id: u64,
    pub category_main: String,
    pub category_sub: Option<String>,
    pub name_filter: Option<String>,
    pub extension_filter: Option<String>,
    pub entry_type_filter: Option<String>,
    pub deleted_only: bool,
    pub date_from_utc: Option<String>,
    pub date_to_utc: Option<String>,
    pub cursor: Option<CategoryEntryCursor>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRow {
    pub id: i64,
    pub evidence_id: i64,
    pub display_name: String,
    pub logical_path: String,
    pub entry_kind: String,
    pub size_bytes: Option<u64>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub category_main: String,
    pub category_sub: String,
    pub is_deleted: bool,
    pub artifact_kind: Option<String>,
    pub processor: Option<String>,
    pub has_warnings: bool,
    pub key_path: Option<String>,
    pub value_name: Option<String>,
    pub value_type: Option<String>,
    pub value_preview: Option<String>,
    pub key_last_written: Option<String>,
    #[serde(default)]
    pub registry_timestamp_utc: Option<String>,
    #[serde(default)]
    pub registry_source_hive: Option<String>,
    #[serde(default)]
    pub registry_decoded_summary: Option<String>,
    pub browser_url: Option<String>,
    pub visit_time_utc: Option<String>,
    pub visit_origin: Option<String>,
    pub visit_source_label: Option<String>,
    pub browser_family: Option<String>,
    pub browser_profile: Option<String>,
    pub originator_sync_guid_short: Option<String>,
    pub originator_sync_guid_full: Option<String>,
    pub originator_sync_guid_note: Option<String>,
    #[serde(default)]
    pub cache_presence: Option<String>,
    #[serde(default)]
    pub cache_device_origin: Option<String>,
    #[serde(default)]
    pub cache_provenance_note: Option<String>,
    #[serde(default)]
    pub cache_created_utc: Option<String>,
    #[serde(default)]
    pub cache_http_status_code: Option<String>,
    #[serde(default)]
    pub cache_entry_state: Option<String>,
    #[serde(default)]
    pub cache_content_type: Option<String>,
    #[serde(default)]
    pub cache_body_size_bytes: Option<u64>,
    #[serde(default)]
    pub evtx_timestamp_utc: Option<String>,
    #[serde(default)]
    pub evtx_event_id: Option<String>,
    #[serde(default)]
    pub evtx_record_id: Option<String>,
    #[serde(default)]
    pub evtx_parser_status: Option<String>,
    #[serde(default)]
    pub evtx_event_title: Option<String>,
    #[serde(default)]
    pub evtx_level: Option<String>,
    #[serde(default)]
    pub evtx_provider: Option<String>,
    #[serde(default)]
    pub evtx_channel: Option<String>,
    #[serde(default)]
    pub evtx_computer: Option<String>,
    #[serde(default)]
    pub evtx_user: Option<String>,
    #[serde(default)]
    pub evtx_payload_preview: Option<String>,
    /// Verified byte position within the original logical EVTX file, never a
    /// filesystem, decoded-media, or acquisition-container coordinate.
    #[serde(default)]
    pub evtx_record_file_offset: Option<u64>,
    /// Complete EVTX record length. Byte views may highlight only the bounded
    /// portion of this range present on their current page.
    #[serde(default)]
    pub evtx_record_length: Option<u64>,
    #[serde(default)]
    pub linux_time_display: Option<String>,
    #[serde(default)]
    pub linux_actor: Option<String>,
    #[serde(default)]
    pub linux_host_process: Option<String>,
    #[serde(default)]
    pub linux_action_result: Option<String>,
    #[serde(default)]
    pub linux_details_source: Option<String>,
    #[serde(default)]
    pub exec_time_utc: Option<String>,
    #[serde(default)]
    pub exec_target: Option<String>,
    #[serde(default)]
    pub exec_arguments: Option<String>,
    #[serde(default)]
    pub exec_context: Option<String>,
    #[serde(default)]
    pub exec_details_source: Option<String>,
    /// Indexed filesystem entry that owns the original evidence bytes for a
    /// parser-derived row.  This is intentionally separate from `id`: `id`
    /// identifies the decoded finding, while `source_entry_id` identifies the
    /// byte-backed source file (for example Chromium's `Preferences`).
    #[serde(default)]
    pub source_entry_id: Option<i64>,
    /// Exact logical evidence path associated with `source_entry_id` when the
    /// parser persisted one.  Synthetic `/Parsed Artifacts/.../*.record` paths
    /// must never be presented as if they were evidence-file byte streams.
    #[serde(default)]
    pub source_logical_path: Option<String>,
    /// Source volume recorded by the parser.  Older rows may omit it; callers
    /// may still read by indexed entry ID, but must not invent coordinates.
    #[serde(default)]
    pub source_volume_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactsPage {
    pub rows: Vec<ArtifactRow>,
    pub total_in_category: i64,
    pub total_matching: Option<i64>,
    pub limit: usize,
    pub next_cursor: Option<CategoryEntryCursor>,
    pub has_more: bool,
}

pub struct NativeArtifactService;

/// A read-only, generation-scoped link from a parsed finding to its original
/// logical file. Missing or invalid record ranges never become offset zero.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactSourceReference {
    pub case_generation: i64,
    pub entry_id: i64,
    pub evidence_id: i64,
    pub source_entry_id: Option<i64>,
    pub source_logical_path: Option<String>,
    pub source_volume_index: Option<usize>,
    pub evtx_record_file_offset: Option<u64>,
    pub evtx_record_length: Option<u64>,
    pub evtx_record_offset_exact: bool,
    pub evtx_record_offset_basis: Option<String>,
    pub source_diagnostic: Option<String>,
}

/// Resolves source identity and EVTX record coordinates in one read snapshot.
/// Callers must retain the selected finding ID and generation when opening its
/// source so an old UI response cannot silently select a replacement record.
pub fn resolve_artifact_source_reference(
    case_path: &Path,
    entry_id: i64,
    evidence_id: i64,
    expected_generation: Option<i64>,
) -> Result<ArtifactSourceReference> {
    let conn = open_existing_case_read_only(case_path, 2_000)?;
    let tx = conn.unchecked_transaction()?;
    let case_id = active_case_id(&tx)?;
    let generation = read_case_generation(&tx, Some(case_id))?;
    if expected_generation.is_some_and(|expected| expected != generation) {
        bail!("Artifact selection is stale; refresh the case before opening source bytes");
    }
    let (selected_evidence, raw): (i64, String) = tx
        .query_row(
            "SELECT evidence_id, metadata_json FROM filesystem_entries WHERE case_id = ?1 AND id = ?2",
            rusqlite::params![case_id, entry_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .with_context(|| format!("selected artifact entry {entry_id} is unavailable in this case"))?;
    if selected_evidence != evidence_id {
        bail!("Artifact entry {entry_id} does not belong to the requested evidence source");
    }
    let metadata: serde_json::Value =
        serde_json::from_str(&raw).context("reading selected artifact source metadata")?;
    let candidate = candidate_source_entry_id(&metadata);
    let ids = candidate.into_iter().collect();
    let sources = verified_source_entries_in_connection(&tx, case_id, &ids)?;
    let source = candidate
        .and_then(|id| sources.get(&id).map(|row| (id, row)))
        .filter(|(_, row)| row.evidence_id == evidence_id);
    let range = verified_evtx_record_range(&metadata, source.map(|(_, row)| row));
    let is_evtx = metadata
        .get("artifact_kind")
        .and_then(serde_json::Value::as_str)
        == Some("evtx_event_record");
    let source_diagnostic = if candidate.is_some() && source.is_none() {
        Some("Persisted source reference is missing, synthetic, or outside this case/evidence; no source byte target was exposed".to_string())
    } else if is_evtx && range.is_none() {
        Some("Verified EVTX record range is unavailable or invalid; opening source uses file-level offset 0, not the selected event location".to_string())
    } else {
        None
    };
    Ok(ArtifactSourceReference {
        case_generation: generation,
        entry_id,
        evidence_id,
        source_entry_id: source.map(|(id, _)| id),
        source_logical_path: source.map(|(_, row)| row.logical_path.clone()),
        source_volume_index: source.and_then(|(_, row)| row.volume_index),
        evtx_record_file_offset: range.map(|(offset, _)| offset),
        evtx_record_length: range.map(|(_, length)| length),
        evtx_record_offset_exact: range.is_some(),
        evtx_record_offset_basis: range.map(|_| EVTX_RECORD_OFFSET_BASIS.to_string()),
        source_diagnostic,
    })
}

#[derive(Debug, Clone)]
struct VerifiedSourceEntry {
    evidence_id: i64,
    logical_path: String,
    volume_index: Option<usize>,
    size_bytes: Option<u64>,
}

pub(crate) const EVTX_RECORD_OFFSET_BASIS: &str =
    "byte offset within original logical EVTX file; not filesystem/media/container offset";

fn verified_evtx_record_range(
    metadata: &serde_json::Value,
    source: Option<&VerifiedSourceEntry>,
) -> Option<(u64, u64)> {
    let source = source?;
    if metadata
        .get("artifact_kind")
        .and_then(serde_json::Value::as_str)
        != Some("evtx_event_record")
        || metadata
            .get("evtx_record_offset_exact")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || metadata
            .get("evtx_record_offset_basis")
            .and_then(serde_json::Value::as_str)
            != Some(EVTX_RECORD_OFFSET_BASIS)
    {
        return None;
    }
    let offset = metadata.get("evtx_record_file_offset")?.as_u64()?;
    let length = metadata.get("evtx_record_length")?.as_u64()?;
    // An EVTX record includes its 24-byte header and trailing size word.
    // Refuse malformed/overflowing ranges instead of coercing them to zero.
    if length < 28 {
        return None;
    }
    let end = offset.checked_add(length)?;
    if source.size_bytes.is_some_and(|size| end > size) {
        return None;
    }
    Some((offset, length))
}

fn candidate_source_entry_id(metadata: &serde_json::Value) -> Option<i64> {
    [
        "source_entry_id",
        "derived_from_entry_id",
        "windows_artifact_source_entry_id",
        "windows_registry_source_entry_id",
        "archive_derived_from_entry_id",
        "linux_cloud_source_entry_id",
        "evtx_source_entry_id",
        "registry_source_entry_id",
        "browser_source_entry_id",
    ]
    .iter()
    .find_map(|key| metadata.get(*key).and_then(json_i64))
}

fn verified_source_entries(
    case_path: &Path,
    candidate_ids: &HashSet<i64>,
) -> Result<HashMap<i64, VerifiedSourceEntry>> {
    if candidate_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let conn = open_existing_case_read_only(case_path, 2_000)?;
    let case_id = active_case_id(&conn)?;
    verified_source_entries_in_connection(&conn, case_id, candidate_ids)
}

fn verified_source_entries_in_connection(
    conn: &rusqlite::Connection,
    case_id: i64,
    candidate_ids: &HashSet<i64>,
) -> Result<HashMap<i64, VerifiedSourceEntry>> {
    let mut statement = conn.prepare(
        "SELECT evidence_id, logical_path, entry_kind, metadata_json, size_bytes
           FROM filesystem_entries
          WHERE case_id = ?1 AND id = ?2",
    )?;
    let mut verified = HashMap::with_capacity(candidate_ids.len());
    for source_id in candidate_ids {
        let source = statement
            .query_row(rusqlite::params![case_id, source_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            })
            .optional()?;
        let Some((evidence_id, logical_path, entry_kind, metadata_json, size_bytes)) = source
        else {
            continue;
        };
        let normalized_path = logical_path.to_ascii_lowercase();
        if entry_kind == "record"
            || normalized_path.starts_with("/parsed artifacts/")
            || normalized_path.starts_with("/windows artifacts/")
        {
            continue;
        }
        let volume_index = metadata_json
            .as_deref()
            .and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok())
            .as_ref()
            .and_then(|metadata| {
                [
                    "volume_index",
                    "source_volume_index",
                    "partition_table_index",
                ]
                .iter()
                .find_map(|key| metadata.get(*key).and_then(json_usize))
            });
        verified.insert(
            *source_id,
            VerifiedSourceEntry {
                evidence_id,
                logical_path,
                volume_index,
                size_bytes: size_bytes.and_then(|size| u64::try_from(size).ok()),
            },
        );
    }
    Ok(verified)
}

impl NativeArtifactService {
    /// Ensures the persisted expression index used by the artifact taxonomy and
    /// category pages. New cases create it with the base schema; older cases
    /// pay this disk-backed build cost once instead of JSON-scanning every row
    /// on every Artifacts-tab visit.
    pub fn ensure_artifact_catalog_index(case_path: &Path) -> Result<bool> {
        let conn = open_existing_case(case_path)?;
        let existing_count = conn.query_row(
            "SELECT COUNT(*)
               FROM sqlite_master
              WHERE type = 'index'
                AND name IN (
                    'ix_filesystem_entries_artifact_catalog',
                     'ix_filesystem_entries_artifact_catalog_all',
                     'ix_filesystem_entries_artifact_path',
                     'ix_filesystem_entries_artifact_path_all'
                )",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        if existing_count == 4 {
            return Ok(false);
        }
        // FILE prevents a large legacy case from turning index construction
        // into a RAM spike on constrained examiner machines.
        conn.execute_batch(
            "PRAGMA temp_store = FILE;
             CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_catalog
             ON filesystem_entries(
                 case_id,
                 evidence_id,
                 COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                 COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                 logical_path,
                 id
             )
             WHERE (entry_kind != 'directory'
                    OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                       IN ('registry_hive', 'registry_key'))
               AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
               AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                   NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');
             CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_catalog_all
             ON filesystem_entries(
                 case_id,
                 COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                 COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                 logical_path,
                 id
             )
             WHERE (entry_kind != 'directory'
                    OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                       IN ('registry_hive', 'registry_key'))
               AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
               AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                    NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');
              CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_path
              ON filesystem_entries(case_id, evidence_id, logical_path, id)
              WHERE (entry_kind != 'directory'
                     OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                        IN ('registry_hive', 'registry_key'))
                AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                    NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');
              CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_path_all
              ON filesystem_entries(case_id, logical_path, id)
              WHERE (entry_kind != 'directory'
                     OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                        IN ('registry_hive', 'registry_key'))
                AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                    NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');",
        )
        .context("building the one-time artifact category catalog index")?;
        Ok(true)
    }

    /// Builds the hierarchical category tree representing persisted records.
    /// Only categories backed by persisted records (count > 0) are shown.
    pub fn get_category_tree(
        case_path: &Path,
        evidence_id: Option<i64>,
    ) -> Result<Vec<ArtifactCategoryNode>> {
        Self::get_category_tree_snapshot(case_path, evidence_id, 0).map(|s| s.tree)
    }

    /// Builds the generation-bound hierarchical category tree snapshot.
    pub fn get_category_tree_snapshot(
        case_path: &Path,
        evidence_id: Option<i64>,
        request_id: u64,
    ) -> Result<ArtifactCategoryTreeSnapshot> {
        let mut conn = open_existing_case_read_only(case_path, 2_000)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let case_id = active_case_id(&tx)?;
        let case_generation = read_case_generation(&tx, Some(case_id))?;
        let mut query = format!(
            "SELECT COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized') as main,
                    COALESCE(json_extract(metadata_json, '$.category_sub'), '') as sub,
                    COUNT(*) as cnt
             FROM filesystem_entries
             WHERE case_id = {case_id}
               AND (entry_kind != 'directory' OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') IN ('registry_hive', 'registry_key'))
               AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
               AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                   NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')"
        );
        if let Some(ev_id) = evidence_id {
            query.push_str(&format!(" AND evidence_id = {ev_id}"));
        }
        query.push_str(" GROUP BY 1, 2 ORDER BY 1, 2");

        let mut stmt = tx.prepare(&query)?;
        let rows = stmt.query_map([], |row| {
            Ok(CategoryCount {
                main: row.get(0)?,
                sub: row.get(1)?,
                count: row.get(2)?,
            })
        })?;

        let mut main_groups: std::collections::BTreeMap<String, (i64, Vec<ArtifactCategoryNode>)> =
            std::collections::BTreeMap::new();
        let mut total_records = 0i64;

        for r in rows {
            let item = r?;
            if item.count <= 0 {
                continue;
            }
            total_records += item.count;
            let group = main_groups
                .entry(item.main.clone())
                .or_insert((0, Vec::new()));
            group.0 += item.count;

            if !item.sub.is_empty() {
                group.1.push(ArtifactCategoryNode {
                    id: format!("{}/{}", item.main, item.sub),
                    label: item.sub.clone(),
                    main_category: item.main.clone(),
                    sub_category: Some(item.sub.clone()),
                    count: item.count,
                    children: Vec::new(),
                });
            }
        }

        let mut tree = Vec::new();
        if total_records > 0 {
            tree.push(ArtifactCategoryNode {
                id: "all".to_string(),
                label: "All Indexed Items".to_string(),
                main_category: "".to_string(),
                sub_category: None,
                count: total_records,
                children: Vec::new(),
            });
        }

        for (main, (cnt, sub_nodes)) in main_groups {
            tree.push(ArtifactCategoryNode {
                id: main.clone(),
                label: main.clone(),
                main_category: main,
                sub_category: None,
                count: cnt,
                children: sub_nodes,
            });
        }

        drop(stmt);
        tx.commit()?;

        Ok(ArtifactCategoryTreeSnapshot {
            request_id,
            case_generation,
            evidence_id,
            total_records,
            tree,
        })
    }

    /// Queries a bounded page of categorized artifacts using keyset cursor.
    pub fn query_artifacts_page(query: &ArtifactPageQuery) -> Result<ArtifactsPage> {
        let snap = Self::query_artifacts_page_snapshot(query)?;
        Ok(ArtifactsPage {
            rows: snap.rows,
            total_in_category: snap.total_in_category,
            total_matching: snap.total_matching,
            limit: snap.limit,
            next_cursor: snap.next_cursor,
            has_more: snap.has_more,
        })
    }

    /// Queries a generation-bound page of categorized artifacts using keyset cursor.
    pub fn query_artifacts_page_snapshot(
        query: &ArtifactPageQuery,
    ) -> Result<ArtifactPageSnapshot> {
        let limit = query.limit.clamp(1, MAX_ARTIFACTS_PAGE_SIZE);

        let filters = CategoryEntryFilters {
            name: query.name_filter.clone(),
            extension: query.extension_filter.clone(),
            entry_type: query.entry_type_filter.clone(),
            flags: if query.deleted_only {
                Some("deleted".to_string())
            } else {
                None
            },
            sha256: None,
            from_utc: query.date_from_utc.clone(),
            to_utc: query.date_to_utc.clone(),
        };

        // If category_main is empty or "all", we query all records
        let page = list_entries_by_category_filtered(
            &query.case_path,
            query.evidence_id,
            &query.category_main,
            query.category_sub.as_deref(),
            &filters,
            query.cursor.as_ref(),
            limit,
            0,
        )?;

        let case_generation = page.case_generation;
        let source_candidate_ids = page
            .entries
            .iter()
            .filter_map(|entry| candidate_source_entry_id(&entry.metadata_json))
            .collect::<HashSet<_>>();
        let verified_sources = verified_source_entries(&query.case_path, &source_candidate_ids)?;

        let has_more = page.entries.len() > limit || page.next_cursor.is_some();
        let rows =
            page.entries
                .into_iter()
                .take(limit)
                .map(|e| {
                    let cat_main = e
                        .metadata_json
                        .get("category_main")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Uncategorized")
                        .to_string();
                    let cat_sub = e
                        .metadata_json
                        .get("category_sub")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let artifact_kind = e
                        .metadata_json
                        .get("artifact_kind")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let processor = e
                        .metadata_json
                        .get("parser")
                        .or_else(|| e.metadata_json.get("filesystem_parser"))
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let evtx_parser_status = e
                        .metadata_json
                        .get("evtx_parser_status")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from);
                    let native_evtx_incomplete = artifact_kind.as_deref()
                        == Some("evtx_event_record")
                        && (evtx_parser_status.as_deref() != Some("parsed")
                            || e.metadata_json
                                .get("supported_scope_complete")
                                .and_then(serde_json::Value::as_bool)
                                == Some(false)
                            || [
                                "evtx_event_id",
                                "evtx_provider",
                                "evtx_channel",
                                "evtx_computer",
                            ]
                            .iter()
                            .any(|key| {
                                e.metadata_json
                                    .get(*key)
                                    .and_then(json_scalar_text)
                                    .is_none_or(|value| value.trim().is_empty())
                            }));
                    let has_warnings = e
                        .metadata_json
                        .get("warnings")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| !a.is_empty())
                        || native_evtx_incomplete;

                    let created_at = e
                        .metadata_json
                        .get("created_at")
                        .or_else(|| e.metadata_json.get("ntfs_creation_time_utc"))
                        .or_else(|| e.metadata_json.get("fat_created"))
                        .or_else(|| e.metadata_json.get("file_created"))
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let modified_at = e
                        .metadata_json
                        .get("modified_at")
                        .or_else(|| e.metadata_json.get("ntfs_modification_time_utc"))
                        .or_else(|| e.metadata_json.get("fat_modified"))
                        .or_else(|| e.metadata_json.get("file_modified"))
                        .and_then(|v| v.as_str())
                        .map(String::from);

                    let key_path = e
                        .metadata_json
                        .get("registry_key_path")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let value_name = e
                        .metadata_json
                        .get("registry_value_name")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let value_type = e
                        .metadata_json
                        .get("registry_value_type")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let value_preview = e
                        .metadata_json
                        .get("registry_value_data")
                        .or_else(|| e.metadata_json.get("registry_value_data_preview"))
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let key_last_written = e
                        .metadata_json
                        .get("registry_key_last_write_utc")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let registry_timestamp_utc = [
                        "artifact_time_utc",
                        "userassist_last_execution_utc",
                        "shimcache_file_last_modified_utc",
                        "registry_key_last_write_utc",
                    ]
                    .iter()
                    .find_map(|key| {
                        e.metadata_json
                            .get(*key)
                            .and_then(|value| value.as_str())
                            .filter(|value| !value.trim().is_empty())
                            .map(String::from)
                    });
                    let registry_source_hive = e
                        .metadata_json
                        .get("source_hive_name")
                        .and_then(|value| value.as_str())
                        .filter(|value| !value.trim().is_empty())
                        .map(String::from);
                    let registry_decoded_summary =
                        registry_decoded_summary(&e.metadata_json, value_preview.as_deref());

                    let browser_url = e
                        .metadata_json
                        .get("url")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let visit_time_utc = e
                        .metadata_json
                        .get("visit_time_utc")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let visit_origin = e
                        .metadata_json
                        .get("visit_origin")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let visit_source_label = e
                        .metadata_json
                        .get("visit_source_label")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let browser_family = e
                        .metadata_json
                        .get("browser_family")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let browser_profile = e
                        .metadata_json
                        .get("browser_profile")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let originator_sync_guid_short = e
                        .metadata_json
                        .get("originator_sync_guid_short")
                        .and_then(|v| v.as_str())
                        .filter(|v| !v.trim().is_empty())
                        .map(String::from);
                    let originator_sync_guid_full = e
                        .metadata_json
                        .get("originator_sync_guid_full")
                        .and_then(|v| v.as_str())
                        .filter(|v| !v.trim().is_empty())
                        .map(String::from);
                    let originator_sync_guid_note = e
                        .metadata_json
                        .get("originator_sync_guid_note")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let cache_presence = e
                        .metadata_json
                        .get("cache_presence")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_device_origin = e
                        .metadata_json
                        .get("cache_device_origin")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_provenance_note = e
                        .metadata_json
                        .get("cache_provenance_note")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_created_utc = e
                        .metadata_json
                        .get("created_utc")
                        .or_else(|| e.metadata_json.get("creation_utc"))
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_http_status_code = e
                        .metadata_json
                        .get("http_status_code")
                        .and_then(json_scalar_text);
                    let cache_entry_state = e
                        .metadata_json
                        .get("cache_entry_state")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_content_type = e
                        .metadata_json
                        .get("content_type")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let cache_body_size_bytes = e
                        .metadata_json
                        .get("cache_body_size_bytes")
                        .and_then(|value| value.as_u64());
                    let evtx_timestamp_utc = e
                        .metadata_json
                        .get("evtx_logged_utc")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let evtx_event_id = e
                        .metadata_json
                        .get("evtx_event_id")
                        .and_then(json_scalar_text);
                    let evtx_record_id = e
                        .metadata_json
                        .get("evtx_record_id")
                        .and_then(json_scalar_text);
                    let evtx_event_title = e
                        .metadata_json
                        .get("evtx_event_title")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let evtx_level = e.metadata_json.get("evtx_level").and_then(json_scalar_text);
                    let evtx_provider = e
                        .metadata_json
                        .get("evtx_provider")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let evtx_channel = e
                        .metadata_json
                        .get("evtx_channel")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let evtx_computer = e
                        .metadata_json
                        .get("evtx_computer")
                        .and_then(|value| value.as_str())
                        .map(String::from);
                    let evtx_user = e
                        .metadata_json
                        .get("evtx_user")
                        .or_else(|| e.metadata_json.get("evtx_user_sid"))
                        .and_then(json_scalar_text);
                    let evtx_payload_preview = evtx_payload_preview(&e.metadata_json);
                    let (
                        linux_time_display,
                        linux_actor,
                        linux_host_process,
                        linux_action_result,
                        linux_details_source,
                    ) = linux_artifact_row_projection(&e.metadata_json, &cat_main);
                    let (
                        exec_time_utc,
                        exec_target,
                        exec_arguments,
                        exec_context,
                        exec_details_source,
                    ) = execution_artifact_row_projection(
                        &e.metadata_json,
                        &cat_main,
                        artifact_kind.as_deref(),
                        registry_timestamp_utc.as_deref(),
                        value_name.as_deref(),
                        registry_decoded_summary
                            .as_deref()
                            .or(value_preview.as_deref()),
                        key_path.as_deref(),
                        registry_source_hive.as_deref(),
                    );
                    // A parser-emitted numeric reference is not byte provenance by
                    // itself.  Publish source actions only after the referenced
                    // entry is verified in this case and evidence source, then use
                    // the referenced row's path/volume instead of trusting copied
                    // metadata on the synthetic finding.
                    let source = candidate_source_entry_id(&e.metadata_json)
                        .and_then(|source_id| {
                            verified_sources.get(&source_id).map(|row| (source_id, row))
                        })
                        .filter(|(_, row)| row.evidence_id == e.evidence_id);
                    let source_entry_id = source.map(|(source_id, _)| source_id);
                    let source_logical_path = source.map(|(_, row)| row.logical_path.clone());
                    let source_volume_index = source.and_then(|(_, row)| row.volume_index);
                    let evtx_record_range =
                        verified_evtx_record_range(&e.metadata_json, source.map(|(_, row)| row));

                    ArtifactRow {
                        id: e.id,
                        evidence_id: e.evidence_id,
                        display_name: e.name,
                        logical_path: e.logical_path,
                        entry_kind: e.entry_kind,
                        size_bytes: e.size_bytes.map(|s| s.max(0) as u64),
                        created_at,
                        modified_at,
                        category_main: cat_main,
                        category_sub: cat_sub,
                        is_deleted: e.is_deleted,
                        artifact_kind,
                        processor,
                        has_warnings,
                        key_path,
                        value_name,
                        value_type,
                        value_preview,
                        key_last_written,
                        registry_timestamp_utc,
                        registry_source_hive,
                        registry_decoded_summary,
                        browser_url,
                        visit_time_utc,
                        visit_origin,
                        visit_source_label,
                        browser_family,
                        browser_profile,
                        originator_sync_guid_short,
                        originator_sync_guid_full,
                        originator_sync_guid_note,
                        cache_presence,
                        cache_device_origin,
                        cache_provenance_note,
                        cache_created_utc,
                        cache_http_status_code,
                        cache_entry_state,
                        cache_content_type,
                        cache_body_size_bytes,
                        evtx_timestamp_utc,
                        evtx_event_id,
                        evtx_record_id,
                        evtx_parser_status,
                        evtx_event_title,
                        evtx_level,
                        evtx_provider,
                        evtx_channel,
                        evtx_computer,
                        evtx_user,
                        evtx_payload_preview,
                        evtx_record_file_offset: evtx_record_range.map(|(offset, _)| offset),
                        evtx_record_length: evtx_record_range.map(|(_, length)| length),
                        linux_time_display,
                        linux_actor,
                        linux_host_process,
                        linux_action_result,
                        linux_details_source,
                        exec_time_utc,
                        exec_target,
                        exec_arguments,
                        exec_context,
                        exec_details_source,
                        source_entry_id,
                        source_logical_path,
                        source_volume_index,
                    }
                })
                .collect();

        Ok(ArtifactPageSnapshot {
            request_id: query.request_id,
            case_generation,
            evidence_id: query.evidence_id,
            category_main: query.category_main.clone(),
            category_sub: query.category_sub.clone(),
            rows,
            total_in_category: page.total_in_category,
            total_matching: page.total_matching,
            limit,
            next_cursor: page.next_cursor,
            has_more,
        })
    }
}

fn json_scalar_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        value => serde_json::to_string(value).ok(),
    }
}

fn json_i64(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
        .or_else(|| value.as_str()?.trim().parse::<i64>().ok())
}

fn json_usize(value: &serde_json::Value) -> Option<usize> {
    json_i64(value).and_then(|number| usize::try_from(number).ok())
}

fn bounded_display(input: &str, max_chars: usize) -> String {
    let trimmed = input.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn linux_field<'a>(fields: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    fields
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn linux_scalar(fields: &serde_json::Value, key: &str) -> Option<String> {
    fields
        .get(key)
        .and_then(json_scalar_text)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

type ArtifactRowProjection = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn linux_artifact_row_projection(
    metadata: &serde_json::Value,
    category_main: &str,
) -> ArtifactRowProjection {
    let is_linux = category_main == "Linux Artifacts"
        || metadata.get("linux_cloud_family").and_then(|v| v.as_str()) == Some("linux");
    let is_aws = category_main == "AWS Cloud Artifacts"
        || metadata.get("linux_cloud_family").and_then(|v| v.as_str()) == Some("aws");
    if !is_linux && !is_aws {
        return (None, None, None, None, None);
    }

    let fields = metadata
        .get("normalized_fields")
        .unwrap_or(&serde_json::Value::Null);
    let kind = metadata
        .get("artifact_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // Time: proven UTC takes priority; raw local/syslog timestamps are explicitly tagged "(raw)".
    let time_display = metadata
        .get("artifact_time_utc")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|s| bounded_display(s, 64))
        .or_else(|| {
            linux_field(fields, "raw_timestamp")
                .map(|raw| bounded_display(&format!("{raw} (raw)"), 64))
        });

    if is_aws {
        let kind_label = match kind {
            "aws_profile" => "AWS Profile",
            "aws_cloudtrail_event" => "CloudTrail",
            "aws_guardduty_finding" => "GuardDuty",
            "aws_vpc_flow" => "VPC Flow",
            other if !other.is_empty() => other,
            _ => "AWS",
        };
        let identity = linux_field(fields, "profile")
            .or_else(|| linux_field(fields, "identity_arn"))
            .or_else(|| linux_field(fields, "identity_user_name"))
            .or_else(|| linux_field(fields, "account_id"));
        let actor = Some(match identity {
            Some(id) => bounded_display(&format!("{kind_label} · {id}"), 120),
            None => bounded_display(kind_label, 120),
        });
        let region = linux_field(fields, "aws_region").or_else(|| linux_field(fields, "region"));
        let svc =
            linux_field(fields, "event_source").or_else(|| linux_field(fields, "interface_id"));
        let host_process = match (svc, region) {
            (Some(s), Some(r)) => Some(bounded_display(&format!("{s} ({r})"), 120)),
            (Some(s), None) => Some(bounded_display(s, 120)),
            (None, Some(r)) => Some(bounded_display(r, 120)),
            (None, None) => None,
        };
        let secrets_withheld = metadata
            .get("sensitive_value_disclosure")
            .and_then(|v| v.as_str())
            == Some("withheld")
            || metadata.get("secrets_withheld").and_then(|v| v.as_bool()) == Some(true);
        let mut act = linux_field(fields, "event_name")
            .or_else(|| linux_field(fields, "finding_type"))
            .or_else(|| linux_field(fields, "action"))
            .unwrap_or(kind_label)
            .to_string();
        if let Some(err) = linux_field(fields, "error_code") {
            act.push_str(&format!(" [{err}]"));
        } else if let Some(sev) = linux_scalar(fields, "severity") {
            act.push_str(&format!(" [sev={sev}]"));
        } else if secrets_withheld {
            act.push_str(" [secrets withheld]");
        }
        let action_result = Some(bounded_display(&act, 120));

        let mut det = Vec::new();
        if let Some(ip) = linux_field(fields, "source_ip_address") {
            det.push(format!("src={ip}"));
        }
        if let Some(title) = linux_field(fields, "title") {
            det.push(bounded_display(title, 110));
        }
        if let (Some(sa), Some(da)) = (
            linux_field(fields, "srcaddr"),
            linux_field(fields, "dstaddr"),
        ) {
            let sp = linux_field(fields, "srcport").unwrap_or("?");
            let dp = linux_field(fields, "dstport").unwrap_or("?");
            det.push(format!("{sa}:{sp} -> {da}:{dp}"));
        }
        if let Some(src) = metadata
            .get("source_path_exact")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            det.push(format!("({src})"));
        }
        let details_source = (!det.is_empty()).then(|| bounded_display(&det.join(" "), 200));
        return (
            time_display,
            actor,
            host_process,
            action_result,
            details_source,
        );
    }

    // Artifact / Actor: human-readable artifact label + username/uid/group/package.
    let kind_label = match kind {
        "linux_auth_event" => "Auth",
        "linux_audit_event" => "Audit",
        "linux_syslog_event" => "Syslog",
        "linux_package_event" => "Package",
        "linux_shell_history" => "Shell",
        "linux_service_unit" => "Service",
        "linux_scheduled_task" => "Cron/Timer",
        "linux_persistence_entry" => "Persistence",
        "linux_container_record" => "Container",
        "linux_account" => "Account",
        "linux_group" => "Group",
        "linux_host" => "Host",
        "linux_unsupported_source" => "Unsupported",
        other if !other.is_empty() => other,
        _ => "Linux",
    };
    let actor_identity = match (
        linux_field(fields, "username"),
        linux_scalar(fields, "uid"),
        linux_scalar(fields, "auid"),
        linux_field(fields, "group_name"),
    ) {
        (Some(user), Some(uid), Some(auid), _) => format!("{user} (uid={uid}, auid={auid})"),
        (Some(user), Some(uid), None, _) => format!("{user} (uid={uid})"),
        (Some(user), None, Some(auid), _) => format!("{user} (auid={auid})"),
        (Some(user), None, None, _) => user.to_string(),
        (None, Some(uid), Some(auid), _) => format!("uid={uid}, auid={auid}"),
        (None, Some(uid), None, _) => format!("uid={uid}"),
        (None, None, Some(auid), _) => format!("auid={auid}"),
        (None, None, None, Some(group)) => format!("group:{group}"),
        _ => String::new(),
    };
    let actor = if actor_identity.is_empty() {
        Some(bounded_display(kind_label, 120))
    } else {
        Some(bounded_display(
            &format!("{kind_label} · {actor_identity}"),
            120,
        ))
    };

    // Host / Process: hostname + program[pid] / container(image) / executable.
    let container_part = match (
        linux_field(fields, "container_name"),
        linux_field(fields, "image"),
    ) {
        (Some(cn), Some(img)) => Some(format!("{cn} ({img})")),
        (Some(cn), None) => Some(cn.to_string()),
        (None, Some(img)) => Some(img.to_string()),
        (None, None) => None,
    };
    let process_part = container_part.or_else(|| {
        match (
            linux_field(fields, "program"),
            linux_scalar(fields, "pid"),
            linux_field(fields, "executable"),
        ) {
            (Some(prog), Some(pid), _) => Some(format!("{prog}[{pid}]")),
            (Some(prog), None, _) => Some(prog.to_string()),
            (None, Some(pid), Some(exe)) => Some(format!("{exe}[{pid}]")),
            (None, None, Some(exe)) => Some(exe.to_string()),
            (None, Some(pid), None) => Some(format!("pid={pid}")),
            _ => None,
        }
    });
    let host_process = match (linux_field(fields, "hostname"), process_part) {
        (Some(host), Some(proc_)) => Some(bounded_display(&format!("{host} / {proc_}"), 120)),
        (Some(host), None) => Some(bounded_display(host, 120)),
        (None, Some(proc_)) => Some(bounded_display(&proc_, 120)),
        (None, None) => None,
    };

    // Action / Result: action + schedule/result/severity/package.
    let mut action_parts = Vec::new();
    if let Some(action) = linux_field(fields, "action") {
        action_parts.push(action.to_string());
    } else if let Some(pkg) = linux_field(fields, "package") {
        action_parts.push(pkg.to_string());
    }
    if let Some(sched) = linux_field(fields, "schedule") {
        action_parts.push(format!("[{sched}]"));
    } else if let Some(result) = linux_field(fields, "result") {
        action_parts.push(format!("[{result}]"));
    } else if let Some(sev) = linux_field(fields, "severity") {
        action_parts.push(format!("[{sev}]"));
    }
    if metadata.get("secrets_withheld").and_then(|v| v.as_bool()) == Some(true) {
        action_parts.push("[secrets withheld]".to_string());
    }
    let action_result =
        (!action_parts.is_empty()).then(|| bounded_display(&action_parts.join(" "), 120));

    // Details / Source: concise high-signal summary + source_log:line_number.
    let mut detail_parts = Vec::new();
    if let Some(reason) = linux_field(fields, "unsupported_reason") {
        detail_parts.push(bounded_display(reason, 120));
    } else if let Some(cmd) = linux_field(fields, "command") {
        detail_parts.push(format!("cmd={}", bounded_display(cmd, 110)));
    } else if let Some(pkg) = linux_field(fields, "package") {
        let pkg_desc = match (
            linux_field(fields, "version"),
            linux_field(fields, "architecture"),
            linux_field(fields, "repository"),
        ) {
            (Some(ver), Some(arch), Some(repo)) => format!("{pkg} {ver} ({arch}, {repo})"),
            (Some(ver), Some(arch), None) => format!("{pkg} {ver} ({arch})"),
            (Some(ver), None, _) => format!("{pkg} {ver}"),
            _ => pkg.to_string(),
        };
        detail_parts.push(bounded_display(&pkg_desc, 120));
    } else if let Some(src_ip) = linux_field(fields, "src_address") {
        detail_parts.push(format!("src={src_ip}"));
        if let Some(msg) = linux_field(fields, "message") {
            detail_parts.push(bounded_display(msg, 90));
        }
    } else if let Some(locations) = linux_field(fields, "registry_locations") {
        let insecure_suffix = if fields.get("insecure").and_then(|v| v.as_bool()) == Some(true) {
            " [insecure]"
        } else {
            ""
        };
        detail_parts.push(bounded_display(
            &format!("registries={locations}{insecure_suffix}"),
            120,
        ));
    } else if let Some(msg) = linux_field(fields, "message") {
        detail_parts.push(bounded_display(msg, 120));
    } else if let Some(home) = linux_field(fields, "home") {
        let shell = linux_field(fields, "shell").unwrap_or("-");
        detail_parts.push(format!("home={home} shell={shell}"));
    } else if let Some(pretty) = linux_field(fields, "pretty_name") {
        detail_parts.push(bounded_display(pretty, 120));
    }

    let source_ref = match (
        linux_field(fields, "source_log")
            .or_else(|| metadata.get("source_path_exact").and_then(|v| v.as_str())),
        linux_scalar(fields, "line_number"),
    ) {
        (Some(src), Some(line)) => Some(format!("{src}:{line}")),
        (Some(src), None) => Some(src.to_string()),
        _ => None,
    };
    if let Some(src) = source_ref {
        detail_parts.push(format!("({src})"));
    }
    let details_source =
        (!detail_parts.is_empty()).then(|| bounded_display(&detail_parts.join(" "), 200));

    (
        time_display,
        actor,
        host_process,
        action_result,
        details_source,
    )
}

#[allow(clippy::too_many_arguments)]
fn execution_artifact_row_projection(
    metadata: &serde_json::Value,
    category_main: &str,
    artifact_kind: Option<&str>,
    registry_time: Option<&str>,
    registry_val_name: Option<&str>,
    registry_summary: Option<&str>,
    registry_key_path: Option<&str>,
    registry_hive: Option<&str>,
) -> ArtifactRowProjection {
    let kind = artifact_kind.unwrap_or("");
    let is_exec = category_main == "Program Execution"
        || matches!(
            kind,
            "windows_prefetch_record"
                | "windows_shell_link_record"
                | "windows_jumplist_lnk_record"
                | "windows_scheduled_task"
        );
    if !is_exec {
        return (None, None, None, None, None);
    }

    let source_path = metadata
        .get("source_logical_path_exact")
        .or_else(|| metadata.get("source_path_exact"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match kind {
        "windows_prefetch_record" => {
            let pf = metadata.get("prefetch").unwrap_or(&serde_json::Value::Null);
            let hdr = pf.get("header").unwrap_or(&serde_json::Value::Null);
            let time = metadata
                .get("artifact_time_utc")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    hdr.get("last_run_timestamps")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                })
                .map(|s| bounded_display(s, 64));
            let exe = linux_field(hdr, "executable_name").map(|s| bounded_display(s, 120));
            let hash_hex = linux_field(hdr, "hash_hex").unwrap_or("-");
            let version = linux_scalar(hdr, "version").unwrap_or_else(|| "?".to_string());
            let mam = if pf.get("is_mam_compressed").and_then(|v| v.as_bool()) == Some(true) {
                ", MAM"
            } else {
                ""
            };
            let args = Some(format!("Hash {hash_hex} (v{version}{mam})"));
            let run_count = linux_scalar(hdr, "run_count")
                .map(|rc| format!("Run count: {rc}"))
                .or_else(|| Some("Prefetch".to_string()));
            let ref_files =
                linux_scalar(pf, "total_referenced_files").unwrap_or_else(|| "0".to_string());
            let vols = linux_scalar(pf, "total_volumes").unwrap_or_else(|| "0".to_string());
            let details = match source_path {
                Some(sp) => Some(bounded_display(
                    &format!("{ref_files} files, {vols} vol ({sp})"),
                    200,
                )),
                None => Some(format!("{ref_files} files, {vols} vol")),
            };
            (time, exe, args, run_count, details)
        }
        "windows_shell_link_record" => {
            let lnk = metadata.get("lnk").unwrap_or(&serde_json::Value::Null);
            project_lnk_fields(lnk, None, None, source_path)
        }
        "windows_jumplist_lnk_record" => {
            let jl = metadata.get("jumplist").unwrap_or(&serde_json::Value::Null);
            let emb = jl.get("embedded_lnk");
            let lnk = jl.get("lnk").unwrap_or(&serde_json::Value::Null);
            let source_name = metadata
                .get("source_name_exact")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            project_lnk_fields(lnk, emb, Some(source_name), source_path)
        }
        "windows_scheduled_task" => {
            let time = metadata
                .get("artifact_time_utc")
                .or_else(|| metadata.get("task_registration_date"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| bounded_display(s, 64));
            let target = linux_field(metadata, "task_action_command")
                .or_else(|| linux_field(metadata, "task_uri"))
                .map(|s| bounded_display(s, 140));
            let args =
                linux_field(metadata, "task_action_arguments").map(|s| bounded_display(s, 140));
            let mut ctx_parts = Vec::new();
            if let Some(p) = linux_field(metadata, "task_principal") {
                ctx_parts.push(p.to_string());
            } else {
                ctx_parts.push("Scheduled Task".to_string());
            }
            if linux_field(metadata, "task_hidden") == Some("true") {
                ctx_parts.push("[hidden]".to_string());
            }
            if linux_field(metadata, "task_enabled") == Some("false") {
                ctx_parts.push("[disabled]".to_string());
            }
            let context = Some(bounded_display(&ctx_parts.join(" "), 120));
            let mut det_parts = Vec::new();
            if let Some(uri) = linux_field(metadata, "task_uri") {
                det_parts.push(format!("uri={}", bounded_display(uri, 100)));
            }
            if let Some(author) = linux_field(metadata, "task_author") {
                det_parts.push(format!("author={}", bounded_display(author, 60)));
            }
            if let Some(sp) = source_path {
                det_parts.push(format!("({sp})"));
            }
            let details =
                (!det_parts.is_empty()).then(|| bounded_display(&det_parts.join(" "), 200));
            (time, target, args, context, details)
        }
        _ => {
            let time = registry_time.map(|s| bounded_display(s, 64));
            let target = registry_val_name.map(|s| bounded_display(s, 140));
            let args = registry_summary.map(|s| bounded_display(s, 140));
            let context = (!kind.is_empty()).then(|| bounded_display(kind, 80));
            let details = match (registry_key_path, registry_hive) {
                (Some(k), Some(h)) => Some(bounded_display(&format!("{k} [{h}]"), 200)),
                (Some(k), None) => Some(bounded_display(k, 200)),
                _ => source_path.map(|sp| bounded_display(sp, 200)),
            };
            (time, target, args, context, details)
        }
    }
}

fn project_lnk_fields(
    lnk: &serde_json::Value,
    embedded_lnk: Option<&serde_json::Value>,
    jumplist_source_name: Option<&str>,
    source_path: Option<&str>,
) -> ArtifactRowProjection {
    let hdr = lnk.get("header").unwrap_or(&serde_json::Value::Null);
    let link_info = lnk.get("link_info").unwrap_or(&serde_json::Value::Null);
    let str_data = lnk.get("string_data").unwrap_or(&serde_json::Value::Null);
    let tracker = lnk.get("tracker_data").unwrap_or(&serde_json::Value::Null);

    let time = embedded_lnk
        .and_then(|e| linux_field(e, "modified_utc").or_else(|| linux_field(e, "created_utc")))
        .or_else(|| linux_field(hdr, "write_time"))
        .or_else(|| linux_field(hdr, "access_time"))
        .or_else(|| linux_field(hdr, "creation_time"))
        .map(|s| bounded_display(s, 64));

    let target = linux_field(lnk, "canonical_target_path")
        .or_else(|| linux_field(link_info, "local_base_path"))
        .or_else(|| linux_field(lnk, "environment_path"))
        .or_else(|| linux_field(str_data, "relative_path"))
        .map(|s| bounded_display(s, 140));

    let args = linux_field(str_data, "command_line_arguments").map(|s| bounded_display(s, 140));

    let context = if let Some(emb) = embedded_lnk {
        let app_id = jumplist_source_name
            .and_then(|n| n.split('.').next())
            .filter(|s| !s.is_empty());
        let label = linux_field(emb, "label").unwrap_or("stream");
        match app_id {
            Some(aid) => Some(bounded_display(&format!("AppID {aid} · {label}"), 120)),
            None => Some(bounded_display(&format!("Jump List · {label}"), 120)),
        }
    } else if let Some(machine) = linux_field(tracker, "machine_id") {
        Some(bounded_display(&format!("Machine: {machine}"), 120))
    } else if let Some(serial) = link_info
        .get("volume_info")
        .and_then(|v| linux_field(v, "drive_serial_hex"))
    {
        Some(format!("Vol: {serial}"))
    } else {
        Some("Shell Link".to_string())
    };

    let mut det = Vec::new();
    if let Some(wd) = linux_field(str_data, "working_dir") {
        det.push(format!("cwd={}", bounded_display(wd, 80)));
    }
    if embedded_lnk.is_some() {
        if let Some(machine) = linux_field(tracker, "machine_id") {
            det.push(format!("host={}", bounded_display(machine, 48)));
        }
    }
    if let Some(sp) = source_path {
        det.push(format!("({sp})"));
    }
    let details = (!det.is_empty()).then(|| bounded_display(&det.join(" "), 200));

    (time, target, args, context, details)
}

fn evtx_payload_preview(metadata: &serde_json::Value) -> Option<String> {
    let mut fields = std::collections::BTreeMap::<String, String>::new();
    for key in ["evtx_fields", "evtxecmd_fields"] {
        if let Some(object) = metadata.get(key).and_then(|value| value.as_object()) {
            for (name, value) in object {
                fields
                    .entry(name.clone())
                    .or_insert_with(|| json_scalar_text(value).unwrap_or_default());
            }
        }
    }
    let mut preview = fields
        .into_iter()
        .take(8)
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(" | ");
    if preview.is_empty() {
        preview = metadata
            .get("evtx_summary")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string();
    }
    if preview.chars().count() > 512 {
        preview = preview.chars().take(511).collect::<String>();
        preview.push('…');
    }
    (!preview.is_empty()).then_some(preview)
}

fn registry_decoded_summary(
    metadata: &serde_json::Value,
    primary_value: Option<&str>,
) -> Option<String> {
    let mut fragments = Vec::<String>::new();
    if let Some(value) = primary_value.filter(|value| !value.trim().is_empty()) {
        fragments.push(value.to_string());
    }
    for key in [
        "user_activity_value",
        "mru_position",
        "userassist_decoded_name",
        "userassist_run_count",
        "userassist_focus_time_ms",
        "amcache_path",
        "amcache_name",
        "amcache_publisher",
        "amcache_version",
        "amcache_sha1",
        "shimcache_path",
        "shimcache_execution_flag",
        "shellbag_path",
        "shellbag_item_name",
        "startup_command",
        "network_drive_path",
        "first_logon_utc",
    ] {
        let Some(value) = metadata.get(key).and_then(json_scalar_text) else {
            continue;
        };
        if value.is_empty() || fragments.iter().any(|existing| existing == &value) {
            continue;
        }
        fragments.push(format!("{key}={value}"));
        if fragments.len() >= 8 {
            break;
        }
    }
    let mut preview = fragments.join(" | ");
    if preview.chars().count() > 512 {
        preview = preview.chars().take(511).collect::<String>();
        preview.push('…');
    }
    (!preview.is_empty()).then_some(preview)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evtx_record_ranges_require_exact_file_basis_and_a_verified_source() {
        let source = VerifiedSourceEntry {
            evidence_id: 1,
            logical_path: "/Security.evtx".to_string(),
            volume_index: None,
            size_bytes: Some(69632),
        };
        let valid = serde_json::json!({
            "artifact_kind": "evtx_event_record",
            "evtx_record_file_offset": 4608,
            "evtx_record_length": 640,
            "evtx_record_offset_exact": true,
            "evtx_record_offset_basis": EVTX_RECORD_OFFSET_BASIS,
        });
        assert_eq!(
            verified_evtx_record_range(&valid, Some(&source)),
            Some((4608, 640))
        );
        assert_eq!(verified_evtx_record_range(&valid, None), None);
        for (key, value) in [
            ("evtx_record_offset_exact", serde_json::json!(false)),
            (
                "evtx_record_offset_basis",
                serde_json::json!("decoded media"),
            ),
            ("evtx_record_file_offset", serde_json::json!("4608")),
            ("evtx_record_file_offset", serde_json::json!(-1)),
            ("evtx_record_file_offset", serde_json::json!(u64::MAX)),
            ("evtx_record_file_offset", serde_json::json!(69632)),
            ("evtx_record_length", serde_json::json!(0)),
            ("evtx_record_length", serde_json::json!(27)),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert_eq!(
                verified_evtx_record_range(&invalid, Some(&source)),
                None,
                "{key}"
            );
        }
        let mut missing_flag = valid.clone();
        missing_flag
            .as_object_mut()
            .unwrap()
            .remove("evtx_record_offset_exact");
        assert_eq!(
            verified_evtx_record_range(&missing_flag, Some(&source)),
            None
        );
    }

    #[test]
    fn query_clamps_page_limits() {
        let q = ArtifactPageQuery {
            case_path: PathBuf::from("test.sqlite"),
            evidence_id: None,
            request_id: 1,
            category_main: "Filesystem".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 50_000,
        };
        assert_eq!(q.limit.clamp(1, MAX_ARTIFACTS_PAGE_SIZE), 1_000);
    }

    fn fixture_case(prefix: &str) -> (PathBuf, rusqlite::Connection) {
        let unique = format!(
            "{prefix}-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let _ = kdft_case::create_case(
            &path,
            kdft_case::CreateCaseOptions {
                name: prefix.to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let conn = rusqlite::Connection::open(&path).expect("open fixture");
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, display_name, source_kind, source_path)
             VALUES (1, 1, 'Test Evidence', 'file', 'C:/mock/test.raw')",
            [],
        )
        .expect("insert evidence source");
        (path, conn)
    }

    #[test]
    fn evtx_rows_project_examiner_columns_and_named_payload() {
        let (path, conn) = fixture_case("evtx-column-projection");
        conn.execute(
            "INSERT INTO filesystem_entries(
                 id, case_id, evidence_id, logical_path, name, entry_kind, size_bytes, metadata_json
             ) VALUES (50, 1, 1, '/Windows/System32/winevt/Logs/Security.evtx',
                       'Security.evtx', 'file', 69632, '{}')",
            [],
        )
        .expect("insert original EVTX source");
        let metadata = serde_json::json!({
            "artifact_kind": "evtx_event_record",
            "category_main": "Operating System",
            "category_sub": "Windows EVTX records",
            "evtx_logged_utc": "2026-07-28T18:38:02.000Z",
            "evtx_event_id": 4624,
            "evtx_event_title": "Successful logon",
            "evtx_level": "Information",
            "evtx_provider": "Microsoft-Windows-Security-Auditing",
            "evtx_channel": "Security",
            "evtx_computer": "LAB-PC",
            "evtx_user": "alice",
            "source_entry_id": 50,
            "evtx_record_file_offset": 4608,
            "evtx_record_length": 640,
            "evtx_record_offset_exact": true,
            "evtx_record_offset_basis": EVTX_RECORD_OFFSET_BASIS,
            "evtx_fields": {"IpAddress": "10.0.0.5", "TargetUserName": "alice"},
            "evtxecmd_fields": {"LogonType": 3, "TargetUserName": "adapter-value"}
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (1, 1, '/Windows Artifacts/1/evtx/42.record',
                       'Successful logon', 'record', ?1)",
            [metadata.to_string()],
        )
        .expect("insert EVTX row");
        drop(conn);

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 7,
            category_main: "Operating System".to_string(),
            category_sub: Some("Windows EVTX records".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .expect("query EVTX projection");
        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(row.source_entry_id, Some(50));
        assert_eq!(row.evtx_record_file_offset, Some(4608));
        assert_eq!(row.evtx_record_length, Some(640));
        assert_eq!(row.evtx_event_id.as_deref(), Some("4624"));
        assert_eq!(
            row.evtx_provider.as_deref(),
            Some("Microsoft-Windows-Security-Auditing")
        );
        let payload = row
            .evtx_payload_preview
            .as_deref()
            .expect("payload preview");
        assert!(payload.contains("IpAddress=10.0.0.5"));
        assert!(payload.contains("LogonType=3"));
        assert!(payload.contains("TargetUserName=alice"));

        std::fs::remove_file(path).expect("remove EVTX fixture");
    }

    #[test]
    fn registry_rows_project_time_hive_and_decoded_artifact_fields() {
        let (path, conn) = fixture_case("registry-column-projection");
        let metadata = serde_json::json!({
            "artifact_kind": "windows_userassist_record",
            "category_main": "Windows Registry",
            "category_sub": "Interpreted Registry Artifacts",
            "windows_registry_derived": true,
            "source_hive_name": "NTUSER.DAT",
            "userassist_registry_key": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
            "userassist_decoded_name": "C:\\Tools\\demo.exe",
            "userassist_run_count": 4,
            "userassist_focus_time_ms": 1200,
            "userassist_last_execution_utc": "2026-07-28T19:00:00Z",
            "artifact_time_utc": "2026-07-28T19:00:00Z"
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (1, 1, '/Windows Artifacts/Registry/99/userassist/1.record',
                       'C:\\Tools\\demo.exe', 'record', ?1)",
            [metadata.to_string()],
        )
        .expect("insert Registry row");
        drop(conn);

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 8,
            category_main: "Windows Registry".to_string(),
            category_sub: Some("Interpreted Registry Artifacts".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .expect("query Registry projection");
        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(
            row.registry_timestamp_utc.as_deref(),
            Some("2026-07-28T19:00:00Z")
        );
        assert_eq!(row.registry_source_hive.as_deref(), Some("NTUSER.DAT"));
        let summary = row
            .registry_decoded_summary
            .as_deref()
            .expect("decoded Registry summary");
        assert!(summary.contains("userassist_decoded_name=C:\\Tools\\demo.exe"));
        assert!(summary.contains("userassist_run_count=4"));

        std::fs::remove_file(path).expect("remove Registry fixture");
    }

    #[test]
    fn legacy_case_builds_artifact_catalog_index_exactly_once() {
        let (path, conn) = fixture_case("legacy-artifact-catalog-index");
        conn.execute("DROP INDEX ix_filesystem_entries_artifact_catalog", [])
            .expect("remove new-case index to emulate a legacy case");
        conn.execute("DROP INDEX ix_filesystem_entries_artifact_catalog_all", [])
            .expect("remove all-evidence index to emulate a legacy case");
        conn.execute("DROP INDEX ix_filesystem_entries_artifact_path", [])
            .expect("remove evidence-scoped path index to emulate a legacy case");
        conn.execute("DROP INDEX ix_filesystem_entries_artifact_path_all", [])
            .expect("remove all-evidence path index to emulate a legacy case");
        drop(conn);

        assert!(
            NativeArtifactService::ensure_artifact_catalog_index(&path)
                .expect("build legacy catalog index"),
            "the first check must build the missing index"
        );
        assert!(
            !NativeArtifactService::ensure_artifact_catalog_index(&path)
                .expect("recheck catalog index"),
            "an existing catalog index must be a no-op"
        );

        let conn = rusqlite::Connection::open(&path).expect("reopen fixture");
        let index_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                  WHERE type = 'index'
                    AND name IN (
                        'ix_filesystem_entries_artifact_catalog',
                        'ix_filesystem_entries_artifact_catalog_all',
                        'ix_filesystem_entries_artifact_path',
                        'ix_filesystem_entries_artifact_path_all'
                    )",
                [],
                |row| row.get(0),
            )
            .expect("read index catalog");
        assert_eq!(index_count, 4);
        let plan: String = conn
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM filesystem_entries
                  WHERE case_id = 1
                    AND (entry_kind != 'directory' OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') IN ('registry_hive', 'registry_key'))
                    AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                    AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')
                    AND COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized') = 'Operating System'
                    AND COALESCE(json_extract(metadata_json, '$.category_sub'), '') = 'Windows EVTX records'
                  ORDER BY logical_path, id
                  LIMIT 101",
                [],
                |row| row.get(3),
            )
            .expect("explain all-evidence category query");
        assert!(
            plan.contains("ix_filesystem_entries_artifact_catalog_all"),
            "all-evidence category query must seek its catalog index: {plan}"
        );
        let all_items_plan: Vec<String> = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM filesystem_entries
                  WHERE case_id = 1
                    AND (entry_kind != 'directory' OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') IN ('registry_hive', 'registry_key'))
                    AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                    AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')
                  ORDER BY logical_path, id
                  LIMIT 101",
            )
            .expect("prepare all-items plan")
            .query_map([], |row| row.get(3))
            .expect("explain all-items query")
            .collect::<rusqlite::Result<_>>()
            .expect("collect all-items plan");
        assert!(
            all_items_plan
                .iter()
                .any(|step| step.contains("ix_filesystem_entries_artifact_path_all")),
            "all-items page must seek the path-order index: {all_items_plan:?}"
        );
        assert!(
            all_items_plan
                .iter()
                .all(|step| !step.contains("USE TEMP B-TREE FOR ORDER BY")),
            "all-items page must not sort the full projection: {all_items_plan:?}"
        );
        drop(conn);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_a_atomic_tree_snapshot_under_concurrent_writer() {
        let (path, conn) = fixture_case("test-a-tree");
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/file1.txt', 'file1.txt', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\"}')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'artifact.insert', 'test', 'file', 1, '{}')",
            [],
        ).unwrap();
        let gen_n: i64 = conn
            .query_row("SELECT MAX(id) FROM audit_events", [], |r| r.get(0))
            .unwrap();

        let path_clone = path.clone();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let barrier_clone = barrier.clone();
        let writer_handle = std::thread::spawn(move || {
            let mut conn2 = rusqlite::Connection::open(&path_clone).unwrap();
            barrier_clone.wait();
            // The writer's file row and its audit event must commit together.
            // Otherwise a consistent snapshot taken between the two commits
            // would legitimately see two records at the old generation, which
            // is not the inconsistency this test is looking for.
            let tx = conn2.transaction().unwrap();
            tx.execute(
                "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
                 VALUES (1, 1, NULL, '/file2.txt', 'file2.txt', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\"}')",
                [],
            ).unwrap();
            tx.execute(
                "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
                 VALUES (1, 'artifact.insert', 'test', 'file', 2, '{}')",
                [],
            ).unwrap();
            tx.commit().unwrap();
        });

        barrier.wait();
        let snap = NativeArtifactService::get_category_tree_snapshot(&path, Some(1), 10).unwrap();
        writer_handle.join().unwrap();

        if snap.case_generation == gen_n {
            assert_eq!(snap.total_records, 1);
        } else {
            assert_eq!(snap.case_generation, gen_n + 1);
            assert_eq!(snap.total_records, 2);
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_b_atomic_page_snapshot_and_cursor_validation() {
        let (path, conn) = fixture_case("test-b-page");
        for i in 1..=5 {
            conn.execute(
                "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
                 VALUES (1, 1, NULL, ?1, ?2, 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\"}')",
                rusqlite::params![format!("/file{i}.txt"), format!("file{i}.txt")],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'batch.insert', 'test', 'files', 5, '{}')",
            [],
        ).unwrap();
        let cur_gen: i64 = conn
            .query_row("SELECT MAX(id) FROM audit_events", [], |r| r.get(0))
            .unwrap();

        let q1 = ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 1,
            category_main: "Documents".to_string(),
            category_sub: Some("Text".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 2,
        };
        let snap1 = NativeArtifactService::query_artifacts_page_snapshot(&q1).unwrap();
        assert_eq!(snap1.case_generation, cur_gen);
        assert_eq!(snap1.rows.len(), 2);
        assert_eq!(snap1.total_in_category, 5);
        assert!(snap1.has_more);
        let cursor1 = snap1.next_cursor.expect("must have cursor");

        let mut q2 = q1.clone();
        q2.cursor = Some(cursor1);
        let snap2 = NativeArtifactService::query_artifacts_page_snapshot(&q2).unwrap();
        assert_eq!(snap2.case_generation, cur_gen);
        assert_eq!(snap2.rows.len(), 2);
        for r2 in &snap2.rows {
            assert!(!snap1.rows.iter().any(|r1| r1.id == r2.id));
        }

        let mut q_stale = q1.clone();
        q_stale.cursor = Some(kdft_case::CategoryEntryCursor {
            logical_path: "/file2.txt".to_string(),
            id: snap1.rows[1].id,
            snapshot_generation: Some("audit-999999".to_string()),
        });
        let stale_err = NativeArtifactService::query_artifacts_page_snapshot(&q_stale);
        assert!(stale_err.is_err());
        assert!(stale_err
            .unwrap_err()
            .to_string()
            .contains("different case generation"));

        let mut q_empty = q1.clone();
        q_empty.category_main = "NonExistent".to_string();
        let snap_empty = NativeArtifactService::query_artifacts_page_snapshot(&q_empty).unwrap();
        assert_eq!(snap_empty.case_generation, cur_gen);
        assert_eq!(snap_empty.rows.len(), 0);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_c_generation_query_failure_propagates_error_without_fabricating_one() {
        let (path, conn) = fixture_case("test-c-gen-fail");
        conn.execute("DROP TABLE audit_events", []).unwrap();

        let tree_res = NativeArtifactService::get_category_tree_snapshot(&path, Some(1), 1);
        assert!(
            tree_res.is_err(),
            "Tree snapshot must fail when generation query fails"
        );

        let q = ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 1,
            category_main: "Documents".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 10,
        };
        let page_res = NativeArtifactService::query_artifacts_page_snapshot(&q);
        assert!(
            page_res.is_err(),
            "Page snapshot must fail when generation query fails"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_f_exact_taxonomy_root_label_and_registry_partitioning() {
        let (path, conn) = fixture_case("test-f-tax");
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/doc.pdf', 'doc.pdf', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"PDF\"}')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/Windows/System32/config/SYSTEM', 'SYSTEM', 'directory', '{\"category_main\":\"Windows Registry\",\"category_sub\":\"Hives\",\"artifact_kind\":\"registry_hive\"}')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, 'HKLM\\SYSTEM\\Select', 'Select', 'directory', '{\"category_main\":\"Windows Registry\",\"category_sub\":\"Keys\",\"artifact_kind\":\"registry_key\"}')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, 'HKLM\\SYSTEM\\Select\\Current', 'Current', 'file', '{\"category_main\":\"Windows Registry\",\"category_sub\":\"Values\",\"artifact_kind\":\"registry_value\"}')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, 'HKLM\\SYSTEM\\ControlSet001\\Control\\TimeZoneInformation', 'TimeZoneInformation', 'file', '{\"category_main\":\"Windows Registry\",\"category_sub\":\"Interpreted Registry Artifacts\",\"artifact_kind\":\"registry_key\"}')",
            [],
        ).unwrap();

        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        ).unwrap();

        let snap = NativeArtifactService::get_category_tree_snapshot(&path, Some(1), 1).unwrap();
        let all_node = snap
            .tree
            .iter()
            .find(|n| n.id == "all")
            .expect("must have 'all' root node");
        assert_eq!(all_node.label, "All Indexed Items");
        assert_eq!(all_node.count, 5);

        let reg_node = snap
            .tree
            .iter()
            .find(|n| n.id == "Windows Registry")
            .expect("must have Windows Registry category");
        assert_eq!(reg_node.count, 4);

        let hive_sub = reg_node
            .children
            .iter()
            .find(|c| c.label == "Hives")
            .expect("Hives subcategory");
        assert_eq!(hive_sub.count, 1);
        let key_sub = reg_node
            .children
            .iter()
            .find(|c| c.label == "Keys")
            .expect("Keys subcategory");
        assert_eq!(key_sub.count, 1);
        let val_sub = reg_node
            .children
            .iter()
            .find(|c| c.label == "Values")
            .expect("Values subcategory");
        assert_eq!(val_sub.count, 1);
        let interp_sub = reg_node
            .children
            .iter()
            .find(|c| c.label == "Interpreted Registry Artifacts")
            .expect("Interpreted Registry Artifacts subcategory");
        assert_eq!(interp_sub.count, 1);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_g_tree_counts_reconcile_with_page_visibility_contract() {
        let (path, conn) = fixture_case("test-g-reconcile");
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/visible.txt', 'visible.txt', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/diagnostics/error', 'error', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\",\"artifact_kind\":\"filesystem_parser_error\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/diagnostics/summary', 'summary', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\",\"artifact_kind\":\"filesystem_parser_summary\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/hidden.txt', 'hidden.txt', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\",\"category_hidden\":1}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let tree = NativeArtifactService::get_category_tree_snapshot(&path, Some(1), 1).unwrap();
        assert_eq!(tree.total_records, 1);
        let documents = tree
            .tree
            .iter()
            .find(|node| node.id == "Documents")
            .expect("Documents category");
        assert_eq!(documents.count, 1);
        assert_eq!(documents.children[0].count, 1);

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 2,
            category_main: "Documents".to_string(),
            category_sub: Some("Text".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();
        assert_eq!(page.total_in_category, 1);
        assert_eq!(page.total_matching, Some(1));
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].display_name, "visible.txt");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn chromium_visit_origin_provenance_is_projected_into_bounded_page_rows() {
        let (path, conn) = fixture_case("browser-origin-page");
        conn.execute(
            "INSERT INTO filesystem_entries(
                 id, case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (
                 251418, 1, 1, NULL,
                 'Users/Alice/AppData/Local/Microsoft/Edge/User Data/Default/History',
                 'History', 'file', '{\"volume_index\":2,\"category_hidden\":1}'
             )",
            [],
        )
        .unwrap();
        let metadata = serde_json::json!({
            "artifact_kind": "browser_history_visit",
            "category_main": "Web Activity",
            "category_sub": "Visits",
            "browser_family": "chromium",
            "browser_profile": "Default",
            "url": "https://example.test/visited",
            "visit_time_utc": "2026-10-24T18:00:00+00:00",
            "visit_origin": "remote_synced",
            "visit_source_label": "synced",
            "originator_sync_guid_short": "abcdef12",
            "originator_sync_guid_full": "abcdef12-3456-7890-abcd-ef1234567890",
            "originator_sync_guid_note": "Opaque Chromium Sync client identifier; not a hardware-device ID.",
            "source_entry_id": "251418",
            "source_path_exact": "Users/Alice/AppData/Local/Microsoft/Edge/User Data/Default/History",
            "source_volume_index": 2
        });
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/Parsed Artifacts/Browser/visit.record', 'Example visit', 'record', ?1)",
            [metadata.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 7,
            category_main: "Web Activity".to_string(),
            category_sub: Some("Visits".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();

        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(
            row.browser_url.as_deref(),
            Some("https://example.test/visited")
        );
        assert_eq!(
            row.visit_time_utc.as_deref(),
            Some("2026-10-24T18:00:00+00:00")
        );
        assert_eq!(row.visit_origin.as_deref(), Some("remote_synced"));
        assert_eq!(row.visit_source_label.as_deref(), Some("synced"));
        assert_eq!(row.browser_family.as_deref(), Some("chromium"));
        assert_eq!(row.browser_profile.as_deref(), Some("Default"));
        assert_eq!(row.originator_sync_guid_short.as_deref(), Some("abcdef12"));
        assert_eq!(
            row.originator_sync_guid_full.as_deref(),
            Some("abcdef12-3456-7890-abcd-ef1234567890")
        );
        assert!(row
            .originator_sync_guid_note
            .as_deref()
            .is_some_and(|note| note.contains("not a hardware-device ID")));
        assert_eq!(row.source_entry_id, Some(251418));
        assert_eq!(
            row.source_logical_path.as_deref(),
            Some("Users/Alice/AppData/Local/Microsoft/Edge/User Data/Default/History")
        );
        assert_eq!(row.source_volume_index, Some(2));

        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn chromium_cache_provenance_and_http_fields_are_projected_into_bounded_page_rows() {
        let (path, conn) = fixture_case("browser-cache-page");
        let metadata = serde_json::json!({
            "artifact_kind": "browser_cache_entry",
            "category_main": "Web Activity",
            "category_sub": "Cache",
            "browser_family": "chromium",
            "browser_profile": "Default",
            "url": "https://example.test/asset.js",
            "created_utc": "2026-10-24T18:00:00+00:00",
            "http_status_code": 200,
            "cache_entry_state": "normal",
            "content_type": "application/javascript",
            "cache_body_size_bytes": 42,
            "cache_presence": "present_in_acquired_profile_cache",
            "cache_device_origin": "unresolved",
            "cache_provenance_note": "Cache presence does not prove which physical device fetched the content."
        });
        conn.execute(
            "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
             VALUES (1, 1, NULL, '/Browser Cache/Cache/example.test/entry.record',
                     'https://example.test/asset.js', 'record', ?1)",
            [metadata.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 8,
            category_main: "Web Activity".to_string(),
            category_sub: Some("Cache".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();

        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(
            row.browser_url.as_deref(),
            Some("https://example.test/asset.js")
        );
        assert_eq!(row.browser_profile.as_deref(), Some("Default"));
        assert_eq!(
            row.cache_created_utc.as_deref(),
            Some("2026-10-24T18:00:00+00:00")
        );
        assert_eq!(row.cache_http_status_code.as_deref(), Some("200"));
        assert_eq!(row.cache_entry_state.as_deref(), Some("normal"));
        assert_eq!(
            row.cache_content_type.as_deref(),
            Some("application/javascript")
        );
        assert_eq!(row.cache_body_size_bytes, Some(42));
        assert_eq!(
            row.cache_presence.as_deref(),
            Some("present_in_acquired_profile_cache")
        );
        assert_eq!(row.cache_device_origin.as_deref(), Some("unresolved"));
        assert!(row
            .cache_provenance_note
            .as_deref()
            .is_some_and(|note| note.contains("does not prove")));

        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn synthetic_record_source_actions_require_a_verified_byte_backed_entry() {
        let (path, conn) = fixture_case("verified-source-bridge");
        let metadata = serde_json::json!({
            "artifact_kind": "browser_profile_setting",
            "category_main": "Web Activity",
            "category_sub": "Settings",
            "source_entry_id": 999_999,
            "source_path_exact": "/spoofed/evidence/path/Preferences",
            "source_volume_index": 17
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (
                 1, 1, NULL, '/Parsed Artifacts/Browser/Preferences/setting.record',
                 'Setting', 'record', ?1
             )",
            [metadata.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 8,
            category_main: "Web Activity".to_string(),
            category_sub: Some("Settings".to_string()),
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();

        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].source_entry_id, None);
        assert_eq!(page.rows[0].source_logical_path, None);
        assert_eq!(page.rows[0].source_volume_index, None);

        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn linux_artifact_rows_project_bounded_normalized_fields_and_verified_source() {
        let (path, conn) = fixture_case("linux-projection");
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, parent_id, logical_path, name, entry_kind, size_bytes, metadata_json
             ) VALUES (
                 1, 1, NULL, '/var/log/auth.log', 'auth.log', 'file', 512, '{}'
             )",
            [],
        )
        .unwrap();
        let source_id = conn.last_insert_rowid();

        let auth_meta = serde_json::json!({
            "artifact_kind": "linux_auth_event",
            "linux_cloud_derived": true,
            "linux_cloud_family": "linux",
            "category_main": "Linux Artifacts",
            "category_sub": "Authentication Logs",
            "source_entry_id": source_id,
            "source_path_exact": "/var/log/auth.log",
            "artifact_time_utc": "2026-04-01T10:15:22Z",
            "normalized_fields": {
                "raw_timestamp": "2026-04-01T12:15:22+02:00",
                "hostname": "suse-node",
                "program": "sshd",
                "pid": "4312",
                "username": "alice",
                "src_address": "10.0.0.50",
                "action": "ssh_accepted_publickey",
                "result": "success",
                "source_log": "auth.log",
                "line_number": 7,
                "message": "Accepted publickey for alice from 10.0.0.50 port 51234 ssh2"
            }
        });
        let raw_syslog_meta = serde_json::json!({
            "artifact_kind": "linux_syslog_event",
            "linux_cloud_derived": true,
            "linux_cloud_family": "linux",
            "category_main": "Linux Artifacts",
            "category_sub": "System Logs",
            "source_entry_id": 999_999,
            "source_path_exact": "/var/log/messages",
            "artifact_time_utc": null,
            "normalized_fields": {
                "raw_timestamp": "Oct 12 08:14:22",
                "hostname": "suse-node",
                "program": "kernel",
                "severity": "warning",
                "source_log": "messages",
                "line_number": 3,
                "message": "link is down"
            }
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (
                 1, 1, NULL, '/Parsed Artifacts/Linux/auth.record', 'ssh_accepted_publickey (alice)', 'record', ?1
             )",
            [auth_meta.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (
                 1, 1, NULL, '/Parsed Artifacts/Linux/syslog.record', 'kernel (messages:3)', 'record', ?1
             )",
            [raw_syslog_meta.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 9,
            category_main: "Linux Artifacts".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();

        assert_eq!(page.rows.len(), 2);
        let auth = page
            .rows
            .iter()
            .find(|r| r.artifact_kind.as_deref() == Some("linux_auth_event"))
            .unwrap();
        assert_eq!(
            auth.linux_time_display.as_deref(),
            Some("2026-04-01T10:15:22Z")
        );
        assert_eq!(auth.linux_actor.as_deref(), Some("Auth · alice"));
        assert_eq!(
            auth.linux_host_process.as_deref(),
            Some("suse-node / sshd[4312]")
        );
        assert_eq!(
            auth.linux_action_result.as_deref(),
            Some("ssh_accepted_publickey [success]")
        );
        assert!(auth
            .linux_details_source
            .as_deref()
            .is_some_and(|d| d.contains("10.0.0.50") && d.contains("auth.log:7")));
        // Verified byte-backed source entry is resolved; unverified source IDs are rejected.
        assert_eq!(auth.source_entry_id, Some(source_id));
        assert_eq!(
            auth.source_logical_path.as_deref(),
            Some("/var/log/auth.log")
        );

        let syslog = page
            .rows
            .iter()
            .find(|r| r.artifact_kind.as_deref() == Some("linux_syslog_event"))
            .unwrap();
        assert_eq!(
            syslog.linux_time_display.as_deref(),
            Some("Oct 12 08:14:22 (raw)")
        );
        assert_eq!(syslog.source_entry_id, None);

        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn linux_registries_row_projects_locations_into_details() {
        let (path, conn) = fixture_case("linux-registries-projection");
        let registries_meta = serde_json::json!({
            "artifact_kind": "linux_container_record",
            "linux_cloud_derived": true,
            "linux_cloud_family": "linux",
            "category_main": "Linux Artifacts",
            "category_sub": "Containers",
            "source_entry_id": 999_999,
            "source_path_exact": "/etc/containers/registries.conf",
            "artifact_time_utc": null,
            "normalized_fields": {
                "program": "containers",
                "action": "container_registries_config",
                "registry_locations": "mirror.example.invalid",
                "insecure": true,
                "source_log": "registries.conf",
                "message": "Container artifact registries.conf (container_registries_config)"
            }
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (
                 1, 1, NULL, '/Parsed Artifacts/Linux/registries.record',
                 'containers: registries.conf', 'record', ?1
             )",
            [registries_meta.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'test', 'case', 1, '{}')",
            [],
        )
        .unwrap();

        let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 11,
            category_main: "Linux Artifacts".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();

        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(row.linux_actor.as_deref(), Some("Container"));
        assert!(row
            .linux_details_source
            .as_deref()
            .is_some_and(|d| d.contains("mirror.example.invalid") && d.contains("[insecure]")));
        // The unverified source_entry_id must stay withheld from row actions.
        assert_eq!(row.source_entry_id, None);

        drop(conn);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn windows_execution_and_aws_rows_project_readable_examiner_fields() {
        let (path, conn) = fixture_case("exec-and-aws-projection");
        let pf_meta = serde_json::json!({
            "artifact_kind": "windows_prefetch_record",
            "category_main": "Program Execution",
            "category_sub": "Execution artifacts",
            "artifact_time_utc": "2026-04-01T12:00:00Z",
            "source_logical_path_exact": "/Windows/Prefetch/POWERSHELL.EXE-0123ABCD.pf",
            "prefetch": {
                "is_mam_compressed": true,
                "total_referenced_files": 48,
                "total_volumes": 1,
                "header": {
                    "version": 30,
                    "executable_name": "POWERSHELL.EXE",
                    "hash_hex": "0x0123ABCD",
                    "run_count": 9
                }
            }
        });
        let lnk_meta = serde_json::json!({
            "artifact_kind": "windows_shell_link_record",
            "category_main": "Program Execution",
            "category_sub": "Shortcuts and jump lists",
            "source_logical_path_exact": "/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/report.lnk",
            "lnk": {
                "canonical_target_path": "C:\\Users\\alice\\Documents\\report.docx",
                "header": { "write_time": "2026-04-01T11:30:00Z" },
                "string_data": {
                    "command_line_arguments": "--readonly",
                    "working_dir": "C:\\Users\\alice\\Documents"
                },
                "tracker_data": { "machine_id": "WIN-ALICE01" }
            }
        });
        let aws_meta = serde_json::json!({
            "artifact_kind": "aws_profile",
            "linux_cloud_derived": true,
            "linux_cloud_family": "aws",
            "category_main": "AWS Cloud Artifacts",
            "category_sub": "AWS Profiles",
            "sensitive_value_disclosure": "withheld",
            "source_path_exact": "/home/alice/.aws/credentials",
            "normalized_fields": {
                "profile": "prod-ir",
                "region": "eu-west-1"
            }
        });
        for (lp, nm, meta) in [
            (
                "/Windows Artifacts/1/prefetch/1.record",
                "POWERSHELL.EXE",
                pf_meta,
            ),
            ("/Windows Artifacts/2/lnk/1.record", "report.lnk", lnk_meta),
            ("/Parsed Artifacts/AWS/3/1.record", "prod-ir", aws_meta),
        ] {
            conn.execute(
                "INSERT INTO filesystem_entries(
                     case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json
                 ) VALUES (1, 1, NULL, ?1, ?2, 'record', ?3)",
                rusqlite::params![lp, nm, meta.to_string()],
            )
            .unwrap();
        }

        let exec_page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 10,
            category_main: "Program Execution".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();
        assert_eq!(exec_page.rows.len(), 2);
        let pf = exec_page
            .rows
            .iter()
            .find(|r| r.artifact_kind.as_deref() == Some("windows_prefetch_record"))
            .unwrap();
        assert_eq!(pf.exec_target.as_deref(), Some("POWERSHELL.EXE"));
        assert_eq!(pf.exec_context.as_deref(), Some("Run count: 9"));
        assert!(pf
            .exec_arguments
            .as_deref()
            .is_some_and(|a| a.contains("0x0123ABCD") && a.contains("MAM")));

        let lnk = exec_page
            .rows
            .iter()
            .find(|r| r.artifact_kind.as_deref() == Some("windows_shell_link_record"))
            .unwrap();
        assert_eq!(
            lnk.exec_target.as_deref(),
            Some("C:\\Users\\alice\\Documents\\report.docx")
        );
        assert_eq!(lnk.exec_arguments.as_deref(), Some("--readonly"));
        assert_eq!(lnk.exec_context.as_deref(), Some("Machine: WIN-ALICE01"));

        let aws_page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
            case_path: path.clone(),
            evidence_id: Some(1),
            request_id: 11,
            category_main: "AWS Cloud Artifacts".to_string(),
            category_sub: None,
            name_filter: None,
            extension_filter: None,
            entry_type_filter: None,
            deleted_only: false,
            date_from_utc: None,
            date_to_utc: None,
            cursor: None,
            limit: 100,
        })
        .unwrap();
        assert_eq!(aws_page.rows.len(), 1);
        assert_eq!(
            aws_page.rows[0].linux_actor.as_deref(),
            Some("AWS Profile · prod-ir")
        );
        assert!(aws_page.rows[0]
            .linux_action_result
            .as_deref()
            .is_some_and(|a| a.contains("secrets withheld")));

        drop(conn);
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod precise_export_time_tests {
    use super::*;

    #[test]
    fn csv_name_casefold_matches_sqlite_pages_without_restricting_unicode() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for (needle, name) in [
            ("ALPHA", "Alpha"),
            ("älpha", "Älpha"),
            ("ÄLPHA", "Älpha"),
            ("日本語", "日本語"),
        ] {
            let filters = ArtifactExportFilters {
                name_filter: Some(needle.into()),
                ..ArtifactExportFilters::default()
            };
            let compiled = CompiledArtifactExportFilters::new(&filters).unwrap();
            let csv = compiled.matches(name, "/synthetic", "record", false, &serde_json::json!({}));
            let sql: bool = conn
                .query_row(
                    "SELECT instr(lower(?1), lower(?2)) > 0",
                    rusqlite::params![name, needle],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(csv, sql);
        }
    }

    #[test]
    fn export_time_filters_preserve_100ns_and_timezone_equivalence() {
        for value in [
            "2026-01-02T03:04:05.1234567Z",
            "2026-01-02T05:04:05.123456700+02:00",
        ] {
            let filters = ArtifactExportFilters {
                date_from_utc: Some("2026-01-02T03:04:05.1234567Z".into()),
                date_to_utc: Some("2026-01-02T03:04:05.123456799Z".into()),
                ..ArtifactExportFilters::default()
            };
            let compiled = CompiledArtifactExportFilters::new(&filters).unwrap();
            let matches = |timestamp| {
                compiled.matches(
                    "Synthetic",
                    "/Synthetic",
                    "record",
                    false,
                    &serde_json::json!({"evtx_logged_utc": timestamp}),
                )
            };
            assert!(matches(value));
            assert!(!matches("2026-01-02T03:04:05.1234568Z"));
            assert!(!matches("2026-01-02T03:04:05.1234566Z"));
        }
    }

    #[test]
    fn export_time_filters_keep_full_date_range_and_reject_reversed_submicro_bounds() {
        for year in ["1601", "9999"] {
            let timestamp = format!("{year}-01-01T00:00:00.9999999Z");
            let filters = ArtifactExportFilters {
                date_from_utc: Some(timestamp.clone()),
                date_to_utc: Some(timestamp.clone()),
                ..ArtifactExportFilters::default()
            };
            let compiled = CompiledArtifactExportFilters::new(&filters).unwrap();
            assert!(compiled.matches(
                "Synthetic",
                "/Synthetic",
                "record",
                false,
                &serde_json::json!({"evtx_logged_utc": timestamp})
            ));
        }
        let reversed = ArtifactExportFilters {
            date_from_utc: Some("2026-01-02T03:04:05.1234568Z".into()),
            date_to_utc: Some("2026-01-02T03:04:05.1234567Z".into()),
            ..ArtifactExportFilters::default()
        };
        assert!(CompiledArtifactExportFilters::new(&reversed).is_err());
    }
}
