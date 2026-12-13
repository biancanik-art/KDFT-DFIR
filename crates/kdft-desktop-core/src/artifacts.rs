#![forbid(unsafe_code)]

//! Native artifact category query and keyset pagination service.
//!
//! Provides SQL-backed, bounded pagination across categorized forensic entries
//! without full-table vectors or silent truncation.

use anyhow::{Context, Result};
use kdft_case::{
    active_case_id, list_entries_by_category_filtered, open_existing_case, read_case_generation,
    CategoryCount, CategoryEntryCursor, CategoryEntryFilters,
};
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone)]
struct VerifiedSourceEntry {
    evidence_id: i64,
    logical_path: String,
    volume_index: Option<usize>,
}

fn candidate_source_entry_id(metadata: &serde_json::Value) -> Option<i64> {
    [
        "source_entry_id",
        "derived_from_entry_id",
        "windows_artifact_source_entry_id",
        "windows_registry_source_entry_id",
        "archive_derived_from_entry_id",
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

    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    let mut statement = conn.prepare(
        "SELECT evidence_id, logical_path, entry_kind, metadata_json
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
                ))
            })
            .optional()?;
        let Some((evidence_id, logical_path, entry_kind, metadata_json)) = source else {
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
        let mut conn = open_existing_case(case_path)?;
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
        let rows = page
            .entries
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
                let has_warnings = e
                    .metadata_json
                    .get("warnings")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty());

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
                    evtx_event_title,
                    evtx_level,
                    evtx_provider,
                    evtx_channel,
                    evtx_computer,
                    evtx_user,
                    evtx_payload_preview,
                    linux_time_display,
                    linux_actor,
                    linux_host_process,
                    linux_action_result,
                    linux_details_source,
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

fn linux_artifact_row_projection(
    metadata: &serde_json::Value,
    category_main: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let is_linux = category_main == "Linux Artifacts"
        || metadata.get("linux_cloud_family").and_then(|v| v.as_str()) == Some("linux");
    if !is_linux {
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

    // Artifact / Actor: human-readable artifact label + username/uid/group/package.
    let kind_label = match kind {
        "linux_auth_event" => "Auth",
        "linux_audit_event" => "Audit",
        "linux_syslog_event" => "Syslog",
        "linux_package_event" => "Package",
        "linux_shell_history" => "Shell",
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

    // Host / Process: hostname + program[pid] or executable.
    let process_part = match (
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
    };
    let host_process = match (linux_field(fields, "hostname"), process_part) {
        (Some(host), Some(proc_)) => Some(bounded_display(&format!("{host} / {proc_}"), 120)),
        (Some(host), None) => Some(bounded_display(host, 120)),
        (None, Some(proc_)) => Some(bounded_display(&proc_, 120)),
        (None, None) => None,
    };

    // Action / Result: action + result/severity/package.
    let mut action_parts = Vec::new();
    if let Some(action) = linux_field(fields, "action") {
        action_parts.push(action.to_string());
    } else if let Some(pkg) = linux_field(fields, "package") {
        action_parts.push(pkg.to_string());
    }
    if let Some(result) = linux_field(fields, "result") {
        action_parts.push(format!("[{result}]"));
    } else if let Some(sev) = linux_field(fields, "severity") {
        action_parts.push(format!("[{sev}]"));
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
            let conn2 = rusqlite::Connection::open(&path_clone).unwrap();
            barrier_clone.wait();
            conn2.execute(
                "INSERT INTO filesystem_entries(case_id, evidence_id, parent_id, logical_path, name, entry_kind, metadata_json)
                 VALUES (1, 1, NULL, '/file2.txt', 'file2.txt', 'file', '{\"category_main\":\"Documents\",\"category_sub\":\"Text\"}')",
                [],
            ).unwrap();
            conn2.execute(
                "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
                 VALUES (1, 'artifact.insert', 'test', 'file', 2, '{}')",
                [],
            ).unwrap();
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
}
