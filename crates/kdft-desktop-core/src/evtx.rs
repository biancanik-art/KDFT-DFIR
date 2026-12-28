#![forbid(unsafe_code)]

//! Normalized Windows Event Log projections and bounded CSV export.
//!
//! KDFT persists the complete rendered EVTX record for search and provenance,
//! but examiner-facing datasets need stable, sortable columns. This module
//! projects persisted native and optional EvtxECmd-enriched records without
//! loading the whole result set into memory.

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use kdft_case::{active_case_id, AtomicOutput};
use rusqlite::{params_from_iter, types::Value as SqlValue, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::artifacts::{ArtifactExportFilters, CompiledArtifactExportFilters};

const CSV_SCHEMA: &str = "kdft.evtx.normalized.v1";
const PAYLOAD_SUMMARY_MAX_CHARS: usize = 32 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvtxCsvExportOptions {
    pub evidence_id: Option<i64>,
    pub include_raw_rendered_json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvtxCsvExport {
    pub destination: PathBuf,
    pub manifest_path: PathBuf,
    pub rows_exported: u64,
    pub source_logs: u64,
    pub incomplete_rows: u64,
    pub parser_names: Vec<String>,
    pub exported_at_utc: String,
    pub schema: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvtxCsvExportProgress {
    pub rows_exported: u64,
}

#[derive(Debug, Clone, Serialize)]
struct EvtxCsvManifest {
    schema: &'static str,
    exported_at_utc: String,
    case_path: String,
    evidence_id: Option<i64>,
    rows_exported: u64,
    source_logs: u64,
    source_log_names: Vec<String>,
    incomplete_rows: u64,
    parser_names: Vec<String>,
    include_raw_rendered_json: bool,
    filters: ArtifactExportFilters,
    payload_summary_max_chars: usize,
    limitations: Vec<&'static str>,
}

#[derive(Debug)]
struct EvtxCsvRow {
    cells: Vec<String>,
    source_log: String,
    parser_name: String,
    incomplete: bool,
}

pub struct NativeEvtxExportService;

impl NativeEvtxExportService {
    /// Export all persisted EVTX records in a single read snapshot.
    ///
    /// The destination and its sidecar manifest must not already exist. The
    /// writer emits UTF-8 with BOM and RFC 4180 quoting for direct use in
    /// Excel, KAPE-style review workflows, and other forensic tools.
    pub fn export_normalized_csv(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
    ) -> Result<EvtxCsvExport> {
        Self::export_normalized_csv_filtered(
            case_path,
            destination,
            options,
            &ArtifactExportFilters::default(),
        )
    }

    pub fn export_normalized_csv_filtered(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
        filters: &ArtifactExportFilters,
    ) -> Result<EvtxCsvExport> {
        kdft_case::case_info(case_path)
            .with_context(|| format!("preparing case {} for EVTX export", case_path.display()))?;
        Self::export_normalized_csv_prepared_filtered(case_path, destination, options, filters)
    }

    /// Exports from a case whose schema has already been prepared by the
    /// desktop open lifecycle. This avoids reopening the multi-gigabyte case
    /// through the migration path for every examiner export.
    pub fn export_normalized_csv_prepared(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
    ) -> Result<EvtxCsvExport> {
        Self::export_normalized_csv_prepared_filtered(
            case_path,
            destination,
            options,
            &ArtifactExportFilters::default(),
        )
    }

    pub fn export_normalized_csv_prepared_filtered(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
        filters: &ArtifactExportFilters,
    ) -> Result<EvtxCsvExport> {
        let cancel = AtomicBool::new(false);
        Self::export_normalized_csv_prepared_with_progress_filtered(
            case_path,
            destination,
            options,
            filters,
            &cancel,
            |_| {},
        )
    }

    /// Streams a normalized export while reporting written row progress and
    /// honoring cooperative cancellation. Cancellation never publishes the
    /// CSV or its manifest; `AtomicOutput` removes unpublished temporary files.
    pub fn export_normalized_csv_prepared_with_progress<F>(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
        cancel: &AtomicBool,
        on_progress: F,
    ) -> Result<EvtxCsvExport>
    where
        F: FnMut(EvtxCsvExportProgress),
    {
        Self::export_normalized_csv_prepared_with_progress_filtered(
            case_path,
            destination,
            options,
            &ArtifactExportFilters::default(),
            cancel,
            on_progress,
        )
    }

    pub fn export_normalized_csv_prepared_with_progress_filtered<F>(
        case_path: &Path,
        destination: &Path,
        options: &EvtxCsvExportOptions,
        filters: &ArtifactExportFilters,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<EvtxCsvExport>
    where
        F: FnMut(EvtxCsvExportProgress),
    {
        if cancel.load(Ordering::Relaxed) {
            bail!("EVTX CSV export cancelled");
        }
        let manifest_path = manifest_path_for(destination)?;
        if manifest_path.exists() {
            bail!(
                "EVTX export manifest already exists; choose a new CSV filename: {}",
                manifest_path.display()
            );
        }

        let mut conn = Connection::open_with_flags(
            case_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening case {} for EVTX CSV export", case_path.display()))?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.pragma_update(None, "query_only", true)?;
        conn.pragma_update(None, "cache_size", -32_768_i64)?;
        conn.pragma_update(None, "mmap_size", 0_i64)?;
        let tx = conn.transaction()?;
        let case_id = active_case_id(&tx)?;
        let compiled_filters = CompiledArtifactExportFilters::new(filters)?;

        let export_sql = evtx_export_sql(
            options.include_raw_rendered_json,
            options.evidence_id.is_some(),
        );
        let mut statement = tx.prepare(&export_sql)?;
        let mut query_values = vec![SqlValue::Integer(case_id)];
        if let Some(evidence_id) = options.evidence_id {
            query_values.push(SqlValue::Integer(evidence_id));
        }
        let mut rows = statement.query(params_from_iter(query_values))?;

        let mut csv = AtomicOutput::create(destination)?;
        csv.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(&mut csv, EVTX_CSV_HEADERS.iter().copied())?;

        let mut rows_exported = 0_u64;
        let mut incomplete_rows = 0_u64;
        let mut source_logs = BTreeSet::<String>::new();
        let mut parser_names = BTreeSet::<String>::new();
        on_progress(EvtxCsvExportProgress { rows_exported });
        while let Some(row) = rows.next()? {
            if cancel.load(Ordering::Relaxed) {
                bail!("EVTX CSV export cancelled after {rows_exported} row(s)");
            }
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let logical_path: String = row.get(2)?;
            let display_name: String = row.get(3)?;
            let metadata_text: String = row.get(4)?;
            let entry_kind: String = row.get(5)?;
            let is_deleted = row.get::<_, i64>(6)? != 0;
            let rendered_bytes: Option<Vec<u8>> = row.get(7)?;
            let metadata: Value = serde_json::from_str(&metadata_text)
                .with_context(|| format!("decoding EVTX metadata for entry {entry_id}"))?;
            if !compiled_filters.matches(
                &display_name,
                &logical_path,
                &entry_kind,
                is_deleted,
                &metadata,
            ) {
                continue;
            }
            let projected = project_row(
                entry_id,
                evidence_id,
                &logical_path,
                &display_name,
                &metadata,
                rendered_bytes.as_deref(),
                options.include_raw_rendered_json,
            )?;
            write_csv_record(&mut csv, projected.cells.iter().map(String::as_str))?;
            rows_exported = rows_exported.saturating_add(1);
            incomplete_rows = incomplete_rows.saturating_add(u64::from(projected.incomplete));
            if !projected.source_log.is_empty() {
                source_logs.insert(projected.source_log);
            }
            if !projected.parser_name.is_empty() {
                parser_names.insert(projected.parser_name);
            }
            if rows_exported.is_multiple_of(512) {
                on_progress(EvtxCsvExportProgress { rows_exported });
            }
        }
        on_progress(EvtxCsvExportProgress { rows_exported });
        drop(rows);
        drop(statement);
        tx.commit()?;

        let exported_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let source_log_names = source_logs.into_iter().collect::<Vec<_>>();
        let parser_names = parser_names.into_iter().collect::<Vec<_>>();
        let manifest = EvtxCsvManifest {
            schema: CSV_SCHEMA,
            exported_at_utc: exported_at_utc.clone(),
            case_path: case_path.display().to_string(),
            evidence_id: options.evidence_id,
            rows_exported,
            source_logs: u64::try_from(source_log_names.len()).unwrap_or(u64::MAX),
            source_log_names: source_log_names.clone(),
            incomplete_rows,
            parser_names: parser_names.clone(),
            include_raw_rendered_json: options.include_raw_rendered_json,
            filters: filters.clone(),
            payload_summary_max_chars: PAYLOAD_SUMMARY_MAX_CHARS,
            limitations: vec![
                "Provider message-template expansion is not claimed unless supplied by an explicitly configured external adapter.",
                "payload_summary is a bounded convenience projection; payload_fields_json, event_data_json, and user_data_json retain the persisted structured values.",
                "A CSV row proves a persisted parsed record, not completeness of the source log or processing job.",
            ],
        };
        let mut manifest_output = AtomicOutput::create(&manifest_path)?;
        serde_json::to_writer_pretty(&mut manifest_output, &manifest)?;
        manifest_output.write_all(b"\n")?;

        if cancel.load(Ordering::Relaxed) {
            bail!("EVTX CSV export cancelled after {rows_exported} row(s)");
        }

        // Publish the manifest first so a visible CSV always has its provenance
        // companion. AtomicOutput refuses to replace either destination.
        manifest_output.commit()?;
        csv.commit()?;

        Ok(EvtxCsvExport {
            destination: destination.to_path_buf(),
            manifest_path,
            rows_exported,
            source_logs: u64::try_from(source_log_names.len()).unwrap_or(u64::MAX),
            incomplete_rows,
            parser_names,
            exported_at_utc,
            schema: CSV_SCHEMA.to_string(),
        })
    }
}

fn evtx_export_sql(include_raw_rendered_json: bool, evidence_scoped: bool) -> String {
    let rendered_json_projection = if include_raw_rendered_json {
        "(SELECT segment.content
            FROM filesystem_entry_text_segments segment
           WHERE segment.entry_id = fe.id
           ORDER BY CASE
                      WHEN segment.parser_name LIKE 'kdft-windows-artifacts-v%' THEN 0
                      WHEN segment.parser_name LIKE 'evtx %' THEN 1
                      ELSE 2
                    END,
                    segment.segment_index
           LIMIT 1)"
    } else {
        "NULL"
    };
    let evidence_filter = if evidence_scoped {
        "AND fe.evidence_id = ?2"
    } else {
        ""
    };
    format!(
        "SELECT fe.id, fe.evidence_id, fe.logical_path, fe.name, fe.metadata_json,
                fe.entry_kind, fe.is_deleted,
                {rendered_json_projection}
           FROM filesystem_entries fe
          WHERE fe.case_id = ?1
            {evidence_filter}
            AND COALESCE(json_extract(fe.metadata_json, '$.category_main'), 'Uncategorized')
                = 'Operating System'
            AND COALESCE(json_extract(fe.metadata_json, '$.category_sub'), '')
                = 'Windows EVTX records'
            AND (fe.entry_kind != 'directory'
                 OR COALESCE(json_extract(fe.metadata_json, '$.artifact_kind'), '')
                    IN ('registry_hive', 'registry_key'))
            AND COALESCE(json_extract(fe.metadata_json, '$.category_hidden'), 0) <> 1
            AND COALESCE(json_extract(fe.metadata_json, '$.artifact_kind'), '')
                NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')
            AND json_extract(fe.metadata_json, '$.artifact_kind')
                IN ('evtx_event_record', 'evtx_external_record')
          ORDER BY COALESCE(json_extract(fe.metadata_json, '$.evtx_logged_utc'), ''),
                   COALESCE(json_extract(fe.metadata_json, '$.evtx_source_log'), ''),
                   CAST(COALESCE(json_extract(fe.metadata_json, '$.evtx_record_id'), 0) AS INTEGER),
                   fe.id"
    )
}

const EVTX_CSV_HEADERS: [&str; 34] = [
    "timestamp_utc",
    "event_id",
    "event_title",
    "level",
    "level_code",
    "provider",
    "provider_guid",
    "channel",
    "computer",
    "user",
    "user_sid",
    "system_user_id",
    "record_id",
    "version",
    "task",
    "opcode",
    "keywords",
    "process_id",
    "thread_id",
    "activity_id",
    "related_activity_id",
    "summary",
    "payload_summary",
    "payload_fields_json",
    "event_data_json",
    "user_data_json",
    "source_log",
    "source_path",
    "source_entry_id",
    "evidence_id",
    "entry_id",
    "parser_status",
    "logical_path",
    "raw_rendered_json",
];

fn project_row(
    entry_id: i64,
    evidence_id: i64,
    logical_path: &str,
    display_name: &str,
    metadata: &Value,
    rendered_bytes: Option<&[u8]>,
    include_raw_rendered_json: bool,
) -> Result<EvtxCsvRow> {
    let object = metadata
        .as_object()
        .with_context(|| format!("EVTX entry {entry_id} metadata is not an object"))?;
    let native_fields = object.get("evtx_fields").and_then(Value::as_object);
    let adapter_fields = object.get("evtxecmd_fields").and_then(Value::as_object);
    let merged_fields = merge_payload_fields(native_fields, adapter_fields);
    let payload_summary = payload_summary(&merged_fields);
    let payload_fields_json = serde_json::to_string(&Value::Object(merged_fields))?;
    let parser_status = value_text(object.get("evtx_parser_status"));
    let source_log = value_text(object.get("evtx_source_log"));
    let parser_name = value_text(object.get("evtx_parser"));
    let incomplete = parser_status != "parsed"
        || [
            "evtx_event_id",
            "evtx_provider",
            "evtx_channel",
            "evtx_computer",
        ]
        .iter()
        .any(|key| value_text(object.get(*key)).is_empty());
    let raw_rendered_json = if include_raw_rendered_json {
        rendered_bytes
            .map(String::from_utf8_lossy)
            .map(|value| value.into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let source_entry_id = value_text(
        object
            .get("windows_artifact_source_entry_id")
            .or_else(|| object.get("source_entry_id")),
    );
    let cells = vec![
        value_text(object.get("evtx_logged_utc")),
        value_text(object.get("evtx_event_id")),
        value_text(object.get("evtx_event_title")),
        value_text(object.get("evtx_level")),
        value_text(object.get("evtx_level_code")),
        value_text(object.get("evtx_provider")),
        value_text(object.get("evtx_provider_guid")),
        value_text(object.get("evtx_channel")),
        value_text(object.get("evtx_computer")),
        value_text(object.get("evtx_user")),
        value_text(object.get("evtx_user_sid")),
        value_text(object.get("evtx_system_user_id")),
        value_text(object.get("evtx_record_id")),
        value_text(object.get("evtx_version")),
        value_text(object.get("evtx_task")),
        value_text(object.get("evtx_opcode")),
        value_text(object.get("evtx_keywords")),
        value_text(object.get("evtx_process_id")),
        value_text(object.get("evtx_thread_id")),
        value_text(object.get("evtx_activity_id")),
        value_text(object.get("evtx_related_activity_id")),
        value_text(object.get("evtx_summary")).or_if_empty(display_name),
        payload_summary,
        payload_fields_json,
        json_text(object.get("evtx_event_data")),
        json_text(object.get("evtx_user_data")),
        source_log.clone(),
        value_text(
            object
                .get("source_path_exact")
                .or_else(|| object.get("source_artifact_path")),
        ),
        source_entry_id,
        evidence_id.to_string(),
        entry_id.to_string(),
        parser_status,
        logical_path.to_string(),
        raw_rendered_json,
    ];

    Ok(EvtxCsvRow {
        cells,
        source_log,
        parser_name,
        incomplete,
    })
}

trait OrIfEmpty {
    fn or_if_empty(self, fallback: &str) -> String;
}

impl OrIfEmpty for String {
    fn or_if_empty(self, fallback: &str) -> String {
        if self.is_empty() {
            fallback.to_string()
        } else {
            self
        }
    }
}

fn merge_payload_fields(
    native: Option<&Map<String, Value>>,
    adapter: Option<&Map<String, Value>>,
) -> Map<String, Value> {
    let mut merged = BTreeMap::<String, Value>::new();
    if let Some(native) = native {
        for (key, value) in native {
            merged.insert(key.clone(), value.clone());
        }
    }
    if let Some(adapter) = adapter {
        for (key, value) in adapter {
            merged.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    merged.into_iter().collect()
}

fn payload_summary(fields: &Map<String, Value>) -> String {
    let mut summary = String::new();
    for (key, value) in fields {
        let fragment = format!("{key}={}", value_text(Some(value)));
        let separator = usize::from(!summary.is_empty()) * 3;
        if summary
            .chars()
            .count()
            .saturating_add(separator)
            .saturating_add(fragment.chars().count())
            > PAYLOAD_SUMMARY_MAX_CHARS
        {
            summary.push_str(" | …[summary bounded; see payload_fields_json]");
            break;
        }
        if !summary.is_empty() {
            summary.push_str(" | ");
        }
        summary.push_str(&fragment);
    }
    summary
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(Value::Number(value)) => value.to_string(),
        Some(value) => serde_json::to_string(value).unwrap_or_default(),
    }
}

fn json_text(value: Option<&Value>) -> String {
    value
        .filter(|value| !value.is_null())
        .and_then(|value| serde_json::to_string(value).ok())
        .unwrap_or_default()
}

fn manifest_path_for(destination: &Path) -> Result<PathBuf> {
    let file_name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .context("EVTX CSV destination must have a valid UTF-8 filename")?;
    Ok(destination.with_file_name(format!("{file_name}.manifest.json")))
}

fn write_csv_record<'a>(
    output: &mut impl Write,
    fields: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    for (index, field) in fields.into_iter().enumerate() {
        if index > 0 {
            output.write_all(b",")?;
        }
        output.write_all(b"\"")?;
        for chunk in field.split_inclusive('"') {
            if let Some(prefix) = chunk.strip_suffix('"') {
                output.write_all(prefix.as_bytes())?;
                output.write_all(b"\"\"")?;
            } else {
                output.write_all(chunk.as_bytes())?;
            }
        }
        output.write_all(b"\"")?;
    }
    output.write_all(b"\r\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{evtx_export_sql, EvtxCsvExportOptions, NativeEvtxExportService, EVTX_CSV_HEADERS};
    use kdft_case::{create_case, CreateCaseOptions};
    use rusqlite::params;
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn exports_normalized_evtx_rows_with_manifest_and_rfc4180_quoting() {
        let temp = std::env::temp_dir().join(format!(
            "kdft-evtx-csv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let case_path = temp.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "EVTX export test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: Some("normalized EVTX CSV".to_string()),
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .unwrap();
        let conn = kdft_case::open_existing_case(&case_path).unwrap();
        conn.execute(
            "INSERT INTO evidence_sources(case_id, source_kind, source_path, display_name)
             VALUES (1, 'image', 'test.E01', 'test.E01')",
            [],
        )
        .unwrap();
        let metadata = serde_json::json!({
            "category_main": "Operating System",
            "category_sub": "Windows EVTX records",
            "artifact_kind": "evtx_event_record",
            "evtx_parser": "evtx 0.12.2",
            "evtx_parser_status": "parsed",
            "evtx_source_log": "Security.evtx",
            "evtx_record_id": 42,
            "evtx_logged_utc": "2026-07-28T18:38:02.000Z",
            "evtx_event_id": 4624,
            "evtx_event_title": "Successful logon",
            "evtx_level": "Information",
            "evtx_provider": "Microsoft-Windows-Security-Auditing",
            "evtx_channel": "Security",
            "evtx_computer": "LAB-PC",
            "evtx_user": "Alice, Examiner",
            "evtx_fields": {"IpAddress": "10.0.0.5", "TargetUserName": "alice"},
            "evtxecmd_fields": {"LogonType": 3, "TargetUserName": "external-value"},
            "evtx_event_data": {"Data": "preserved"},
            "source_path_exact": "Windows/System32/winevt/Logs/Security.evtx",
            "windows_artifact_source_entry_id": 9
        });
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (1, 1, '/Windows Artifacts/9/evtx/42.record',
                       'Successful logon', 'record', ?1)",
            [metadata.to_string()],
        )
        .unwrap();
        let entry_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content, content_encoding
             ) VALUES (?1, 'kdft-windows-artifacts-v2', 0, 'record', ?2, 'utf-8')",
            params![entry_id, br#"{"raw":"event"}"#.as_slice()],
        )
        .unwrap();
        drop(conn);

        let destination = temp.join("Windows_Event_Logs.csv");
        let cancel = AtomicBool::new(false);
        let mut progress = Vec::new();
        let result = NativeEvtxExportService::export_normalized_csv_prepared_with_progress(
            &case_path,
            &destination,
            &EvtxCsvExportOptions {
                evidence_id: None,
                include_raw_rendered_json: true,
            },
            &cancel,
            |update| progress.push(update.rows_exported),
        )
        .unwrap();
        assert_eq!(result.rows_exported, 1);
        assert_eq!(result.source_logs, 1);
        assert_eq!(result.incomplete_rows, 0);
        assert!(result.manifest_path.exists());
        let csv = fs::read_to_string(&destination).unwrap();
        assert!(csv.starts_with('\u{feff}'));
        assert_eq!(
            csv.lines().next().unwrap().matches(',').count(),
            EVTX_CSV_HEADERS.len() - 1
        );
        assert!(csv.contains("\"Alice, Examiner\""));
        assert!(csv.contains("IpAddress=10.0.0.5"));
        assert!(csv.contains("LogonType=3"));
        assert!(csv.contains("TargetUserName=alice"));
        assert!(csv.contains("\"\"raw\"\""));
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&result.manifest_path).unwrap()).unwrap();
        assert_eq!(manifest["schema"], "kdft.evtx.normalized.v1");
        assert_eq!(manifest["rows_exported"], 1);
        assert_eq!(manifest["source_log_names"][0], "Security.evtx");
        assert_eq!(progress, vec![0, 1]);

        cancel.store(false, Ordering::Relaxed);
        let cancelled_destination = temp.join("cancelled.csv");
        let error = NativeEvtxExportService::export_normalized_csv_prepared_with_progress(
            &case_path,
            &cancelled_destination,
            &EvtxCsvExportOptions::default(),
            &cancel,
            |update| {
                if update.rows_exported == 0 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert!(!cancelled_destination.exists());
        assert!(!temp.join("cancelled.csv.manifest.json").exists());
        fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn export_query_uses_catalog_index_and_skips_raw_segments_by_default() {
        let temp = std::env::temp_dir().join(format!(
            "kdft-evtx-plan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let case_path = temp.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "EVTX plan test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .unwrap();
        let conn = kdft_case::open_existing_case(&case_path).unwrap();
        let export_sql = evtx_export_sql(false, false);
        assert!(!export_sql.contains("segment.content"));
        let explain_sql = format!("EXPLAIN QUERY PLAN {export_sql}");
        let details = conn
            .prepare(&explain_sql)
            .unwrap()
            .query_map([1_i64], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| { detail.contains("ix_filesystem_entries_artifact_catalog_all") }),
            "EVTX export must seek the artifact catalog index: {details:?}"
        );
        // Chronological examiner order is applied only after the catalog
        // index has reduced the input from the whole filesystem inventory to
        // the EVTX category. A bounded temporary sort of that result set is
        // intentional and preserves deterministic EZ/EvtxECmd-style order.
        drop(conn);
        fs::remove_dir_all(temp).unwrap();
    }
}
