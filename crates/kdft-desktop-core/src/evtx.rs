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
use rusqlite::{
    params_from_iter, types::Value as SqlValue, Connection, OpenFlags, OptionalExtension,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::artifacts::{ArtifactExportFilters, CompiledArtifactExportFilters};

const CSV_SCHEMA: &str = "kdft.evtx.normalized.v1";
const PAYLOAD_SUMMARY_MAX_CHARS: usize = 32 * 1024;
const CSV_BUFFER_CAPACITY: usize = 256 * 1024;
const EVTX_RENDERED_JSON_SQL: &str = "SELECT segment.content
    FROM filesystem_entry_text_segments segment
    WHERE segment.entry_id = ?1
      AND (?2 = 0
           OR segment.parser_name LIKE 'evtx %'
           OR segment.parser_name LIKE 'kdft-windows-artifacts-v%')
    ORDER BY CASE
                 WHEN segment.parser_name LIKE 'evtx %' THEN 0
                 WHEN segment.parser_name LIKE 'kdft-windows-artifacts-v%' THEN 1
                 ELSE 2
             END,
             segment.segment_index,
             segment.parser_name
    LIMIT 1";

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

        let export_sql = evtx_export_sql(options.evidence_id.is_some());
        let mut statement = tx.prepare(&export_sql)?;
        let mut rendered_statement = tx.prepare_cached(EVTX_RENDERED_JSON_SQL)?;
        let mut query_values = vec![SqlValue::Integer(case_id)];
        if let Some(evidence_id) = options.evidence_id {
            query_values.push(SqlValue::Integer(evidence_id));
        }
        let mut rows = statement.query(params_from_iter(query_values))?;

        // CSV escaping writes several small pieces per cell. Buffer those
        // pieces without accumulating the result set or the complete export.
        let mut csv =
            BufWriter::with_capacity(CSV_BUFFER_CAPACITY, AtomicOutput::create(destination)?);
        csv.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(&mut csv, EVTX_CSV_HEADERS.iter().copied())?;

        let mut rows_exported = 0_u64;
        let mut incomplete_rows = 0_u64;
        let mut source_logs = BTreeSet::<String>::new();
        let mut parser_names = BTreeSet::<String>::new();
        on_progress(EvtxCsvExportProgress { rows_exported });
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("EVTX CSV export cancelled after {rows_exported} row(s)");
            }
            let Some(row) = rows.next()? else {
                break;
            };
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let logical_path: String = row.get(2)?;
            let display_name: String = row.get(3)?;
            let metadata_text: String = row.get(4)?;
            let entry_kind: String = row.get(5)?;
            let is_deleted = row.get::<_, i64>(6)? != 0;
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
            // Image/collected ingestion stores complete EventData/UserData in
            // the native rendered segment rather than duplicating it in every
            // metadata object. Read that segment only after filtering, and do
            // not carry its BLOB through the chronological SQLite temp sort.
            let needs_payload_fallback = metadata.get("evtx_event_data").is_none()
                || metadata.get("evtx_user_data").is_none();
            let rendered_bytes: Option<Vec<u8>> =
                if options.include_raw_rendered_json || needs_payload_fallback {
                    // A missing native representation is not permission to
                    // present an adapter's JSON as the native event payload.
                    let native_only = metadata.get("artifact_kind").and_then(Value::as_str)
                        == Some("evtx_event_record");
                    rendered_statement
                        .query_row(rusqlite::params![entry_id, native_only], |row| row.get(0))
                        .optional()?
                } else {
                    None
                };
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
        drop(rendered_statement);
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
        // Surface buffered write failures before publishing either output.
        // AtomicOutput still owns syncing and no-replace publication; on any
        // earlier return its unpublished temporary file is discarded.
        csv.flush().context("flushing buffered EVTX CSV output")?;
        let csv = csv
            .into_inner()
            .map_err(|error| error.into_error())
            .context("finishing buffered EVTX CSV output")?;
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

fn evtx_export_sql(evidence_scoped: bool) -> String {
    let evidence_filter = if evidence_scoped {
        "AND fe.evidence_id = ?2"
    } else {
        ""
    };
    format!(
        "SELECT fe.id, fe.evidence_id, fe.logical_path, fe.name, fe.metadata_json,
                fe.entry_kind, fe.is_deleted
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
            AND json_extract(fe.metadata_json, '$.artifact_kind') = 'evtx_event_record'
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
    let rendered_record: Option<Value> = if object.get("evtx_event_data").is_none()
        || object.get("evtx_user_data").is_none()
    {
        rendered_bytes
            .map(serde_json::from_slice)
            .transpose()
            .with_context(|| format!("decoding stored rendered EVTX JSON for entry {entry_id}"))?
    } else {
        None
    };
    let rendered_event = rendered_record
        .as_ref()
        .and_then(|record| record.get("Event"));
    let event_data = object
        .get("evtx_event_data")
        .or_else(|| rendered_event.and_then(|event| event.get("EventData")));
    let user_data = object
        .get("evtx_user_data")
        .or_else(|| rendered_event.and_then(|event| event.get("UserData")));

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
        json_text(event_data),
        json_text(user_data),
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
    use super::{
        evtx_export_sql, project_row, write_csv_record, EvtxCsvExportOptions,
        NativeEvtxExportService, CSV_BUFFER_CAPACITY, EVTX_CSV_HEADERS, EVTX_RENDERED_JSON_SQL,
    };
    use kdft_case::{create_case, CreateCaseOptions};
    use rusqlite::{params, Connection, OptionalExtension};
    use std::fs;
    use std::io::{BufWriter, Write};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    #[ignore = "requires KDFT_ACCEPTANCE_RESULT_CASE from local native EVTX acceptance"]
    fn local_native_evtx_csv_acceptance() {
        let case_path = std::path::PathBuf::from(
            std::env::var_os("KDFT_ACCEPTANCE_RESULT_CASE").expect("case path environment"),
        );
        let destination = case_path.with_file_name(format!(
            "normalized-evtx-{}.csv",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let result = NativeEvtxExportService::export_normalized_csv_prepared(
            &case_path,
            &destination,
            &EvtxCsvExportOptions::default(),
        )
        .expect("export");
        let conn = kdft_case::open_existing_case_read_only(&case_path, 2_000).unwrap();
        let expected:i64 = conn.query_row("SELECT count(*) FROM filesystem_entries WHERE json_extract(metadata_json,'$.artifact_kind')='evtx_event_record'",[],|row|row.get(0)).unwrap();
        assert_eq!(result.rows_exported, expected as u64);
        let records = csv_records(&fs::read_to_string(&destination).unwrap());
        assert_eq!(records.len(), expected as usize + 1);
        let column = |name: &str| {
            EVTX_CSV_HEADERS
                .iter()
                .position(|header| *header == name)
                .unwrap()
        };
        let mut statement = conn
            .prepare("SELECT metadata_json FROM filesystem_entries WHERE id=?1")
            .unwrap();
        for record in records.iter().skip(1) {
            let id: i64 = record[column("entry_id")].parse().unwrap();
            let metadata: String = statement.query_row([id], |row| row.get(0)).unwrap();
            let metadata: serde_json::Value = serde_json::from_str(&metadata).unwrap();
            for (header, key) in [
                ("timestamp_utc", "evtx_logged_utc"),
                ("provider", "evtx_provider"),
                ("channel", "evtx_channel"),
                ("computer", "evtx_computer"),
            ] {
                assert_eq!(
                    record[column(header)],
                    metadata[key].as_str().unwrap_or_default(),
                    "CSV field mismatch: {header}"
                );
            }
        }
        println!("Native EVTX CSV acceptance: {} rows; timestamp/provider/channel/computer values match the verified native records. Outputs retained.",result.rows_exported);
    }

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

    fn csv_records(text: &str) -> Vec<Vec<String>> {
        let mut records = Vec::new();
        let mut record = Vec::new();
        let mut field = String::new();
        let mut quoted = false;
        let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '"' if quoted && chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = !quoted,
                ',' if !quoted => record.push(std::mem::take(&mut field)),
                '\r' if !quoted => {}
                '\n' if !quoted => {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                }
                _ => field.push(ch),
            }
        }
        assert!(!quoted, "unterminated CSV field");
        assert!(
            field.is_empty() && record.is_empty(),
            "missing CSV terminator"
        );
        records
    }

    #[test]
    fn native_payload_fallback_keeps_one_row_with_adapter_segment_and_optional_raw_json() {
        let temp = std::env::temp_dir().join(format!(
            "kdft-evtx-payload-{}-{}",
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
                name: "Synthetic EVTX payload export".to_string(),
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
        conn.execute(
            "INSERT INTO evidence_sources(case_id, source_kind, source_path, display_name)
             VALUES (1, 'image', 'synthetic.E01', 'synthetic.E01')",
            [],
        )
        .unwrap();
        let metadata = serde_json::json!({
            "category_main": "Operating System",
            "category_sub": "Windows EVTX records",
            "artifact_kind": "evtx_event_record",
            "evtx_parser": "evtx 0.15.1",
            "evtx_parser_status": "parsed",
            "evtx_source_log": "Synthetic.evtx",
            "evtx_record_id": 17,
            "evtx_logged_utc": "2026-07-28T12:34:56.1234567Z",
            "evtx_event_id": 9001,
            "evtx_provider": "Synthetic-Provider",
            "evtx_provider_guid": "{SYNTHETIC}",
            "evtx_channel": "Synthetic/Operational",
            "evtx_computer": "SYNTHETIC-HOST",
            "evtx_process_id": "123",
            "evtx_thread_id": "456",
            "evtx_activity_id": "{ACTIVITY}",
            "evtx_system_user_id": "S-1-5-18",
            "evtx_fields": {"Message": "native, \"quoted\"\nsecond line"},
            "evtxecmd_fields": {"Message": "adapter-only", "AdapterField": "enriched"},
            "windows_artifact_source_entry_id": 9,
            "source_path_exact": "Windows/System32/winevt/Logs/Synthetic.evtx"
        });
        let native_record = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Synthetic-Provider"}},
                    "EventID": 9001,
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-07-28T12:34:56.1234567Z"}},
                    "Channel": "Synthetic/Operational",
                    "Computer": "SYNTHETIC-HOST"
                },
                "EventData": {"Message": "native, \"quoted\"\nsecond line", "Count": 3},
                "UserData": {"Synthetic": {"Value": "native-user-data"}}
            }
        });
        let native_json = serde_json::to_string(&native_record).unwrap();
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (1, 1, '/Windows Artifacts/9/evtx/17.record', 'Synthetic event', 'record', ?1)",
            [metadata.to_string()],
        )
        .unwrap();
        let entry_id = conn.last_insert_rowid();
        // The adapter sorts first lexically; native-first selection must be
        // explicit and must never turn two text representations into two rows.
        conn.execute(
            "INSERT INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content, content_encoding
             ) VALUES (?1, 'EvtxECmd examiner-supplied adapter', 0, 'full-json', ?2, 'utf-8')",
            params![
                entry_id,
                br#"{"Event":{"EventData":{"Message":"adapter-only"}}}"#.as_slice()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content, content_encoding
             ) VALUES (?1, 'kdft-windows-artifacts-v2', 0, 'record', ?2, 'utf-8')",
            params![entry_id, native_json.as_bytes()],
        )
        .unwrap();
        // Historical adapter-only rows may still carry the old native-event
        // category. They must not be counted as canonical native CSV events.
        for kind in ["evtx_external_record", "evtx_adapter_observation"] {
            let mut adapter_metadata = metadata.clone();
            adapter_metadata["artifact_kind"] = serde_json::json!(kind);
            adapter_metadata["canonical_event_proven"] = serde_json::json!(false);
            conn.execute(
                "INSERT INTO filesystem_entries(
                     case_id, evidence_id, logical_path, name, entry_kind, metadata_json
                 ) VALUES (1, 1, ?1, 'Unmatched synthetic adapter row', 'record', ?2)",
                params![
                    format!("/Synthetic/{kind}.record"),
                    adapter_metadata.to_string()
                ],
            )
            .unwrap();
        }
        drop(conn);

        for include_raw_rendered_json in [false, true] {
            let destination = temp.join(format!("payload-{include_raw_rendered_json}.csv"));
            let exported = NativeEvtxExportService::export_normalized_csv_prepared(
                &case_path,
                &destination,
                &EvtxCsvExportOptions {
                    evidence_id: Some(1),
                    include_raw_rendered_json,
                },
            )
            .unwrap();
            assert_eq!(exported.rows_exported, 1);
            assert_eq!(exported.incomplete_rows, 0);
            let csv = fs::read_to_string(&destination).unwrap();
            let records = csv_records(&csv);
            assert_eq!(records.len(), 2);
            assert_eq!(records[1].len(), EVTX_CSV_HEADERS.len());
            let cell = |header: &str| {
                let index = EVTX_CSV_HEADERS
                    .iter()
                    .position(|name| *name == header)
                    .unwrap();
                records[1][index].as_str()
            };
            assert_eq!(cell("timestamp_utc"), "2026-07-28T12:34:56.1234567Z");
            assert_eq!(cell("event_id"), "9001");
            assert_eq!(cell("provider"), "Synthetic-Provider");
            assert_eq!(cell("channel"), "Synthetic/Operational");
            assert_eq!(cell("computer"), "SYNTHETIC-HOST");
            assert_eq!(cell("process_id"), "123");
            assert_eq!(cell("thread_id"), "456");
            assert_eq!(cell("activity_id"), "{ACTIVITY}");
            assert_eq!(cell("system_user_id"), "S-1-5-18");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(cell("event_data_json")).unwrap(),
                native_record["Event"]["EventData"]
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(cell("user_data_json")).unwrap(),
                native_record["Event"]["UserData"]
            );
            assert_eq!(
                cell("raw_rendered_json"),
                if include_raw_rendered_json {
                    &native_json
                } else {
                    ""
                }
            );
            assert!(!csv.contains("adapter-only"));
            let manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(&exported.manifest_path).unwrap()).unwrap();
            assert_eq!(
                manifest["include_raw_rendered_json"],
                include_raw_rendered_json
            );
        }

        let destination = temp.join("cancel-after-row.csv");
        let cancel = AtomicBool::new(false);
        let error = NativeEvtxExportService::export_normalized_csv_prepared_with_progress(
            &case_path,
            &destination,
            &EvtxCsvExportOptions::default(),
            &cancel,
            |progress| {
                if progress.rows_exported > 0 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert!(!destination.exists());
        assert!(!temp.join("cancel-after-row.csv.manifest.json").exists());
        assert!(fs::read_dir(&temp).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".kdft-output-")
        }));
        fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn persisted_payload_values_and_nulls_remain_authoritative() {
        let mut metadata = serde_json::json!({
            "evtx_parser_status": "parsed",
            "evtx_event_data": {"Value": "persisted"}
        });
        let rendered =
            br#"{"Event":{"EventData":{"Value":"rendered"},"UserData":{"Value":"rendered"}}}"#;
        let projected = project_row(
            1,
            1,
            "/synthetic.record",
            "Synthetic",
            &metadata,
            Some(rendered),
            false,
        )
        .unwrap();
        assert_eq!(projected.cells[24], r#"{"Value":"persisted"}"#);
        assert_eq!(projected.cells[25], r#"{"Value":"rendered"}"#);
        assert_eq!(projected.cells[33], "");

        metadata["evtx_user_data"] = serde_json::Value::Null;
        let projected = project_row(
            1,
            1,
            "/synthetic.record",
            "Synthetic",
            &metadata,
            Some(rendered),
            false,
        )
        .unwrap();
        assert_eq!(projected.cells[24], r#"{"Value":"persisted"}"#);
        assert_eq!(projected.cells[25], "");
        assert_eq!(projected.cells[33], "");
    }

    #[test]
    fn missing_native_segment_does_not_substitute_adapter_payload() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE filesystem_entry_text_segments(
                 entry_id INTEGER, parser_name TEXT, segment_index INTEGER, content BLOB
             );
             INSERT INTO filesystem_entry_text_segments VALUES(
                 1, 'EvtxECmd examiner-supplied adapter', 0, x'7B7D'
             );",
        )
        .unwrap();
        let mut statement = conn.prepare(EVTX_RENDERED_JSON_SQL).unwrap();
        let native: Option<Vec<u8>> = statement
            .query_row(params![1, true], |row| row.get(0))
            .optional()
            .unwrap();
        assert!(native.is_none());
        let external: Option<Vec<u8>> = statement
            .query_row(params![1, false], |row| row.get(0))
            .optional()
            .unwrap();
        assert_eq!(external.as_deref(), Some(b"{}".as_slice()));
    }

    #[test]
    fn bounded_buffer_combines_small_csv_writes() {
        #[derive(Debug, Default)]
        struct CountingWriter {
            writes: usize,
            bytes: Vec<u8>,
        }
        impl Write for CountingWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut buffered = BufWriter::with_capacity(CSV_BUFFER_CAPACITY, CountingWriter::default());
        for _ in 0..2048 {
            write_csv_record(&mut buffered, ["synthetic", "quoted \"value\"", "payload"]).unwrap();
        }
        buffered.flush().unwrap();
        let writer = buffered.into_inner().unwrap();
        assert!(
            writer.writes < 4,
            "small cells should be combined into bounded writes"
        );
        assert_eq!(
            csv_records(std::str::from_utf8(&writer.bytes).unwrap()).len(),
            2048
        );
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
        let export_sql = evtx_export_sql(false);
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
        let segment_details = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {EVTX_RENDERED_JSON_SQL}"))
            .unwrap()
            .query_map(params![1, true], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            segment_details
                .iter()
                .any(|detail| detail.contains("SEARCH segment") && detail.contains("entry_id=?")),
            "Payload fallback must seek one entry's text segments: {segment_details:?}"
        );
        // Chronological examiner order is applied only after the catalog
        // index has reduced the input from the whole filesystem inventory to
        // the EVTX category. A bounded temporary sort of that result set is
        // intentional and preserves deterministic EZ/EvtxECmd-style order.
        drop(conn);
        fs::remove_dir_all(temp).unwrap();
    }
}
