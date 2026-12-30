#![forbid(unsafe_code)]

//! Normalized Windows Registry projections and bounded CSV export.
//!
//! Registry processing persists both generic hive/key/value rows and richer
//! interpreted artifacts (UserAssist, Amcache, ShellBags, startup entries,
//! MRUs, and similar records). This module streams those persisted rows into a
//! single stable examiner-facing dataset without materializing the result set
//! in memory.

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use kdft_case::{active_case_id, open_existing_case_read_only, AtomicOutput};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::artifacts::{ArtifactExportFilters, CompiledArtifactExportFilters};

const CSV_SCHEMA: &str = "kdft.windows-registry.normalized.v1";
const DECODED_SUMMARY_MAX_CHARS: usize = 4 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryCsvExportOptions {
    pub evidence_id: Option<i64>,
    pub include_raw_metadata_json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryCsvExport {
    pub destination: PathBuf,
    pub manifest_path: PathBuf,
    pub rows_exported: u64,
    pub source_hives: u64,
    pub incomplete_rows: u64,
    pub artifact_types: Vec<String>,
    pub exported_at_utc: String,
    pub schema: String,
}

#[derive(Debug, Clone, Serialize)]
struct RegistryCsvManifest {
    schema: &'static str,
    exported_at_utc: String,
    case_path: String,
    evidence_id: Option<i64>,
    rows_exported: u64,
    source_hives: u64,
    source_hive_names: Vec<String>,
    incomplete_rows: u64,
    artifact_types: Vec<String>,
    parser_names: Vec<String>,
    include_raw_metadata_json: bool,
    filters: ArtifactExportFilters,
    decoded_summary_max_chars: usize,
    limitations: Vec<&'static str>,
}

#[derive(Debug)]
struct RegistryCsvRow {
    cells: Vec<String>,
    source_hive: String,
    artifact_type: String,
    parser_name: String,
    incomplete: bool,
}

pub struct NativeRegistryExportService;

impl NativeRegistryExportService {
    /// Export persisted native Registry parser output in a single read
    /// snapshot. Both destinations are create-new and never overwrite an
    /// examiner's prior output.
    pub fn export_normalized_csv(
        case_path: &Path,
        destination: &Path,
        options: &RegistryCsvExportOptions,
    ) -> Result<RegistryCsvExport> {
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
        options: &RegistryCsvExportOptions,
        filters: &ArtifactExportFilters,
    ) -> Result<RegistryCsvExport> {
        let manifest_path = manifest_path_for(destination)?;
        if manifest_path.exists() {
            bail!(
                "Registry export manifest already exists; choose a new CSV filename: {}",
                manifest_path.display()
            );
        }

        let mut conn = open_existing_case_read_only(case_path, 2_000).with_context(|| {
            format!(
                "opening case {} for Windows Registry CSV export",
                case_path.display()
            )
        })?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let case_id = active_case_id(&tx)?;
        let compiled_filters = CompiledArtifactExportFilters::new(filters)?;
        let mut statement = tx.prepare(
            "SELECT fe.id, fe.evidence_id, fe.logical_path, fe.name, fe.metadata_json,
                    fe.entry_kind, fe.is_deleted
               FROM filesystem_entries fe
              WHERE fe.case_id = ?1
                AND (?2 IS NULL OR fe.evidence_id = ?2)
                AND json_valid(fe.metadata_json) = 1
                AND json_extract(fe.metadata_json, '$.windows_registry_derived') = 1
              ORDER BY COALESCE(
                           json_extract(fe.metadata_json, '$.artifact_time_utc'),
                           json_extract(fe.metadata_json, '$.registry_key_last_write_utc'),
                           json_extract(fe.metadata_json, '$.userassist_last_execution_utc'),
                           json_extract(fe.metadata_json, '$.shimcache_file_last_modified_utc'),
                           ''
                       ),
                       COALESCE(json_extract(fe.metadata_json, '$.source_hive_name'), ''),
                       COALESCE(json_extract(fe.metadata_json, '$.registry_key_path'), ''),
                       COALESCE(json_extract(fe.metadata_json, '$.registry_value_name'), ''),
                       fe.id",
        )?;
        let mut rows = statement.query(rusqlite::params![case_id, options.evidence_id])?;

        let mut csv = AtomicOutput::create(destination)?;
        csv.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(&mut csv, REGISTRY_CSV_HEADERS.iter().copied())?;

        let mut rows_exported = 0_u64;
        let mut incomplete_rows = 0_u64;
        let mut source_hives = BTreeSet::<String>::new();
        let mut artifact_types = BTreeSet::<String>::new();
        let mut parser_names = BTreeSet::<String>::new();
        while let Some(row) = rows.next()? {
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let logical_path: String = row.get(2)?;
            let display_name: String = row.get(3)?;
            let metadata_text: String = row.get(4)?;
            let entry_kind: String = row.get(5)?;
            let is_deleted = row.get::<_, i64>(6)? != 0;
            let metadata: Value = serde_json::from_str(&metadata_text)
                .with_context(|| format!("decoding Registry metadata for entry {entry_id}"))?;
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
                options.include_raw_metadata_json,
            )?;
            write_csv_record(&mut csv, projected.cells.iter().map(String::as_str))?;
            rows_exported = rows_exported.saturating_add(1);
            incomplete_rows = incomplete_rows.saturating_add(u64::from(projected.incomplete));
            if !projected.source_hive.is_empty() {
                source_hives.insert(projected.source_hive);
            }
            if !projected.artifact_type.is_empty() {
                artifact_types.insert(projected.artifact_type);
            }
            if !projected.parser_name.is_empty() {
                parser_names.insert(projected.parser_name);
            }
        }
        drop(rows);
        drop(statement);
        tx.commit()?;

        let exported_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let source_hive_names = source_hives.into_iter().collect::<Vec<_>>();
        let artifact_types = artifact_types.into_iter().collect::<Vec<_>>();
        let parser_names = parser_names.into_iter().collect::<Vec<_>>();
        let manifest = RegistryCsvManifest {
            schema: CSV_SCHEMA,
            exported_at_utc: exported_at_utc.clone(),
            case_path: case_path.display().to_string(),
            evidence_id: options.evidence_id,
            rows_exported,
            source_hives: u64::try_from(source_hive_names.len()).unwrap_or(u64::MAX),
            source_hive_names: source_hive_names.clone(),
            incomplete_rows,
            artifact_types: artifact_types.clone(),
            parser_names,
            include_raw_metadata_json: options.include_raw_metadata_json,
            filters: filters.clone(),
            decoded_summary_max_chars: DECODED_SUMMARY_MAX_CHARS,
            limitations: vec![
                "A Registry key LastWrite time belongs to the containing key; Windows does not record an individual value modification time.",
                "Transaction-log replay and deleted-cell recovery are not claimed unless the exported row explicitly records those capabilities.",
                "Fast targeted processing exports interpreted artifacts but may omit the generic full key/value tree; request complete Registry tree indexing when that tree is required.",
                "A CSV row proves a persisted parsed record, not completeness of the source hive or processing job.",
            ],
        };
        let mut manifest_output = AtomicOutput::create(&manifest_path)?;
        serde_json::to_writer_pretty(&mut manifest_output, &manifest)?;
        manifest_output.write_all(b"\n")?;

        manifest_output.commit()?;
        csv.commit()?;

        Ok(RegistryCsvExport {
            destination: destination.to_path_buf(),
            manifest_path,
            rows_exported,
            source_hives: u64::try_from(source_hive_names.len()).unwrap_or(u64::MAX),
            incomplete_rows,
            artifact_types,
            exported_at_utc,
            schema: CSV_SCHEMA.to_string(),
        })
    }
}

const REGISTRY_CSV_HEADERS: [&str; 27] = [
    "timestamp_utc",
    "artifact_type",
    "artifact_label",
    "category",
    "subcategory",
    "source_hive",
    "source_path",
    "key_path",
    "value_name",
    "value_type",
    "value_data",
    "decoded_summary",
    "decoded_fields_json",
    "key_last_write_utc",
    "value_size_bytes",
    "key_file_relative_offset",
    "value_file_relative_offset",
    "offset_basis",
    "parser",
    "structured_source",
    "deleted_recovery",
    "source_entry_id",
    "source_job_id",
    "evidence_id",
    "entry_id",
    "logical_path",
    "raw_metadata_json",
];

fn project_row(
    entry_id: i64,
    evidence_id: i64,
    logical_path: &str,
    display_name: &str,
    metadata: &Value,
    include_raw_metadata_json: bool,
) -> Result<RegistryCsvRow> {
    let object = metadata
        .as_object()
        .with_context(|| format!("Registry entry {entry_id} metadata is not an object"))?;
    let artifact_type = value_text(object.get("artifact_kind"));
    let source_hive = value_text(object.get("source_hive_name"));
    let source_path = value_text(
        object
            .get("windows_registry_source_exact_path")
            .or_else(|| object.get("source_artifact_path")),
    );
    let key_path = first_text(
        object,
        &[
            "registry_key_path",
            "userassist_registry_key",
            "shellbag_registry_key",
            "startup_registry_key",
            "shimcache_registry_key",
            "amcache_key_path",
        ],
    );
    let value_name = first_text(
        object,
        &[
            "registry_value_name",
            "shimcache_registry_value",
            "startup_value_name",
        ],
    );
    let value_type = first_text(
        object,
        &[
            "registry_value_type",
            "userassist_value_type",
            "shimcache_registry_value_type",
            "startup_value_type",
        ],
    );
    let value_data = first_text(
        object,
        &[
            "registry_value_data",
            "registry_value_data_preview",
            "user_activity_value",
            "userassist_decoded_name",
            "shellbag_path",
            "startup_command",
            "shimcache_path",
            "amcache_path",
        ],
    );
    let key_last_write_utc = first_text(
        object,
        &[
            "registry_key_last_write_utc",
            "userassist_key_last_write_utc",
            "shimcache_registry_key_last_write_utc",
        ],
    );
    let timestamp_utc = first_text(
        object,
        &[
            "artifact_time_utc",
            "userassist_last_execution_utc",
            "shimcache_file_last_modified_utc",
            "registry_key_last_write_utc",
        ],
    );
    let decoded_fields = decoded_fields(object);
    let decoded_summary = decoded_summary(&decoded_fields, &value_data);
    let decoded_fields_json = serde_json::to_string(&Value::Object(decoded_fields))?;
    let parser_name = value_text(object.get("parser"));
    let incomplete = artifact_type.is_empty()
        || source_hive.is_empty()
        || source_path.is_empty()
        || matches!(artifact_type.as_str(), "registry_key" | "registry_value")
            && key_path.is_empty()
        || artifact_type == "registry_value" && value_type.is_empty();
    let raw_metadata_json = if include_raw_metadata_json {
        serde_json::to_string(metadata)?
    } else {
        String::new()
    };

    let cells = vec![
        timestamp_utc,
        artifact_type.clone(),
        display_name.to_string(),
        value_text(object.get("category_main")),
        value_text(object.get("category_sub")),
        source_hive.clone(),
        source_path,
        key_path,
        value_name,
        value_type,
        value_data,
        decoded_summary,
        decoded_fields_json,
        key_last_write_utc,
        first_text(
            object,
            &[
                "registry_value_size_bytes",
                "registry_value_data_size",
                "shimcache_registry_value_size",
            ],
        ),
        first_text(
            object,
            &["registry_key_file_relative_offset", "registry_key_offset"],
        ),
        first_text(
            object,
            &[
                "registry_value_file_relative_offset",
                "registry_value_offset",
            ],
        ),
        first_text(
            object,
            &["registry_value_offset_basis", "registry_key_offset_basis"],
        ),
        parser_name.clone(),
        value_text(object.get("structured_source")),
        value_text(object.get("registry_deleted_recovery")),
        first_text(
            object,
            &["windows_registry_source_entry_id", "source_entry_id"],
        ),
        first_text(object, &["windows_registry_source_job_id", "source_job_id"]),
        evidence_id.to_string(),
        entry_id.to_string(),
        logical_path.to_string(),
        raw_metadata_json,
    ];

    Ok(RegistryCsvRow {
        cells,
        source_hive,
        artifact_type,
        parser_name,
        incomplete,
    })
}

fn decoded_fields(object: &Map<String, Value>) -> Map<String, Value> {
    const EXCLUDED: &[&str] = &[
        "artifact_kind",
        "category_main",
        "category_sub",
        "parser",
        "structured_source",
        "windows_registry_derived",
        "windows_registry_source_entry_id",
        "windows_registry_source_exact_path",
        "windows_registry_source_job_id",
        "source_entry_id",
        "source_job_id",
        "source_artifact_path",
        "source_logical_path",
        "source_hive_name",
        "registry_key_path",
        "registry_key_last_write_utc",
        "registry_value_name",
        "registry_value_type",
        "registry_value_data",
        "registry_value_data_preview",
        "registry_value_size_bytes",
        "registry_value_data_size",
        "registry_key_file_relative_offset",
        "registry_value_file_relative_offset",
        "registry_key_offset",
        "registry_value_offset",
        "registry_key_offset_basis",
        "registry_value_offset_basis",
        "registry_key_last_write_semantics",
    ];
    let mut fields = BTreeMap::<String, Value>::new();
    for (key, value) in object {
        if !EXCLUDED.contains(&key.as_str()) && !value.is_null() {
            fields.insert(key.clone(), value.clone());
        }
    }
    fields.into_iter().collect()
}

fn decoded_summary(fields: &Map<String, Value>, primary_value: &str) -> String {
    let mut summary = String::new();
    if !primary_value.is_empty() {
        summary.push_str(primary_value);
    }
    for (key, value) in fields {
        let fragment = format!("{key}={}", value_text(Some(value)));
        let separator = usize::from(!summary.is_empty()) * 3;
        if summary
            .chars()
            .count()
            .saturating_add(separator)
            .saturating_add(fragment.chars().count())
            > DECODED_SUMMARY_MAX_CHARS
        {
            summary.push_str(" | …[summary bounded; see decoded_fields_json]");
            break;
        }
        if !summary.is_empty() {
            summary.push_str(" | ");
        }
        summary.push_str(&fragment);
    }
    summary
}

fn first_text(object: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .map(|key| value_text(object.get(*key)))
        .find(|value| !value.is_empty())
        .unwrap_or_default()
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

fn manifest_path_for(destination: &Path) -> Result<PathBuf> {
    let file_name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .context("Registry CSV destination must have a valid UTF-8 filename")?;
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
    use super::{NativeRegistryExportService, RegistryCsvExportOptions, REGISTRY_CSV_HEADERS};
    use kdft_case::{create_case, CreateCaseOptions};
    use rusqlite::params;
    use std::fs;

    #[test]
    fn exports_normalized_registry_rows_with_manifest_and_decoded_fields() {
        let temp = std::env::temp_dir().join(format!(
            "kdft-registry-csv-{}-{}",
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
                name: "Registry export test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: Some("normalized Registry CSV".to_string()),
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
        let raw_value = serde_json::json!({
            "artifact_kind": "registry_value",
            "parser": "kdft-windows-registry-artifacts-v1",
            "windows_registry_derived": true,
            "source_hive_name": "NTUSER.DAT",
            "windows_registry_source_exact_path": "/Users/Alice/NTUSER.DAT",
            "windows_registry_source_entry_id": 99,
            "windows_registry_source_job_id": 7,
            "registry_key_path": "ROOT\\Software\\Vendor, Inc.",
            "registry_key_last_write_utc": "2026-07-28T18:38:02Z",
            "registry_value_name": "Agent",
            "registry_value_type": "REG_SZ",
            "registry_value_data": "agent.exe, --quiet",
            "registry_value_data_size": 18,
            "registry_value_file_relative_offset": 4096,
            "registry_value_offset_basis": "hive-relative",
            "structured_source": true,
            "category_main": "Windows Registry",
            "category_sub": "Values"
        });
        let userassist = serde_json::json!({
            "artifact_kind": "windows_userassist_record",
            "parser": "kdft-windows-registry-artifacts-v1",
            "windows_registry_derived": true,
            "source_hive_name": "NTUSER.DAT",
            "windows_registry_source_exact_path": "/Users/Alice/NTUSER.DAT",
            "windows_registry_source_entry_id": 99,
            "windows_registry_source_job_id": 7,
            "userassist_registry_key": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
            "userassist_decoded_name": "C:\\Tools\\demo.exe",
            "userassist_run_count": 4,
            "userassist_last_execution_utc": "2026-07-28T19:00:00Z",
            "artifact_time_utc": "2026-07-28T19:00:00Z",
            "structured_source": true,
            "category_main": "Program Execution",
            "category_sub": "UserAssist"
        });
        for (name, path, metadata) in [
            (
                "Agent",
                "/Windows Artifacts/Registry/99/Hive/Software/Vendor/Agent",
                raw_value,
            ),
            (
                "C:\\Tools\\demo.exe",
                "/Windows Artifacts/Registry/99/userassist/0001.record",
                userassist,
            ),
        ] {
            conn.execute(
                "INSERT INTO filesystem_entries(
                    case_id, evidence_id, logical_path, name, entry_kind, metadata_json
                 ) VALUES (1, 1, ?1, ?2, 'record', ?3)",
                params![path, name, metadata.to_string()],
            )
            .unwrap();
        }
        drop(conn);

        let destination = temp.join("Windows_Registry.csv");
        let export = NativeRegistryExportService::export_normalized_csv(
            &case_path,
            &destination,
            &RegistryCsvExportOptions::default(),
        )
        .unwrap();
        assert_eq!(export.rows_exported, 2);
        assert_eq!(export.source_hives, 1);
        assert_eq!(export.incomplete_rows, 0);
        assert!(export
            .artifact_types
            .contains(&"registry_value".to_string()));
        assert!(export
            .artifact_types
            .contains(&"windows_userassist_record".to_string()));

        let bytes = fs::read(&destination).unwrap();
        assert!(bytes.starts_with(b"\xEF\xBB\xBF"));
        let csv = String::from_utf8_lossy(&bytes);
        assert!(csv.contains("\"timestamp_utc\",\"artifact_type\""));
        assert!(csv.contains("\"ROOT\\Software\\Vendor, Inc.\""));
        assert!(csv.contains("\"agent.exe, --quiet\""));
        assert!(csv.contains("\"userassist_run_count\""));
        assert!(!csv.contains("\"raw_metadata_json\",\"{"));
        assert_eq!(REGISTRY_CSV_HEADERS.len(), 27);

        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&export.manifest_path).unwrap()).unwrap();
        assert_eq!(manifest["schema"], "kdft.windows-registry.normalized.v1");
        assert_eq!(manifest["rows_exported"], 2);
        assert_eq!(manifest["source_hives"], 1);
        assert_eq!(manifest["include_raw_metadata_json"], false);

        let _ = fs::remove_dir_all(temp);
    }
}
