#![forbid(unsafe_code)]

//! Read-only parser-specific CSV export for Collected Triage evidence.
//!
//! Exports normalized KDFT entries and parser-specific CSV files while
//! preserving original relative paths and collected-host provenance in every row.

use crate::evtx::{EvtxCsvExport, EvtxCsvExportOptions, NativeEvtxExportService};
use crate::registry::{NativeRegistryExportService, RegistryCsvExport, RegistryCsvExportOptions};
use anyhow::{Context, Result};
use kdft_case::{active_case_id, open_existing_case, AtomicOutput};
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectedTriageCsvBundleExport {
    pub output_dir: PathBuf,
    pub manifest_csv: PathBuf,
    pub manifest_rows: u64,
    pub evtx_export: Option<EvtxCsvExport>,
    pub registry_export: Option<RegistryCsvExport>,
    pub windows_artifacts_csv: PathBuf,
    pub windows_artifacts_rows: u64,
    pub browser_activity_csv: PathBuf,
    pub browser_activity_rows: u64,
    pub provenance_index_csv: PathBuf,
    pub provenance_index_rows: u64,
}

pub struct NativeCollectedTriageExportService;

impl NativeCollectedTriageExportService {
    /// Exports parser-specific CSVs for a processed collected triage evidence
    /// source into `output_dir` without modifying the case or evidence.
    pub fn export_bundle_csvs(
        case_path: &Path,
        evidence_id: i64,
        output_dir: &Path,
    ) -> Result<CollectedTriageCsvBundleExport> {
        std::fs::create_dir_all(output_dir).with_context(|| {
            format!(
                "creating triage CSV export directory {}",
                output_dir.display()
            )
        })?;

        let manifest_csv = output_dir.join("triage_manifest.csv");
        let windows_artifacts_csv = output_dir.join("windows_artifacts.csv");
        let browser_activity_csv = output_dir.join("browser_activity.csv");
        let provenance_index_csv = output_dir.join("triage_provenance_index.csv");

        let mut conn = open_existing_case(case_path).with_context(|| {
            format!("opening case {} for triage CSV export", case_path.display())
        })?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let case_id = active_case_id(&tx)?;

        // 1. Export triage_manifest.csv (selected + unsupported/skipped candidates)
        let manifest_rows = {
            let mut out = AtomicOutput::create(&manifest_csv)?;
            out.write_all(b"\xEF\xBB\xBF")?;
            write_csv_row(
                &mut out,
                &[
                    "collected_host",
                    "collected_host_source",
                    "triage_bundle_layout",
                    "triage_bundle_confidence",
                    "relative_source_path",
                    "parser_family",
                    "status",
                    "size_bytes",
                    "reason_selected",
                    "unsupported_or_skipped_reason",
                    "provenance",
                    "duplicate_of",
                    "companion_logs",
                ],
            )?;

            let mut stmt = tx.prepare(
                "SELECT size_bytes, metadata_json
                 FROM filesystem_entries
                 WHERE case_id = ?1 AND evidence_id = ?2
                   AND json_valid(metadata_json) = 1
                   AND json_extract(metadata_json, '$.artifact_kind') IN (
                       'collected_triage_candidate',
                       'triage_unsupported_candidate'
                   )
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![case_id, evidence_id])?;
            let mut count = 0_u64;
            while let Some(row) = rows.next()? {
                let size: Option<i64> = row.get(0)?;
                let raw_json: String = row.get(1)?;
                let Ok(v) = serde_json::from_str::<Value>(&raw_json) else {
                    continue;
                };
                let status = v
                    .get("triage_status")
                    .and_then(Value::as_str)
                    .unwrap_or("selected");
                let companion_logs = v
                    .get("triage_companion_transaction_logs")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default();
                write_csv_row(
                    &mut out,
                    &[
                        str_field(&v, "collected_host"),
                        str_field(&v, "collected_host_source"),
                        str_field(&v, "triage_bundle_layout"),
                        str_field(&v, "triage_bundle_confidence"),
                        str_field(&v, "local_relative_path"),
                        str_field(&v, "triage_parser_family"),
                        status,
                        &size.unwrap_or(0).to_string(),
                        str_field(&v, "triage_selection_reason"),
                        str_field(&v, "unsupported_or_skipped_reason"),
                        str_field(&v, "triage_provenance"),
                        str_field(&v, "triage_duplicate_of"),
                        &companion_logs,
                    ],
                )?;
                count += 1;
            }
            drop(rows);
            drop(stmt);
            out.commit()?;
            count
        };

        // 2. Export windows_artifacts.csv (Prefetch, LNK, Jump List, Scheduled Tasks, SRUM, Identity)
        let windows_artifacts_rows = {
            let mut out = AtomicOutput::create(&windows_artifacts_csv)?;
            out.write_all(b"\xEF\xBB\xBF")?;
            write_csv_row(
                &mut out,
                &[
                    "collected_host",
                    "triage_bundle_layout",
                    "relative_source_path",
                    "artifact_kind",
                    "timestamp_utc",
                    "name",
                    "logical_path",
                    "summary",
                ],
            )?;

            let mut stmt = tx.prepare(
                "SELECT logical_path, name, metadata_json
                 FROM filesystem_entries
                 WHERE case_id = ?1 AND evidence_id = ?2
                   AND json_valid(metadata_json) = 1
                   AND (
                       json_extract(metadata_json, '$.windows_artifact_derived') = 1
                       OR json_extract(metadata_json, '$.artifact_kind') IN (
                           'windows_prefetch',
                           'windows_prefetch_record',
                           'windows_lnk',
                           'windows_shell_link_record',
                           'windows_jump_list',
                           'windows_jump_list_record',
                           'windows_scheduled_task',
                           'windows_srum_database',
                           'windows_srum_record',
                           'windows_local_account',
                           'windows_user_profile'
                       )
                   )
                   AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '') != 'windows_evtx_event'
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![case_id, evidence_id])?;
            let mut count = 0_u64;
            while let Some(row) = rows.next()? {
                let logical_path: String = row.get(0)?;
                let name: String = row.get(1)?;
                let raw_json: String = row.get(2)?;
                let Ok(v) = serde_json::from_str::<Value>(&raw_json) else {
                    continue;
                };
                let timestamp = first_str(
                    &v,
                    &[
                        "artifact_time_utc",
                        "last_run_utc",
                        "modified_utc",
                        "created_utc",
                        "last_write_utc",
                    ],
                );
                let summary = first_str(
                    &v,
                    &[
                        "target_path",
                        "executable_name",
                        "task_command",
                        "summary",
                        "parser_note",
                        "username",
                    ],
                );
                write_csv_row(
                    &mut out,
                    &[
                        str_field(&v, "collected_host"),
                        str_field(&v, "triage_bundle_layout"),
                        relative_path_for_row(&v, &logical_path),
                        str_field(&v, "artifact_kind"),
                        timestamp,
                        &name,
                        &logical_path,
                        summary,
                    ],
                )?;
                count += 1;
            }
            drop(rows);
            drop(stmt);
            out.commit()?;
            count
        };

        // 3. Export browser_activity.csv
        let browser_activity_rows = {
            let mut out = AtomicOutput::create(&browser_activity_csv)?;
            out.write_all(b"\xEF\xBB\xBF")?;
            write_csv_row(
                &mut out,
                &[
                    "collected_host",
                    "triage_bundle_layout",
                    "relative_source_path",
                    "artifact_kind",
                    "timestamp_utc",
                    "name",
                    "url",
                    "title",
                    "logical_path",
                ],
            )?;

            let mut stmt = tx.prepare(
                "SELECT logical_path, name, metadata_json
                 FROM filesystem_entries
                 WHERE case_id = ?1 AND evidence_id = ?2
                   AND json_valid(metadata_json) = 1
                   AND (
                       json_extract(metadata_json, '$.browser_artifact_derived') = 1
                       OR json_extract(metadata_json, '$.artifact_kind') LIKE 'browser_%'
                   )
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![case_id, evidence_id])?;
            let mut count = 0_u64;
            while let Some(row) = rows.next()? {
                let logical_path: String = row.get(0)?;
                let name: String = row.get(1)?;
                let raw_json: String = row.get(2)?;
                let Ok(v) = serde_json::from_str::<Value>(&raw_json) else {
                    continue;
                };
                let timestamp = first_str(
                    &v,
                    &[
                        "visit_time_utc",
                        "artifact_time_utc",
                        "last_visit_utc",
                        "created_utc",
                    ],
                );
                write_csv_row(
                    &mut out,
                    &[
                        str_field(&v, "collected_host"),
                        str_field(&v, "triage_bundle_layout"),
                        relative_path_for_row(&v, &logical_path),
                        str_field(&v, "artifact_kind"),
                        timestamp,
                        &name,
                        str_field(&v, "url"),
                        str_field(&v, "title"),
                        &logical_path,
                    ],
                )?;
                count += 1;
            }
            drop(rows);
            drop(stmt);
            out.commit()?;
            count
        };

        // 4. Export triage_provenance_index.csv covering all normalized KDFT rows
        //    so every derived artifact row is explicitly paired with collected_host
        //    and relative_source_path.
        let provenance_index_rows = {
            let mut out = AtomicOutput::create(&provenance_index_csv)?;
            out.write_all(b"\xEF\xBB\xBF")?;
            write_csv_row(
                &mut out,
                &[
                    "collected_host",
                    "collected_host_source",
                    "triage_bundle_layout",
                    "triage_bundle_confidence",
                    "relative_source_path",
                    "artifact_kind",
                    "name",
                    "logical_path",
                    "timestamp_utc",
                ],
            )?;

            let mut stmt = tx.prepare(
                "SELECT logical_path, name, metadata_json
                 FROM filesystem_entries
                 WHERE case_id = ?1 AND evidence_id = ?2
                   AND json_valid(metadata_json) = 1
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query(params![case_id, evidence_id])?;
            let mut count = 0_u64;
            while let Some(row) = rows.next()? {
                let logical_path: String = row.get(0)?;
                let name: String = row.get(1)?;
                let raw_json: String = row.get(2)?;
                let Ok(v) = serde_json::from_str::<Value>(&raw_json) else {
                    continue;
                };
                let timestamp = first_str(
                    &v,
                    &[
                        "artifact_time_utc",
                        "event_time_utc",
                        "visit_time_utc",
                        "last_run_utc",
                        "registry_key_last_write_utc",
                        "modified_utc",
                    ],
                );
                write_csv_row(
                    &mut out,
                    &[
                        str_field(&v, "collected_host"),
                        str_field(&v, "collected_host_source"),
                        str_field(&v, "triage_bundle_layout"),
                        str_field(&v, "triage_bundle_confidence"),
                        relative_path_for_row(&v, &logical_path),
                        str_field(&v, "artifact_kind"),
                        &name,
                        &logical_path,
                        timestamp,
                    ],
                )?;
                count += 1;
            }
            drop(rows);
            drop(stmt);
            out.commit()?;
            count
        };

        let has_evtx: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entries
             WHERE case_id = ?1 AND evidence_id = ?2
               AND json_valid(metadata_json) = 1
               AND json_extract(metadata_json, '$.artifact_kind') = 'windows_evtx_event'",
            params![case_id, evidence_id],
            |r| r.get(0),
        )?;
        let has_registry: i64 = tx.query_row(
            "SELECT COUNT(*) FROM filesystem_entries
             WHERE case_id = ?1 AND evidence_id = ?2
               AND json_valid(metadata_json) = 1
               AND json_extract(metadata_json, '$.windows_registry_derived') = 1",
            params![case_id, evidence_id],
            |r| r.get(0),
        )?;
        drop(tx);
        drop(conn);

        // 5. Reuse existing normalized EVTX and Registry CSV exporters
        let evtx_export = if has_evtx > 0 {
            Some(NativeEvtxExportService::export_normalized_csv(
                case_path,
                &output_dir.join("evtx_events.csv"),
                &EvtxCsvExportOptions {
                    evidence_id: Some(evidence_id),
                    include_raw_rendered_json: false,
                },
            )?)
        } else {
            None
        };

        let registry_export = if has_registry > 0 {
            Some(NativeRegistryExportService::export_normalized_csv(
                case_path,
                &output_dir.join("registry_artifacts.csv"),
                &RegistryCsvExportOptions {
                    evidence_id: Some(evidence_id),
                    include_raw_metadata_json: false,
                },
            )?)
        } else {
            None
        };

        Ok(CollectedTriageCsvBundleExport {
            output_dir: output_dir.to_path_buf(),
            manifest_csv,
            manifest_rows,
            evtx_export,
            registry_export,
            windows_artifacts_csv,
            windows_artifacts_rows,
            browser_activity_csv,
            browser_activity_rows,
            provenance_index_csv,
            provenance_index_rows,
        })
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn first_str<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    for key in keys {
        if let Some(s) = v.get(*key).and_then(Value::as_str) {
            if !s.is_empty() {
                return s;
            }
        }
    }
    ""
}

fn relative_path_for_row<'a>(v: &'a Value, logical_path: &'a str) -> &'a str {
    let from_meta = first_str(
        v,
        &[
            "local_relative_path",
            "source_path_exact",
            "source_artifact_path_exact",
            "source_artifact_path",
            "registry_hive_path",
            "evtx_source_log",
        ],
    );
    if !from_meta.is_empty() {
        from_meta.trim_start_matches('/')
    } else {
        logical_path.trim_start_matches('/')
    }
}

fn write_csv_row(writer: &mut impl Write, fields: &[&str]) -> Result<()> {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            writer.write_all(b",")?;
        }
        let needs_quote = field.contains(',')
            || field.contains('"')
            || field.contains('\n')
            || field.contains('\r');
        if needs_quote {
            writer.write_all(b"\"")?;
            for ch in field.chars() {
                if ch == '"' {
                    writer.write_all(b"\"\"")?;
                } else {
                    let mut buf = [0u8; 4];
                    writer.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
                }
            }
            writer.write_all(b"\"")?;
        } else {
            writer.write_all(field.as_bytes())?;
        }
    }
    writer.write_all(b"\r\n")?;
    Ok(())
}
