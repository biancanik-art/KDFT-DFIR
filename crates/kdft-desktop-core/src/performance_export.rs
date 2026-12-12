#![forbid(unsafe_code)]

//! Read-only processing performance summary and JSON / CSV export.
//!
//! Reads persisted `evidence_jobs`, `processing_plans`, and
//! `processor_executions` strictly read-only without modifying the case or
//! touching any evidence source.

use crate::processing::{NativeProcessingService, ProcessorExecutionRecord};
use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use kdft_case::AtomicOutput;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PERFORMANCE_SUMMARY_SCHEMA: &str = "kdft.processing.performance-summary.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagePerformanceSummary {
    pub stage_index: u32,
    pub processor_name: String,
    pub status: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub elapsed_ms: u64,
    pub candidates_discovered: usize,
    pub candidates_completed: usize,
    pub candidates_partial: usize,
    pub candidates_failed: usize,
    pub candidates_skipped: usize,
    pub rows_produced: usize,
    pub bytes_read: u64,
    pub current_rate_per_sec: Option<f64>,
    pub last_terminal_progress_at: Option<String>,
    pub blocking_candidate_class: Option<String>,
    pub stall_status: String,
}

impl From<ProcessorExecutionRecord> for StagePerformanceSummary {
    fn from(rec: ProcessorExecutionRecord) -> Self {
        Self {
            stage_index: rec.stage_index,
            processor_name: rec.processor_name,
            status: rec.status,
            started_at: rec.started_at,
            completed_at: rec.completed_at,
            elapsed_ms: rec.elapsed_ms,
            candidates_discovered: rec.items_discovered,
            candidates_completed: rec.candidates_completed,
            candidates_partial: rec.candidates_partial,
            candidates_failed: rec.candidates_failed,
            candidates_skipped: rec.candidates_skipped,
            rows_produced: rec.rows_produced,
            bytes_read: rec.bytes_read,
            current_rate_per_sec: rec.current_rate_per_sec,
            last_terminal_progress_at: rec.last_terminal_progress_at,
            blocking_candidate_class: rec.blocking_candidate_class,
            stall_status: if rec.stall_status.is_empty() {
                "healthy".to_string()
            } else {
                rec.stall_status
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobPerformanceSummary {
    pub schema: String,
    pub exported_at_utc: String,
    pub case_path: String,
    pub job_id: i64,
    pub evidence_id: i64,
    pub evidence_name: String,
    pub job_type: String,
    pub preset_name: Option<String>,
    pub status: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub total_elapsed_ms: u64,
    pub total_candidates_discovered: usize,
    pub total_candidates_completed: usize,
    pub total_candidates_partial: usize,
    pub total_candidates_failed: usize,
    pub total_candidates_skipped: usize,
    pub total_rows_produced: usize,
    pub total_bytes_read: u64,
    pub overall_rate_per_sec: Option<f64>,
    pub stalled_stage_count: usize,
    pub stages: Vec<StagePerformanceSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceExportResult {
    pub destination: PathBuf,
    pub format: String,
    pub job_id: i64,
    pub stages_exported: usize,
    pub schema: String,
}

pub struct NativePerformanceExportService;

impl NativePerformanceExportService {
    /// Builds a read-only persisted performance summary for `job_id` (or the
    /// latest job in the case when `job_id` is `None`).
    pub fn summarize_job_performance(
        case_path: &Path,
        job_id: Option<i64>,
    ) -> Result<JobPerformanceSummary> {
        if !case_path.exists() {
            bail!("case does not exist: {}", case_path.display());
        }
        let conn = Connection::open_with_flags(
            case_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening case {} read-only", case_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;

        let (
            resolved_job_id,
            evidence_id,
            evidence_name,
            job_type,
            status,
            started_at,
            finished_at,
        ): (
            i64,
            i64,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        ) = if let Some(requested_id) = job_id {
            conn.query_row(
                "SELECT j.id, j.evidence_id, COALESCE(e.display_name, 'Evidence #' || j.evidence_id),
                        j.job_type, j.status, j.started_at, j.finished_at
                 FROM evidence_jobs j
                 LEFT JOIN evidence_sources e ON e.id = j.evidence_id
                 WHERE j.id = ?1",
                [requested_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .with_context(|| format!("job #{requested_id} not found"))?
        } else {
            conn.query_row(
                "SELECT j.id, j.evidence_id, COALESCE(e.display_name, 'Evidence #' || j.evidence_id),
                        j.job_type, j.status, j.started_at, j.finished_at
                 FROM evidence_jobs j
                 LEFT JOIN evidence_sources e ON e.id = j.evidence_id
                 ORDER BY j.id DESC
                 LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .with_context(|| "no processing jobs found in case")?
        };

        let preset_name: Option<String> = conn
            .query_row(
                "SELECT preset_name FROM processing_plans
                 WHERE evidence_id = ?1
                 ORDER BY plan_id DESC
                 LIMIT 1",
                [evidence_id],
                |r| r.get(0),
            )
            .ok();

        let stages: Vec<StagePerformanceSummary> =
            NativeProcessingService::list_processor_executions_for_job(&conn, resolved_job_id)?
                .into_iter()
                .map(StagePerformanceSummary::from)
                .collect();

        let total_elapsed_ms: u64 = stages.iter().map(|s| s.elapsed_ms).sum();
        let total_candidates_discovered: usize =
            stages.iter().map(|s| s.candidates_discovered).sum();
        let total_candidates_completed: usize = stages.iter().map(|s| s.candidates_completed).sum();
        let total_candidates_partial: usize = stages.iter().map(|s| s.candidates_partial).sum();
        let total_candidates_failed: usize = stages.iter().map(|s| s.candidates_failed).sum();
        let total_candidates_skipped: usize = stages.iter().map(|s| s.candidates_skipped).sum();
        let total_rows_produced: usize = stages.iter().map(|s| s.rows_produced).sum();
        let total_bytes_read: u64 = stages.iter().map(|s| s.bytes_read).sum();
        let total_terminal = total_candidates_completed
            .saturating_add(total_candidates_partial)
            .saturating_add(total_candidates_failed)
            .saturating_add(total_candidates_skipped);
        let overall_rate_per_sec = if total_elapsed_ms > 0 && total_terminal > 0 {
            let r = total_terminal as f64 / (total_elapsed_ms as f64 / 1_000.0);
            r.is_finite().then_some(r)
        } else {
            None
        };
        let stalled_stage_count = stages
            .iter()
            .filter(|s| s.stall_status == "no_terminal_progress")
            .count();

        Ok(JobPerformanceSummary {
            schema: PERFORMANCE_SUMMARY_SCHEMA.to_string(),
            exported_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            case_path: case_path.display().to_string(),
            job_id: resolved_job_id,
            evidence_id,
            evidence_name,
            job_type,
            preset_name,
            status,
            started_at,
            finished_at,
            total_elapsed_ms,
            total_candidates_discovered,
            total_candidates_completed,
            total_candidates_partial,
            total_candidates_failed,
            total_candidates_skipped,
            total_rows_produced,
            total_bytes_read,
            overall_rate_per_sec,
            stalled_stage_count,
            stages,
        })
    }

    /// Exports the persisted job performance summary to a new JSON file.
    pub fn export_job_performance_json(
        case_path: &Path,
        job_id: Option<i64>,
        destination: &Path,
    ) -> Result<PerformanceExportResult> {
        let summary = Self::summarize_job_performance(case_path, job_id)?;
        let json = serde_json::to_string_pretty(&summary)?;
        let mut out = AtomicOutput::create(destination)?;
        out.write_all(json.as_bytes())?;
        out.write_all(b"\n")?;
        out.commit()?;
        Ok(PerformanceExportResult {
            destination: destination.to_path_buf(),
            format: "json".to_string(),
            job_id: summary.job_id,
            stages_exported: summary.stages.len(),
            schema: summary.schema,
        })
    }

    /// Exports the persisted per-stage performance summary to a new UTF-8 BOM CSV file.
    pub fn export_job_performance_csv(
        case_path: &Path,
        job_id: Option<i64>,
        destination: &Path,
    ) -> Result<PerformanceExportResult> {
        let summary = Self::summarize_job_performance(case_path, job_id)?;
        let mut out = AtomicOutput::create(destination)?;
        out.write_all(b"\xEF\xBB\xBF")?;
        write_csv_row(
            &mut out,
            &[
                "job_id",
                "evidence_id",
                "preset_name",
                "stage_index",
                "processor_name",
                "status",
                "started_at",
                "completed_at",
                "elapsed_ms",
                "candidates_discovered",
                "candidates_completed",
                "candidates_partial",
                "candidates_failed",
                "candidates_skipped",
                "rows_produced",
                "bytes_read",
                "current_rate_per_sec",
                "last_terminal_progress_at",
                "blocking_candidate_class",
                "stall_status",
            ],
        )?;
        let preset_str = summary.preset_name.as_deref().unwrap_or("");
        for stage in &summary.stages {
            let rate = stage
                .current_rate_per_sec
                .map(|r| format!("{r:.3}"))
                .unwrap_or_default();
            write_csv_row(
                &mut out,
                &[
                    &summary.job_id.to_string(),
                    &summary.evidence_id.to_string(),
                    preset_str,
                    &stage.stage_index.to_string(),
                    &stage.processor_name,
                    &stage.status,
                    stage.started_at.as_deref().unwrap_or(""),
                    stage.completed_at.as_deref().unwrap_or(""),
                    &stage.elapsed_ms.to_string(),
                    &stage.candidates_discovered.to_string(),
                    &stage.candidates_completed.to_string(),
                    &stage.candidates_partial.to_string(),
                    &stage.candidates_failed.to_string(),
                    &stage.candidates_skipped.to_string(),
                    &stage.rows_produced.to_string(),
                    &stage.bytes_read.to_string(),
                    &rate,
                    stage.last_terminal_progress_at.as_deref().unwrap_or(""),
                    stage.blocking_candidate_class.as_deref().unwrap_or(""),
                    &stage.stall_status,
                ],
            )?;
        }
        out.commit()?;
        Ok(PerformanceExportResult {
            destination: destination.to_path_buf(),
            format: "csv".to_string(),
            job_id: summary.job_id,
            stages_exported: summary.stages.len(),
            schema: summary.schema,
        })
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
