#![forbid(unsafe_code)]

//! Progress formatting and emission honoring `--progress`, `--format`, `--quiet`,
//! and PowerShell-friendly stdout/stderr separation.

use crate::output::format::{escape_terminal_text, EffectiveProgressMode, OutputContext};
use chrono::{SecondsFormat, Utc};
use kdft_case::progress::{
    EtaStatus, JobProgressSnapshot, JobProgressState, JobProgressTracker, ProgressObserver,
    RateStatus,
};
use serde::Serialize;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Serialize)]
pub struct JsonlProgressEvent<'a> {
    pub event: &'static str,
    pub timestamp_utc: String,
    pub state: &'static str,
    pub stage: Option<&'a str>,
    pub stage_index: Option<usize>,
    pub stage_count: Option<usize>,
    pub elapsed_ms: u64,
    pub processed_items: u64,
    pub total_items: Option<u64>,
    pub item_unit: &'a str,
    pub percentage: Option<f64>,
    pub rate_per_second: Option<f64>,
    pub current_volume: Option<&'a str>,
    pub skipped_count: u64,
    pub error_count: u64,
}

pub fn cli_progress_tracker(
    evidence_id: i64,
    job_type: &str,
    output: &OutputContext,
) -> JobProgressTracker {
    let effective = output.effective_progress();
    let observer: Option<ProgressObserver> = match effective {
        EffectiveProgressMode::None => None,
        EffectiveProgressMode::PlainStdout => Some(Arc::new(|snapshot| {
            let line = escape_terminal_text(&format_cli_progress(&snapshot));
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{line}");
        })),
        EffectiveProgressMode::PlainStderr => Some(Arc::new(|snapshot| {
            let line = escape_terminal_text(&format_cli_progress(&snapshot));
            let mut err = io::stderr().lock();
            let _ = writeln!(err, "{line}");
        })),
        EffectiveProgressMode::JsonlStdout => Some(Arc::new(|snapshot| {
            if let Ok(line) = format_cli_progress_jsonl(&snapshot) {
                let mut out = io::stdout().lock();
                let _ = writeln!(out, "{line}");
            }
        })),
        EffectiveProgressMode::JsonlStderr => Some(Arc::new(|snapshot| {
            if let Ok(line) = format_cli_progress_jsonl(&snapshot) {
                let mut err = io::stderr().lock();
                let _ = writeln!(err, "{line}");
            }
        })),
    };
    JobProgressTracker::new(
        format!("cli-{job_type}-{}-{evidence_id}", std::process::id()),
        job_type,
        observer,
    )
}

pub fn persist_failed_progress(case_path: &Path, tracker: &JobProgressTracker) {
    let snapshot = tracker.snapshot();
    let Some(job_id) = snapshot.job_id else {
        return;
    };
    if let Err(error) = kdft_case::record_job_progress_summary(case_path, job_id, &snapshot) {
        eprintln!("recording failed job telemetry for job {job_id} failed: {error:#}");
    }
}

pub fn state_label(state: JobProgressState) -> &'static str {
    match state {
        JobProgressState::Active => "active",
        JobProgressState::Complete => "complete",
        JobProgressState::CompleteWithDiagnostics => "complete-with-diagnostics",
        JobProgressState::Truncated => "truncated",
        JobProgressState::Cancelled => "cancelled",
        JobProgressState::Failed => "failed",
    }
}

pub fn format_cli_progress_jsonl(progress: &JobProgressSnapshot) -> anyhow::Result<String> {
    let event = JsonlProgressEvent {
        event: "progress",
        timestamp_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        state: state_label(progress.state),
        stage: progress.stage_name.as_deref(),
        stage_index: progress.stage_index,
        stage_count: progress.stage_count,
        elapsed_ms: progress.elapsed_ms,
        processed_items: progress.processed_items,
        total_items: progress.total_items,
        item_unit: &progress.item_unit,
        percentage: progress.percentage,
        rate_per_second: progress.rate_per_second,
        current_volume: progress.current_volume.as_deref(),
        skipped_count: progress.skipped_count,
        error_count: progress.error_count,
    };
    Ok(serde_json::to_string(&event)?)
}

pub fn format_cli_progress(progress: &JobProgressSnapshot) -> String {
    let state = state_label(progress.state);
    let mut fields = vec![format!("state={state}")];
    if let Some(stage) = progress.stage_name.as_deref() {
        let position = match (progress.stage_index, progress.stage_count) {
            (Some(index), Some(count)) => format!(" ({index}/{count})"),
            (Some(index), None) => format!(" ({index})"),
            _ => String::new(),
        };
        fields.push(format!("stage={stage}{position}"));
    }
    fields.push(format!(
        "elapsed={}",
        format_cli_duration(progress.elapsed_ms)
    ));
    let processed = match progress.total_items {
        Some(total) => format!(
            "processed={}/{} {}",
            progress.processed_items, total, progress.item_unit
        ),
        None => format!(
            "processed={} {}",
            progress.processed_items, progress.item_unit
        ),
    };
    fields.push(processed);
    if let Some(percentage) = progress.percentage {
        fields.push(format!("percent={percentage:.1}%"));
    }
    if let Some(rate) = progress.rate_per_second {
        fields.push(format!("rate={rate:.1} {}/s", progress.item_unit));
    } else if progress.state == JobProgressState::Active {
        fields.push(match progress.rate_status {
            RateStatus::Calculating => "rate=calculating".to_string(),
            RateStatus::Unknown => "rate=unknown".to_string(),
            RateStatus::Available => "rate=unknown".to_string(),
        });
    }
    let eta = match progress.eta_status {
        EtaStatus::Unavailable => None,
        EtaStatus::Calculating => Some("estimated_remaining=calculating".to_string()),
        EtaStatus::Unknown => Some("estimated_remaining=unknown".to_string()),
        EtaStatus::Estimated => Some(format!(
            "estimated_remaining={}",
            format_cli_duration(progress.eta_seconds.unwrap_or(0).saturating_mul(1_000))
        )),
    };
    if let Some(eta) = eta {
        fields.push(eta);
    }
    if let Some(volume) = progress.current_volume.as_deref() {
        fields.push(format!("volume={volume}"));
    }
    if let Some(current) = progress.current_object.as_deref() {
        fields.push(format!("current={current}"));
    }
    fields.push(format!(
        "skipped={} errors={}",
        progress.skipped_count, progress.error_count
    ));
    if progress.truncation_reason_count > 0 {
        fields.push(format!(
            "truncation_reason_reports={} retained={} omitted={}",
            progress.truncation_reason_count,
            progress.truncation_reasons.len(),
            progress.truncation_reasons_omitted
        ));
        if !progress.truncation_reasons.is_empty() {
            fields.push(format!(
                "truncation_reasons={}",
                progress.truncation_reasons.join("; ")
            ));
        }
    }
    if progress.state.is_terminal() && !progress.completed_stages.is_empty() {
        fields.push(format!(
            "stage_times={}",
            progress
                .completed_stages
                .iter()
                .map(|stage| format!("{}:{}", stage.name, format_cli_duration(stage.elapsed_ms)))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    fields.join(" | ")
}

pub fn format_cli_duration(milliseconds: u64) -> String {
    let seconds = milliseconds / 1_000;
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}
