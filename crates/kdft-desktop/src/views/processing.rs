#![forbid(unsafe_code)]

//! Processing monitor view.
//!
//! Provides live multi-stage processing progress, stage indicators, cancellation,
//! and truthful terminal states (Complete, Partial, Truncated, Cancelled, Failed).

use eframe::egui::{self, Color32, ProgressBar, RichText};
use kdft_desktop_core::{
    JobProgressSnapshot, ProcessEvidenceSummary, ProcessingJobRecord, ProcessorCoverageRecord,
    StageStallStatus,
};

use crate::app::format_elapsed;

/// Pure examiner-facing progress projection for the active stage.
///
/// Prevents the prior defect where an unlimited stage (`total_items == None`)
/// displayed a misleading "0%" progress bar for hours even while terminal
/// candidates or prior coverage rows existed.
#[derive(Debug, Clone, PartialEq)]
pub struct StageProgressDisplay {
    pub fraction: f32,
    pub show_percentage: bool,
    pub text: String,
    pub stall_banner: Option<(StageStallStatus, String)>,
}

pub fn format_stage_progress_display(snap: &JobProgressSnapshot) -> StageProgressDisplay {
    let (fraction, show_percentage, text) = match snap.total_items {
        Some(0) => (1.0, true, format!("0 / 0 {} (100.0%)", snap.item_unit)),
        Some(total) => {
            let pct = snap.percentage.unwrap_or_else(|| {
                ((snap.processed_items as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
            });
            (
                (pct as f32 / 100.0).clamp(0.0, 1.0),
                true,
                format!(
                    "{} / {} {} ({:.1}%)",
                    snap.processed_items, total, snap.item_unit, pct
                ),
            )
        }
        None => {
            // Unknown total: NEVER display a misleading "0%" progress bar.
            let label = if snap.processed_items > 0 {
                format!(
                    "{} {} completed (total discovering)",
                    snap.processed_items, snap.item_unit
                )
            } else if snap.stage_bytes_read > 0 {
                format!(
                    "Reading source ({} bytes read; discovering {})",
                    snap.stage_bytes_read, snap.item_unit
                )
            } else {
                format!("Initializing stage (0 {} completed yet)", snap.item_unit)
            };
            // Keep a modest animated activity fill when active work is moving so
            // the bar never impersonates a frozen 0% determinate completion.
            let fill = if snap.processed_items > 0 || snap.stage_bytes_read > 0 {
                0.25
            } else {
                0.05
            };
            (fill, false, label)
        }
    };

    let stage_name = snap
        .blocking_stage
        .as_deref()
        .or(snap.stage_name.as_deref())
        .unwrap_or("Unknown stage");
    let class_name = snap
        .blocking_candidate_class
        .as_deref()
        .or(snap.current_source_kind.as_deref())
        .unwrap_or("unclassified");
    let obj_suffix = snap
        .blocking_object
        .as_deref()
        .or(snap.current_object.as_deref())
        .map(|o| format!(" | Target: {o}"))
        .unwrap_or_default();

    let stall_banner = match snap.stall_status {
        StageStallStatus::Healthy => None,
        StageStallStatus::SlowValidRead => Some((
            StageStallStatus::SlowValidRead,
            format!(
                "Slow valid read (NOT stalled): Stage '{stage_name}' | Candidate class '{class_name}'{obj_suffix} | {} bytes read (last I/O {}s ago, no terminal outcome for {}s)",
                snap.stage_bytes_read,
                snap.last_recovery_io_age_ms.unwrap_or(0) / 1_000,
                snap.last_progress_age_ms / 1_000,
            ),
        )),
        StageStallStatus::NoTerminalProgress => Some((
            StageStallStatus::NoTerminalProgress,
            format!(
                "No terminal progress for {}s — Blocking Stage: '{stage_name}' | Blocking Candidate Class: '{class_name}'{obj_suffix} | No bounded read I/O for {}",
                snap.last_progress_age_ms / 1_000,
                snap.last_recovery_io_age_ms
                    .map(|age| format!("{}s", age / 1_000))
                    .unwrap_or_else(|| "this stage".to_string()),
            ),
        )),
    };

    StageProgressDisplay {
        fraction,
        show_percentage,
        text,
        stall_banner,
    }
}

pub enum ProcessingViewAction {
    None,
    CancelProcessing,
    CancelPersistedJob(i64),
    ExportPerformanceJson(i64),
    ExportPerformanceCsv(i64),
    AcknowledgeSummary,
    RefreshHistory,
}

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut egui::Ui,
    is_processing: bool,
    active_evidence_name: Option<&str>,
    snapshot: Option<&JobProgressSnapshot>,
    last_summary: Option<&ProcessEvidenceSummary>,
    error: Option<&str>,
    history_error: Option<&str>,
    job_history: &[ProcessingJobRecord],
    coverage_records: &[ProcessorCoverageRecord],
) -> ProcessingViewAction {
    let mut action = ProcessingViewAction::None;

    ui.vertical(|ui| {
        ui.heading("Processing & Indexing Monitor");
        ui.separator();

        if let Some(err) = error {
            ui.colored_label(Color32::from_rgb(255, 100, 100), RichText::new(err).strong());
            ui.add_space(8.0);
        }

        if is_processing {
            ui.group(|ui| {
                let is_cancelling = snapshot.map(|s| s.cancellation_requested).unwrap_or(false);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.strong(format!(
                        "Processing Active: {}",
                        active_evidence_name.unwrap_or("Evidence Source")
                    ));
                    if is_cancelling {
                        ui.label(RichText::new("⚠️ CANCELLATION REQUESTED - GRACEFUL SHUTDOWN").color(Color32::from_rgb(255, 140, 40)).strong());
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if is_cancelling {
                            ui.add_enabled(false, egui::Button::new("Cancelling..."));
                        } else if ui
                            .button(RichText::new("Cancel Job").color(Color32::from_rgb(255, 80, 80)))
                            .on_hover_text("Request graceful cancellation of processing")
                            .clicked()
                        {
                            action = ProcessingViewAction::CancelProcessing;
                        }
                    });
                });

                ui.add_space(8.0);

                if let Some(snap) = snapshot {
                    let stage_display = format_stage_progress_display(snap);
                    let stage_fraction = stage_display.fraction;

                    let whole_job_fraction = match (snap.stage_index, snap.stage_count) {
                        (Some(idx), Some(cnt)) if cnt > 0 => {
                            let completed = idx.saturating_sub(1) as f32;
                            let partial = if stage_display.show_percentage {
                                stage_fraction
                            } else {
                                0.0
                            };
                            ((completed + partial) / cnt as f32).clamp(0.0, 1.0)
                        }
                        _ => stage_fraction,
                    };

                    ui.horizontal(|ui| {
                        ui.weak("Whole Job:");
                        let mut job_progress_bar = ProgressBar::new(whole_job_fraction).animate(true);
                        if stage_display.show_percentage {
                            job_progress_bar = job_progress_bar.show_percentage();
                        } else if let (Some(idx), Some(cnt)) = (snap.stage_index, snap.stage_count) {
                            job_progress_bar =
                                job_progress_bar.text(format!("Stage {idx}/{cnt} active"));
                        }
                        ui.add(job_progress_bar);
                    });

                    ui.add_space(3.0);
                    ui.horizontal(|ui| {
                        let stage_label = match (snap.stage_index, snap.stage_count) {
                            (Some(idx), Some(cnt)) => format!("Stage {}/{}:", idx, cnt),
                            (Some(idx), None) => format!("Stage {}:", idx),
                            _ => "Current Stage:".to_string(),
                        };
                        ui.weak(stage_label);
                        let stage_progress_bar = ProgressBar::new(stage_display.fraction)
                            .text(stage_display.text.clone())
                            .animate(true);
                        ui.add(stage_progress_bar);
                    });

                    if let Some((stall_state, banner)) = &stage_display.stall_banner {
                        ui.add_space(4.0);
                        let color = match stall_state {
                            StageStallStatus::NoTerminalProgress => Color32::from_rgb(255, 90, 90),
                            StageStallStatus::SlowValidRead => Color32::from_rgb(255, 190, 70),
                            StageStallStatus::Healthy => Color32::from_rgb(100, 210, 120),
                        };
                        ui.colored_label(color, RichText::new(banner).strong());
                    }

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let stage_info = match (snap.stage_index, snap.stage_count) {
                            (Some(idx), Some(cnt)) => format!("Stage: {} ({}/{})", snap.stage_name.as_deref().unwrap_or("Processing"), idx, cnt),
                            (Some(idx), None) => format!("Stage: {} (#{})", snap.stage_name.as_deref().unwrap_or("Processing"), idx),
                            _ => format!("Stage: {}", snap.stage_name.as_deref().unwrap_or("Processing")),
                        };
                        ui.label(stage_info);
                        ui.separator();
                        ui.label(format!("State: {:?}", snap.state));
                        ui.separator();
                        ui.label(format!(
                            "Items: {} / {}",
                            snap.processed_items,
                            snap.total_items
                                .map(|total| total.to_string())
                                .unwrap_or_else(|| "total calculating".to_string())
                        ));
                        if let Some(rate) = snap.rate_per_second {
                            ui.separator();
                            ui.label(format!("{:.1} items/s", rate));
                        } else if snap.last_progress_age_ms >= 5_000 {
                            ui.separator();
                            let recovering = snap.current_phase
                                == Some(kdft_desktop_core::JobProgressPhase::Recovering);
                            let io_age_ms = snap.last_recovery_io_age_ms;
                            if recovering
                                && snap.last_progress_age_ms >= 30_000
                                && io_age_ms.is_none_or(|age| age >= 30_000)
                            {
                                ui.colored_label(
                                    Color32::from_rgb(255, 90, 90),
                                    format!(
                                        "Stalled recovery: no terminal result for {}s and no bounded I/O for {}",
                                        snap.last_progress_age_ms / 1_000,
                                        io_age_ms
                                            .map(|age| format!("{}s", age / 1_000))
                                            .unwrap_or_else(|| "this stage".to_string())
                                    ),
                                );
                            } else if recovering {
                                ui.colored_label(
                                    Color32::from_rgb(255, 180, 60),
                                    format!(
                                        "Slow I/O: no terminal result for {}s; last bounded I/O {}",
                                        snap.last_progress_age_ms / 1_000,
                                        io_age_ms
                                            .map(|age| format!("{}s ago", age / 1_000))
                                            .unwrap_or_else(|| "not yet observed".to_string())
                                    ),
                                );
                            } else {
                                ui.colored_label(
                                    Color32::from_rgb(255, 180, 60),
                                    format!(
                                        "No terminal progress for {}s",
                                        snap.last_progress_age_ms / 1_000
                                    ),
                                );
                            }
                        } else {
                            ui.separator();
                            ui.weak("Rate: calculating");
                        }
                        if let Some(eta) = snap.eta_seconds {
                            ui.separator();
                            ui.label(format!("ETA: {}", format_elapsed(eta.saturating_mul(1_000))));
                        }
                        ui.separator();
                        ui.label(format!(
                            "Elapsed: {} (Stage: {})",
                            format_elapsed(snap.elapsed_ms),
                            format_elapsed(snap.stage_elapsed_ms)
                        ));
                    });

                    if let Some(obj) = &snap.current_object {
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            if let Some(phase) = snap.current_phase {
                                ui.weak("Phase:");
                                ui.strong(phase.label());
                                ui.separator();
                            }
                            if let Some(kind) = &snap.current_source_kind {
                                ui.weak("Source kind:");
                                ui.monospace(RichText::new(kind).size(11.0));
                                ui.separator();
                            }
                            ui.weak("Current Target:");
                            ui.monospace(RichText::new(obj).size(11.0));
                        });
                    }

                    if snap.stage_skipped_count > 0 || snap.stage_error_count > 0 || snap.skipped_count > 0 || snap.error_count > 0 {
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            ui.weak(format!("Stage: {} skipped, {} errors", snap.stage_skipped_count, snap.stage_error_count));
                            ui.separator();
                            ui.weak(format!("Whole Job: {} skipped, {} errors", snap.skipped_count, snap.error_count));
                        });
                    }

                    let stage_outcomes = snap.stage_outcome_counts;
                    let whole_outcomes = snap.outcome_counts;
                    let has_stage_outcomes = stage_outcomes.completed > 0
                        || stage_outcomes.partial > 0
                        || stage_outcomes.failed > 0
                        || stage_outcomes.cancelled > 0
                        || stage_outcomes.unsupported > 0
                        || stage_outcomes.up_to_date > 0;
                    if has_stage_outcomes {
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.weak(format!(
                                "Stage outcomes: {} completed, {} partial, {} failed, {} cancelled, {} unsupported, {} up-to-date",
                                stage_outcomes.completed,
                                stage_outcomes.partial,
                                stage_outcomes.failed,
                                stage_outcomes.cancelled,
                                stage_outcomes.unsupported,
                                stage_outcomes.up_to_date,
                            ));
                            ui.separator();
                            ui.weak(format!(
                                "Whole job: {} completed, {} partial, {} failed, {} cancelled, {} unsupported, {} up-to-date",
                                whole_outcomes.completed,
                                whole_outcomes.partial,
                                whole_outcomes.failed,
                                whole_outcomes.cancelled,
                                whole_outcomes.unsupported,
                                whole_outcomes.up_to_date,
                            ));
                        });
                    }

                    if snap.stage_bytes_read > 0
                        || snap.stage_rows_produced > 0
                        || snap.stage_recovery_read_operations > 0
                        || snap.last_terminal_progress_utc.is_some()
                    {
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.weak(format!("Stage rows produced: {}", snap.stage_rows_produced));
                            ui.separator();
                            ui.weak(format!("Stage bytes read: {}", snap.stage_bytes_read));
                            if snap.stage_recovery_read_operations > 0 {
                                ui.separator();
                                ui.weak(format!(
                                    "{} bounded read ops",
                                    snap.stage_recovery_read_operations
                                ));
                            }
                            if let Some(ts) = &snap.last_terminal_progress_utc {
                                ui.separator();
                                ui.weak(format!("Last terminal progress: {ts}"));
                            }
                        });
                    }
                } else {
                    ui.label("Initializing processing pipeline...");
                }
            });
        } else {
            ui.group(|ui| {
                ui.strong("Engine Status");
                ui.label("No processing job is currently running.");
            });
        }

        ui.add_space(16.0);

        // Terminal Summary of Last Run
        if let Some(sum) = last_summary {
            ui.group(|ui| {
                ui.heading("Last Processing Job Summary");
                ui.separator();

                let (status_text, status_color) = match sum.status.to_lowercase().as_str() {
                    "complete" => ("COMPLETE", Color32::from_rgb(40, 200, 60)),
                    "truncated" => ("TRUNCATED (Examiner Limit Reached)", Color32::from_rgb(255, 180, 0)),
                    "cancelled" => ("CANCELLED", Color32::from_rgb(255, 100, 100)),
                    "failed" => ("FAILED", Color32::from_rgb(255, 50, 50)),
                    _ => ("PARTIAL / COMPLETE WITH DIAGNOSTICS", Color32::from_rgb(200, 200, 200)),
                };

                ui.horizontal(|ui| {
                    ui.label("Terminal Status:");
                    ui.colored_label(status_color, RichText::new(status_text).strong());
                });

                ui.add_space(4.0);
                egui::Grid::new("last_process_grid")
                    .num_columns(2)
                    .spacing([24.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Job ID:");
                        ui.monospace(format!("#{}", sum.job_id));
                        ui.end_row();

                        ui.label("Evidence ID:");
                        ui.monospace(format!("#{}", sum.evidence_id));
                        ui.end_row();

                        ui.label("Indexed Entries:");
                        ui.strong(format!("{}", sum.entries_indexed));
                        ui.end_row();

                        ui.label("Retained Entries:");
                        ui.strong(format!("{}", sum.retained_entry_count));
                        ui.end_row();

                        ui.label("Raw Status:");
                        ui.label(&sum.status);
                        ui.end_row();
                    });

                if !sum.truncation_reasons.is_empty() {
                    ui.add_space(8.0);
                    ui.strong("Truncation Reasons:");
                    egui::ScrollArea::vertical()
                        .max_height(120.0)
                        .show(ui, |ui| {
                            for reason in &sum.truncation_reasons {
                                ui.colored_label(Color32::from_rgb(255, 180, 60), format!("• {reason}"));
                            }
                        });
                }

                if !sum.post_commit_warnings.is_empty() {
                    ui.add_space(8.0);
                    ui.strong("Post-Commit Diagnostic Warnings:");
                    egui::ScrollArea::vertical()
                        .max_height(120.0)
                        .show(ui, |ui| {
                            for warn in &sum.post_commit_warnings {
                                ui.colored_label(Color32::from_rgb(255, 200, 80), format!("• {warn}"));
                            }
                        });
                }
            });
        }

        ui.add_space(16.0);

        // Verifiable Processor Coverage Table
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.heading("Verifiable Processor Coverage");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh Coverage").clicked() {
                        action = ProcessingViewAction::RefreshHistory;
                    }
                });
            });
            ui.weak("Coverage status is verified strictly from persisted database records; unsupported processors are explicitly declared.");
            ui.separator();

            if coverage_records.is_empty() {
                ui.weak("No coverage data available. Open a case to inspect coverage.");
            } else {
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        egui::Grid::new("processor_coverage_grid")
                            .striped(true)
                            .num_columns(5)
                            .spacing([18.0, 4.0])
                            .show(ui, |ui| {
                                ui.strong("Processor Module");
                                ui.strong("Scope / Target");
                                ui.strong("Verifiable Status");
                                ui.strong("Output Rows");
                                ui.strong("Notes / Diagnostics");
                                ui.end_row();

                                for cov in coverage_records {
                                    ui.label(&cov.group_name);
                                    ui.label(&cov.scope);

                                    let (badge_color, badge_text) = match cov.status.as_str() {
                                        "Complete" => (Color32::from_rgb(40, 200, 60), "Complete"),
                                        "Complete (with warnings)" => (
                                            Color32::from_rgb(200, 200, 80),
                                            "Complete (with warnings)",
                                        ),
                                        "Partial" => (Color32::from_rgb(255, 180, 0), "Partial"),
                                        "Active" => (Color32::from_rgb(100, 160, 240), "Active"),
                                        "Queued" => (Color32::from_rgb(150, 150, 170), "Queued"),
                                        "Interrupted" => (
                                            Color32::from_rgb(255, 120, 80),
                                            "Interrupted",
                                        ),
                                        "Canceled" => (Color32::from_rgb(255, 140, 80), "Canceled"),
                                        "Failed" => (Color32::from_rgb(255, 60, 60), "Failed"),
                                        "Unsupported" => (Color32::from_rgb(140, 140, 150), "Unsupported"),
                                        "Not proven" => (Color32::from_rgb(220, 160, 80), "Not proven"),
                                        "Not started" | "Not run" => (
                                            Color32::from_rgb(180, 180, 180),
                                            cov.status.as_str(),
                                        ),
                                        _ => (
                                            Color32::from_rgb(180, 180, 180),
                                            cov.status.as_str(),
                                        ),
                                    };
                                    ui.colored_label(badge_color, RichText::new(badge_text).strong());

                                    ui.monospace(format!("{}", cov.count));
                                    ui.label(cov.message.as_deref().unwrap_or("-"));
                                    ui.end_row();
                                }
                            });
                    });
            }
        });

        ui.add_space(16.0);

        // Job Execution History Table
        ui.group(|ui| {
            ui.heading("Job Execution History");
            ui.weak("Persisted forensic jobs executed on evidence sources in this case.");
            if let Some(error) = history_error {
                ui.colored_label(Color32::from_rgb(255, 140, 80), error);
            }
            ui.separator();

            if job_history.is_empty() {
                ui.weak("No processing jobs recorded in this case database.");
            } else {
                egui::ScrollArea::vertical()
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for job in job_history {
                            let status_color = match job.status {
                                kdft_desktop_core::ProcessingJobState::Complete => {
                                    Color32::from_rgb(40, 200, 60)
                                }
                                kdft_desktop_core::ProcessingJobState::CompleteWithWarnings => {
                                    Color32::from_rgb(200, 200, 80)
                                }
                                kdft_desktop_core::ProcessingJobState::Partial => {
                                    Color32::from_rgb(255, 180, 0)
                                }
                                kdft_desktop_core::ProcessingJobState::Running => {
                                    Color32::from_rgb(100, 160, 240)
                                }
                                kdft_desktop_core::ProcessingJobState::Canceled => {
                                    Color32::from_rgb(255, 100, 100)
                                }
                                kdft_desktop_core::ProcessingJobState::Failed => {
                                    Color32::from_rgb(255, 50, 50)
                                }
                                _ => Color32::from_rgb(180, 180, 180),
                            };
                            let title = format!(
                                "Job #{} — {} ({}) [{}]",
                                job.id,
                                job.evidence_name,
                                job.job_type,
                                job.status.label()
                            );
                            egui::CollapsingHeader::new(
                                RichText::new(title).strong().color(status_color),
                            )
                            .default_open(true)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label("Started:");
                                    ui.monospace(job.started_at.as_deref().unwrap_or("-"));
                                    ui.separator();
                                    ui.label("Finished:");
                                    ui.monospace(job.finished_at.as_deref().unwrap_or("-"));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Export Perf CSV").clicked() {
                                                action =
                                                    ProcessingViewAction::ExportPerformanceCsv(
                                                        job.id,
                                                    );
                                            }
                                            if ui.small_button("Export Perf JSON").clicked() {
                                                action =
                                                    ProcessingViewAction::ExportPerformanceJson(
                                                        job.id,
                                                    );
                                            }
                                            if matches!(
                                                job.status,
                                                kdft_desktop_core::ProcessingJobState::Running
                                                    | kdft_desktop_core::ProcessingJobState::CancelRequested
                                            ) && !is_processing
                                                && ui
                                                    .small_button(
                                                        RichText::new("Safe Cancel")
                                                            .color(Color32::from_rgb(255, 90, 90)),
                                                    )
                                                    .clicked()
                                            {
                                                action =
                                                    ProcessingViewAction::CancelPersistedJob(
                                                        job.id,
                                                    );
                                            }
                                        },
                                    );
                                });
                                if let Some(err) = &job.error {
                                    ui.colored_label(
                                        Color32::from_rgb(255, 80, 80),
                                        format!("Error: {err}"),
                                    );
                                }
                                if job.stage_executions.is_empty() {
                                    ui.weak(
                                        "No individual stage executions recorded for this job.",
                                    );
                                } else {
                                    egui::Grid::new(format!("job_exec_grid_{}", job.id))
                                        .striped(true)
                                        .num_columns(10)
                                        .spacing([12.0, 4.0])
                                        .show(ui, |ui| {
                                            ui.strong("Stage");
                                            ui.strong("Processor");
                                            ui.strong("Status");
                                            ui.strong("Elapsed");
                                            ui.strong("Candidates (C/P/F/S)");
                                            ui.strong("Rows");
                                            ui.strong("Bytes Read");
                                            ui.strong("Rate");
                                            ui.strong("Class / Stall");
                                            ui.strong("Last Terminal");
                                            ui.end_row();

                                            for stage in &job.stage_executions {
                                                ui.monospace(format!("#{}", stage.stage_index));
                                                ui.label(&stage.processor_name);
                                                let sc = if stage.status == "completed" {
                                                    Color32::from_rgb(40, 200, 60)
                                                } else if stage.status
                                                    == "completed_with_diagnostics"
                                                {
                                                    Color32::from_rgb(200, 200, 80)
                                                } else {
                                                    Color32::from_rgb(255, 100, 100)
                                                };
                                                ui.colored_label(sc, &stage.status);
                                                ui.monospace(format_elapsed(stage.elapsed_ms));
                                                ui.monospace(format!(
                                                    "{} ({}/{}/{}/{})",
                                                    stage.items_discovered,
                                                    stage.candidates_completed,
                                                    stage.candidates_partial,
                                                    stage.candidates_failed,
                                                    stage.candidates_skipped
                                                ));
                                                ui.monospace(format!("{}", stage.rows_produced));
                                                ui.monospace(format!("{}", stage.bytes_read));
                                                ui.monospace(
                                                    stage
                                                        .current_rate_per_sec
                                                        .map(|r| format!("{r:.1}/s"))
                                                        .unwrap_or_else(|| "-".to_string()),
                                                );
                                                let class_info = format!(
                                                    "{} [{}]",
                                                    stage
                                                        .blocking_candidate_class
                                                        .as_deref()
                                                        .unwrap_or("-"),
                                                    if stage.stall_status.is_empty() {
                                                        "healthy"
                                                    } else {
                                                        stage.stall_status.as_str()
                                                    }
                                                );
                                                ui.label(class_info);
                                                ui.monospace(
                                                    stage
                                                        .last_terminal_progress_at
                                                        .as_deref()
                                                        .unwrap_or("-"),
                                                );
                                                ui.end_row();
                                            }
                                        });
                                }
                            });
                            ui.add_space(4.0);
                        }
                    });
            }
        });
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use kdft_desktop_core::{
        JobProgressPhase, JobProgressTracker, ManualProgressClock, ProgressTerminalOutcome,
    };
    use std::sync::Arc;

    #[test]
    fn unlimited_filesystem_inventory_never_displays_0_percent_and_distinguishes_slow_read_vs_stall(
    ) {
        let clock = Arc::new(ManualProgressClock::new());
        let tracker =
            JobProgressTracker::new_with_manual_clock("ui-0pct-test", "analysis", clock.clone());
        tracker.start_stage("Filesystem metadata inventory", 1, Some(5), "entries", None);
        tracker.set_candidate_class("filesystem_entry");
        tracker.set_current_object("/C/Windows/System32");

        // After 42 terminal completions on an unlimited stage, UI must NOT display "0%".
        for i in 0..42 {
            tracker.record_candidate_terminal_outcome(
                ProgressTerminalOutcome::Completed,
                Some("filesystem_entry"),
                Some(format!("/C/file_{i}")),
            );
        }
        let active_disp = format_stage_progress_display(&tracker.snapshot());
        assert!(!active_disp.show_percentage);
        assert!(
            !active_disp.text.contains("0%"),
            "got: {}",
            active_disp.text
        );
        assert!(
            active_disp.text.contains("42 entries completed"),
            "got: {}",
            active_disp.text
        );
        assert!(active_disp.stall_banner.is_none());

        // Slow valid read (active bytes_read within 30s) -> amber SlowValidRead, explicitly NOT stalled.
        tracker.set_current_work(
            JobProgressPhase::Recovering,
            "evtx_log",
            "/C/Windows/System32/winevt/Logs/Security.evtx",
        );
        clock.advance_ms(20_000);
        tracker.record_bytes_read(131_072);
        clock.advance_ms(15_000);
        let slow_disp = format_stage_progress_display(&tracker.snapshot());
        let (slow_state, slow_msg) = slow_disp
            .stall_banner
            .expect("slow valid read should display banner");
        assert_eq!(slow_state, StageStallStatus::SlowValidRead);
        assert!(slow_msg.contains("NOT stalled"), "{slow_msg}");
        assert!(slow_msg.contains("evtx_log"), "{slow_msg}");

        // True stall (no terminal outcomes AND no I/O for >= 30s) -> red NoTerminalProgress with exact stage & class.
        clock.advance_ms(35_000);
        let stall_disp = format_stage_progress_display(&tracker.snapshot());
        let (stall_state, stall_msg) = stall_disp
            .stall_banner
            .expect("true stall should display banner");
        assert_eq!(stall_state, StageStallStatus::NoTerminalProgress);
        assert!(stall_msg.contains("Blocking Stage"), "{stall_msg}");
        assert!(
            stall_msg.contains("Filesystem metadata inventory"),
            "{stall_msg}"
        );
        assert!(stall_msg.contains("evtx_log"), "{stall_msg}");
    }
}
