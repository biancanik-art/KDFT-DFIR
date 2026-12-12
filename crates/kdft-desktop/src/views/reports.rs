#![forbid(unsafe_code)]

//! Reports view.
//!
//! Provides report configuration, preview with truthful forensic disclosures,
//! and export to HTML, JSON, or Markdown formats.

use crate::state::ReportViewState;
use eframe::egui::{self, Color32, RichText};

pub enum ReportsViewAction {
    None,
    GeneratePreview,
    ExportReport(String),
    ExportEvtxCsv { include_raw_json: bool },
    CancelEvtxExport,
    ExportRegistryCsv { include_raw_metadata_json: bool },
    ExportLinuxCloudCsv,
}

pub fn show(ui: &mut egui::Ui, state: &mut ReportViewState, has_case: bool) -> ReportsViewAction {
    let mut action = ReportsViewAction::None;

    if !has_case {
        ui.centered_and_justified(|ui| {
            ui.label("Open a case to generate forensic reports.");
        });
        return action;
    }

    ui.vertical(|ui| {
        ui.heading("Forensic Reports");
        ui.separator();

        // Configuration & Options
        ui.group(|ui| {
            ui.strong("Report Scope & Format");
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.label("Format:");
                ui.radio_value(&mut state.report_type, "html".to_string(), "HTML Document");
                ui.radio_value(&mut state.report_type, "json".to_string(), "JSON Summary");
                ui.radio_value(&mut state.report_type, "md".to_string(), "Markdown");
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut state.include_metadata, "Case & Evidence Metadata");
                ui.checkbox(&mut state.include_artifacts, "Artifact Highlights");
                ui.checkbox(&mut state.include_timeline, "Timeline Events");
                ui.checkbox(&mut state.include_bookmarks, "Examiner Bookmarks");
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !state.loading,
                        egui::Button::new(RichText::new("Generate Preview").strong()),
                    )
                    .on_hover_text("Load report preview and integrity check")
                    .clicked()
                {
                    action = ReportsViewAction::GeneratePreview;
                }

                if ui
                    .add_enabled(
                        !state.loading,
                        egui::Button::new(
                        RichText::new("Export Report...")
                            .strong()
                            .color(Color32::from_rgb(0, 180, 255)),
                        ),
                    )
                    .on_hover_text("Export forensic report to disk")
                    .clicked()
                {
                    action = ReportsViewAction::ExportReport(state.report_type.clone());
                }

                if state.loading {
                    ui.spinner();
                    ui.weak(
                        state
                            .loading_message
                            .as_deref()
                            .unwrap_or("Working on report data..."),
                    );
                }
            });
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.strong("Parsed Artifact Datasets");
            ui.weak(
                "Export examiner-friendly normalized records with stable columns and a provenance manifest.",
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !state.loading,
                        egui::Button::new(
                        RichText::new("Export Windows Event Logs CSV...")
                            .strong()
                            .color(Color32::from_rgb(0, 180, 255)),
                        ),
                    )
                    .on_hover_text(
                        "AXIOM/KAPE-style normalized EVTX columns; writes CSV plus .manifest.json",
                    )
                    .clicked()
                {
                    action = ReportsViewAction::ExportEvtxCsv {
                        include_raw_json: state.evtx_include_raw_json,
                    };
                }
                ui.checkbox(
                    &mut state.evtx_include_raw_json,
                    "Include raw rendered JSON (larger)",
                );
                if state.loading {
                    ui.spinner();
                }
            });
            if let Some(rows) = state.evtx_export_rows {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{rows} event row(s) written to the unpublished temporary output."
                    ));
                    if ui
                        .add_enabled(
                            !state.evtx_export_cancelling,
                            egui::Button::new(if state.evtx_export_cancelling {
                                "Cancelling..."
                            } else {
                                "Cancel EVTX export"
                            }),
                        )
                        .clicked()
                    {
                        action = ReportsViewAction::CancelEvtxExport;
                    }
                });
            }
            ui.weak(
                "Columns include time, Event ID/title, provider, channel, level, computer, user/SID, record/process/activity IDs, decoded named payload, source provenance, and parser status.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !state.loading,
                        egui::Button::new(
                        RichText::new("Export Windows Registry CSV...")
                            .strong()
                            .color(Color32::from_rgb(0, 180, 255)),
                        ),
                    )
                    .on_hover_text(
                        "Normalized Registry keys, values, and interpreted artifacts; writes CSV plus .manifest.json",
                    )
                    .clicked()
                {
                    action = ReportsViewAction::ExportRegistryCsv {
                        include_raw_metadata_json: state.registry_include_raw_metadata_json,
                    };
                }
                ui.checkbox(
                    &mut state.registry_include_raw_metadata_json,
                    "Include raw metadata JSON (larger)",
                );
            });
            ui.weak(
                "Columns include artifact time/type, hive and source, key/value/type/data, decoded artifact fields, LastWrite, hive-relative offsets, parser provenance, and coverage disclosures.",
            );
            ui.add_space(8.0);
            if ui
                .add_enabled(
                    !state.loading,
                    egui::Button::new(
                        RichText::new("Export Linux & AWS Artifacts CSV...")
                            .strong()
                            .color(Color32::from_rgb(0, 180, 255)),
                    ),
                )
                .on_hover_text("Normalized Linux accounts/logs and AWS CloudTrail, GuardDuty, VPC Flow, and value-withheld profile fields; writes CSV plus manifest")
                .clicked()
            {
                action = ReportsViewAction::ExportLinuxCloudCsv;
            }
        });

        if let Some(err) = &state.error {
            ui.add_space(4.0);
            ui.colored_label(
                Color32::from_rgb(255, 100, 100),
                RichText::new(err).strong(),
            );
        }

        if let Some(status) = &state.export_status {
            ui.add_space(4.0);
            ui.colored_label(
                Color32::from_rgb(40, 200, 60),
                RichText::new(status).strong(),
            );
        }

        ui.add_space(12.0);

        // Report Preview
        if let Some(prev) = &state.preview {
            ui.group(|ui| {
                ui.heading(format!("Forensic Report: {}", prev.case_name));
                ui.separator();

                egui::ScrollArea::vertical()
                    .max_height(420.0)
                    .show(ui, |ui| {
                        egui::Grid::new("report_preview_meta_grid")
                            .num_columns(2)
                            .spacing([24.0, 4.0])
                            .show(ui, |ui| {
                                ui.label("Case Name:");
                                ui.strong(&prev.case_name);
                                ui.end_row();

                                ui.label("Case Number:");
                                ui.label(prev.case_number.as_deref().unwrap_or("None"));
                                ui.end_row();

                                ui.label("Examiner:");
                                ui.label(prev.examiner_name.as_deref().unwrap_or("Unassigned"));
                                ui.end_row();

                                ui.label("SHA-256 Integrity:");
                                ui.monospace(if prev.sha256_integrity.len() >= 16 {
                                    &prev.sha256_integrity[..16]
                                } else {
                                    &prev.sha256_integrity
                                });
                                ui.end_row();

                                ui.label("Evidence Sources:");
                                ui.label(format!("{}", prev.evidence_count));
                                ui.end_row();

                                ui.label("Total Bookmarks:");
                                ui.label(format!("{}", prev.bookmark_count));
                                ui.end_row();

                                ui.label("Status:");
                                if prev.is_complete {
                                    ui.colored_label(
                                        Color32::from_rgb(40, 200, 60),
                                        "All evidence processing complete",
                                    );
                                } else {
                                    ui.colored_label(
                                        Color32::from_rgb(255, 180, 0),
                                        "Partial / Incomplete evidence analysis present",
                                    );
                                }
                                ui.end_row();
                            });

                        ui.add_space(12.0);
                        ui.strong("Forensic Disclosures and Limitations:");
                        for lim in &prev.partial_limitations {
                            ui.label(format!("• {lim}"));
                        }
                    });
            });
        }
    });

    action
}
