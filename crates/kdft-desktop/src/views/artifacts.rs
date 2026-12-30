#![forbid(unsafe_code)]

//! Forensic examiner artifacts view.
//!
//! Provides a 3-pane examiner view:
//! - Left: Resizable category tree structured into Filesystem Inventory vs Derived Forensic Artifacts
//! - Center: Paginated artifact records without permanent action buttons (single click loads Inspector; double click opens a verified byte-backed source; right click exposes explicit actions)
//! - Verifiable coverage badges reflecting real SQLite database records

use crate::state::ArtifactsViewState;
use eframe::egui::{self, Color32, RichText};
use kdft_desktop_core::artifacts::{ArtifactCategoryNode, ArtifactRow};

pub enum ArtifactsViewAction {
    None,
    SelectCategory {
        main: String,
        sub: Option<String>,
    },
    RefreshQuery,
    RefreshAll,
    ExportEvtxCsv,
    InspectEntry {
        entry_id: i64,
        path: String,
    },
    ViewHex {
        entry_id: i64,
        path: String,
    },
    BookmarkEntry {
        entry_id: i64,
        path: String,
        kind: String,
        is_deleted: bool,
    },
    ExportEntry {
        entry_id: i64,
        path: String,
    },
    CalculateHashes {
        entry_id: i64,
        path: String,
    },
    ShowInTimeline {
        path: String,
    },
    PrevPage,
    NextPage,
}

pub fn show(
    ui: &mut egui::Ui,
    state: &mut ArtifactsViewState,
    selected_entry_id: Option<i64>,
    has_case: bool,
) -> ArtifactsViewAction {
    let mut action = ArtifactsViewAction::None;

    if !has_case {
        ui.centered_and_justified(|ui| {
            ui.label("Open or create a case to explore categorized forensic artifacts.");
        });
        return action;
    }

    ui.horizontal(|ui| {
        ui.heading("Forensic Artifacts");
        if ui.button("🔄 Refresh Artifacts").clicked() {
            action = ArtifactsViewAction::RefreshAll;
        }
        if let Some(gen) = state.cached_generation {
            ui.label(
                RichText::new(format!("Snapshot Gen {}", gen))
                    .monospace()
                    .weak(),
            );
        }
        if state.loading {
            ui.spinner();
            ui.weak(
                state
                    .loading_message
                    .as_deref()
                    .unwrap_or("Querying database..."),
            );
        }
    });
    ui.separator();

    if let Some(err) = &state.error {
        ui.colored_label(
            Color32::from_rgb(255, 100, 100),
            RichText::new(err).strong(),
        );
        ui.add_space(4.0);
    }

    let selected_is_evtx = state.selected_category.as_deref() == Some("Operating System")
        && state.selected_sub_category.as_deref() == Some("Windows EVTX records");

    // Left Panel: Resizable Category Tree with structural separation
    egui::Panel::left("artifacts_category_panel")
        .resizable(true)
        .default_size(320.0)
        .min_size(200.0)
        .max_size(720.0)
        .show(ui, |ui| {
            ui.strong("Artifact Categories");
            ui.separator();

            egui::ScrollArea::vertical()
                .max_height(600.0)
                .show(ui, |ui| {
                    if state.category_tree.is_empty() {
                        ui.weak("No categories available or evidence unindexed.");
                    } else {
                        // Separate "All Artifacts" top root from specific categories
                        let all_node = state
                            .category_tree
                            .iter()
                            .find(|n| n.id == "all" || n.main_category.is_empty());
                        let specific_nodes: Vec<_> = state
                            .category_tree
                            .iter()
                            .filter(|n| n.id != "all" && !n.main_category.is_empty())
                            .collect();

                        // 1. All Indexed Items (Root)
                        if let Some(all) = all_node {
                            render_category_node(ui, all, state, &mut action);
                            ui.add_space(6.0);
                            ui.separator();
                        }

                        let (inventory, derived): (Vec<_>, Vec<_>) = specific_nodes
                            .into_iter()
                            .partition(|n| is_filesystem_inventory(&n.main_category));

                        // 2. Filesystem Inventory Section
                        if !inventory.is_empty() {
                            ui.label(
                                RichText::new("📁 Filesystem Inventory")
                                    .strong()
                                    .color(Color32::from_rgb(140, 180, 240)),
                            );
                            for node in inventory {
                                render_category_node(ui, node, state, &mut action);
                            }
                            ui.add_space(8.0);
                        }

                        // 3. Derived Forensic Artifacts Section
                        if !derived.is_empty() {
                            ui.label(
                                RichText::new("🔬 Derived Forensic Artifacts")
                                    .strong()
                                    .color(Color32::from_rgb(140, 220, 160)),
                            );
                            for node in derived {
                                render_category_node(ui, node, state, &mut action);
                            }
                        }
                    }
                });
        });

    // Center/Main Area: Filter bar and Paginated Records Table
    ui.vertical(|ui| {
        // Filter Bar
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label("Name/path contains:");
                let text_resp = ui
                    .add(egui::TextEdit::singleline(&mut state.search_filter).desired_width(180.0));
                let ext_resp = if selected_is_evtx {
                    None
                } else {
                    ui.label("Ext:");
                    Some(ui.add(
                        egui::TextEdit::singleline(&mut state.extension_filter)
                            .desired_width(50.0),
                    ))
                };

                let del_resp = ui.checkbox(&mut state.deleted_only, "Deleted only");

                if ui.button("Search").clicked()
                    || text_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    || ext_resp.as_ref().is_some_and(|response| {
                        response.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    })
                    || del_resp.changed()
                {
                    action = ArtifactsViewAction::RefreshQuery;
                }

                if selected_is_evtx
                    && ui
                        .button("Export EVTX CSV...")
                        .on_hover_text(
                            "Export normalized event-log columns plus a provenance manifest",
                        )
                        .clicked()
                {
                    action = ArtifactsViewAction::ExportEvtxCsv;
                }
            });
        });

        ui.add_space(6.0);

        // Active category indicator
        ui.horizontal(|ui| {
            let cat_label = match (&state.selected_category, &state.selected_sub_category) {
                (Some(main), Some(sub)) => format!("{main} > {sub}"),
                (Some(main), None) => main.clone(),
                _ => "All Categories".to_string(),
            };
            ui.label(format!("Viewing: {cat_label}"));

            if let Some(total) = state.total_count {
                ui.label(format!("({total} total entries)"));
            } else if !state.search_filter.trim().is_empty()
                || !state.extension_filter.trim().is_empty()
                || state.deleted_only
            {
                ui.weak("(exact filtered count deferred for speed)");
            }
        });

        ui.separator();

        let is_registry = state.selected_category.as_deref() == Some("Windows Registry");
        let is_browser_visits = state.selected_category.as_deref() == Some("Web Activity")
            && state.selected_sub_category.as_deref() == Some("Visits");
        let is_browser_cache = state.selected_category.as_deref() == Some("Web Activity")
            && state.selected_sub_category.as_deref() == Some("Cache");
        let is_evtx = selected_is_evtx;
        let is_linux = matches!(
            state.selected_category.as_deref(),
            Some("Linux Artifacts" | "AWS Cloud Artifacts")
        );
        let is_program_execution =
            state.selected_category.as_deref() == Some("Program Execution");

        // Paginated Records Table (No permanent Action buttons on rows)
        egui::ScrollArea::both()
            .max_height(480.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if state.current_rows.is_empty() {
                    ui.weak("No matching artifact records found.");
                } else {
                    egui::Grid::new("artifacts_records_grid")
                        .striped(true)
                        .num_columns(6)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            if is_registry {
                                ui.strong("ID");
                                ui.strong("Time (UTC)");
                                ui.strong("Artifact / Value");
                                ui.strong("Registry Key / Source Hive");
                                ui.strong("Type");
                                ui.strong("Decoded Value");
                            } else if is_browser_visits {
                                ui.strong("ID");
                                ui.strong("Visited (UTC)");
                                ui.strong("Title");
                                ui.strong("URL");
                                ui.strong("Origin signal");
                                ui.strong("Browser profile / Sync client");
                            } else if is_browser_cache {
                                ui.strong("ID");
                                ui.strong("Cached (UTC)");
                                ui.strong("URL / Cache key");
                                ui.strong("HTTP / State");
                                ui.strong("Content / Body size");
                                ui.strong("Profile / Provenance");
                            } else if is_evtx {
                                ui.strong("ID");
                                ui.strong("Time (UTC)");
                                ui.strong("Event");
                                ui.strong("Provider / Channel");
                                ui.strong("Computer / User");
                                ui.strong("Decoded Payload");
                            } else if is_linux {
                                ui.strong("ID");
                                ui.strong("Time");
                                ui.strong("Artifact / Actor");
                                ui.strong("Host / Process");
                                ui.strong("Action / Result");
                                ui.strong("Details / Source");
                            } else if is_program_execution {
                                ui.strong("ID");
                                ui.strong("Time (UTC)");
                                ui.strong("Executable / Target");
                                ui.strong("Arguments / Hash");
                                ui.strong("Run Count / Context");
                                ui.strong("Details / Source");
                            } else {
                                ui.strong("ID");
                                ui.strong("Name");
                                ui.strong("Path");
                                ui.strong("Category");
                                ui.strong("Size");
                                ui.strong("Modified (UTC)");
                            }
                            ui.end_row();

                            for row in &state.current_rows {
                                let selected = selected_entry_id == Some(row.id);
                                let is_evtx_record = matches!(
                                    row.artifact_kind.as_deref(),
                                    Some("evtx_event_record" | "evtx_external_record")
                                );
                                let has_hex_target = artifact_has_hex_target(row);
                                let hex_is_source = row.source_entry_id.is_some();

                                let id_label = format!("#{}", row.id);
                                let resp_id = ui.selectable_label(
                                    selected,
                                    RichText::new(&id_label).monospace(),
                                );

                                let (resp_c1, resp_c2, resp_c3, resp_c4, resp_c5) = if is_registry {
                                    let item_name = row.value_name.as_deref().unwrap_or(&row.display_name);
                                    let source = match (
                                        row.key_path.as_deref(),
                                        row.registry_source_hive.as_deref(),
                                    ) {
                                        (Some(key), Some(hive)) => format!("{key} [{hive}]"),
                                        (Some(key), None) => key.to_string(),
                                        (None, Some(hive)) => hive.to_string(),
                                        _ => row.logical_path.clone(),
                                    };
                                    let artifact_type = match (
                                        row.artifact_kind.as_deref(),
                                        row.value_type.as_deref(),
                                    ) {
                                        (Some(kind), Some(value_type)) => {
                                            format!("{kind} / {value_type}")
                                        }
                                        (Some(kind), None) => kind.to_string(),
                                        (None, Some(value_type)) => value_type.to_string(),
                                        _ => row.entry_kind.clone(),
                                    };
                                    let preview = row
                                        .registry_decoded_summary
                                        .as_deref()
                                        .or(row.value_preview.as_deref())
                                        .unwrap_or("No decoded value");
                                    let timestamp = row
                                        .registry_timestamp_utc
                                        .as_deref()
                                        .or(row.key_last_written.as_deref())
                                        .or(row.modified_at.as_deref())
                                        .unwrap_or("Not recorded");

                                    let r1 = ui.selectable_label(selected, timestamp);
                                    let r2 = ui.selectable_label(selected, item_name);
                                    let r3 = ui.selectable_label(
                                        selected,
                                        RichText::new(source).monospace(),
                                    );
                                    let r4 = ui.selectable_label(selected, artifact_type);
                                    let r5 = ui.selectable_label(
                                        selected,
                                        RichText::new(preview).monospace(),
                                    );
                                    (r1, r2, r3, r4, r5)
                                } else if is_browser_visits {
                                    let origin = browser_origin_label(
                                        row.visit_origin.as_deref(),
                                        row.visit_source_label.as_deref(),
                                    );
                                    let origin_tooltip = browser_origin_tooltip(
                                        row.visit_origin.as_deref(),
                                        row.visit_source_label.as_deref(),
                                    );
                                    let profile_sync = browser_profile_sync_label(
                                        row.browser_family.as_deref(),
                                        row.browser_profile.as_deref(),
                                        row.originator_sync_guid_short.as_deref(),
                                    );
                                    let sync_tooltip = browser_sync_tooltip(
                                        row.originator_sync_guid_full.as_deref(),
                                        row.originator_sync_guid_note.as_deref(),
                                    );

                                    let r1 = ui.selectable_label(
                                        selected,
                                        row.visit_time_utc.as_deref().unwrap_or("Not recorded"),
                                    );
                                    let r2 = ui.selectable_label(selected, &row.display_name);
                                    let r3 = ui.selectable_label(
                                        selected,
                                        RichText::new(
                                            row.browser_url
                                                .as_deref()
                                                .unwrap_or(&row.logical_path),
                                        )
                                        .monospace(),
                                    );
                                    let r4 = ui
                                        .selectable_label(selected, origin)
                                        .on_hover_text(origin_tooltip);
                                    let r5 = ui
                                        .selectable_label(selected, profile_sync)
                                        .on_hover_text(sync_tooltip);
                                    (r1, r2, r3, r4, r5)
                                } else if is_browser_cache {
                                    let http_state = match (
                                        row.cache_http_status_code.as_deref(),
                                        row.cache_entry_state.as_deref(),
                                    ) {
                                        (Some(status), Some(state)) => {
                                            format!("HTTP {status} / {state}")
                                        }
                                        (Some(status), None) => format!("HTTP {status}"),
                                        (None, Some(state)) => state.to_string(),
                                        (None, None) => "Not recorded".to_string(),
                                    };
                                    let content = match (
                                        row.cache_content_type.as_deref(),
                                        row.cache_body_size_bytes,
                                    ) {
                                        (Some(content_type), Some(size)) => {
                                            format!("{content_type} / {}", format_bytes(Some(size)))
                                        }
                                        (Some(content_type), None) => content_type.to_string(),
                                        (None, Some(size)) => format_bytes(Some(size)),
                                        (None, None) => "Not recorded".to_string(),
                                    };
                                    let profile_provenance = match (
                                        row.browser_profile.as_deref(),
                                        row.cache_presence.as_deref(),
                                    ) {
                                        (Some(profile), Some(presence)) => {
                                            format!("{profile} / {presence}")
                                        }
                                        (Some(profile), None) => profile.to_string(),
                                        (None, Some(presence)) => presence.to_string(),
                                        (None, None) => "Profile not resolved".to_string(),
                                    };
                                    let provenance_tooltip = format!(
                                        "Device origin: {}\n{}",
                                        row.cache_device_origin.as_deref().unwrap_or("unresolved"),
                                        row.cache_provenance_note.as_deref().unwrap_or(
                                            "Cache presence alone does not establish which physical device fetched the content."
                                        )
                                    );

                                    let r1 = ui.selectable_label(
                                        selected,
                                        row.cache_created_utc
                                            .as_deref()
                                            .unwrap_or("Not recorded"),
                                    );
                                    let r2 = ui.selectable_label(
                                        selected,
                                        RichText::new(
                                            row.browser_url
                                                .as_deref()
                                                .unwrap_or(&row.display_name),
                                        )
                                        .monospace(),
                                    );
                                    let r3 = ui.selectable_label(selected, http_state);
                                    let r4 = ui.selectable_label(selected, content);
                                    let r5 = ui
                                        .selectable_label(selected, profile_provenance)
                                        .on_hover_text(provenance_tooltip);
                                    (r1, r2, r3, r4, r5)
                                } else if is_evtx {
                                    let event = match (
                                        row.evtx_event_id.as_deref(),
                                        row.evtx_event_title.as_deref(),
                                    ) {
                                        (Some(id), Some(title)) => format!("{id} — {title}"),
                                        (Some(id), None) => format!("Event {id}"),
                                        _ => row.display_name.clone(),
                                    };
                                    let provider_channel = match (
                                        row.evtx_provider.as_deref(),
                                        row.evtx_channel.as_deref(),
                                        row.evtx_level.as_deref(),
                                    ) {
                                        (Some(provider), Some(channel), Some(level)) => {
                                            format!("{provider} / {channel} [{level}]")
                                        }
                                        (Some(provider), Some(channel), None) => {
                                            format!("{provider} / {channel}")
                                        }
                                        (Some(provider), None, Some(level)) => {
                                            format!("{provider} [{level}]")
                                        }
                                        (Some(provider), None, None) => provider.to_string(),
                                        (None, Some(channel), Some(level)) => {
                                            format!("{channel} [{level}]")
                                        }
                                        (None, Some(channel), None) => channel.to_string(),
                                        _ => "Not recorded".to_string(),
                                    };
                                    let computer_user = match (
                                        row.evtx_computer.as_deref(),
                                        row.evtx_user.as_deref(),
                                    ) {
                                        (Some(computer), Some(user)) => {
                                            format!("{computer} / {user}")
                                        }
                                        (Some(computer), None) => computer.to_string(),
                                        (None, Some(user)) => user.to_string(),
                                        _ => "Not recorded".to_string(),
                                    };
                                    let r1 = ui.selectable_label(
                                        selected,
                                        row.evtx_timestamp_utc.as_deref().unwrap_or("Not recorded"),
                                    );
                                    let r2 = ui.selectable_label(selected, event);
                                    let r3 = ui.selectable_label(selected, provider_channel);
                                    let r4 = ui.selectable_label(selected, computer_user);
                                    let r5 = ui.selectable_label(
                                        selected,
                                        RichText::new(
                                            row.evtx_payload_preview
                                                .as_deref()
                                                .unwrap_or("No named payload fields"),
                                        )
                                        .monospace(),
                                    );
                                    (r1, r2, r3, r4, r5)
                                } else if is_linux {
                                    let [c_time, c_actor, c_host_proc, c_action, c_details] =
                                        linux_artifact_table_cells(row);
                                    let r1 = ui.selectable_label(selected, c_time);
                                    let r2 = ui.selectable_label(selected, c_actor);
                                    let r3 = ui.selectable_label(
                                        selected,
                                        RichText::new(c_host_proc).monospace(),
                                    );
                                    let r4 = ui.selectable_label(selected, c_action);
                                    let r5 = ui.selectable_label(
                                        selected,
                                        RichText::new(c_details).monospace(),
                                    );
                                    (r1, r2, r3, r4, r5)
                                } else if is_program_execution {
                                    let [c_time, c_target, c_args, c_ctx, c_details] =
                                        execution_artifact_table_cells(row);
                                    let r1 = ui.selectable_label(selected, c_time);
                                    let r2 = ui.selectable_label(
                                        selected,
                                        RichText::new(c_target).monospace(),
                                    );
                                    let r3 = ui.selectable_label(
                                        selected,
                                        RichText::new(c_args).monospace(),
                                    );
                                    let r4 = ui.selectable_label(selected, c_ctx);
                                    let r5 = ui.selectable_label(
                                        selected,
                                        RichText::new(c_details).monospace(),
                                    );
                                    (r1, r2, r3, r4, r5)
                                } else {
                                    let r1 = ui.selectable_label(selected, &row.display_name);
                                    let r2 = ui.selectable_label(selected, RichText::new(&row.logical_path).monospace());
                                    let r3 = ui.selectable_label(selected, &row.category_main);
                                    let r4 = ui.selectable_label(selected, RichText::new(format_bytes(row.size_bytes)).monospace());
                                    let r5 = ui.selectable_label(selected, row.modified_at.as_deref().unwrap_or("-"));
                                    (r1, r2, r3, r4, r5)
                                };

                                let any_clicked = resp_id.clicked()
                                    || resp_c1.clicked()
                                    || resp_c2.clicked()
                                    || resp_c3.clicked()
                                    || resp_c4.clicked()
                                    || resp_c5.clicked();

                                let any_double_clicked = resp_id.double_clicked()
                                    || resp_c1.double_clicked()
                                    || resp_c2.double_clicked()
                                    || resp_c3.double_clicked()
                                    || resp_c4.double_clicked()
                                    || resp_c5.double_clicked();

                                if any_clicked {
                                    action = ArtifactsViewAction::InspectEntry {
                                        entry_id: row.id,
                                        path: row.logical_path.clone(),
                                    };
                                }

                                if any_double_clicked {
                                    action = if is_evtx_record || !has_hex_target {
                                        ArtifactsViewAction::InspectEntry {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        }
                                    } else {
                                        ArtifactsViewAction::ViewHex {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        }
                                    };
                                }

                                // Context menu on any cell of the row
                                resp_c1.context_menu(|ui| {
                                    if ui
                                        .button(if is_evtx_record {
                                            "Inspect decoded event"
                                        } else {
                                            "Open / View"
                                        })
                                        .clicked()
                                    {
                                        action = ArtifactsViewAction::InspectEntry {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        };
                                        ui.close();
                                    }
                                    if !is_evtx_record
                                        && has_hex_target
                                        && ui
                                            .button(if hex_is_source {
                                                "View Source Hex & ASCII"
                                            } else {
                                                "View Hex & ASCII"
                                            })
                                            .clicked()
                                    {
                                        action = ArtifactsViewAction::ViewHex {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        };
                                        ui.close();
                                    }
                                    if ui.button("Bookmark Entry...").clicked() {
                                        action = ArtifactsViewAction::BookmarkEntry {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                            kind: row.entry_kind.clone(),
                                            is_deleted: row.is_deleted,
                                        };
                                        ui.close();
                                    }
                                    if !is_evtx_record
                                        && has_hex_target
                                        && ui
                                            .button(if hex_is_source {
                                                "Export Source File..."
                                            } else {
                                                "Export File..."
                                            })
                                            .clicked()
                                    {
                                        action = ArtifactsViewAction::ExportEntry {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        };
                                        ui.close();
                                    }
                                    if !is_evtx_record
                                        && has_hex_target
                                        && ui
                                            .button(if hex_is_source {
                                                "Calculate Source Hashes"
                                            } else {
                                                "Calculate Hashes"
                                            })
                                            .clicked()
                                    {
                                        action = ArtifactsViewAction::CalculateHashes {
                                            entry_id: row.id,
                                            path: row.logical_path.clone(),
                                        };
                                        ui.close();
                                    }
                                    ui.separator();
                                    if ui.button("Copy Name").clicked() {
                                        ui.ctx().copy_text(row.display_name.clone());
                                        ui.close();
                                    }
                                    if ui.button("Copy Logical Path").clicked() {
                                        ui.ctx().copy_text(row.logical_path.clone());
                                        ui.close();
                                    }
                                    ui.add_enabled(false, egui::Button::new("Copy Forensic Coordinates"))
                                        .on_disabled_hover_text("Coordinates are recorded in Inspector projection; select entry to inspect");
                                    if ui.button("Show in Timeline").clicked() {
                                        action = ArtifactsViewAction::ShowInTimeline {
                                            path: row.logical_path.clone(),
                                        };
                                        ui.close();
                                    }
                                });

                                ui.end_row();
                            }
                        });
                }
            });

        // Keyset Pagination Controls
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(format!("Page {}", state.current_page + 1));

            if ui
                .add_enabled(state.current_page > 0, egui::Button::new("< Previous"))
                .clicked()
            {
                action = ArtifactsViewAction::PrevPage;
            }

            if ui
                .add_enabled(state.has_more, egui::Button::new("Next >"))
                .clicked()
            {
                action = ArtifactsViewAction::NextPage;
            }
        });
    });

    action
}

fn is_filesystem_inventory(category: &str) -> bool {
    let lower = category.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "file system"
            | "filesystem"
            | "operating system"
            | "documents"
            | "multimedia"
            | "archives"
            | "unallocated"
            | "slack"
    )
}

fn render_category_node(
    ui: &mut egui::Ui,
    node: &ArtifactCategoryNode,
    state: &ArtifactsViewState,
    action: &mut ArtifactsViewAction,
) {
    let is_selected = state.selected_category.as_deref() == Some(&node.main_category)
        && state.selected_sub_category.as_deref() == node.sub_category.as_deref();

    let label_text = format!("{} ({})", node.label, node.count);
    let label = if is_selected {
        RichText::new(label_text).strong().color(Color32::YELLOW)
    } else {
        RichText::new(label_text)
    };

    if node.children.is_empty() {
        let response = ui.selectable_label(is_selected, label);
        if response.clicked() {
            *action = ArtifactsViewAction::SelectCategory {
                main: node.main_category.clone(),
                sub: node.sub_category.clone(),
            };
        }
        if node.main_category == "Operating System"
            && node.sub_category.as_deref() == Some("Windows EVTX records")
        {
            response.context_menu(|ui| {
                if ui.button("Export normalized EVTX CSV...").clicked() {
                    *action = ArtifactsViewAction::ExportEvtxCsv;
                    ui.close();
                }
            });
        }
    } else {
        egui::CollapsingHeader::new(label)
            .default_open(true)
            .show(ui, |ui| {
                if ui
                    .selectable_label(is_selected, "• View All in Category")
                    .clicked()
                {
                    *action = ArtifactsViewAction::SelectCategory {
                        main: node.main_category.clone(),
                        sub: None,
                    };
                }
                for child in &node.children {
                    render_category_node(ui, child, state, action);
                }
            });
    }
}

fn format_bytes(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => {
            const KB: u64 = 1024;
            const MB: u64 = 1024 * KB;
            const GB: u64 = 1024 * MB;
            if b >= GB {
                format!("{:.2} GB", b as f64 / GB as f64)
            } else if b >= MB {
                format!("{:.2} MB", b as f64 / MB as f64)
            } else if b >= KB {
                format!("{:.2} KB", b as f64 / KB as f64)
            } else {
                format!("{b} B")
            }
        }
        None => "-".to_string(),
    }
}

/// Formats the five non-ID columns of the Desktop Linux Artifacts table:
/// `Time | Artifact / Actor | Host / Process | Action / Result | Details / Source`.
/// Uses only bounded normalized fields projected into `ArtifactRow`.
pub(crate) fn linux_artifact_table_cells(row: &ArtifactRow) -> [String; 5] {
    let time = row
        .linux_time_display
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Not recorded")
        .to_string();
    let actor = row
        .linux_actor
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&row.display_name)
        .to_string();
    let host_process = row
        .linux_host_process
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("-")
        .to_string();
    let action_result = row
        .linux_action_result
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&row.category_sub)
        .to_string();
    let details_source = row
        .linux_details_source
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(row.source_logical_path.as_deref())
        .unwrap_or(&row.logical_path)
        .to_string();
    [time, actor, host_process, action_result, details_source]
}

/// Formats the five non-ID columns of the Desktop Program Execution table:
/// `Time (UTC) | Executable / Target | Arguments / Hash | Run Count / Context | Details / Source`.
pub(crate) fn execution_artifact_table_cells(row: &ArtifactRow) -> [String; 5] {
    let time = row
        .exec_time_utc
        .as_deref()
        .or(row.modified_at.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Not recorded")
        .to_string();
    let target = row
        .exec_target
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&row.display_name)
        .to_string();
    let args = row
        .exec_arguments
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("-")
        .to_string();
    let context = row
        .exec_context
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(row.artifact_kind.as_deref())
        .unwrap_or(&row.category_sub)
        .to_string();
    let details = row
        .exec_details_source
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(row.source_logical_path.as_deref())
        .unwrap_or(&row.logical_path)
        .to_string();
    [time, target, args, context, details]
}

/// Synthetic decoded records do not own evidence bytes.  They are eligible for
/// hex viewing only when the parser persisted a source-entry relationship.
/// This prevents `/Parsed Artifacts/.../*.record` JSON projections from being
/// presented as if they were bytes from the acquired device.
pub(crate) fn artifact_has_hex_target(row: &ArtifactRow) -> bool {
    row.source_entry_id.is_some()
        || (row.entry_kind != "record"
            && !row
                .logical_path
                .to_ascii_lowercase()
                .starts_with("/parsed artifacts/")
            && !row
                .logical_path
                .to_ascii_lowercase()
                .starts_with("/windows artifacts/"))
}

fn browser_origin_label(origin: Option<&str>, source: Option<&str>) -> String {
    let origin_label = match origin.unwrap_or("") {
        "remote_synced" => "Remote synced",
        "local_browsed" => "Local to profile",
        "synced_origin_unresolved" => "Synced; source unresolved",
        "sync_eligible_origin_unresolved" => "Sync-eligible; origin unresolved",
        "imported" => "Imported into browser",
        "extension" => "Extension generated",
        "origin_unresolved" => "Origin unresolved",
        "unknown" => "Unknown",
        "" => "Not recorded",
        value => value,
    };
    match source.filter(|value| !value.trim().is_empty()) {
        Some(source) => format!("{origin_label} · {source}"),
        None => origin_label.to_string(),
    }
}

fn browser_origin_tooltip(origin: Option<&str>, source: Option<&str>) -> String {
    format!(
        "Stored visit_origin: {}\nStored visit source: {}\n\n'Local to profile' does not prove that the visit occurred on the acquired physical device; a browser profile can be copied or restored.",
        origin.unwrap_or("not recorded"),
        source.unwrap_or("not recorded"),
    )
}

fn browser_profile_sync_label(
    family: Option<&str>,
    profile: Option<&str>,
    sync_guid_short: Option<&str>,
) -> String {
    let family_profile = match (
        family.filter(|value| !value.trim().is_empty()),
        profile.filter(|value| !value.trim().is_empty()),
    ) {
        (Some(family), Some(profile)) => format!("{family} / {profile}"),
        (Some(family), None) => family.to_string(),
        (None, Some(profile)) => profile.to_string(),
        (None, None) => "Profile not recorded".to_string(),
    };
    match sync_guid_short.filter(|value| !value.trim().is_empty()) {
        Some(guid) => format!("{family_profile} · Sync {guid}"),
        None => family_profile,
    }
}

fn browser_sync_tooltip(guid: Option<&str>, note: Option<&str>) -> String {
    match guid.filter(|value| !value.trim().is_empty()) {
        Some(guid) => format!(
            "Originating Chromium Sync client GUID: {guid}\n\n{}",
            note.unwrap_or(
                "This is an opaque Chromium Sync client identifier, not a hardware-device ID."
            )
        ),
        None => "No originating Sync client GUID is recorded for this visit. This absence does not prove that the acquired physical device created the visit.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_origin_labels_do_not_overclaim_physical_device_provenance() {
        assert_eq!(
            browser_origin_label(Some("local_browsed"), Some("browsed")),
            "Local to profile · browsed"
        );
        let tooltip = browser_origin_tooltip(Some("local_browsed"), Some("browsed"));
        assert!(tooltip.contains("does not prove"));
        assert!(tooltip.contains("physical device"));
    }

    #[test]
    fn browser_sync_label_and_tooltip_keep_guid_semantics_truthful() {
        assert_eq!(
            browser_profile_sync_label(Some("chromium"), Some("Default"), Some("abcdef12")),
            "chromium / Default · Sync abcdef12"
        );
        let tooltip = browser_sync_tooltip(
            Some("abcdef12-3456"),
            Some("Opaque client identifier; not a hardware device identifier."),
        );
        assert!(tooltip.contains("abcdef12-3456"));
        assert!(tooltip.contains("not a hardware device identifier"));
    }

    #[test]
    fn linux_artifact_table_renders_readable_six_columns_and_protects_synthetic_hex() {
        let verified_linux_row = ArtifactRow {
            id: 101,
            evidence_id: 1,
            display_name: "ssh_accepted_publickey (alice)".to_string(),
            logical_path: "/Parsed Artifacts/Linux/10/00000001.record".to_string(),
            entry_kind: "record".to_string(),
            size_bytes: None,
            created_at: None,
            modified_at: None,
            category_main: "Linux Artifacts".to_string(),
            category_sub: "Authentication Logs".to_string(),
            is_deleted: false,
            artifact_kind: Some("linux_auth_event".to_string()),
            processor: Some("kdft-linux-aws-artifacts-v2".to_string()),
            has_warnings: false,
            key_path: None,
            value_name: None,
            value_type: None,
            value_preview: None,
            key_last_written: None,
            registry_timestamp_utc: None,
            registry_source_hive: None,
            registry_decoded_summary: None,
            browser_url: None,
            visit_time_utc: None,
            visit_origin: None,
            visit_source_label: None,
            browser_family: None,
            browser_profile: None,
            originator_sync_guid_short: None,
            originator_sync_guid_full: None,
            originator_sync_guid_note: None,
            cache_presence: None,
            cache_device_origin: None,
            cache_provenance_note: None,
            cache_created_utc: None,
            cache_http_status_code: None,
            cache_entry_state: None,
            cache_content_type: None,
            cache_body_size_bytes: None,
            evtx_timestamp_utc: None,
            evtx_event_id: None,
            evtx_record_id: None,
            evtx_parser_status: None,
            evtx_event_title: None,
            evtx_level: None,
            evtx_provider: None,
            evtx_channel: None,
            evtx_computer: None,
            evtx_user: None,
            evtx_payload_preview: None,
            evtx_record_file_offset: None,
            evtx_record_length: None,
            linux_time_display: Some("2026-04-01T10:15:22Z".to_string()),
            linux_actor: Some("Auth · alice".to_string()),
            linux_host_process: Some("suse-node / sshd[4312]".to_string()),
            linux_action_result: Some("ssh_accepted_publickey [success]".to_string()),
            linux_details_source: Some("src=10.0.0.50 (auth.log:7)".to_string()),
            exec_time_utc: None,
            exec_target: None,
            exec_arguments: None,
            exec_context: None,
            exec_details_source: None,
            source_entry_id: Some(10),
            source_logical_path: Some("/var/log/auth.log".to_string()),
            source_volume_index: Some(0),
        };
        let cells = linux_artifact_table_cells(&verified_linux_row);
        assert_eq!(cells[0], "2026-04-01T10:15:22Z");
        assert_eq!(cells[1], "Auth · alice");
        assert_eq!(cells[2], "suse-node / sshd[4312]");
        assert_eq!(cells[3], "ssh_accepted_publickey [success]");
        assert_eq!(cells[4], "src=10.0.0.50 (auth.log:7)");
        // Verified source_entry_id links to the real byte-backed source file.
        assert!(artifact_has_hex_target(&verified_linux_row));

        // Synthetic Linux .record without a verified source_entry_id must NOT fabricate Hex availability.
        let mut unverified_synthetic = verified_linux_row.clone();
        unverified_synthetic.source_entry_id = None;
        unverified_synthetic.source_logical_path = None;
        unverified_synthetic.linux_time_display = Some("Oct 12 08:14:22 (raw)".to_string());
        let raw_cells = linux_artifact_table_cells(&unverified_synthetic);
        assert_eq!(raw_cells[0], "Oct 12 08:14:22 (raw)");
        assert!(!artifact_has_hex_target(&unverified_synthetic));

        let mut pf_row = unverified_synthetic.clone();
        pf_row.category_main = "Program Execution".to_string();
        pf_row.category_sub = "Execution artifacts".to_string();
        pf_row.artifact_kind = Some("windows_prefetch_record".to_string());
        pf_row.exec_time_utc = Some("2026-04-01T12:00:00Z".to_string());
        pf_row.exec_target = Some("CMD.EXE".to_string());
        pf_row.exec_arguments = Some("Hash 0x1234ABCD (v30, MAM)".to_string());
        pf_row.exec_context = Some("Run count: 5".to_string());
        pf_row.exec_details_source =
            Some("32 files, 1 vol (/Windows/Prefetch/CMD.EXE-1234ABCD.pf)".to_string());
        let exec_cells = execution_artifact_table_cells(&pf_row);
        assert_eq!(exec_cells[0], "2026-04-01T12:00:00Z");
        assert_eq!(exec_cells[1], "CMD.EXE");
        assert_eq!(exec_cells[2], "Hash 0x1234ABCD (v30, MAM)");
        assert_eq!(exec_cells[3], "Run count: 5");
        assert!(exec_cells[4].contains("CMD.EXE-1234ABCD.pf"));
    }
}
