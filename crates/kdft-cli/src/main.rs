#![forbid(unsafe_code)]

//! Thin entry point for `kdft`: parses arguments, dispatches to modular
//! commands, and maps terminal outcomes to documented exit codes.

mod cli;
mod commands;
mod output;
mod performance;

use crate::cli::Cli;
use crate::output::exit_codes::classify_error;
use crate::output::format::{bound_diagnostic_text, MAX_ERROR_CHARS};
use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match commands::dispatch(cli) {
        Ok(code) => code.into_exit_code(),
        Err(error) => {
            let exit_code = classify_error(&error);
            let bounded = bound_diagnostic_text(&format!("{error:#}"), MAX_ERROR_CHARS);
            eprintln!("error: {bounded}");
            exit_code.into_exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::{
        AddEvidenceArgs, Cli, Command, CorpusCommand, DeepSearchArgs, EvidenceCommand,
        EvidenceVolumesArgs, GlobalOptionsArgs, OutputFormatArg, ProcessEvidenceArgs,
        ProgressModeArg, SearchCommand,
    };
    use crate::commands::evidence::{
        apply_cli_pipeline_status, cli_processor_selection, execute_add_evidence,
        execute_evidence_volumes, execute_process_evidence, format_evidence_volumes_human,
        AddEvidenceOutcome, EvidenceVolumesReport, MAX_VOLUME_DIAGNOSTIC_CHARS,
    };
    use crate::commands::search::run_deep_search_pages;
    use crate::output::exit_codes::{classify_error, CliCommandError, CliExitCode};
    use crate::output::format::{
        bound_diagnostic_text, escape_terminal_text, EffectiveProgressMode, OutputContext,
        OutputFormat,
    };
    use crate::output::progress::{cli_progress_tracker, format_cli_progress_jsonl};
    use crate::performance::plan::{
        apply_volume_selection, build_evidence_plan, deduplicate_physical_targets,
        format_evidence_plan_human,
    };
    use anyhow::{Context, Result};
    use clap::Parser;
    use kdft_case::case_lock::{CaseBusyError, CaseJobLock};
    use kdft_case::progress::JobProgressState;
    use kdft_case::{
        add_evidence, case_info, create_case, filesystem_entry_count, list_evidence,
        AddEvidenceOptions, CreateCaseOptions, EvidenceKind,
    };
    use kdft_desktop_core::processing::{VolumeInclusion, VolumeLvmDetails, VolumeRole};
    use kdft_desktop_core::{NativePerformanceExportService, ProcessingPreset};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn parsed_deep_args(extra: &[&str]) -> DeepSearchArgs {
        let mut argv = vec![
            "kdft",
            "search",
            "deep",
            "--case",
            "case.kdft.sqlite",
            "--query",
            "needle",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).expect("Deep Search arguments should parse");
        match cli.command {
            Command::Search {
                command: SearchCommand::Deep(args),
            } => args,
            _ => panic!("expected search deep command"),
        }
    }

    fn parsed_process_args(extra: &[&str]) -> ProcessEvidenceArgs {
        let mut argv = vec![
            "kdft",
            "evidence",
            "process",
            "--case",
            "case.kdft.sqlite",
            "--evidence-id",
            "7",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).expect("process arguments should parse");
        match cli.command {
            Command::Evidence {
                command: EvidenceCommand::Process(args),
            } => args,
            _ => panic!("expected evidence process command"),
        }
    }

    #[test]
    fn cli_processing_presets_match_shared_desktop_groups() {
        let defaults = parsed_process_args(&[]);
        let (preset, full) = cli_processor_selection(&defaults);
        assert_eq!(preset, ProcessingPreset::FullForensicAnalysis);
        assert!(full.windows_registry);
        assert!(full.windows_event_logs);
        assert!(full.email);
        assert!(full.hashing_content_capture);

        let triage = parsed_process_args(&["--preset", "ir-triage"]);
        let (preset, groups) = cli_processor_selection(&triage);
        assert_eq!(preset, ProcessingPreset::IncidentResponseTriage);
        assert!(groups.windows_registry);
        assert!(groups.windows_event_logs);
        assert!(groups.browser_activity);
        assert!(groups.srum_network);
        assert!(!groups.registry_full_tree);
        assert!(!groups.email);
        assert!(!groups.archives_containers);
        assert!(!groups.office_documents);
        assert!(!groups.hashing_content_capture);

        let metadata = parsed_process_args(&["--metadata-only"]);
        let (preset, groups) = cli_processor_selection(&metadata);
        assert_eq!(preset, ProcessingPreset::FilesystemMetadataOnly);
        assert!(groups.filesystem_metadata);
        assert!(!groups.windows_registry);
        assert!(!groups.windows_event_logs);
    }

    #[test]
    fn cli_custom_processor_list_does_not_force_other_windows_modules() {
        let args = parsed_process_args(&[
            "--processors",
            "event-logs,prefetch",
            "--registry-full-tree",
        ]);
        let (preset, groups) = cli_processor_selection(&args);
        assert_eq!(preset, ProcessingPreset::Custom);
        assert!(groups.windows_event_logs);
        assert!(groups.prefetch);
        assert!(groups.windows_registry);
        assert!(groups.registry_full_tree);
        assert!(!groups.lnk_jump_lists);
        assert!(!groups.scheduled_tasks);
        assert!(!groups.srum_network);
        assert!(!groups.browser_activity);
        assert!(!groups.hashing_content_capture);
    }

    #[test]
    fn cli_processor_groups_cover_every_implemented_catalog_entry() {
        use crate::cli::{resolve_processor_selection, CliProcessingPreset, CliProcessorGroup};
        use clap::ValueEnum;
        use kdft_desktop_core::PROCESSOR_CATALOG;

        // Every implemented shared-catalog group must be CLI-selectable, and
        // every CLI variant must map to exactly one implemented catalog key.
        // Adding/removing a processor on either side fails this contract.
        let implemented: Vec<&str> = PROCESSOR_CATALOG
            .iter()
            .filter(|entry| entry.implemented)
            .map(|entry| entry.key)
            .collect();
        let variants = CliProcessorGroup::value_variants();
        assert_eq!(
            variants.len(),
            implemented.len(),
            "CLI processor variants and implemented catalog entries diverged"
        );
        let mut mapped: Vec<&str> = Vec::new();
        for variant in variants {
            let key = match variant {
                CliProcessorGroup::FilesystemMetadata => "filesystem_metadata",
                CliProcessorGroup::DeletedRecovery => "deleted_recovery_metadata",
                CliProcessorGroup::Registry => "windows_registry",
                CliProcessorGroup::RegistryFullTree => "registry_full_tree",
                CliProcessorGroup::EventLogs => "windows_event_logs",
                CliProcessorGroup::Browsers => "browser_activity",
                CliProcessorGroup::Email => "email",
                CliProcessorGroup::LnkJumpLists => "lnk_jump_lists",
                CliProcessorGroup::Prefetch => "prefetch",
                CliProcessorGroup::ScheduledTasks => "scheduled_tasks",
                CliProcessorGroup::Srum => "srum_network",
                CliProcessorGroup::Identities => "accounts_identity",
                CliProcessorGroup::Linux => "linux_system_artifacts",
                CliProcessorGroup::AwsCloud => "aws_cloud_artifacts",
                CliProcessorGroup::Archives => "archives_containers",
                CliProcessorGroup::Documents => "office_documents",
                CliProcessorGroup::ContentCapture => "hashing_content_capture",
            };
            assert!(
                implemented.contains(&key),
                "{key} is not an implemented catalog key"
            );
            assert!(!mapped.contains(&key), "{key} mapped twice");
            mapped.push(key);
            let (_, groups) = resolve_processor_selection(
                CliProcessingPreset::FullForensic,
                &[*variant],
                false,
                false,
                false,
            );
            assert_eq!(
                groups.get_by_key(key),
                Some(true),
                "variant {variant:?} must enable {key}"
            );
        }
        assert_eq!(mapped.len(), implemented.len());

        // CLI preset names resolve to the canonical presets (no CLI-only
        // preset semantics for named presets).
        for (cli_preset, canonical) in [
            (CliProcessingPreset::FullForensic, "full_forensic"),
            (CliProcessingPreset::IrTriage, "ir_triage"),
            (CliProcessingPreset::CollectedTriage, "collected_triage"),
            (
                CliProcessingPreset::FilesystemMetadataOnly,
                "filesystem_metadata_only",
            ),
        ] {
            let resolved: ProcessingPreset = cli_preset.into();
            assert_eq!(resolved.as_str(), canonical);
        }
    }

    #[test]
    fn deep_search_cli_defaults_to_all_and_preserves_explicit_limit() {
        let defaults = parsed_deep_args(&[]);
        assert_eq!(defaults.max_results, 0);
        assert_eq!(defaults.max_file_bytes, 4096);
        assert_eq!(parsed_deep_args(&["--max-results", "17"]).max_results, 17);
    }

    #[test]
    fn corpus_validate_cli_accepts_manifest_and_json_flag() {
        let cli = Cli::try_parse_from([
            "kdft",
            "corpus",
            "validate",
            "--manifest",
            "manifest.json",
            "--json",
        ])
        .expect("corpus validation arguments should parse");
        match cli.command {
            Command::Corpus {
                command: CorpusCommand::Validate(args),
            } => {
                assert_eq!(args.manifest, PathBuf::from("manifest.json"));
                assert!(args.json);
            }
            _ => panic!("expected corpus validate command"),
        }
    }

    #[test]
    fn cli_process_status_marks_optional_parser_partial_at_top_level() -> Result<()> {
        let ctx = OutputContext::test_context(
            OutputFormat::Json,
            ProgressModeArg::None,
            false,
            true,
            false,
        );
        let tracker = cli_progress_tracker(1, "process-test", &ctx);
        tracker.finish(JobProgressState::CompleteWithDiagnostics);
        let mut output = serde_json::json!({
            "entries_indexed": 42,
            "truncated": false,
            "document_parsing": { "status": "truncated" }
        });
        apply_cli_pipeline_status(&mut output, false, true, &tracker.snapshot())?;
        assert_eq!(output["status"], "completed_with_diagnostics");
        assert_eq!(output["truncated"], false);
        assert_eq!(output["completed_with_diagnostics"], true);
        assert_eq!(output["partial_artifact_coverage"], true);
        assert_eq!(output["progress"]["state"], "complete_with_diagnostics");
        assert_eq!(output["entries_indexed"], 42);
        Ok(())
    }

    #[test]
    fn deep_search_cli_pages_all_results_and_discloses_examiner_limit() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-deep-pages-{}-{unique}",
            std::process::id()
        ));
        let evidence = root.join("evidence");
        fs::create_dir_all(&evidence)?;
        for index in 0..5 {
            fs::write(evidence.join(format!("needle-file-{index}.txt")), b"data")?;
        }
        let case = root.join("case.kdft.sqlite");
        create_case(
            &case,
            CreateCaseOptions {
                name: "CLI paged search".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case,
            AddEvidenceOptions {
                path: evidence.clone(),
                kind: EvidenceKind::Auto,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence(
            &case,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 100,
            },
        )?;

        let mut args = DeepSearchArgs {
            case: case.clone(),
            query: "needle-file".to_string(),
            evidence_id: Some(evidence_id),
            include_content: false,
            max_results: 0,
            max_file_bytes: 4096,
            category: None,
            file_types: None,
            match_mode: None,
            from_utc: None,
            to_utc: None,
            exclude_undated: false,
            json: false,
        };
        let mut names = Vec::new();
        let all = run_deep_search_pages(&args, |result| {
            names.push(result.display_name.clone());
            Ok(())
        })?;
        assert!(all.complete);
        assert!(!all.truncated);
        assert_eq!(all.results_returned, 5);
        assert_eq!(names.len(), 5);

        args.max_results = 2;
        let limited = run_deep_search_pages(&args, |_| Ok(()))?;
        assert!(!limited.complete);
        assert!(limited.truncated);
        assert_eq!(limited.results_returned, 2);
        assert_eq!(limited.stop_reason, Some("examiner_result_limit"));
        assert!(limited.continuation.is_some());

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    /// `kdft search deep --from-utc ... --to-utc ... --json`: dated hits are
    /// filtered by instant, undated hits are returned and counted unless the
    /// examiner opts out, and the summary carries the timeframe accounting.
    #[test]
    fn deep_search_cli_timeframe_filters_dated_hits_and_preserves_undated_hits() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-timeframe-{}-{unique}",
            std::process::id()
        ));
        let evidence = root.join("evidence");
        fs::create_dir_all(&evidence)?;
        fs::write(evidence.join("needle-in-window.txt"), b"data")?;
        fs::write(evidence.join("needle-out-of-window.txt"), b"data")?;
        let set_modified = |path: &std::path::Path, iso: &str| -> Result<()> {
            fs::OpenOptions::new()
                .write(true)
                .open(path)?
                .set_modified(chrono::DateTime::parse_from_rfc3339(iso)?.into())?;
            Ok(())
        };
        set_modified(
            &evidence.join("needle-in-window.txt"),
            "2026-03-15T12:00:00Z",
        )?;
        set_modified(
            &evidence.join("needle-out-of-window.txt"),
            "2025-03-15T12:00:00Z",
        )?;
        let case = root.join("case.kdft.sqlite");
        create_case(
            &case,
            CreateCaseOptions {
                name: "CLI timeframe search".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case,
            AddEvidenceOptions {
                path: evidence,
                kind: EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        kdft_case::process_evidence(
            &case,
            kdft_case::ProcessEvidenceOptions {
                evidence_id,
                max_entries: 100,
            },
        )?;
        // An artifact record without any evidence timestamp.
        let conn = kdft_case::open_existing_case(&case)?;
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json)
             VALUES (?1, ?2, '/Records/needle-undated-record', 'needle-undated-record', 'record', ?3)",
            rusqlite::params![
                kdft_case::active_case_id(&conn)?,
                evidence_id,
                serde_json::json!({ "artifact_kind": "test_record", "note": "undated" }).to_string()
            ],
        )?;
        drop(conn);

        let evidence_id_text = evidence_id.to_string();
        let parse = |extra: &[&str]| -> DeepSearchArgs {
            let mut argv = vec![
                "kdft",
                "search",
                "deep",
                "--case",
                case.to_str().unwrap(),
                "--query",
                "needle",
                "--evidence-id",
                evidence_id_text.as_str(),
                "--json",
            ];
            argv.extend_from_slice(extra);
            let cli = Cli::try_parse_from(argv).expect("search arguments should parse");
            match cli.command {
                Command::Search {
                    command: SearchCommand::Deep(args),
                } => args,
                _ => panic!("expected search deep command"),
            }
        };
        let run = |args: &DeepSearchArgs| -> Result<(Vec<String>, serde_json::Value)> {
            let mut names = Vec::new();
            let summary = run_deep_search_pages(args, |result| {
                names.push(result.display_name.clone());
                Ok(())
            })?;
            names.sort();
            Ok((names, serde_json::to_value(&summary)?))
        };

        // Default: undated hits are kept and counted, out-of-window hits are dropped.
        let (names, summary) = run(&parse(&[
            "--from-utc",
            "2026-03-01T00:00:00Z",
            "--to-utc",
            "2026-03-31T23:59:59Z",
        ]))?;
        assert!(
            names.contains(&"needle-in-window.txt".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"needle-undated-record".to_string()),
            "{names:?}"
        );
        assert!(
            !names.contains(&"needle-out-of-window.txt".to_string()),
            "{names:?}"
        );
        assert_eq!(names.len(), 2);
        let frame = &summary["timeframe"];
        assert_eq!(frame["from_utc"], "2026-03-01T00:00:00.000000000");
        assert_eq!(frame["to_utc"], "2026-03-31T23:59:59.000000000");
        assert_eq!(frame["exclude_undated"], false);
        assert_eq!(frame["undated_results_returned"], 1);
        assert_eq!(frame["dated_results_returned"], 1);
        assert_eq!(summary["results_returned"], 2);
        assert_eq!(summary["complete"], true);

        // Explicit opt-out drops only the undated hit.
        let (names, summary) = run(&parse(&[
            "--from-utc",
            "2026-03-01T00:00:00Z",
            "--to-utc",
            "2026-03-31T23:59:59Z",
            "--exclude-undated",
        ]))?;
        assert_eq!(names, vec!["needle-in-window.txt".to_string()]);
        assert_eq!(summary["timeframe"]["exclude_undated"], true);
        assert_eq!(summary["timeframe"]["undated_results_returned"], 0);

        // A non-UTC offset is converted before filtering.
        let (names, summary) = run(&parse(&[
            "--from-utc",
            "2026-03-01T02:00:00+02:00",
            "--to-utc",
            "2026-03-31T23:59:59Z",
            "--exclude-undated",
        ]))?;
        assert_eq!(names, vec!["needle-in-window.txt".to_string()]);
        assert_eq!(
            summary["timeframe"]["from_utc"],
            "2026-03-01T00:00:00.000000000"
        );

        // Open-ended window: everything on or before the bound. (A lower bound
        // alone would also match the files' creation time, which is today.)
        let (names, summary) = run(&parse(&["--to-utc", "2025-12-31T23:59:59Z"]))?;
        assert_eq!(
            names,
            vec![
                "needle-out-of-window.txt".to_string(),
                "needle-undated-record".to_string()
            ]
        );
        assert_eq!(summary["timeframe"]["from_utc"], serde_json::Value::Null);
        assert_eq!(summary["timeframe"]["undated_results_returned"], 1);

        // No timeframe: no `timeframe` block and nothing is filtered.
        let (names, summary) = run(&parse(&[]))?;
        assert_eq!(names.len(), 3);
        assert!(summary["timeframe"].is_null());

        // Invalid usage fails before any output with a clear diagnosis.
        let error = run(&parse(&["--exclude-undated"])).expect_err("opt-out without a window");
        assert!(format!("{error:#}").contains("requires a timeframe"));
        let error = run(&parse(&["--from-utc", "March 2026"])).expect_err("malformed bound");
        assert!(format!("{error:#}").contains("RFC3339"));
        let error = run(&parse(&[
            "--from-utc",
            "2026-04-01T00:00:00Z",
            "--to-utc",
            "2026-03-01T00:00:00Z",
        ]))
        .expect_err("inverted window");
        assert!(format!("{error:#}").contains("later than"));

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_exact_file_import_preserves_selected_scope_without_siblings() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-exact-scope-{}-{unique}",
            std::process::id()
        ));
        let profile_dir = root.join("profile");
        fs::create_dir_all(&profile_dir)?;
        let case_path = root.join("case.kdft.sqlite");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "CLI exact scope test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;

        let renamed_history = profile_dir.join("examiner-renamed.db");
        let conn = rusqlite::Connection::open(&renamed_history)?;
        conn.execute_batch(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
             INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, 'https://renamed.example/test', 'Renamed Hit', 1, 0, 13300000000000000, 0);
             INSERT INTO visits(id, url, visit_time, transition)
             VALUES (1, 1, 13300000000000000, 1);",
        )?;
        drop(conn);

        let sibling_history = profile_dir.join("History");
        let conn = rusqlite::Connection::open(&sibling_history)?;
        conn.execute_batch(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
             INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, 'https://sibling.example/page', 'Sibling Hit', 1, 0, 13300000000000000, 0);
             INSERT INTO visits(id, url, visit_time, transition)
             VALUES (1, 1, 13300000000000000, 1);",
        )?;
        drop(conn);

        fs::write(
            profile_dir.join("Bookmarks"),
            r#"{"roots":{"bookmark_bar":{"children":[{"type":"url","name":"Sibling Bookmark","url":"https://sibling.example/bm"}]}}}"#,
        )?;

        let outcome = execute_add_evidence(&AddEvidenceArgs {
            case: case_path.clone(),
            path: renamed_history.clone(),
            kind: "auto".to_string(),
            read_file_system: Some(true),
            no_read_file_system: false,
            notes: None,
            json: true,
        })?;

        match outcome {
            AddEvidenceOutcome::BrowserDatabase { result, value, .. } => {
                assert_eq!(value["detected"], "chromium_history_database");
                assert_eq!(result.visits_indexed, 1);
                assert_eq!(result.bookmarks_indexed, 0);
                assert_eq!(
                    PathBuf::from(&result.source_path).canonicalize()?,
                    renamed_history.canonicalize()?
                );
            }
            AddEvidenceOutcome::Standard { .. } => {
                panic!("expected browser database detection for renamed SQLite history");
            }
        }

        let evidence = list_evidence(&case_path)?;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].source_kind, "browser_history");
        assert_eq!(
            PathBuf::from(&evidence[0].source_path).canonicalize()?,
            renamed_history.canonicalize()?
        );

        let entries = kdft_case::list_filesystem_entries(&case_path, Some(evidence[0].id))?;
        assert!(entries.iter().any(|entry| {
            entry.metadata_json["artifact_kind"].as_str() == Some("browser_history_visit")
                && entry.metadata_json["url"].as_str() == Some("https://renamed.example/test")
        }));
        assert!(!entries.iter().any(|entry| {
            entry.metadata_json["url"].as_str() == Some("https://sibling.example/page")
        }));
        assert!(!entries.iter().any(|entry| {
            entry.metadata_json["artifact_kind"].as_str() == Some("browser_bookmark")
        }));

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_parses_evidence_volumes_human_and_json_forms() {
        let human = Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "3",
        ])
        .expect("parse human evidence volumes");
        match human.command {
            Command::Evidence {
                command: EvidenceCommand::Volumes(args),
            } => {
                assert_eq!(args.case, PathBuf::from("case.kdft"));
                assert_eq!(args.evidence_id, 3);
                assert!(!args.json);
            }
            _ => panic!("expected evidence volumes command"),
        }

        let json = Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "7",
            "--json",
        ])
        .expect("parse json evidence volumes");
        match json.command {
            Command::Evidence {
                command: EvidenceCommand::Volumes(args),
            } => {
                assert_eq!(args.case, PathBuf::from("case.kdft"));
                assert_eq!(args.evidence_id, 7);
                assert!(args.json);
            }
            _ => panic!("expected evidence volumes command"),
        }

        // Command must never accept BitLocker credentials or recovery keys.
        assert!(Cli::try_parse_from([
            "kdft",
            "evidence",
            "volumes",
            "--case",
            "case.kdft",
            "--evidence-id",
            "1",
            "--recovery-key",
            "000000-000000",
        ])
        .is_err());
    }

    fn sample_volumes_report() -> EvidenceVolumesReport {
        EvidenceVolumesReport {
            evidence_id: 2,
            source_kind: "image".to_string(),
            volume_count: 4,
            volumes: vec![
                VolumeInclusion {
                    volume_index: 0,
                    name: "001-lvm-vg0-not-really-lvm".to_string(),
                    filesystem: "EXT".to_string(),
                    start_offset: 1_048_576,
                    size_bytes: 536_870_912,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: true,
                    role: VolumeRole::PhysicalPartition,
                    partition_number_one_based: Some(1),
                    lvm: None,
                },
                VolumeInclusion {
                    volume_index: 1,
                    name: "002-lvm2".to_string(),
                    filesystem: "LVM2".to_string(),
                    start_offset: 537_919_488,
                    size_bytes: 21_474_836_480,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: false,
                    role: VolumeRole::LvmPhysicalVolume,
                    partition_number_one_based: Some(2),
                    lvm: None,
                },
                VolumeInclusion {
                    volume_index: 2,
                    name: "002-lvm-vg0-lv_root".to_string(),
                    filesystem: "BTRFS".to_string(),
                    start_offset: 537_919_488,
                    size_bytes: 10_737_418_240,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: true,
                    browsable: true,
                    role: VolumeRole::LvmLogicalVolume,
                    partition_number_one_based: Some(2),
                    lvm: Some(VolumeLvmDetails {
                        parent_partition_start_offset: 537_919_488,
                        parent_partition_size_bytes: 21_474_836_480,
                        volume_group_name: "vg0".to_string(),
                        physical_volume_name: "pv0".to_string(),
                        logical_volume_name: "lv_root".to_string(),
                        logical_volume_id: "lv-uuid-1".to_string(),
                        reader_supported: true,
                        warning: Some("sparse extent note".to_string()),
                    }),
                },
                VolumeInclusion {
                    volume_index: 3,
                    name: "003-encrypted".to_string(),
                    filesystem: "BitLocker (Locked)".to_string(),
                    start_offset: 22_012_755_968,
                    size_bytes: 4_294_967_296,
                    is_bitlocker: true,
                    unlocked_for_session: false,
                    included: false,
                    browsable: false,
                    role: VolumeRole::PhysicalPartition,
                    partition_number_one_based: Some(3),
                    lvm: None,
                },
            ],
        }
    }

    #[test]
    fn evidence_volumes_json_has_stable_schema_and_structured_lvm() -> Result<()> {
        let report = sample_volumes_report();
        let json = serde_json::to_value(&report)?;

        assert_eq!(json["evidence_id"], 2);
        assert_eq!(json["source_kind"], "image");
        assert_eq!(json["volume_count"], 4);
        let volumes = json["volumes"].as_array().context("volumes array")?;
        assert_eq!(volumes.len(), 4);

        assert_eq!(volumes[0]["volume_index"], 0);
        assert_eq!(volumes[0]["role"], "physical_partition");
        assert_eq!(volumes[0]["partition_number_one_based"], 1);
        assert_eq!(volumes[0]["name"], "001-lvm-vg0-not-really-lvm");
        assert_eq!(volumes[0]["filesystem"], "EXT");
        assert_eq!(volumes[0]["start_offset"], 1_048_576);
        assert_eq!(volumes[0]["size_bytes"], 536_870_912);
        assert_eq!(volumes[0]["included"], true);
        assert_eq!(volumes[0]["is_bitlocker"], false);
        assert_eq!(volumes[0]["unlocked_for_session"], false);
        assert_eq!(volumes[0]["browsable"], true);
        assert!(volumes[0]["lvm"].is_null());

        assert_eq!(volumes[1]["role"], "lvm_physical_volume");
        assert!(volumes[1]["lvm"].is_null());

        assert_eq!(volumes[2]["volume_index"], 2);
        assert_eq!(volumes[2]["role"], "lvm_logical_volume");
        assert_eq!(volumes[2]["partition_number_one_based"], 2);
        assert_eq!(volumes[2]["lvm"]["volume_group_name"], "vg0");
        assert_eq!(volumes[2]["lvm"]["logical_volume_name"], "lv_root");
        assert_eq!(
            volumes[2]["lvm"]["parent_partition_start_offset"],
            537_919_488
        );
        assert_eq!(
            volumes[2]["lvm"]["parent_partition_size_bytes"],
            21_474_836_480_u64
        );
        assert_eq!(volumes[2]["lvm"]["reader_supported"], true);
        assert_eq!(volumes[2]["lvm"]["warning"], "sparse extent note");

        let bitlocker_obj = volumes[3].as_object().context("bitlocker object")?;
        assert_eq!(bitlocker_obj["is_bitlocker"], true);
        assert_eq!(bitlocker_obj["unlocked_for_session"], false);
        assert!(!bitlocker_obj.contains_key("recovery_key"));
        assert!(!bitlocker_obj.contains_key("password"));
        assert!(!bitlocker_obj.contains_key("credential"));
        Ok(())
    }

    #[test]
    fn evidence_volumes_human_output_covers_roles_parent_coordinates_and_bitlocker() {
        let report = sample_volumes_report();
        let text = format_evidence_volumes_human(&report);

        assert!(
            text.contains(
                "Volume #0 | role: physical partition | partition: #1 | name: 001-lvm-vg0-not-really-lvm"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "Volume #1 | role: LVM2 physical-volume container | partition: #2 | name: 002-lvm2"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "Volume #2 | role: LVM logical volume | parent partition: #2 | name: 002-lvm-vg0-lv_root"
            ),
            "{text}"
        );
        assert!(text.contains("LVM: VG vg0 / LV lv_root (PV pv0)"), "{text}");
        assert!(
            text.contains(
                "Parent partition: #2 | start 0x20100000 (537919488 bytes), size 21474836480 bytes"
            ),
            "{text}"
        );
        assert!(
            text.contains("Browsable: yes | LVM reader supported: yes"),
            "{text}"
        );
        assert!(text.contains("Warning: sparse extent note"), "{text}");
        assert!(
            text.contains(
                "Physical, filesystem-volume, and decoded-media offsets are unavailable for LVM logical bytes"
            ),
            "{text}"
        );
        assert!(
            text.contains("Access: locked (BitLocker volume is locked and unavailable)"),
            "{text}"
        );
        assert!(!text.to_ascii_lowercase().contains("recovery key"));
        assert!(!text.to_ascii_lowercase().contains("password"));
    }

    #[test]
    fn evidence_volumes_failure_output_is_clear_and_bounded() -> Result<()> {
        let long_text = "x".repeat(MAX_VOLUME_DIAGNOSTIC_CHARS + 200);
        let bounded = bound_diagnostic_text(&long_text, MAX_VOLUME_DIAGNOSTIC_CHARS);
        assert!(bounded.ends_with("... [truncated]"));
        assert!(bounded.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);

        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-vol-fail-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;

        let missing_case = root.join("missing.kdft");
        let err = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: missing_case.clone(),
            evidence_id: 1,
            json: false,
        })
        .expect_err("missing case must error");
        let msg = err.to_string();
        assert!(msg.contains("Volume inspection unavailable"), "{msg}");
        assert!(msg.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);
        assert!(!missing_case.exists());

        let case_path = root.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Missing Image Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let temp_img = root.join("ephemeral.vmdk");
        fs::write(&temp_img, b"# Disk DescriptorFile\nversion=1\n")?;
        let ev_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: temp_img.clone(),
                kind: EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let undecodable_err = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: ev_id,
            json: true,
        })
        .expect_err("undecodable VMDK must fail");
        let msg = undecodable_err.to_string();
        assert!(msg.contains("Volume inspection unavailable"), "{msg}");
        assert!(msg.chars().count() <= MAX_VOLUME_DIAGNOSTIC_CHARS + 20);

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn evidence_volumes_inspection_is_read_only_and_preserves_case_generation_and_jobs(
    ) -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-vol-ro-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;
        let case_path = root.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Read-Only Volumes Inspection".to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: Some("RO-1".to_string()),
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;

        let folder = root.join("triage-folder");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("sample.txt"), b"hello")?;
        let folder_ev = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: folder.clone(),
                kind: EvidenceKind::Folder,
                read_file_system_requested: false,
                notes: None,
            },
        )?;

        let img_path = root.join("disk.img");
        let partition_start: usize = 2048 * 512;
        let partition_size: usize = 2048 * 512;
        let mut disk = vec![0u8; partition_start + partition_size];
        disk[446 + 4] = 0x83;
        disk[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;
        disk[partition_start + 0x438..partition_start + 0x43A]
            .copy_from_slice(&0xEF53u16.to_le_bytes());
        fs::write(&img_path, &disk)?;
        let image_ev = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: img_path.clone(),
                kind: EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let case_bytes_before = fs::read(&case_path)?;
        let ro_conn_before = rusqlite::Connection::open_with_flags(
            &case_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let generation_before = kdft_case::read_case_generation(&ro_conn_before, None)?;
        let jobs_before: i64 =
            ro_conn_before.query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))?;
        drop(ro_conn_before);
        let entries_before = filesystem_entry_count(&case_path)?;

        let folder_report = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: folder_ev,
            json: true,
        })?;
        assert_eq!(folder_report.source_kind, "folder");
        assert_eq!(folder_report.volume_count, 0);
        assert!(folder_report.volumes.is_empty());

        let image_report = execute_evidence_volumes(&EvidenceVolumesArgs {
            case: case_path.clone(),
            evidence_id: image_ev,
            json: false,
        })?;
        assert_eq!(image_report.source_kind, "image");
        assert_eq!(image_report.volume_count, 1);
        assert_eq!(image_report.volumes[0].volume_index, 0);
        assert_eq!(image_report.volumes[0].role, VolumeRole::PhysicalPartition);
        assert_eq!(image_report.volumes[0].partition_number_one_based, Some(1));
        assert_eq!(image_report.volumes[0].filesystem, "EXT");
        assert_eq!(image_report.volumes[0].start_offset, partition_start as u64);
        assert_eq!(image_report.volumes[0].size_bytes, partition_size as u64);

        let case_bytes_after = fs::read(&case_path)?;
        let ro_conn_after = rusqlite::Connection::open_with_flags(
            &case_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let generation_after = kdft_case::read_case_generation(&ro_conn_after, None)?;
        let jobs_after: i64 =
            ro_conn_after.query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))?;
        drop(ro_conn_after);
        let entries_after = filesystem_entry_count(&case_path)?;
        let disk_after = fs::read(&img_path)?;

        assert_eq!(generation_before, generation_after);
        assert_eq!(jobs_before, 0);
        assert_eq!(jobs_after, 0);
        assert_eq!(entries_before, entries_after);
        assert_eq!(case_bytes_before, case_bytes_after);
        assert_eq!(disk, disk_after);

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn cli_parses_collected_triage_preset_and_kind() {
        let add_cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "add",
            "--case",
            "case.kdft",
            "--path",
            "C:\\triage\\bundle",
            "--kind",
            "collected-triage",
        ])
        .expect("parse collected-triage evidence add");
        match add_cli.command {
            Command::Evidence {
                command: EvidenceCommand::Add(args),
            } => {
                assert_eq!(
                    EvidenceKind::parse(&args.kind).expect("parse kind"),
                    EvidenceKind::CollectedTriage
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let proc_args = parsed_process_args(&["--preset", "collected-triage"]);
        let (preset, groups) = cli_processor_selection(&proc_args);
        assert_eq!(preset, ProcessingPreset::CollectedTriage);
        assert!(!groups.filesystem_metadata);
        assert!(!groups.deleted_recovery_metadata);
        assert!(!groups.hashing_content_capture);
        assert!(groups.windows_event_logs);
        assert!(groups.windows_registry);
        assert!(groups.browser_activity);
        assert!(groups.prefetch);
        assert!(groups.lnk_jump_lists);
        assert!(groups.scheduled_tasks);
        assert!(groups.srum_network);
    }

    #[test]
    fn cli_process_collected_triage_runs_end_to_end_and_exports_csvs() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-collected-triage-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let case_path = root.join("cli_triage.kdft");
        let bundle = root.join("kape_bundle");
        let csv_dir = root.join("csv_out");
        fs::create_dir_all(bundle.join("C/Windows/Prefetch"))?;
        fs::write(bundle.join("2026-04-01_CopyLog.csv"), b"Source,Dest\r\n")?;
        let mut pf = vec![0_u8; 304];
        pf[0..4].copy_from_slice(&26_u32.to_le_bytes());
        pf[4..8].copy_from_slice(b"SCCA");
        pf[12..16].copy_from_slice(&304_u32.to_le_bytes());
        for (idx, u) in "NOTEPAD.EXE".encode_utf16().enumerate() {
            pf[16 + idx * 2..18 + idx * 2].copy_from_slice(&u.to_le_bytes());
        }
        fs::write(
            bundle.join("C/Windows/Prefetch/NOTEPAD.EXE-12345678.pf"),
            &pf,
        )?;

        create_case(
            &case_path,
            CreateCaseOptions {
                name: "CLI Collected Triage".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: bundle.clone(),
                kind: EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "process",
            "--case",
            case_path.to_str().unwrap(),
            "--evidence-id",
            &evidence_id.to_string(),
            "--preset",
            "collected-triage",
            "--export-csv-dir",
            csv_dir.to_str().unwrap(),
            "--json",
        ])?;
        let out_ctx = OutputContext::resolve(&cli.global, true);
        let proc_args = match cli.command {
            Command::Evidence {
                command: EvidenceCommand::Process(args),
            } => args,
            other => panic!("unexpected command: {other:?}"),
        };
        let (output, exit_code) = execute_process_evidence(&proc_args, &out_ctx)?;
        assert_eq!(exit_code, CliExitCode::Success);
        assert_eq!(output["processing_preset"], "collected_triage");
        assert_eq!(output["cancelled"], false);
        assert!(csv_dir.join("triage_manifest.csv").is_file());
        assert!(csv_dir.join("windows_artifacts.csv").is_file());
        assert!(csv_dir.join("triage_provenance_index.csv").is_file());

        let perf_json = root.join("perf.json");
        let perf_csv = root.join("perf.csv");
        let perf_cli = Cli::try_parse_from([
            "kdft",
            "evidence",
            "perf-summary",
            "--case",
            case_path.to_str().unwrap(),
            "--export-json",
            perf_json.to_str().unwrap(),
            "--export-csv",
            perf_csv.to_str().unwrap(),
            "--json",
        ])?;
        match perf_cli.command {
            Command::Evidence {
                command: EvidenceCommand::PerfSummary(args),
            } => {
                let summary = NativePerformanceExportService::summarize_job_performance(
                    &args.case,
                    args.job_id,
                )?;
                assert_eq!(summary.preset_name.as_deref(), Some("collected_triage"));
                assert!(!summary.stages.is_empty());
                NativePerformanceExportService::export_job_performance_json(
                    &args.case,
                    Some(summary.job_id),
                    args.export_json.as_ref().unwrap(),
                )?;
                NativePerformanceExportService::export_job_performance_csv(
                    &args.case,
                    Some(summary.job_id),
                    args.export_csv.as_ref().unwrap(),
                )?;
                assert!(perf_json.is_file());
                assert!(perf_csv.is_file());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn global_format_progress_and_terminal_escaping_rules_are_enforced() -> Result<()> {
        // Legacy --json resolves to Json when --format is omitted.
        let global_default = GlobalOptionsArgs::default();
        assert_eq!(
            OutputContext::resolve(&global_default, true).format,
            OutputFormat::Json
        );
        assert_eq!(
            OutputContext::resolve(&global_default, false).format,
            OutputFormat::Human
        );

        // Explicit --format jsonl takes precedence.
        let global_jsonl = GlobalOptionsArgs {
            format: Some(OutputFormatArg::Jsonl),
            ..Default::default()
        };
        assert_eq!(
            OutputContext::resolve(&global_jsonl, false).format,
            OutputFormat::Jsonl
        );

        // JSON stdout is never contaminated by auto progress.
        let json_auto = OutputContext::test_context(
            OutputFormat::Json,
            ProgressModeArg::Auto,
            false,
            false,
            true,
        );
        assert_eq!(json_auto.effective_progress(), EffectiveProgressMode::None);

        // Human interactive TTY writes progress to stdout (PowerShell-safe, no red stderr).
        let human_tty = OutputContext::test_context(
            OutputFormat::Human,
            ProgressModeArg::Auto,
            false,
            false,
            true,
        );
        assert_eq!(
            human_tty.effective_progress(),
            EffectiveProgressMode::PlainStdout
        );

        // Redirected or --non-interactive suppresses progress cleanly.
        let redirected = OutputContext::test_context(
            OutputFormat::Human,
            ProgressModeArg::Auto,
            false,
            false,
            false,
        );
        assert_eq!(redirected.effective_progress(), EffectiveProgressMode::None);

        // --progress jsonl with --format jsonl streams JSONL to stdout; with --format json streams to stderr.
        let jsonl_both = OutputContext::test_context(
            OutputFormat::Jsonl,
            ProgressModeArg::Jsonl,
            false,
            true,
            false,
        );
        assert_eq!(
            jsonl_both.effective_progress(),
            EffectiveProgressMode::JsonlStdout
        );
        let json_with_jsonl_prog = OutputContext::test_context(
            OutputFormat::Json,
            ProgressModeArg::Jsonl,
            false,
            true,
            false,
        );
        assert_eq!(
            json_with_jsonl_prog.effective_progress(),
            EffectiveProgressMode::JsonlStderr
        );

        // --quiet silences even explicit --progress plain.
        let quiet_ctx = OutputContext::test_context(
            OutputFormat::Human,
            ProgressModeArg::Plain,
            true,
            false,
            true,
        );
        assert_eq!(quiet_ctx.effective_progress(), EffectiveProgressMode::None);

        // Untrusted ANSI control codes are escaped.
        assert_eq!(
            escape_terminal_text("bad\x1b[31mred\x07file.txt"),
            "bad\\u{001B}[31mred\\u{0007}file.txt"
        );

        // JSONL progress event is valid JSON.
        let tracker = cli_progress_tracker(1, "test", &json_auto);
        let line = format_cli_progress_jsonl(&tracker.snapshot())?;
        let parsed: serde_json::Value = serde_json::from_str(&line)?;
        assert_eq!(parsed["event"], "progress");
        assert_eq!(parsed["state"], "active");
        Ok(())
    }

    #[test]
    fn evidence_plan_is_read_only_deduplicates_lvm_targets_and_discloses_skipped_processors(
    ) -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-plan-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;
        let case_path = root.join("plan_case.kdft");
        let fixture = kdft_case::test_fixtures::build_lvm_ext_vmdk(&root)?;

        create_case(
            &case_path,
            CreateCaseOptions {
                name: "CLI Evidence Plan Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: fixture.vmdk_path.clone(),
                kind: EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        let case_bytes_before = fs::read(&case_path)?;
        let cli = Cli::try_parse_from([
            "kdft",
            "--format",
            "json",
            "evidence",
            "plan",
            "--case",
            case_path.to_str().unwrap(),
            "--evidence-id",
            &evidence_id.to_string(),
            "--preset",
            "ir-triage",
            "--all-browsable-volumes",
        ])?;
        let plan_args = match cli.command {
            Command::Evidence {
                command: EvidenceCommand::Plan(args),
            } => args,
            other => panic!("unexpected command: {other:?}"),
        };
        let plan = build_evidence_plan(&plan_args)?;
        assert!(plan.read_only);
        assert_eq!(plan.preset, "ir_triage");
        assert_eq!(plan.discovered_volume_count, 2);
        assert_eq!(plan.selected_volume_indices, vec![1]);
        assert_eq!(plan.deduplicated_physical_targets.len(), 1);
        assert_eq!(
            plan.deduplicated_physical_targets[0].target_role,
            "lvm2_parent_physical_volume"
        );
        assert!(plan
            .enabled_processors
            .iter()
            .any(|p| p.id == "linux_system_artifacts"));
        assert!(plan
            .skipped_processors
            .iter()
            .any(|p| p.id == "office_documents"));
        assert!(plan
            .skipped_processors
            .iter()
            .any(|p| p.id == "hashing_content_capture"));
        assert!(!plan.content_capture_runs);
        assert!(!plan.unsupported_processors.is_empty());
        // Shared-catalog coverage: every catalog plan_id appears exactly
        // once across enabled/skipped/unsupported — in particular the two
        // unimplemented groups must be disclosed, never silently omitted.
        {
            use kdft_desktop_core::PROCESSOR_CATALOG;
            let mut seen: Vec<&str> = Vec::new();
            for entry in plan
                .enabled_processors
                .iter()
                .chain(plan.skipped_processors.iter())
                .chain(plan.unsupported_processors.iter())
            {
                assert!(
                    !seen.contains(&entry.id),
                    "duplicate plan entry {}",
                    entry.id
                );
                seen.push(entry.id);
            }
            for catalog_entry in PROCESSOR_CATALOG.iter() {
                assert!(
                    seen.contains(&catalog_entry.plan_id),
                    "catalog processor {} missing from plan",
                    catalog_entry.plan_id
                );
            }
            assert!(plan
                .unsupported_processors
                .iter()
                .any(|p| p.id == "sqlite_databases"));
            assert!(plan
                .unsupported_processors
                .iter()
                .any(|p| p.id == "pictures_media"));
        }

        let human = format_evidence_plan_human(&plan);
        assert!(human.contains("Processing Plan (read-only)"));
        assert!(human.contains("lvm2_parent_physical_volume"));
        assert!(human.contains("Enabled processors"));
        assert!(human.contains("Skipped processors"));

        // Verify strictly read-only: case bytes unchanged and zero jobs created.
        assert_eq!(fs::read(&case_path)?, case_bytes_before);

        // Verify multiple LVM LVs under the same PV deduplicate to 1 physical target.
        let mut multi_lvm = vec![
            VolumeInclusion {
                volume_index: 1,
                name: "rootvg/rootlv".to_string(),
                filesystem: "BTRFS".to_string(),
                start_offset: 1_048_576,
                size_bytes: 1024,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: false,
                browsable: true,
                role: VolumeRole::LvmLogicalVolume,
                partition_number_one_based: Some(2),
                lvm: Some(VolumeLvmDetails {
                    parent_partition_start_offset: 1_048_576,
                    parent_partition_size_bytes: 8_388_608,
                    volume_group_name: "rootvg".to_string(),
                    physical_volume_name: "pv0".to_string(),
                    logical_volume_name: "rootlv".to_string(),
                    logical_volume_id: "lv-1".to_string(),
                    reader_supported: true,
                    warning: None,
                }),
            },
            VolumeInclusion {
                volume_index: 2,
                name: "rootvg/homelv".to_string(),
                filesystem: "EXT".to_string(),
                start_offset: 1_048_576,
                size_bytes: 2048,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: false,
                browsable: true,
                role: VolumeRole::LvmLogicalVolume,
                partition_number_one_based: Some(2),
                lvm: Some(VolumeLvmDetails {
                    parent_partition_start_offset: 1_048_576,
                    parent_partition_size_bytes: 8_388_608,
                    volume_group_name: "rootvg".to_string(),
                    physical_volume_name: "pv0".to_string(),
                    logical_volume_name: "homelv".to_string(),
                    logical_volume_id: "lv-2".to_string(),
                    reader_supported: true,
                    warning: None,
                }),
            },
        ];
        apply_volume_selection(&mut multi_lvm, &[1, 2], false)?;
        let dedup = deduplicate_physical_targets(&multi_lvm);
        assert_eq!(dedup.len(), 1);
        assert_eq!(dedup[0].source_volume_indices, vec![1, 2]);
        assert!(apply_volume_selection(&mut multi_lvm, &[99], false).is_err());

        // Plan command must never accept a BitLocker recovery key flag.
        assert!(Cli::try_parse_from([
            "kdft",
            "evidence",
            "plan",
            "--case",
            "case.kdft",
            "--evidence-id",
            "1",
            "--recovery-key",
            "000000-000000",
        ])
        .is_err());

        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn exit_codes_and_case_busy_locking_behave_cleanly() -> Result<()> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("kdft-cli-busy-{}-{unique}", std::process::id()));
        fs::create_dir_all(&root)?;
        let case_path = root.join("busy.kdft");
        let folder = root.join("evidence");
        fs::create_dir_all(&folder)?;
        fs::write(folder.join("note.txt"), b"hello")?;

        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Busy Case Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: folder.clone(),
                kind: EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;

        // Hold an active cross-process case job lock (simulating KDFT Desktop processing).
        let lock = CaseJobLock::try_acquire(&case_path, evidence_id, "forensic_analysis")?;

        // Read-only `case_info` still succeeds immediately without hanging!
        let info = case_info(&case_path)?;
        assert_eq!(info.name, "Busy Case Test");

        // A contending mutating process command fails immediately with CaseBusy exit code!
        let proc_args = ProcessEvidenceArgs {
            case: case_path.clone(),
            evidence_id,
            max_entries: 0,
            preset: crate::cli::CliProcessingPreset::FilesystemMetadataOnly,
            processors: Vec::new(),
            metadata_only: true,
            skip_emails: false,
            registry_full_tree: false,
            volumes: Vec::new(),
            all_browsable_volumes: false,
            rebuild_filesystem_snapshot: false,
            export_csv_dir: None,
            json: true,
        };
        let out_ctx = OutputContext::test_context(
            OutputFormat::Json,
            ProgressModeArg::None,
            true,
            true,
            false,
        );
        let err = execute_process_evidence(&proc_args, &out_ctx)
            .expect_err("contending process must fail fast when lock is held");
        assert!(err.downcast_ref::<CaseBusyError>().is_some());
        assert_eq!(classify_error(&err), CliExitCode::CaseBusy);
        assert_eq!(CliExitCode::CaseBusy.code(), 4);

        // Verify other documented error classifications.
        let export_err: anyhow::Error =
            CliCommandError::new(CliExitCode::ExportFailed, "export failed").into();
        assert_eq!(classify_error(&export_err), CliExitCode::ExportFailed);
        let integrity_err: anyhow::Error = CliCommandError::new(
            CliExitCode::IntegrityVerificationFailed,
            "golden corpus validation did not pass",
        )
        .into();
        assert_eq!(
            classify_error(&integrity_err),
            CliExitCode::IntegrityVerificationFailed
        );

        drop(lock);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }
}
