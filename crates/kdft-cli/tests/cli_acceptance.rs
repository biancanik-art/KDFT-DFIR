#![forbid(unsafe_code)]

//! End-to-end CLI acceptance tests spawning the real `kdft` binary against
//! scratch synthetic fixtures only (never touching real evidence or cases).

use kdft_case::case_lock::CaseJobLock;
use kdft_case::test_fixtures::build_lvm_ext_vmdk;
use kdft_case::{open_existing_case_read_only, sha256_hex};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct ScratchDir {
    root: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should follow Unix epoch")
            .as_nanos();
        let seq = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-accept-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("scratch dir should be created");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("parent dir should be created");
        }
        fs::write(&full, bytes).expect("fixture file should be written");
        full
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_kdft(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kdft"))
        .args(args)
        .output()
        .expect("kdft binary should execute")
}

fn hash_tree(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir should succeed") {
            let entry = entry.expect("dir entry should succeed");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip_prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                let data = fs::read(&path).expect("read file for sha256");
                out.insert(rel, sha256_hex(&data));
            }
        }
    }
    out
}

fn build_prefetch_bytes(exe_name: &str) -> Vec<u8> {
    let mut pf = vec![0_u8; 304];
    pf[0..4].copy_from_slice(&26_u32.to_le_bytes());
    pf[4..8].copy_from_slice(b"SCCA");
    pf[12..16].copy_from_slice(&304_u32.to_le_bytes());
    for (idx, u) in exe_name.encode_utf16().take(29).enumerate() {
        pf[16 + idx * 2..18 + idx * 2].copy_from_slice(&u.to_le_bytes());
    }
    pf
}

#[test]
fn help_and_global_flags_are_documented() {
    let out = run_kdft(&["--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
    for expected in [
        "--format",
        "--progress",
        "--quiet",
        "--no-color",
        "--non-interactive",
        "case",
        "evidence",
        "search",
        "report",
    ] {
        assert!(
            stdout.contains(expected),
            "expected `{expected}` in `kdft --help`, got:\n{stdout}"
        );
    }

    let ev_help = run_kdft(&["evidence", "--help"]);
    assert!(ev_help.status.success());
    let ev_stdout = String::from_utf8(ev_help.stdout).expect("UTF-8 stdout");
    for expected in ["add", "plan", "process", "volumes", "perf-summary"] {
        assert!(
            ev_stdout.contains(expected),
            "expected `{expected}` in `kdft evidence --help`, got:\n{ev_stdout}"
        );
    }
}

#[test]
fn linux_triage_cli_plan_process_json_purity_exit_codes_secret_withholding_and_immutability() {
    let scratch = ScratchDir::new("linux-triage");
    let case_path = scratch.path().join("case.kdft");
    let ev_root = scratch.path().join("linux_ev");
    fs::create_dir_all(&ev_root).expect("ev root");

    let fake_secret = "KDFT_TEST_FAKE_AWS_SECRET_TOKEN_DO_NOT_LEAK_778899";
    scratch.write_file("linux_ev/etc/hostname", b"lab-suse-node01\n");
    scratch.write_file(
        "linux_ev/etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000:Analyst:/home/analyst:/bin/bash\n",
    );
    scratch.write_file(
        "linux_ev/var/log/auth.log",
        b"2026-04-01T10:15:22Z lab-suse-node01 sshd[421]: Accepted publickey for analyst from 198.51.100.10 port 51234 ssh2\n",
    );
    scratch.write_file(
        "linux_ev/home/analyst/.bash_history",
        b"#1775038522\nwhoami\n",
    );
    scratch.write_file(
        "linux_ev/home/analyst/.aws/credentials",
        format!(
            "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = {fake_secret}\n"
        )
        .as_bytes(),
    );
    // Binary unsupported wtmp triggers an explicit diagnostic -> SuccessWithDiagnostics (exit 3)
    scratch.write_file(
        "linux_ev/var/log/wtmp",
        &[0x07, 0x00, 0x00, 0x00, 0xAA, 0xBB],
    );

    let before_hashes = hash_tree(&ev_root);
    let case_str = case_path.to_str().expect("UTF-8 case path");
    let ev_str = ev_root.to_str().expect("UTF-8 ev path");

    // 1. Legacy `--json` compatibility on `case create` and `evidence add`
    let create = run_kdft(&[
        "case",
        "create",
        "--case",
        case_str,
        "--name",
        "CLI Accept",
        "--json",
    ]);
    assert_eq!(create.status.code(), Some(0));
    assert!(
        create.stderr.is_empty(),
        "expected clean stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let _: Value = serde_json::from_slice(&create.stdout).expect("valid JSON on case create");

    let add = run_kdft(&[
        "evidence", "add", "--case", case_str, "--path", ev_str, "--kind", "folder", "--json",
    ]);
    assert_eq!(add.status.code(), Some(0));
    assert!(add.stderr.is_empty());
    let add_json: Value = serde_json::from_slice(&add.stdout).expect("valid JSON on evidence add");
    let ev_id = add_json["evidence_id"]
        .as_i64()
        .expect("evidence_id")
        .to_string();

    // 2. `evidence plan --format json` is strictly read-only (no job created)
    let plan = run_kdft(&[
        "--format",
        "json",
        "evidence",
        "plan",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "ir-triage",
    ]);
    assert_eq!(plan.status.code(), Some(0));
    assert!(plan.stderr.is_empty());
    let plan_json: Value = serde_json::from_slice(&plan.stdout).expect("valid JSON plan");
    assert_eq!(plan_json["preset"], "ir_triage");
    assert_eq!(plan_json["filesystem_indexing_will_run"], true);
    assert_eq!(plan_json["content_capture_runs"], false);
    assert!(plan_json["enabled_processors"]
        .as_array()
        .expect("enabled")
        .iter()
        .any(|p| p["id"] == "linux_system_artifacts"));
    assert!(plan_json["skipped_processors"]
        .as_array()
        .expect("skipped")
        .iter()
        .any(|p| p["id"] == "registry_full_tree"));

    // Confirm plan did not create any processing job
    {
        let conn = open_existing_case_read_only(&case_path, 2_000).expect("read-only open");
        let job_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))
            .expect("count jobs");
        assert_eq!(
            job_count, 0,
            "evidence plan must not create any processing job"
        );
    }

    // 3. Clean metadata-only run -> exit code 0, pure JSON stdout, zero stderr
    let meta = run_kdft(&[
        "--format",
        "json",
        "--progress",
        "none",
        "evidence",
        "process",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "filesystem-metadata-only",
    ]);
    assert_eq!(
        meta.status.code(),
        Some(0),
        "clean metadata-only run should exit 0, stderr: {}",
        String::from_utf8_lossy(&meta.stderr)
    );
    assert!(
        meta.stderr.is_empty(),
        "progress=none + format=json should leave stderr empty"
    );
    let meta_json: Value = serde_json::from_slice(&meta.stdout).expect("valid JSON stdout");
    assert_eq!(meta_json["status"], "completed");

    // 4. Non-interactive snapshot rebuild guard blocks silent replacement (exit code 2)
    let blocked = run_kdft(&[
        "--non-interactive",
        "--format",
        "json",
        "evidence",
        "process",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "ir-triage",
    ]);
    assert_eq!(
        blocked.status.code(),
        Some(2),
        "non-interactive rerun without --rebuild-filesystem-snapshot should exit 2"
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(blocked_stderr.contains("--rebuild-filesystem-snapshot"));

    // 5. Explicit `--rebuild-filesystem-snapshot` with `--format jsonl --progress jsonl`:
    //    every stdout line must parse as valid JSON, and unsupported wtmp yields exit code 3.
    let ir = run_kdft(&[
        "--non-interactive",
        "--format",
        "jsonl",
        "--progress",
        "jsonl",
        "evidence",
        "process",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "ir-triage",
        "--rebuild-filesystem-snapshot",
    ]);
    assert_eq!(
        ir.status.code(),
        Some(3),
        "IR triage with unsupported wtmp diagnostic should exit 3 (SuccessWithDiagnostics), stderr: {}",
        String::from_utf8_lossy(&ir.stderr)
    );
    assert!(ir.stderr.is_empty(), "jsonl+jsonl should keep stderr clean");
    let ir_stdout = String::from_utf8(ir.stdout).expect("UTF-8 stdout");
    assert!(
        !ir_stdout.contains(fake_secret),
        "AWS secret value must NEVER appear in stdout"
    );
    let lines: Vec<&str> = ir_stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 2,
        "expected progress JSONL lines plus final result line, got {}",
        lines.len()
    );
    let mut saw_progress = false;
    let mut last_obj = Value::Null;
    for line in &lines {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("every JSONL stdout line must be valid JSON ({e}): {line}"));
        if parsed.get("event").and_then(|v| v.as_str()) == Some("progress") {
            saw_progress = true;
        }
        last_obj = parsed;
    }
    assert!(saw_progress, "expected at least one JSONL progress event");
    assert_eq!(last_obj["status"], "completed_with_diagnostics");

    // 6. Verify AWS secret is withheld from every persisted database row
    {
        let conn = open_existing_case_read_only(&case_path, 2_000).expect("read-only open");
        let leaked_entries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE metadata_json LIKE ?1 OR logical_path LIKE ?1",
                rusqlite::params![format!("%{fake_secret}%")],
                |r| r.get(0),
            )
            .expect("check filesystem_entries for secret leak");
        assert_eq!(
            leaked_entries, 0,
            "AWS secret must never be persisted in filesystem_entries"
        );
        let leaked_segments: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entry_text_segments WHERE CAST(content AS TEXT) LIKE ?1",
                rusqlite::params![format!("%{fake_secret}%")],
                |r| r.get(0),
            )
            .expect("check text segments for secret leak");
        assert_eq!(
            leaked_segments, 0,
            "AWS secret must never be persisted in text segments"
        );
    }

    // 7. Evidence directory SHA-256 unchanged after all CLI runs
    let after_hashes = hash_tree(&ev_root);
    assert_eq!(
        before_hashes, after_hashes,
        "evidence files must remain byte-for-byte unchanged"
    );
}

#[test]
fn busy_case_fails_fast_with_exit_4_while_case_info_succeeds_read_only() {
    let scratch = ScratchDir::new("busy-case");
    let case_path = scratch.path().join("busy.kdft");
    let ev_root = scratch.path().join("ev");
    fs::create_dir_all(&ev_root).expect("ev root");
    scratch.write_file("ev/readme.txt", b"hello\n");

    let case_str = case_path.to_str().expect("UTF-8 case path");
    let ev_str = ev_root.to_str().expect("UTF-8 ev path");

    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            case_str,
            "--name",
            "Busy Case",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    let add = run_kdft(&[
        "evidence", "add", "--case", case_str, "--path", ev_str, "--kind", "folder", "--json",
    ]);
    assert_eq!(add.status.code(), Some(0));
    let ev_id = serde_json::from_slice::<Value>(&add.stdout).expect("json")["evidence_id"]
        .as_i64()
        .expect("id")
        .to_string();

    // Hold the cross-process OS job lock in this test process
    let _guard =
        CaseJobLock::try_acquire(&case_path, 1, "test_job").expect("acquire test job lock");

    // Mutating `evidence process` in child process must fail fast with exit code 4 (CaseBusy)
    let started = std::time::Instant::now();
    let busy = run_kdft(&[
        "--format",
        "json",
        "evidence",
        "process",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "filesystem-metadata-only",
    ]);
    let elapsed = started.elapsed();
    assert_eq!(
        busy.status.code(),
        Some(4),
        "busy case must return CliExitCode::CaseBusy (4), stderr: {}",
        String::from_utf8_lossy(&busy.stderr)
    );
    assert!(
        elapsed.as_secs() < 10,
        "busy case check must fail quickly, took {:?}",
        elapsed
    );
    let stderr = String::from_utf8_lossy(&busy.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("case is busy"),
        "stderr should explain busy lock: {stderr}"
    );

    // Read-only `case info` must still succeed quickly!
    let info = run_kdft(&["case", "info", "--case", case_str, "--format", "json"]);
    assert_eq!(
        info.status.code(),
        Some(0),
        "read-only case info must succeed while job lock is held"
    );
    let info_json: Value = serde_json::from_slice(&info.stdout).expect("valid JSON");
    assert_eq!(info_json["name"], "Busy Case");
}

#[test]
fn lvm_ext_vmdk_plan_and_volumes_deduplicate_physical_targets_and_disclose_coordinates() {
    let scratch = ScratchDir::new("lvm-plan");
    let case_path = scratch.path().join("lvm.kdft");
    let vmdk_dir = scratch.path().join("lvm_ext_dir");
    fs::create_dir_all(&vmdk_dir).expect("vmdk dir");
    let vmdk_fixture = build_lvm_ext_vmdk(&vmdk_dir).expect("build synthetic LVM EXT VMDK");

    let case_str = case_path.to_str().expect("UTF-8 case path");
    let vmdk_str = vmdk_fixture.vmdk_path.to_str().expect("UTF-8 vmdk path");

    assert_eq!(
        run_kdft(&["case", "create", "--case", case_str, "--name", "LVM Plan", "--json"])
            .status
            .code(),
        Some(0)
    );
    let add = run_kdft(&[
        "evidence", "add", "--case", case_str, "--path", vmdk_str, "--kind", "image", "--json",
    ]);
    assert_eq!(add.status.code(), Some(0));
    let ev_id = serde_json::from_slice::<Value>(&add.stdout).expect("json")["evidence_id"]
        .as_i64()
        .expect("id")
        .to_string();

    let vols = run_kdft(&[
        "evidence",
        "volumes",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--format",
        "json",
    ]);
    assert_eq!(vols.status.code(), Some(0));
    let vols_json: Value = serde_json::from_slice(&vols.stdout).expect("valid JSON volumes");
    assert!(vols_json["volume_count"].as_u64().unwrap_or(0) >= 2);

    let plan = run_kdft(&[
        "evidence",
        "plan",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "ir-triage",
        "--all-browsable-volumes",
        "--format",
        "json",
    ]);
    assert_eq!(plan.status.code(), Some(0));
    let plan_json: Value = serde_json::from_slice(&plan.stdout).expect("valid JSON plan");
    assert_eq!(plan_json["evidence_type"], "image");
    assert!(
        !plan_json["deduplicated_physical_targets"]
            .as_array()
            .expect("targets")
            .is_empty(),
        "LVM plan must report deduplicated physical targets"
    );
    assert!(
        plan_json["known_limitations"]
            .as_array()
            .expect("limitations")
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains("LVM")),
        "LVM plan must disclose LVM coordinate limitations"
    );
}

#[test]
fn collected_triage_cli_processes_and_exports_csv_manifest() {
    let scratch = ScratchDir::new("collected-triage");
    let case_path = scratch.path().join("triage.kdft");
    let bundle_root = scratch.path().join("kape_bundle");
    let export_dir = scratch.path().join("csv_exports");
    fs::create_dir_all(&bundle_root).expect("bundle root");

    scratch.write_file("kape_bundle/_kape.cli.log", b"KAPE synthetic triage log\n");
    scratch.write_file(
        "kape_bundle/C/Windows/Prefetch/CMD.EXE-12345678.pf",
        &build_prefetch_bytes("CMD.EXE"),
    );

    let case_str = case_path.to_str().expect("UTF-8 case path");
    let bundle_str = bundle_root.to_str().expect("UTF-8 bundle path");
    let export_str = export_dir.to_str().expect("UTF-8 export path");

    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            case_str,
            "--name",
            "Collected",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    let add = run_kdft(&[
        "evidence",
        "add",
        "--case",
        case_str,
        "--path",
        bundle_str,
        "--kind",
        "collected_triage",
        "--json",
    ]);
    assert_eq!(add.status.code(), Some(0));
    let ev_id = serde_json::from_slice::<Value>(&add.stdout).expect("json")["evidence_id"]
        .as_i64()
        .expect("id")
        .to_string();

    let proc_out = run_kdft(&[
        "--format",
        "json",
        "--progress",
        "none",
        "evidence",
        "process",
        "--case",
        case_str,
        "--evidence-id",
        &ev_id,
        "--preset",
        "collected-triage",
        "--export-csv-dir",
        export_str,
    ]);
    assert!(
        matches!(proc_out.status.code(), Some(0 | 3)),
        "collected triage should succeed, code={:?}, stderr={}",
        proc_out.status.code(),
        String::from_utf8_lossy(&proc_out.stderr)
    );
    let proc_json: Value = serde_json::from_slice(&proc_out.stdout).expect("valid JSON");
    assert_eq!(proc_json["processing_preset"], "collected_triage");
    assert!(
        proc_json["csv_export"].is_object(),
        "csv_export summary should be returned"
    );
    assert!(
        export_dir.join("triage_manifest.csv").exists(),
        "triage_manifest.csv should be created"
    );
    assert!(
        export_dir.join("windows_artifacts.csv").exists(),
        "windows_artifacts.csv should be created"
    );

    // Performance summary export works read-only
    let perf = run_kdft(&[
        "evidence",
        "perf-summary",
        "--case",
        case_str,
        "--format",
        "json",
    ]);
    assert_eq!(perf.status.code(), Some(0));
    let perf_json: Value = serde_json::from_slice(&perf.stdout).expect("valid JSON perf summary");
    assert!(perf_json["stages"]
        .as_array()
        .expect("stages")
        .iter()
        .any(|s| s["processor_name"] == "collected_triage_manifest"));
}

fn assert_no_sqlite_sidecars_or_joblock(case_path: &Path) {
    let base = case_path.display();
    for suffix in [
        "-wal",
        "-shm",
        "-journal",
        ".joblock",
        ".joblock.owner.json",
    ] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        assert!(
            !sidecar.exists(),
            "read-only CLI must not create sidecar file {}",
            sidecar.display()
        );
    }
}

#[test]
fn read_only_cli_commands_never_mutate_legacy_or_current_cases_and_never_create_wal_shm_or_locks() {
    let scratch = ScratchDir::new("ro-cli-immutability");
    let ev_root = scratch.path().join("ev");
    fs::create_dir_all(&ev_root).expect("ev dir");
    scratch.write_file("ev/sample_needle.txt", b"forensic needle text\n");
    let ev_str = ev_root.to_str().expect("UTF-8 ev path");

    // --- Part A: Legacy case (application_id == 0, rollback journal mode, no projection rows) ---
    let legacy_case = scratch.path().join("legacy.kdft");
    let legacy_str = legacy_case.to_str().expect("UTF-8 legacy case path");
    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            legacy_str,
            "--name",
            "Legacy RO",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    let add = run_kdft(&[
        "evidence", "add", "--case", legacy_str, "--path", ev_str, "--kind", "folder", "--json",
    ]);
    assert_eq!(add.status.code(), Some(0));
    let ev_id = serde_json::from_slice::<Value>(&add.stdout).expect("json")["evidence_id"]
        .as_i64()
        .expect("id")
        .to_string();

    // Downgrade the freshly created scratch case into a realistic legacy rollback-mode DB
    // with application_id = 0 and cleared deep_search_projection_state.
    {
        let conn = rusqlite::Connection::open(&legacy_case).expect("open legacy scratch");
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;
             PRAGMA application_id = 0;
             DELETE FROM deep_search_projection_state;",
        )
        .expect("prepare legacy scratch DB");
    }
    assert_no_sqlite_sidecars_or_joblock(&legacy_case);

    let legacy_before = fs::read(&legacy_case).expect("read legacy bytes before");
    let legacy_before_sha = sha256_hex(&legacy_before);

    // Run every documented read-only CLI command against the legacy case.
    for args in [
        vec!["case", "info", "--case", legacy_str, "--format", "json"],
        vec!["evidence", "list", "--case", legacy_str, "--format", "json"],
        vec![
            "evidence",
            "volumes",
            "--case",
            legacy_str,
            "--evidence-id",
            &ev_id,
            "--format",
            "json",
        ],
        vec![
            "evidence",
            "plan",
            "--case",
            legacy_str,
            "--evidence-id",
            &ev_id,
            "--preset",
            "ir-triage",
            "--format",
            "json",
        ],
        vec!["options", "get", "--case", legacy_str, "--format", "json"],
        vec![
            "resources",
            "list",
            "--case",
            legacy_str,
            "--format",
            "json",
        ],
        vec![
            "bookmark",
            "folder-list",
            "--case",
            legacy_str,
            "--format",
            "json",
        ],
        vec!["bookmark", "list", "--case", legacy_str, "--format", "json"],
        vec![
            "bookmark",
            "item-list",
            "--case",
            legacy_str,
            "--format",
            "json",
        ],
        vec![
            "report", "preview", "--case", legacy_str, "--format", "json",
        ],
        vec![
            "search", "deep", "--case", legacy_str, "--query", "needle", "--format", "json",
        ],
    ] {
        let out = run_kdft(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "read-only command {:?} must succeed on legacy case, stderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "read-only command {:?} produced unexpected stderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("command {:?} emitted invalid JSON: {e}", args));
    }

    let legacy_after = fs::read(&legacy_case).expect("read legacy bytes after");
    assert_eq!(
        sha256_hex(&legacy_after),
        legacy_before_sha,
        "legacy case SHA-256 must be unchanged after read-only CLI commands"
    );
    assert_eq!(legacy_after, legacy_before);
    assert_no_sqlite_sidecars_or_joblock(&legacy_case);
    {
        let conn = rusqlite::Connection::open_with_flags(
            &legacy_case,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("reopen legacy RO");
        let app_id: i64 = conn
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("read application_id");
        assert_eq!(
            app_id, 0,
            "application_id must remain 0 after read-only CLI commands"
        );
    }

    // --- Part B: Current-format case remains byte-for-byte unchanged under read-only CLI ---
    let current_case = scratch.path().join("current.kdft");
    let current_str = current_case.to_str().expect("UTF-8 current case path");
    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            current_str,
            "--name",
            "Current RO",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    let current_before = fs::read(&current_case).expect("read current bytes before");
    let current_before_sha = sha256_hex(&current_before);
    for args in [
        vec!["case", "info", "--case", current_str, "--format", "json"],
        vec![
            "evidence",
            "list",
            "--case",
            current_str,
            "--format",
            "json",
        ],
        vec!["options", "get", "--case", current_str, "--format", "json"],
        vec![
            "search",
            "deep",
            "--case",
            current_str,
            "--query",
            "needle",
            "--format",
            "json",
        ],
    ] {
        let out = run_kdft(&args);
        assert_eq!(out.status.code(), Some(0));
    }
    let current_after = fs::read(&current_case).expect("read current bytes after");
    assert_eq!(sha256_hex(&current_after), current_before_sha);
    assert_eq!(current_after, current_before);
    assert_no_sqlite_sidecars_or_joblock(&current_case);
}

#[test]
fn read_only_cli_rejects_unrelated_malformed_wrong_app_id_and_handles_sqlite_busy_promptly() {
    let scratch = ScratchDir::new("ro-cli-rejection");

    // 1. Unrelated SQLite DB is rejected without mutation
    let unrelated = scratch.path().join("unrelated.sqlite");
    {
        let conn = rusqlite::Connection::open(&unrelated).expect("create unrelated db");
        conn.execute_batch("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT);")
            .expect("create table");
    }
    let unrelated_before = fs::read(&unrelated).expect("read unrelated");
    let unrelated_str = unrelated.to_str().expect("UTF-8 path");
    let out = run_kdft(&["case", "info", "--case", unrelated_str, "--format", "json"]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a complete KDFT case"));
    assert_eq!(
        fs::read(&unrelated).expect("read unrelated after"),
        unrelated_before
    );

    // 2. Incompatible nonzero application_id is rejected without mutation
    let wrong_app = scratch.path().join("wrong_app.kdft");
    let wrong_app_str = wrong_app.to_str().expect("UTF-8 path");
    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            wrong_app_str,
            "--name",
            "WrongApp",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    {
        let conn = rusqlite::Connection::open(&wrong_app).expect("open wrong app");
        conn.pragma_update(None, "application_id", 0x1234_5678_i64)
            .expect("set incompatible application_id");
    }
    let wrong_before = fs::read(&wrong_app).expect("read wrong_app");
    let out = run_kdft(&["case", "info", "--case", wrong_app_str, "--format", "json"]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a KDFT case"));
    assert_eq!(
        fs::read(&wrong_app).expect("read wrong_app after"),
        wrong_before
    );

    // 3. Malformed file is rejected without mutation
    let malformed = scratch.path().join("malformed.kdft");
    fs::write(&malformed, b"corrupt-non-sqlite-header").expect("write malformed");
    let malformed_before = fs::read(&malformed).expect("read malformed");
    let malformed_str = malformed.to_str().expect("UTF-8 path");
    let out = run_kdft(&["case", "info", "--case", malformed_str, "--format", "json"]);
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(
        fs::read(&malformed).expect("read malformed after"),
        malformed_before
    );

    // 4. Busy/exclusively-locked SQLite case returns promptly with exit code 4 (CaseBusy)
    let busy_case = scratch.path().join("sqlite_busy.kdft");
    let busy_str = busy_case.to_str().expect("UTF-8 path");
    assert_eq!(
        run_kdft(&[
            "case",
            "create",
            "--case",
            busy_str,
            "--name",
            "SQLiteBusy",
            "--json"
        ])
        .status
        .code(),
        Some(0)
    );
    let lock_conn = rusqlite::Connection::open(&busy_case).expect("open busy holder");
    lock_conn
        .execute_batch("BEGIN EXCLUSIVE;")
        .expect("acquire exclusive sqlite lock");
    let started = std::time::Instant::now();
    let busy_out = run_kdft(&["case", "info", "--case", busy_str, "--format", "json"]);
    let elapsed = started.elapsed();
    lock_conn.execute_batch("ROLLBACK;").expect("release lock");
    drop(lock_conn);

    assert_eq!(
        busy_out.status.code(),
        Some(4),
        "SQLite-locked case must exit with CaseBusy (4), stderr: {}",
        String::from_utf8_lossy(&busy_out.stderr)
    );
    assert!(
        elapsed.as_secs() < 10,
        "busy case info must return promptly, took {:?}",
        elapsed
    );
    assert!(
        String::from_utf8_lossy(&busy_out.stderr)
            .to_ascii_lowercase()
            .contains("case is busy"),
        "expected useful busy diagnostic, got: {}",
        String::from_utf8_lossy(&busy_out.stderr)
    );
}
