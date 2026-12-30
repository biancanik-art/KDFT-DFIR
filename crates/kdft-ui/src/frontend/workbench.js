(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v == null ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

  const fmtBytes = (n) => {
    if (n == null || Number.isNaN(Number(n))) return "-";
    const num = Number(n);
    if (num < 1024) return num + " B";
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let val = num / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) { val /= 1024; idx++; }
    return val.toFixed(1) + " " + units[idx];
  };

  const fmtHex = (n) => "0x" + Math.max(0, Number(n || 0)).toString(16).toUpperCase().padStart(8, "0");

  // Clear legacy cross-case localStorage keys (never auto-restore old case/evidence paths)
  try { localStorage.removeItem("kdft.casePath"); localStorage.removeItem("kdft.evidencePath"); } catch (_) {}

  const LOWER_PANE_VIEWS = new Set(["browse", "artifacts", "search", "timeline"]);

  const PROCESSOR_GROUPS = [
    { key: "filesystem_metadata", label: "Filesystem Inventory" },
    { key: "deleted_recovery_metadata", label: "Deleted / Recovery Metadata" },
    { key: "windows_registry", label: "Windows Registry (Targeted)" },
    { key: "registry_full_tree", label: "Registry Full Tree" },
    { key: "windows_event_logs", label: "Windows Event Logs (EVTX)" },
    { key: "browser_activity", label: "Browser Activity & Cache" },
    { key: "prefetch", label: "Prefetch / Execution" },
    { key: "lnk_jump_lists", label: "LNK & Jump Lists" },
    { key: "scheduled_tasks", label: "Scheduled Tasks" },
    { key: "srum_network", label: "SRUM & Network" },
    { key: "accounts_identity", label: "Accounts & Identity" },
    { key: "email", label: "Email (EML / PST / OST)" },
    { key: "archives_containers", label: "Archives & Containers" },
    { key: "office_documents", label: "Documents & Office" },
    { key: "linux_system_artifacts", label: "Linux System Artifacts" },
    { key: "aws_cloud_artifacts", label: "AWS / Cloud Artifacts" },
    { key: "sqlite_databases", label: "SQLite Databases", disabled: true },
    { key: "pictures_media", label: "Pictures & Media Metadata", disabled: true },
    { key: "hashing_content_capture", label: "Hashing & Content Capture" }
  ];

  // Preset scopes/groups mirror the canonical ProcessingPreset contract in
  // kdft-desktop-core (scope_summary + apply). The server re-resolves the
  // authoritative selection; these defaults only pre-check the same boxes
  // Desktop and CLI would select for the same preset.
  const PRESET_DEFAULTS = {
    filesystem_metadata_only: {
      scope: "Filesystem and deleted/recovery metadata only; no Registry, event-log, browser, document, archive, or content-head parsing.",
      groups: { filesystem_metadata: true, deleted_recovery_metadata: true }
    },
    ir_triage: {
      scope: "Targeted allocated-file inventory plus high-value Windows, Linux, and AWS IR artifacts. Skips deleted-space recovery, mail, documents, archives, and content-head capture.",
      groups: {
        filesystem_metadata: true, windows_registry: true, windows_event_logs: true,
        browser_activity: true, prefetch: true, lnk_jump_lists: true, scheduled_tasks: true,
        srum_network: true, accounts_identity: true, linux_system_artifacts: true, aws_cloud_artifacts: true
      }
    },
    collected_triage: {
      scope: "Fast read-only triage bundle mode for KAPE and Binalyze folders. Builds a bounded candidate manifest and runs native EVTX, Registry, browser, Prefetch, LNK/Jump List, Scheduled Task, SRUM, Identity, Linux, and AWS parsers while skipping full filesystem inventory, deleted-record carving, and raw-sector work.",
      groups: {
        windows_registry: true, windows_event_logs: true, browser_activity: true,
        prefetch: true, lnk_jump_lists: true, scheduled_tasks: true, srum_network: true, accounts_identity: true,
        linux_system_artifacts: true, aws_cloud_artifacts: true
      }
    },
    full_forensic: {
      scope: "All implemented artifact modules, including mail, documents, archives, and bounded 4 KiB content-head capture.",
      groups: {
        filesystem_metadata: true, deleted_recovery_metadata: true, windows_registry: true,
        windows_event_logs: true, browser_activity: true, prefetch: true, lnk_jump_lists: true,
        scheduled_tasks: true, srum_network: true, accounts_identity: true, email: true,
        archives_containers: true, office_documents: true, linux_system_artifacts: true,
        aws_cloud_artifacts: true, hashing_content_capture: true
      }
    }
  };

  function makeViewInspectorState() {
    return {
      tab: "hex",
      target: null,       // { evidenceId, entryId, volumeIndex, logicalPath, displayName, rawMedia }
      offset: 0,
      length: 512,
      bytesResp: null,
      textResp: null,
      stringsResp: null,
      detailResp: null,
      selStart: null,
      selEnd: null,
      draggingSel: false,
      reqSeq: 0
    };
  }

  const S = {
    section: "case",
    casePath: BOOTSTRAP.defaultCasePinned ? BOOTSTRAP.defaultCasePath : "",
    caseSummary: null,
    caseGeneration: null,
    activeJobToken: null,
    pollTimer: null,
    selectedEvidenceId: null,
    volumeCache: new Map(),
    browse: { evidenceId: null, volumeIndex: 0, path: "/", offset: 0, limit: 100, page: null },
    artifacts: {
      tree: null, main: "", sub: null,
      cursorStack: [null], cursorIdx: 0,
      lastPage: null, reqSeq: 0, abort: null
    },
    search: { cursor: null, rows: [], lastResp: null, reqSeq: 0, abort: null },
    timeline: { page: 0, pageSize: 100, lastResp: null, facetsLoadedGen: null },
    inspectors: {
      browse: makeViewInspectorState(),
      artifacts: makeViewInspectorState(),
      search: makeViewInspectorState(),
      timeline: makeViewInspectorState()
    },
    lowerCollapsed: false
  };

  function setNotice(text, tone = "") {
    const bar = $("noticeBar");
    bar.className = "notice-bar" + (tone ? " " + tone : "");
    $("noticeText").textContent = text;
  }

  async function apiGet(path, params = {}, signal = null) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    }
    const url = qs.toString() ? `${path}?${qs.toString()}` : path;
    const resp = await fetch(url, { credentials: "same-origin", signal });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data.data !== undefined ? data.data : data;
  }

  async function apiPost(path, payload, signal = null) {
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data.data !== undefined ? data.data : data;
  }

  function requireCase() {
    if (!S.casePath) throw new Error("Open or create a case first.");
    return S.casePath;
  }

  // ---- Theme ----
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    $("btnThemeToggle").textContent = theme === "dark" ? "Light Theme" : "Dark Theme";
    try { localStorage.setItem("kdft.theme", theme); } catch (_) {}
  }
  try {
    const saved = localStorage.getItem("kdft.theme");
    if (saved === "light" || saved === "dark") applyTheme(saved);
  } catch (_) {}
  $("btnThemeToggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  // ---- Navigation & Isolated Lower Pane ----
  function switchSection(sec) {
    const previousSection = S.section;
    S.section = sec;
    document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.section === sec));
    document.querySelectorAll(".view-section").forEach((s) => s.classList.toggle("active", s.id === "sec-" + sec));
    syncLowerPaneVisibility();
    if (previousSection !== sec && $("noticeBar").classList.contains("bad")) {
      const label = document.querySelector(`.nav-tab[data-section="${sec}"]`)?.textContent || sec;
      setNotice(`Viewing ${label}.`);
    }
    if (S.casePath) {
      if (sec === "artifacts" && !S.artifacts.tree) loadArtifactsTree();
      if (sec === "timeline") loadTimelineFacetsAndQuery(false);
      if (sec === "bookmarks") loadBookmarks();
      if (sec === "process") loadProcessHistory();
    }
  }
  document.querySelectorAll(".nav-tab").forEach((b) => b.addEventListener("click", () => switchSection(b.dataset.section)));

  function currentInspector() {
    return S.inspectors[S.section] || null;
  }

  function syncLowerPaneVisibility() {
    const pane = $("lowerPane");
    const resizer = $("lowerResizer");
    const show = LOWER_PANE_VIEWS.has(S.section);
    pane.classList.toggle("hidden-for-view", !show);
    resizer.style.display = show ? "block" : "none";
    if (show) renderLowerPane();
  }

  // Resizable & Collapsible Lower Pane
  try {
    const savedH = Number(localStorage.getItem("kdft.lowerPaneHeight") || "0");
    if (savedH >= 140 && savedH <= 700) $("lowerPane").style.height = savedH + "px";
  } catch (_) {}

  $("btnLowerToggle").addEventListener("click", () => {
    S.lowerCollapsed = !S.lowerCollapsed;
    $("lowerPane").classList.toggle("collapsed", S.lowerCollapsed);
    $("btnLowerToggle").textContent = S.lowerCollapsed ? "Expand" : "Collapse";
  });

  (() => {
    const resizer = $("lowerResizer");
    const pane = $("lowerPane");
    let dragging = false;
    resizer.addEventListener("mousedown", (e) => {
      e.preventDefault();
      dragging = true;
      resizer.classList.add("dragging");
      if (S.lowerCollapsed) {
        S.lowerCollapsed = false;
        pane.classList.remove("collapsed");
        $("btnLowerToggle").textContent = "Collapse";
      }
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      const maxH = Math.floor(window.innerHeight * 0.68);
      const nextH = Math.max(140, Math.min(maxH, window.innerHeight - e.clientY));
      pane.style.height = nextH + "px";
    });
    window.addEventListener("mouseup", () => {
      if (!dragging) return;
      dragging = false;
      resizer.classList.remove("dragging");
      try { localStorage.setItem("kdft.lowerPaneHeight", String(parseInt(pane.style.height, 10) || 270)); } catch (_) {}
    });
  })();

  document.querySelectorAll(".lower-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const insp = currentInspector();
      if (!insp) return;
      insp.tab = btn.dataset.ltab;
      if (S.lowerCollapsed) {
        S.lowerCollapsed = false;
        $("lowerPane").classList.remove("collapsed");
        $("btnLowerToggle").textContent = "Collapse";
      }
      renderLowerPane();
      ensureInspectorTabLoaded(insp);
    });
  });

  // ---- Case Management ----
  async function pickLocalPath({ mode, filter = "any", start = "", button, prompt, onPicked }) {
    const oldText = button.textContent;
    button.disabled = true;
    button.textContent = "Opening...";
    setNotice(prompt || "Choose a local path in the system dialog.");
    try {
      const data = await apiGet("/api/pick", { mode, filter, start });
      if (!data.path) {
        setNotice("Browse cancelled.");
        return;
      }
      onPicked(data.path);
      setNotice(`Selected ${data.path}.`, "good");
    } catch (e) {
      setNotice(e.message, "bad");
    } finally {
      button.disabled = false;
      button.textContent = oldText;
    }
  }

  async function loadCaseSummary(casePath, silent = false) {
    const summary = await apiGet("/api/workbench/case/summary", { case_path: casePath });
    const prevGen = S.caseGeneration;
    if (S.casePath !== casePath || prevGen !== summary.case_generation) {
      invalidateInspectorSelections();
    }
    S.casePath = casePath;
    S.caseSummary = summary;
    S.caseGeneration = summary.case_generation;
    if (prevGen !== summary.case_generation) S.volumeCache.clear();
    $("inpOpenCasePath").value = casePath;

    const c = summary.case;
    $("hdrCaseName").textContent = c.name || "KDFT Case";
    $("hdrCaseMeta").textContent = `Timezone: ${c.timezone || "UTC"} | Case #${c.case_number || c.id} | Gen ${summary.case_generation}`;
    $("hdrStats").textContent = `Evidence: ${summary.evidence.length} | Entries: ${Number(summary.entry_count || 0).toLocaleString()}`;

    const lockBadge = $("hdrLockBadge");
    if (summary.case_lock_active) {
      lockBadge.hidden = false;
      lockBadge.className = "pill warn";
      const pid = summary.case_lock_owner ? `PID ${summary.case_lock_owner.pid}` : "active";
      lockBadge.textContent = `Case Lock Active (${pid})`;
    } else {
      lockBadge.hidden = true;
    }

    const banner = $("caseInterruptedBanner");
    const recBtn = $("btnReconcileJobs");
    if (summary.needs_reconciliation) {
      banner.hidden = false;
      banner.textContent = `Detected ${summary.running_jobs.length} abandoned processing job(s) with no active worker lock. Click "Reconcile Interrupted Jobs" to mark them interrupted safely.`;
      recBtn.hidden = false;
    } else if (summary.incomplete_jobs && summary.incomplete_jobs.length > 0) {
      banner.hidden = false;
      banner.textContent = `Notice: ${summary.incomplete_jobs.length} prior processing job(s) ended incomplete/interrupted/partial. This case is NOT claimed complete until verified.`;
      recBtn.hidden = true;
    } else {
      banner.hidden = true;
      recBtn.hidden = true;
    }

    const legacyNote = summary.legacy_application_id_zero
      ? "Legacy KDFT case (application_id = 0; recognized read-only without silent migration)"
      : "Current KDFT case format";
    $("caseSummaryBody").innerHTML = [
      ["Case Name", c.name],
      ["Examiner", c.examiner_name || "-"],
      ["Case Number", c.case_number || "-"],
      ["Timezone", c.timezone || "UTC"],
      ["Format State", legacyNote],
      ["Evidence Sources", String(summary.evidence.length)],
      ["Indexed Entries", Number(summary.entry_count || 0).toLocaleString()],
      ["Mutation Generation", String(summary.case_generation)]
    ].map(([k, v]) => `<span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span>`).join("");

    populateEvidenceSelectors(summary.evidence);
    renderEvidenceTable(summary.evidence);

    if (prevGen !== null && prevGen !== summary.case_generation) {
      S.artifacts.tree = null;
      S.timeline.facetsLoadedGen = null;
      if (S.section === "artifacts") loadArtifactsTree();
      if (S.section === "timeline") loadTimelineFacetsAndQuery(true);
    }
    if (!silent) setNotice(`Opened case "${c.name}" read-only (${summary.evidence.length} evidence source(s)).`, "good");
  }

  $("btnOpenCase").addEventListener("click", async () => {
    try {
      const p = $("inpOpenCasePath").value.trim();
      if (!p) throw new Error("Enter a case database path.");
      await loadCaseSummary(p);
    } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnBrowseOpenCase").addEventListener("click", () => pickLocalPath({
    mode: "file",
    filter: "case",
    start: $("inpOpenCasePath").value.trim(),
    button: $("btnBrowseOpenCase"),
    prompt: "Choose an existing KDFT case database.",
    onPicked: (path) => { $("inpOpenCasePath").value = path; }
  }));

  $("btnBrowseNewCase").addEventListener("click", () => pickLocalPath({
    mode: "save_file",
    filter: "case",
    start: $("inpNewCasePath").value.trim(),
    button: $("btnBrowseNewCase"),
    prompt: "Choose where to save the new KDFT case.",
    onPicked: (path) => { $("inpNewCasePath").value = path; }
  }));

  $("btnCreateCase").addEventListener("click", async () => {
    try {
      const p = $("inpNewCasePath").value.trim();
      const name = $("inpNewCaseName").value.trim() || "Forensic Case";
      if (!p) throw new Error("Destination case file path is required.");
      await apiPost("/api/case/create", {
        case_path: p,
        name,
        examiner: $("inpNewCaseExaminer").value.trim() || null,
        case_number: $("inpNewCaseNumber").value.trim() || null
      });
      await loadCaseSummary(p);
      setNotice(`Created new case "${name}".`, "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnRefreshCase").addEventListener("click", async () => {
    try { await loadCaseSummary(requireCase()); } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnReconcileJobs").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/workbench/case/reconcile", { case_path: requireCase() });
      await loadCaseSummary(S.casePath, true);
      setNotice(`Reconciled ${res.reconciled_jobs} abandoned job(s).`, "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  // ---- Evidence & Volumes ----
  function populateEvidenceSelectors(evidence) {
    const optsAll = `<option value="">All Evidence</option>` + evidence.map((e) =>
      `<option value="${e.id}">#${e.id} ${esc(e.display_name)} (${esc(e.source_kind)})</option>`
    ).join("");
    const optsReq = evidence.length
      ? evidence.map((e) => `<option value="${e.id}">#${e.id} ${esc(e.display_name)} (${esc(e.source_kind)})</option>`).join("")
      : `<option value="">No evidence attached</option>`;
    $("selArtEvidence").innerHTML = optsAll;
    $("selSearchEvidence").innerHTML = optsAll;
    $("selBrowseEvidence").innerHTML = optsReq;
    $("selProcEvidence").innerHTML = optsReq;
    if (evidence.length) {
      if (!S.browse.evidenceId) S.browse.evidenceId = evidence[0].id;
      loadBrowseVolumes(Number($("selBrowseEvidence").value));
    }
  }

  function renderEvidenceTable(evidence) {
    const tb = $("tbEvidence");
    if (!evidence.length) {
      tb.innerHTML = `<tr><td colspan="5" class="muted">No evidence attached.</td></tr>`;
      S.selectedEvidenceId = null;
      $("volSummaryPill").textContent = "No evidence";
      $("tbVolumes").innerHTML = `<tr><td colspan="7" class="muted">Attach evidence to discover volumes.</td></tr>`;
      return;
    }
    tb.innerHTML = evidence.map((e) => `
      <tr data-ev="${e.id}">
        <td class="mono">${e.id}</td>
        <td title="${esc(e.source_path)}">${esc(e.display_name)}</td>
        <td><span class="pill">${esc(e.source_kind)}</span></td>
        <td><span class="pill">${esc(e.attach_status || "attached")}</span></td>
        <td>
          <button class="secondary sm btn-ev-vols" data-ev="${e.id}" type="button">Volumes</button>
          <button class="ghost sm btn-ev-int" data-ev="${e.id}" type="button">Verify Integrity</button>
        </td>
      </tr>
    `).join("");
    tb.querySelectorAll(".btn-ev-vols").forEach((b) => b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      selectEvidenceVolumes(Number(b.dataset.ev), true);
    }));
    tb.querySelectorAll("tr[data-ev]").forEach((row) => row.addEventListener("click", () => {
      selectEvidenceVolumes(Number(row.dataset.ev));
    }));
    tb.querySelectorAll(".btn-ev-int").forEach((b) => b.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      try {
        setNotice(`Verifying evidence #${b.dataset.ev} integrity (read-only)...`);
        const rep = await apiPost("/api/workbench/evidence/integrity", {
          case_path: requireCase(),
          evidence_id: Number(b.dataset.ev)
        });
        setNotice(`Integrity ${rep.terminal_state}: SHA-256 ${rep.computed_sha256 || "n/a"}`, "good");
        await loadCaseSummary(S.casePath, true);
      } catch (err) { setNotice(err.message, "bad"); }
    }));
    const selected = evidence.some((e) => e.id === S.selectedEvidenceId)
      ? S.selectedEvidenceId
      : evidence[0].id;
    selectEvidenceVolumes(selected);
  }

  function selectEvidenceVolumes(evidenceId, force = false) {
    S.selectedEvidenceId = evidenceId;
    $("tbEvidence").querySelectorAll("tr[data-ev]").forEach((row) => {
      row.classList.toggle("selected", Number(row.dataset.ev) === evidenceId);
    });
    $("volSummaryPill").textContent = "Loading volumes...";
    loadEvidenceVolumes(evidenceId, force);
  }

  $("btnBrowseEvidence").addEventListener("click", () => {
    const kind = $("selEvidenceKind").value;
    const folderMode = kind === "folder" || kind === "collected_triage";
    pickLocalPath({
      mode: folderMode ? "folder" : "file",
      filter: kind === "image" ? "image" : "any",
      start: $("inpEvidencePath").value.trim(),
      button: $("btnBrowseEvidence"),
      prompt: folderMode ? "Choose the local evidence or triage folder." : "Choose the local evidence file.",
      onPicked: (path) => { $("inpEvidencePath").value = path; }
    });
  });

  $("btnAttachEvidence").addEventListener("click", async () => {
    try {
      const casePath = requireCase();
      const path = $("inpEvidencePath").value.trim();
      if (!path) throw new Error("Evidence path is required.");
      const res = await apiPost("/api/evidence/add", {
        case_path: casePath,
        path,
        kind: $("selEvidenceKind").value,
        read_file_system: false,
        notes: $("inpEvidenceNotes").value.trim() || null
      });
      $("inpEvidencePath").value = "";
      await loadCaseSummary(casePath, true);
      setNotice(`Attached evidence #${res.evidence_id || ""} read-only. Inspect volumes or proceed to Process.`, "good");
      if (res.evidence_id) loadEvidenceVolumes(res.evidence_id);
    } catch (e) { setNotice(e.message, "bad"); }
  });

  function volumeRoleBadge(role) {
    if (role === "lvm_logical_volume") return `<span class="pill accent">LVM Logical Volume</span>`;
    if (role === "lvm_physical_volume") return `<span class="pill warn">LVM2 PV Container</span>`;
    return `<span class="pill">Physical Partition</span>`;
  }

  async function getEvidenceVolumes(evidenceId, force = false) {
    const key = `${S.casePath}|${S.caseGeneration}|${evidenceId}`;
    if (!force && S.volumeCache.has(key)) return S.volumeCache.get(key);
    const request = apiGet("/api/workbench/evidence/volumes", {
      case_path: requireCase(),
      evidence_id: evidenceId
    }).catch((error) => {
      S.volumeCache.delete(key);
      throw error;
    });
    S.volumeCache.set(key, request);
    return request;
  }

  async function loadEvidenceVolumes(evidenceId, force = false) {
    try {
      const data = await getEvidenceVolumes(evidenceId, force);
      if (S.selectedEvidenceId !== evidenceId) return;
      $("volSummaryPill").textContent = `${data.volume_count} volume(s) | ${data.deduplicated_physical_targets.length} physical target(s)`;
      const disc = $("volDisclosure");
      const hasLvm = data.volumes.some((v) => v.role === "lvm_logical_volume" || v.role === "lvm_physical_volume");
      disc.hidden = !hasLvm;
      disc.textContent = data.lvm_disclosure;
      const tb = $("tbVolumes");
      if (!data.volumes.length) {
        tb.innerHTML = `<tr><td colspan="7" class="muted">No partitions/volumes (source kind: ${esc(data.source_kind)}).</td></tr>`;
        return;
      }
      tb.innerHTML = data.volumes.map((v) => {
        const part = v.partition_number_one_based ? `#${v.partition_number_one_based}` : "whole";
        const lvmText = v.lvm ? `${v.lvm.volume_group_name}/${v.lvm.logical_volume_name || "(PV)"}` : v.name;
        const st = v.is_bitlocker && !v.unlocked_for_session
          ? `<span class="pill warn">Locked (BitLocker)</span>`
          : v.browsable
            ? `<span class="pill good">Browsable</span>`
            : `<span class="pill warn">Container / Unsupported</span>`;
        return `<tr>
          <td class="mono">${v.volume_index}</td>
          <td>${volumeRoleBadge(v.role)}</td>
          <td class="mono">${esc(part)}</td>
          <td title="${esc(v.name)}">${esc(lvmText)}</td>
          <td>${esc(v.filesystem)}</td>
          <td class="mono">${fmtBytes(v.size_bytes)}</td>
          <td>${st}</td>
        </tr>`;
      }).join("");
    } catch (e) { setNotice(e.message, "bad"); }
  }

  // ---- Browse ----
  async function loadBrowseVolumes(evidenceId) {
    if (!evidenceId || !S.casePath) return;
    try {
      const data = await getEvidenceVolumes(evidenceId);
      const sel = $("selBrowseVolume");
      if (!data.volumes.length) {
        sel.innerHTML = `<option value="0">Root (0)</option>`;
      } else {
        sel.innerHTML = data.volumes.map((v) => {
          const role = v.role === "lvm_logical_volume" ? "LV" : v.role === "lvm_physical_volume" ? "PV" : "Part";
          const suffix = v.browsable ? "" : " [container/non-browsable]";
          return `<option value="${v.volume_index}">[${v.volume_index}] ${role}: ${esc(v.name)} (${esc(v.filesystem)})${suffix}</option>`;
        }).join("");
        const firstBrowsable = data.volumes.find((v) => v.browsable);
        if (firstBrowsable) sel.value = String(firstBrowsable.volume_index);
      }
    } catch (_) {}
  }

  $("selBrowseEvidence").addEventListener("change", () => loadBrowseVolumes(Number($("selBrowseEvidence").value)));

  async function loadBrowseDirectory(offset = 0) {
    try {
      const evId = Number($("selBrowseEvidence").value);
      if (!evId) throw new Error("Select an evidence source first.");
      const volIdx = Number($("selBrowseVolume").value || "0");
      const dirPath = $("inpBrowsePath").value.trim() || "/";
      const page = await apiPost("/api/workbench/browse/dir", {
        case_path: requireCase(),
        evidence_id: evId,
        volume_index: volIdx,
        dir_path: dirPath,
        offset,
        limit: S.browse.limit
      });
      S.browse = { evidenceId: evId, volumeIndex: volIdx, path: dirPath, offset, limit: S.browse.limit, page };
      const disc = $("browseDisclosure");
      const warnParts = [];
      if (page.is_locked && page.locked_message) warnParts.push(page.locked_message);
      if (page.is_unsupported && page.unsupported_message) warnParts.push(page.unsupported_message);
      if (page.diagnostics && page.diagnostics.length) warnParts.push(page.diagnostics.join(" | "));
      if (warnParts.length) {
        disc.hidden = false;
        disc.textContent = warnParts.join(" — ");
      } else {
        disc.hidden = true;
      }
      const totalCount = page.total_entries != null ? page.total_entries : page.entries.length;
      const hasMore = page.next_offset != null;
      $("browseHeading").textContent = `Directory: ${page.path || dirPath} (${page.filesystem || "filesystem"})`;
      $("browsePageInfo").textContent = `Showing ${page.entries.length} of ${totalCount} item(s) (offset ${offset})`;
      $("btnBrowsePrev").disabled = offset === 0;
      $("btnBrowseNext").disabled = !hasMore;

      const tb = $("tbBrowse");
      if (!page.entries.length) {
        tb.innerHTML = `<tr><td colspan="6" class="muted">${esc(warnParts[0] || "Directory is empty.")}</td></tr>`;
        return;
      }
      tb.innerHTML = page.entries.map((item, idx) => {
        const isDir = !!(item.is_dir ?? item.is_directory);
        return `
        <tr data-bidx="${idx}">
          <td class="mono">${esc(item.name)}</td>
          <td>${esc(isDir ? "directory" : "file")}</td>
          <td class="mono">${isDir ? "-" : fmtBytes(item.size_bytes)}</td>
          <td class="mono">${esc(item.modified_utc || "-")}</td>
          <td>${item.is_deleted ? `<span class="pill warn">Deleted</span>` : `<span class="pill good">Allocated</span>`}</td>
          <td>${isDir ? `<button class="secondary sm btn-b-open" data-bidx="${idx}" type="button">Open</button>` : `<button class="ghost sm btn-b-bm" data-bidx="${idx}" type="button">Bookmark</button>`}</td>
        </tr>`;
      }).join("");

      tb.querySelectorAll("tr[data-bidx]").forEach((tr) => {
        const item = page.entries[Number(tr.dataset.bidx)];
        const isDir = !!(item.is_dir ?? item.is_directory);
        tr.addEventListener("click", () => {
          tb.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
          tr.classList.add("selected");
          if (isDir) {
            $("inpBrowsePath").value = item.logical_path;
            loadBrowseDirectory(0);
          } else {
            inspectTarget({
              evidenceId: evId,
              entryId: item.canonical_entry_id ?? item.entry_id ?? null,
              volumeIndex: volIdx,
              logicalPath: item.logical_path,
              displayName: item.name,
              rawMedia: false
            });
          }
        });
      });
      tb.querySelectorAll(".btn-b-bm").forEach((b) => b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const item = page.entries[Number(b.dataset.bidx)];
        quickBookmark(item.name, item.canonical_entry_id ?? item.entry_id ?? null, item.logical_path, evId);
      }));
    } catch (e) { setNotice(e.message, "bad"); }
  }

  $("btnBrowseLoad").addEventListener("click", () => loadBrowseDirectory(0));
  $("btnBrowsePrev").addEventListener("click", () => loadBrowseDirectory(Math.max(0, S.browse.offset - S.browse.limit)));
  $("btnBrowseNext").addEventListener("click", () => loadBrowseDirectory(S.browse.offset + S.browse.limit));
  $("btnBrowseUp").addEventListener("click", () => {
    const cur = ($("inpBrowsePath").value || "/").replace(/\/+$/, "");
    const idx = cur.lastIndexOf("/");
    $("inpBrowsePath").value = idx <= 0 ? "/" : cur.slice(0, idx);
    loadBrowseDirectory(0);
  });

  // ---- Processing (Shared Presets + Async Worker) ----
  function renderProcessorGrid() {
    $("procGroupGrid").innerHTML = PROCESSOR_GROUPS.map((g) =>
      g.disabled
        ? `<label class="proc-check" title="Not implemented in this build"><input type="checkbox" data-pg="${g.key}" disabled> ${esc(g.label)} (Not implemented in this build)</label>`
        : `<label class="proc-check"><input type="checkbox" data-pg="${g.key}"> ${esc(g.label)}</label>`
    ).join("");
    applyPresetToCheckboxes($("selProcPreset").value);
    $("procGroupGrid").querySelectorAll("input[data-pg]").forEach((cb) => {
      cb.addEventListener("change", () => { $("selProcPreset").value = "custom"; });
    });
  }

  function applyPresetToCheckboxes(preset) {
    const def = PRESET_DEFAULTS[preset];
    $("procPresetScope").textContent = def ? def.scope : "Custom examiner-selected processor groups.";
    if (!def) return;
    $("procGroupGrid").querySelectorAll("input[data-pg]").forEach((cb) => {
      cb.checked = !!def.groups[cb.dataset.pg];
    });
  }

  function collectProcessorSelection() {
    const out = {
      filesystem_metadata: false, deleted_recovery_metadata: false, windows_registry: false,
      registry_full_tree: false, windows_event_logs: false, browser_activity: false,
      email: false, lnk_jump_lists: false, prefetch: false, scheduled_tasks: false,
      srum_network: false, accounts_identity: false, linux_system_artifacts: false,
      aws_cloud_artifacts: false, archives_containers: false, office_documents: false,
      sqlite_databases: false, pictures_media: false, hashing_content_capture: false
    };
    $("procGroupGrid").querySelectorAll("input[data-pg]").forEach((cb) => { out[cb.dataset.pg] = cb.checked; });
    return out;
  }

  $("selProcPreset").addEventListener("change", () => applyPresetToCheckboxes($("selProcPreset").value));
  renderProcessorGrid();

  $("btnPreviewPlan").addEventListener("click", async () => {
    try {
      const evId = Number($("selProcEvidence").value);
      if (!evId) throw new Error("Attach and select an evidence source first.");
      const plan = await apiPost("/api/workbench/process/plan", {
        case_path: requireCase(),
        evidence_id: evId,
        preset: $("selProcPreset").value,
        processors: collectProcessorSelection()
      });
      const box = $("procPlanBox");
      box.hidden = false;
      box.innerHTML = `<strong>Plan (${esc(plan.preset_label)}, read-only):</strong> ${esc(plan.scope_summary)} | Physical targets: ${plan.deduplicated_physical_targets.length}${plan.limitations.length ? "<br>" + plan.limitations.map(esc).join(" ") : ""}`;
    } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnStartProcess").addEventListener("click", async () => {
    try {
      const evId = Number($("selProcEvidence").value);
      if (!evId) throw new Error("Attach and select an evidence source first.");
      const res = await apiPost("/api/workbench/process/start", {
        case_path: requireCase(),
        evidence_id: evId,
        preset: $("selProcPreset").value,
        processors: collectProcessorSelection()
      });
      S.activeJobToken = res.job_token;
      $("btnCancelProcess").disabled = false;
      $("procLiveCard").hidden = false;
      setNotice(`Started background processing job ${res.job_token} (${res.preset}). Browser remains responsive.`, "good");
      startJobPolling();
    } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnCancelProcess").addEventListener("click", async () => {
    if (!S.activeJobToken) return;
    try {
      await apiPost("/api/workbench/process/cancel", { job_token: S.activeJobToken });
      setNotice("Cancellation requested; waiting for safe terminal state...", "warn");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  function startJobPolling() {
    if (S.pollTimer) clearInterval(S.pollTimer);
    const poll = async () => {
      if (!S.activeJobToken) return;
      try {
        const st = await apiGet("/api/workbench/process/status", { job_token: S.activeJobToken });
        renderLiveJobStatus(st);
        if (st.case_generation !== null && st.case_generation !== S.caseGeneration) {
          invalidateInspectorSelections();
          S.caseGeneration = st.case_generation;
          S.artifacts.tree = null;
          S.timeline.facetsLoadedGen = null;
        }
        if (st.status !== "running" && st.status !== "starting") {
          clearInterval(S.pollTimer);
          S.pollTimer = null;
          S.activeJobToken = null;
          $("btnCancelProcess").disabled = true;
          await loadCaseSummary(S.casePath, true);
          await loadProcessHistory();
          setNotice(`Processing finished with terminal state: ${st.status} (${st.entries_indexed} entries).`,
            st.status === "completed" ? "good" : "warn");
        }
      } catch (e) {
        clearInterval(S.pollTimer);
        S.pollTimer = null;
        S.activeJobToken = null;
        $("procLiveCard").hidden = true;
        $("btnCancelProcess").disabled = true;
        setNotice(e.message, "bad");
      }
    };
    poll();
    S.pollTimer = setInterval(poll, 750);
  }

  function renderLiveJobStatus(st) {
    const p = st.progress || {};
    $("procLiveTitle").textContent = `Job ${st.job_token} — ${st.preset}`;
    const badge = $("procLiveBadge");
    badge.textContent = st.status;
    badge.className = "pill " + (st.status === "completed" ? "good" : st.status === "running" ? "accent" : "warn");
    const fill = $("procProgressFill");
    if (st.status === "running" && (st.unknown_total || p.percentage == null)) {
      fill.className = "progress-bar-fill indeterminate";
      fill.style.width = "";
    } else {
      fill.className = "progress-bar-fill";
      const pct = st.status === "running" ? Math.min(100, Math.max(2, Number(p.percentage || 0))) : 100;
      fill.style.width = pct + "%";
    }
    const itemsText = p.total_items != null ? `${p.processed_items} / ${p.total_items} ${p.item_unit || "items"}` : `${p.processed_items || 0} ${p.item_unit || "items"} (total unknown)`;
    $("procLiveMetrics").innerHTML = [
      ["Stage / Processor", p.stage_name || "initializing"],
      ["Progress", itemsText],
      ["Rate", p.rate_per_second != null ? `${Number(p.rate_per_second).toFixed(1)} / s` : "calculating"],
      ["Elapsed", `${((p.elapsed_ms || 0) / 1000).toFixed(1)} s`],
      ["Current Target", p.current_object || p.current_volume || "-"],
      ["Skipped / Errors", `${p.skipped_count || 0} skipped / ${p.error_count || 0} errors`],
      ["Health / Stall", st.stall_disclosure]
    ].map(([k, v]) => `<span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span>`).join("");
  }

  async function loadProcessHistory() {
    if (!S.casePath) return;
    try {
      const data = await apiGet("/api/workbench/process/history", { case_path: S.casePath });
      const tb = $("tbProcStages");
      const stages = (data.latest_performance && data.latest_performance.stages) || [];
      if (!stages.length) {
        tb.innerHTML = `<tr><td colspan="10" class="muted">No persisted stage telemetry yet.</td></tr>`;
        return;
      }
      tb.innerHTML = stages.map((s) => `
        <tr>
          <td class="mono">${esc(s.processor_name)}</td>
          <td><span class="pill ${s.status === "completed" ? "good" : "warn"}">${esc(s.status)}</span></td>
          <td class="mono">${s.elapsed_ms} ms</td>
          <td class="mono">${s.candidates_discovered}</td>
          <td class="mono">${s.candidates_completed}</td>
          <td class="mono">${s.candidates_partial}</td>
          <td class="mono">${s.candidates_failed}</td>
          <td class="mono">${s.candidates_skipped}</td>
          <td class="mono">${s.rows_produced}</td>
          <td>${esc(s.stall_status || "healthy")}</td>
        </tr>
      `).join("");
    } catch (e) { setNotice(e.message, "bad"); }
  }
  $("btnRefreshHistory").addEventListener("click", loadProcessHistory);

  // ---- Artifacts (Desktop Parity Columns + Taxonomy + CSV Export) ----
  async function loadArtifactsTree() {
    if (!S.casePath) return;
    try {
      const evId = $("selArtEvidence").value || "";
      const snap = await apiGet("/api/workbench/artifacts/tree", {
        case_path: S.casePath,
        evidence_id: evId
      });
      S.artifacts.tree = snap;
      const pane = $("artifactTreePane");
      let html = `<div class="tree-node ${S.artifacts.main === "" ? "active" : ""}" data-main="" data-sub="">
        <span>All Categories</span><span class="pill">${snap.total_records.toLocaleString()}</span>
      </div>`;
      for (const node of snap.tree) {
        const activeMain = S.artifacts.main === node.main_category && !S.artifacts.sub;
        html += `<div class="tree-node ${activeMain ? "active" : ""}" data-main="${esc(node.main_category)}" data-sub="">
          <span>${esc(node.label)}</span><span class="pill">${node.count.toLocaleString()}</span>
        </div>`;
        for (const ch of (node.children || [])) {
          const activeSub = S.artifacts.main === ch.main_category && S.artifacts.sub === ch.sub_category;
          html += `<div class="tree-node tree-child ${activeSub ? "active" : ""}" data-main="${esc(ch.main_category)}" data-sub="${esc(ch.sub_category || "")}">
            <span>${esc(ch.label)}</span><span class="pill">${ch.count.toLocaleString()}</span>
          </div>`;
        }
      }
      pane.innerHTML = html;
      pane.querySelectorAll(".tree-node").forEach((el) => el.addEventListener("click", () => {
        S.artifacts.main = el.dataset.main || "";
        S.artifacts.sub = el.dataset.sub || null;
        S.artifacts.cursorStack = [null];
        S.artifacts.cursorIdx = 0;
        pane.querySelectorAll(".tree-node").forEach((n) => n.classList.remove("active"));
        el.classList.add("active");
        loadArtifactsPage();
      }));
      loadArtifactsPage();
    } catch (e) { setNotice(e.message, "bad"); }
  }

  function detectArtifactTableProfile(main, sub, rows) {
    const label = `${main} ${sub || ""}`.toLowerCase();
    if (label.includes("event log") || label.includes("evtx") || rows.some((r) => r.evtx_event_id)) return "evtx";
    if (label.includes("registry") || rows.some((r) => r.key_path || r.registry_source_hive)) return "registry";
    if (label.includes("browser") || label.includes("web") || rows.some((r) => r.browser_url || r.browser_family)) return "browser";
    if (label.includes("linux") || label.includes("aws") || label.includes("cloud") || rows.some((r) => r.linux_actor || r.aws_service)) return "linux_aws";
    if (label.includes("program execution") || label.includes("prefetch") || label.includes("shortcut") || label.includes("jump list") || label.includes("scheduled task") || rows.some((r) => r.exec_target || r.exec_context)) return "execution";
    return "generic";
  }

  async function loadArtifactsPage() {
    if (!S.casePath) return;
    if (S.artifacts.abort) S.artifacts.abort.abort();
    S.artifacts.abort = new AbortController();
    const reqSeq = ++S.artifacts.reqSeq;
    try {
      const limit = Number($("selArtLimit").value || "100");
      const cursor = S.artifacts.cursorStack[S.artifacts.cursorIdx] || null;
      const page = await apiPost("/api/workbench/artifacts/page", {
        case_path: S.casePath,
        evidence_id: $("selArtEvidence").value ? Number($("selArtEvidence").value) : null,
        request_id: reqSeq,
        category_main: S.artifacts.main,
        category_sub: S.artifacts.sub,
        name_filter: $("inpArtFilter").value.trim() || null,
        deleted_only: $("chkArtDeleted").checked,
        date_from_utc: $("inpArtFrom").value.trim() || null,
        date_to_utc: $("inpArtTo").value.trim() || null,
        cursor,
        limit
      }, S.artifacts.abort.signal);
      if (reqSeq !== S.artifacts.reqSeq) return;
      S.artifacts.lastPage = page;
      $("artTableTitle").textContent = S.artifacts.sub ? `${S.artifacts.main} / ${S.artifacts.sub}` : (S.artifacts.main || "All Artifacts");
      $("artPageStats").textContent = `Page ${S.artifacts.cursorIdx + 1} | ${page.rows.length} row(s) | Total in category: ${Number(page.total_in_category || 0).toLocaleString()}`;
      $("btnArtPrev").disabled = S.artifacts.cursorIdx === 0;
      $("btnArtNext").disabled = !page.has_more || !page.next_cursor;
      renderArtifactsTable(page.rows);
    } catch (e) {
      if (e.name !== "AbortError") setNotice(e.message, "bad");
    }
  }

  function renderArtifactsTable(rows) {
    const profile = detectArtifactTableProfile(S.artifacts.main, S.artifacts.sub, rows);
    const th = $("thArtifacts");
    const tb = $("tbArtifacts");
    if (profile === "evtx") {
      th.innerHTML = `<tr><th>Timestamp (UTC)</th><th>Event ID</th><th>Record ID</th><th>Channel</th><th>Provider</th><th>Computer</th><th>User / SID</th><th>Level</th><th>Task / Opcode / Keywords</th><th>PID / TID / Activity</th><th>Message / EventData</th><th>Source</th></tr>`;
    } else if (profile === "registry") {
      th.innerHTML = `<tr><th>LastWrite (UTC)</th><th>Hive</th><th>Key Path</th><th>Value Name</th><th>Type</th><th>Decoded Value</th><th>Interpretation</th><th>User / SID</th><th>Source</th></tr>`;
    } else if (profile === "browser") {
      th.innerHTML = `<tr><th>Timestamp (UTC)</th><th>Browser</th><th>Profile</th><th>URL</th><th>Title / Search</th><th>Referrer / Target</th><th>Cookie / Cache HTTP</th><th>Provenance</th><th>Source</th></tr>`;
    } else if (profile === "execution") {
      th.innerHTML = `<tr><th>Time (UTC)</th><th>Artifact Kind</th><th>Executable / Target</th><th>Arguments / Hash</th><th>Run Count / Context</th><th>Details / Working Dir</th><th>Source</th></tr>`;
    } else if (profile === "linux_aws") {
      th.innerHTML = `<tr><th>Time</th><th>Actor / Account</th><th>Host / Process / Service</th><th>Action / Event / Result</th><th>Details / Region</th><th>Source</th></tr>`;
    } else {
      th.innerHTML = `<tr><th>ID</th><th>Name</th><th>Category</th><th>Kind</th><th>Size</th><th>Modified (UTC)</th><th>Path</th></tr>`;
    }

    if (!rows.length) {
      tb.innerHTML = `<tr><td colspan="12" class="muted">No matching persisted artifacts in this selection.</td></tr>`;
      return;
    }

    tb.innerHTML = rows.map((r, idx) => {
      if (profile === "evtx") {
        const tok = [r.evtx_task, r.evtx_opcode, r.evtx_keywords].filter(Boolean).join(" / ") || "-";
        const pta = [r.evtx_process_id, r.evtx_thread_id, r.evtx_activity_id].filter(Boolean).join(" / ") || "-";
        const msg = r.evtx_payload_preview || r.evtx_event_data_summary || r.evtx_event_title || r.display_name;
        return `<tr data-aidx="${idx}">
          <td class="mono">${esc(r.evtx_timestamp_utc || r.modified_at || "-")}</td>
          <td class="mono">${esc(r.evtx_event_id || "-")}</td>
          <td class="mono">${esc(r.evtx_record_id || "-")}</td>
          <td>${esc(r.evtx_channel || "-")}</td>
          <td>${esc(r.evtx_provider || "-")}</td>
          <td>${esc(r.evtx_computer || "-")}</td>
          <td class="mono">${esc(r.evtx_user || "-")}</td>
          <td>${esc(r.evtx_level || "-")}</td>
          <td class="mono">${esc(tok)}</td>
          <td class="mono">${esc(pta)}</td>
          <td title="${esc(msg)}">${esc(msg)}</td>
          <td class="mono">${esc(r.evtx_source_path || r.source_logical_path || r.logical_path)}</td>
        </tr>`;
      }
      if (profile === "registry") {
        return `<tr data-aidx="${idx}">
          <td class="mono">${esc(r.registry_timestamp_utc || r.key_last_written || "-")}</td>
          <td>${esc(r.registry_source_hive || "-")}</td>
          <td class="mono" title="${esc(r.key_path || "")}">${esc(r.key_path || r.display_name)}</td>
          <td class="mono">${esc(r.value_name || "-")}</td>
          <td class="mono">${esc(r.value_type || "-")}</td>
          <td title="${esc(r.value_preview || "")}">${esc(r.value_preview || "-")}</td>
          <td>${esc(r.registry_artifact_interpretation || r.registry_decoded_summary || "-")}</td>
          <td class="mono">${esc(r.registry_user_sid || "-")}</td>
          <td class="mono">${esc(r.source_logical_path || r.logical_path)}</td>
        </tr>`;
      }
      if (profile === "browser") {
        const refOrTarget = r.browser_referrer || r.browser_download_target || r.browser_download_state || "-";
        const cookieCache = [r.browser_cookie_host, r.browser_cookie_name, r.cache_http_status_code, r.cache_content_type].filter(Boolean).join(" | ") || "-";
        return `<tr data-aidx="${idx}">
          <td class="mono">${esc(r.visit_time_utc || r.cache_created_utc || r.modified_at || "-")}</td>
          <td>${esc(r.browser_family || "-")}</td>
          <td>${esc(r.browser_profile || "-")}</td>
          <td class="mono" title="${esc(r.browser_url || "")}">${esc(r.browser_url || r.display_name)}</td>
          <td>${esc(r.browser_title || r.browser_search_term || "-")}</td>
          <td class="mono">${esc(refOrTarget)}</td>
          <td class="mono">${esc(cookieCache)}</td>
          <td>${esc(r.visit_source_label || r.cache_provenance_note || r.visit_origin || "-")}</td>
          <td class="mono">${esc(r.source_logical_path || r.logical_path)}</td>
        </tr>`;
      }
      if (profile === "execution") {
        const tgt = r.exec_target || r.display_name || "-";
        const args = r.exec_arguments || "-";
        const ctx = r.exec_context || r.category_sub || "-";
        const det = r.exec_details_source || "-";
        return `<tr data-aidx="${idx}">
          <td class="mono">${esc(r.exec_time_utc || r.modified_at || "-")}</td>
          <td class="mono">${esc(r.artifact_kind || r.category_sub || "-")}</td>
          <td class="mono" title="${esc(tgt)}">${esc(tgt)}</td>
          <td class="mono" title="${esc(args)}">${esc(args)}</td>
          <td>${esc(ctx)}</td>
          <td title="${esc(det)}">${esc(det)}</td>
          <td class="mono">${esc(r.source_logical_path || r.logical_path)}</td>
        </tr>`;
      }
      if (profile === "linux_aws") {
        const actor = r.linux_actor || r.aws_account_or_profile || "-";
        const hostProc = r.linux_host_process || r.aws_service || "-";
        const actRes = r.linux_action_result || r.aws_event_or_finding || r.artifact_kind || "-";
        const det = r.linux_details_source || r.aws_region || r.display_name;
        const secPill = r.aws_secrets_withheld ? ` <span class="pill accent">secrets withheld</span>` : "";
        return `<tr data-aidx="${idx}">
          <td class="mono">${esc(r.linux_time_display || r.modified_at || "-")}</td>
          <td class="mono">${esc(actor)}</td>
          <td class="mono">${esc(hostProc)}</td>
          <td>${esc(actRes)}${secPill}</td>
          <td title="${esc(det)}">${esc(det)}</td>
          <td class="mono">${esc(r.linux_source_path || r.source_logical_path || r.logical_path)}</td>
        </tr>`;
      }
      return `<tr data-aidx="${idx}">
        <td class="mono">${r.id}</td>
        <td>${esc(r.display_name)}</td>
        <td>${esc(r.category_main)}${r.category_sub ? " / " + esc(r.category_sub) : ""}</td>
        <td>${esc(r.entry_kind)}</td>
        <td class="mono">${fmtBytes(r.size_bytes)}</td>
        <td class="mono">${esc(r.modified_at || "-")}</td>
        <td class="mono" title="${esc(r.logical_path)}">${esc(r.logical_path)}</td>
      </tr>`;
    }).join("");

    tb.querySelectorAll("tr[data-aidx]").forEach((tr) => {
      const row = rows[Number(tr.dataset.aidx)];
      tr.addEventListener("click", () => {
        tb.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        inspectTarget({
          evidenceId: row.evidence_id,
          entryId: row.id,
          volumeIndex: row.source_volume_index || 0,
          logicalPath: row.logical_path,
          displayName: row.display_name,
          rawMedia: false
        });
      });
    });
  }

  $("btnArtQuery").addEventListener("click", () => {
    S.artifacts.cursorStack = [null];
    S.artifacts.cursorIdx = 0;
    loadArtifactsTree();
  });
  $("btnArtPrev").addEventListener("click", () => {
    if (S.artifacts.cursorIdx > 0) { S.artifacts.cursorIdx--; loadArtifactsPage(); }
  });
  $("btnArtNext").addEventListener("click", () => {
    if (S.artifacts.lastPage && S.artifacts.lastPage.next_cursor) {
      S.artifacts.cursorIdx++;
      S.artifacts.cursorStack[S.artifacts.cursorIdx] = S.artifacts.lastPage.next_cursor;
      loadArtifactsPage();
    }
  });
  $("btnArtExportCsv").addEventListener("click", async () => {
    try {
      const casePath = requireCase();
      const dest = casePath + ".artifacts-" + Date.now() + ".csv";
      const profile = detectArtifactTableProfile(S.artifacts.main, S.artifacts.sub, (S.artifacts.lastPage && S.artifacts.lastPage.rows) || []);
      const res = await apiPost("/api/workbench/artifacts/export-csv", {
        case_path: casePath,
        evidence_id: $("selArtEvidence").value ? Number($("selArtEvidence").value) : null,
        family: profile === "generic" ? "" : profile,
        category_main: S.artifacts.main,
        category_sub: S.artifacts.sub,
        name_filter: $("inpArtFilter").value.trim() || null,
        deleted_only: $("chkArtDeleted").checked,
        date_from_utc: $("inpArtFrom").value.trim() || null,
        date_to_utc: $("inpArtTo").value.trim() || null,
        destination: dest
      });
      const box = $("artExportBox");
      if (res.mode === "native_collected_triage_bundle" && res.export) {
        const links = [
          ["Manifest CSV", res.export.manifest_csv],
          ["Windows Artifacts CSV", res.export.windows_artifacts_csv],
          ["Browser Activity CSV", res.export.browser_activity_csv],
          ["Provenance Index CSV", res.export.provenance_index_csv]
        ].filter(([, p]) => !!p).map(([label, p]) =>
          `<a href="/api/workbench/exports/download?path=${encodeURIComponent(p)}" download>${esc(label)}</a>`
        ).join(" | ");
        box.hidden = false;
        box.innerHTML = `Collected-triage bundle CSVs exported (secrets withheld): ${links}`;
        setNotice("Exported collected-triage bundle CSVs.", "good");
      } else {
        const csvUrl = `/api/workbench/exports/download?path=${encodeURIComponent(res.destination)}`;
        const manUrl = res.manifest_path ? `/api/workbench/exports/download?path=${encodeURIComponent(res.manifest_path)}` : null;
        box.hidden = false;
        box.innerHTML = `Exported ${Number(res.rows_exported || 0).toLocaleString()} row(s) (SHA-256 <span class="mono">${esc(String(res.csv_sha256 || "").slice(0, 16))}...</span>): <a href="${csvUrl}" download>Download CSV</a>${manUrl ? ` | <a href="${manUrl}" download>Download Manifest JSON</a>` : ""}`;
        setNotice(`Exported ${res.rows_exported} matching row(s) + provenance manifest (SHA-256 ${String(res.csv_sha256 || "").slice(0, 12)}...).`, "good");
      }
    } catch (e) { setNotice(e.message, "bad"); }
  });

  // ---- Deep Search ----
  async function runDeepSearch(append = false) {
    const reqSeq = ++S.search.reqSeq;
    if (S.search.abort) S.search.abort.abort();
    const controller = new AbortController();
    S.search.abort = controller;
    const controlIds = ["btnRunSearch", "inpSearchQuery", "selSearchEvidence", "chkSearchContent", "selSearchMode"];
    try {
      const q = $("inpSearchQuery").value.trim();
      if (!q) throw new Error("Enter a search query.");
      const request = {
        case_path: requireCase(),
        query: q,
        evidence_id: $("selSearchEvidence").value ? Number($("selSearchEvidence").value) : null,
        include_content: $("chkSearchContent").checked,
        match_mode: $("selSearchMode").value
      };
      controlIds.forEach(id => { $(id).disabled = true; });
      $("btnSearchNext").disabled = true;
      $("btnCancelSearch").disabled = false;
      if (!append) {
        S.search.rows = [];
        S.search.cursor = null;
        $("tbSearch").innerHTML = "";
      }
      const started = Date.now();
      let cursor = append ? S.search.cursor : null;
      const pageRows = [];
      let batches = 0;
      let resp;
      // The server bounds input rows scanned per request, not just matches.
      // Empty batches with continuations are not an empty completed search.
      do {
        controller.signal.throwIfAborted();
        const previousCursor = JSON.stringify(cursor);
        resp = await apiPost("/api/workbench/search/deep", {
          ...request, max_results: 150 - pageRows.length, cursor
        }, controller.signal);
        if (reqSeq !== S.search.reqSeq) return;
        controller.signal.throwIfAborted();
        pageRows.push(...resp.results);
        cursor = resp.next_cursor || null;
        batches += 1;
        $("searchHeading").textContent = `Searching — ${pageRows.length} matching item(s)`;
        $("searchPageStats").textContent = `${batches} bounded batches; ${((Date.now() - started) / 1000).toFixed(1)}s`;
        if (!resp.complete && (!cursor || JSON.stringify(cursor) === previousCursor)) {
          throw new Error("Search stopped: server did not advance its continuation.");
        }
      } while (!resp.complete && pageRows.length < 150);
      S.search.lastResp = resp;
      S.search.cursor = cursor;
      S.search.rows = append ? S.search.rows.concat(pageRows) : pageRows;
      $("searchCoverageNote").textContent = resp.raw_sectors_disclosure;
      $("searchHeading").textContent = `Search Results (${S.search.rows.length}${resp.complete ? " complete" : "+ more available"})`;
      $("btnSearchNext").disabled = resp.complete || !resp.next_cursor;

      const tb = $("tbSearch");
      if (!S.search.rows.length) {
        tb.innerHTML = `<tr><td colspan="7" class="muted">No indexed matches found.</td></tr>`;
        return;
      }
      tb.innerHTML = S.search.rows.map((r, idx) => {
        const byteOff = r.selection_offset ?? r.match_byte_offset;
        const hasByteOff = byteOff != null;
        const matchSrc = r.match_kind || r.matched_in || r.match_source || "indexed";
        const dispName = r.display_name || r.name || "-";
        const preview = r.data_preview || r.snippet || "-";
        return `<tr data-sidx="${idx}">
          <td class="mono">${r.entry_id}</td>
          <td><span class="pill">${esc(matchSrc)}</span></td>
          <td>${esc(dispName)}</td>
          <td class="mono" title="${esc(r.logical_path)}">${esc(r.source_path_exact || r.logical_path)}</td>
          <td class="mono">${hasByteOff ? fmtHex(byteOff) : "n/a (text/path)"}</td>
          <td title="${esc(preview)}">${esc(preview)}</td>
          <td>
            <button class="secondary sm btn-s-inspect" data-sidx="${idx}" type="button">${hasByteOff ? "Open Hex @ Offset" : "Inspect"}</button>
            <button class="ghost sm btn-s-bm" data-sidx="${idx}" type="button">Bookmark</button>
          </td>
        </tr>`;
      }).join("");

      tb.querySelectorAll(".btn-s-inspect").forEach((b) => b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const r = S.search.rows[Number(b.dataset.sidx)];
        const byteOff = r.selection_offset ?? r.match_byte_offset;
        inspectTarget({
          evidenceId: r.evidence_id,
          entryId: r.entry_id,
          volumeIndex: 0,
          logicalPath: r.logical_path,
          displayName: r.display_name || r.name || r.logical_path,
          rawMedia: false
        }, byteOff != null ? Number(byteOff) : 0);
      }));
      tb.querySelectorAll(".btn-s-bm").forEach((b) => b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const r = S.search.rows[Number(b.dataset.sidx)];
        quickBookmark(r.display_name || r.name || "Search match", r.entry_id, r.logical_path, r.evidence_id);
      }));
    } catch (e) {
      if (reqSeq !== S.search.reqSeq) return;
      if (controller.signal.aborted) {
        $("searchHeading").textContent = "Search cancelled — scan incomplete";
        setNotice("Search cancelled. No claim was made that all records were searched.");
      } else {
        setNotice(e.message, "bad");
      }
    } finally {
      if (reqSeq === S.search.reqSeq) {
        S.search.abort = null;
        controlIds.forEach(id => { $(id).disabled = false; });
        $("btnCancelSearch").disabled = true;
        $("btnSearchNext").disabled = !S.search.cursor;
      }
    }
  }
  $("btnRunSearch").addEventListener("click", () => runDeepSearch(false));
  $("btnCancelSearch").addEventListener("click", () => S.search.abort?.abort());
  $("btnSearchNext").addEventListener("click", () => runDeepSearch(true));

  // ---- Timeline ----
  async function loadTimelineFacetsAndQuery(forceFacets = false) {
    if (!S.casePath) return;
    try {
      if (forceFacets || S.timeline.facetsLoadedGen !== S.caseGeneration) {
        const facets = await apiGet("/api/workbench/timeline/facets", { case_path: S.casePath });
        S.timeline.facetsLoadedGen = S.caseGeneration;
        $("selTlCategory").innerHTML = `<option value="">All Categories</option>` +
          facets.categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
        $("selTlType").innerHTML = `<option value="">All Types</option>` +
          facets.timestamp_types.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
      }
      await queryTimeline(0);
    } catch (e) { setNotice(e.message, "bad"); }
  }

  async function queryTimeline(pageIdx) {
    const errBox = $("tlErrorBox");
    errBox.hidden = true;
    try {
      const resp = await apiPost("/api/workbench/timeline/query", {
        case_path: requireCase(),
        text_filter: $("inpTlText").value.trim() || null,
        category_filter: $("selTlCategory").value || null,
        timestamp_type_filter: $("selTlType").value || null,
        from_utc: $("inpTlFrom").value.trim() || null,
        to_utc: $("inpTlTo").value.trim() || null,
        page: pageIdx,
        page_size: S.timeline.pageSize
      });
      S.timeline.page = pageIdx;
      S.timeline.lastResp = resp;
      $("tlHeading").textContent = `Unified Forensic Timeline (${Number(resp.total_matching || 0).toLocaleString()} matching events)`;
      $("tlPageStats").textContent = `Page ${pageIdx + 1} | Showing ${resp.events.length} event(s)`;
      $("btnTlPrev").disabled = pageIdx === 0;
      $("btnTlNext").disabled = !resp.has_more;

      const tb = $("tbTimeline");
      if (!resp.events.length) {
        tb.innerHTML = `<tr><td colspan="7" class="muted">No timeline events match the current filter.</td></tr>`;
        return;
      }
      tb.innerHTML = resp.events.map((e, idx) => {
        const isRaw = String(e.event_origin || "").toLowerCase().includes("filesystem");
        return `<tr data-tidx="${idx}">
          <td class="mono">${esc(e.timestamp_utc)}</td>
          <td><span class="pill">${esc(e.timestamp_type)}</span></td>
          <td><span class="pill ${isRaw ? "" : "accent"}" title="${esc(e.basis)}">${esc(e.event_origin)}</span></td>
          <td>${esc(e.category)}</td>
          <td>${esc(e.display_name)}</td>
          <td class="mono" title="${esc(e.logical_path)}">${esc(e.logical_path)}</td>
          <td><button class="ghost sm btn-tl-bm" data-tidx="${idx}" type="button">Bookmark</button></td>
        </tr>`;
      }).join("");

      tb.querySelectorAll("tr[data-tidx]").forEach((tr) => {
        const ev = resp.events[Number(tr.dataset.tidx)];
        tr.addEventListener("click", () => {
          tb.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
          tr.classList.add("selected");
          inspectTarget({
            evidenceId: ev.evidence_id,
            entryId: ev.entry_id,
            volumeIndex: 0,
            logicalPath: ev.logical_path,
            displayName: ev.display_name,
            rawMedia: false
          });
        });
      });
      tb.querySelectorAll(".btn-tl-bm").forEach((b) => b.addEventListener("click", (e) => {
        e.stopPropagation();
        const ev = resp.events[Number(b.dataset.tidx)];
        quickBookmark(`${ev.timestamp_type}: ${ev.display_name}`, ev.entry_id, ev.logical_path, ev.evidence_id);
      }));
    } catch (e) {
      errBox.hidden = false;
      errBox.textContent = e.message;
      setNotice(e.message, "bad");
    }
  }
  $("btnTlQuery").addEventListener("click", () => queryTimeline(0));
  $("btnTlPrev").addEventListener("click", () => queryTimeline(Math.max(0, S.timeline.page - 1)));
  $("btnTlNext").addEventListener("click", () => queryTimeline(S.timeline.page + 1));
  $("btnTlExport").addEventListener("click", async () => {
    try {
      const casePath = requireCase();
      const dest = casePath + ".timeline-" + Date.now() + ".csv";
      const res = await apiPost("/api/workbench/timeline/export-csv", {
        case_path: casePath,
        text_filter: $("inpTlText").value.trim() || null,
        category_filter: $("selTlCategory").value || null,
        timestamp_type_filter: $("selTlType").value || null,
        from_utc: $("inpTlFrom").value.trim() || null,
        to_utc: $("inpTlTo").value.trim() || null,
        destination: dest
      });
      const tlBox = $("tlExportBox");
      const csvUrl = `/api/workbench/exports/download?path=${encodeURIComponent(res.destination)}`;
      const manUrl = res.manifest_path ? `/api/workbench/exports/download?path=${encodeURIComponent(res.manifest_path)}` : null;
      tlBox.hidden = false;
      tlBox.innerHTML = `Exported ${Number(res.rows_exported || 0).toLocaleString()} matching timeline events (SHA-256 <span class="mono">${esc(String(res.csv_sha256 || "").slice(0, 16))}...</span>): <a href="${csvUrl}" download>Download CSV</a>${manUrl ? ` | <a href="${manUrl}" download>Download Manifest JSON</a>` : ""}`;
      setNotice(`Exported all ${res.rows_exported} matching timeline events to CSV + manifest (SHA-256 ${String(res.csv_sha256 || "").slice(0, 12)}...).`, "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  // ---- Bookmarks & Reports ----
  async function quickBookmark(title, entryId, logicalPath, evidenceId) {
    try {
      await apiPost("/api/bookmark/quick", {
        case_path: requireCase(),
        folder_name: "Key Findings",
        title: title || "Finding",
        entry_id: entryId,
        evidence_id: evidenceId,
        logical_path: logicalPath,
        bookmark_type: entryId ? "notable_file" : "record"
      });
      setNotice(`Bookmarked "${title}" for report inclusion.`, "good");
    } catch (e) { setNotice(e.message, "bad"); }
  }

  async function loadBookmarks() {
    if (!S.casePath) return;
    try {
      const st = await apiGet("/api/state", { case_path: S.casePath });
      const tb = $("tbBookmarks");
      const bms = st.bookmarks || [];
      if (!bms.length) {
        tb.innerHTML = `<tr><td colspan="6" class="muted">No bookmarks yet.</td></tr>`;
        return;
      }
      tb.innerHTML = bms.map((b) => `
        <tr>
          <td class="mono">${b.id}</td>
          <td>${esc(b.title || "(untitled)")}</td>
          <td><span class="pill">${esc(b.bookmark_type)}</span></td>
          <td>${b.in_report ? `<span class="pill good">Included</span>` : `<span class="pill">Excluded</span>`}</td>
          <td>${esc(b.examiner_comment || "-")}</td>
          <td><button class="danger sm btn-bm-del" data-id="${b.id}" type="button">Remove</button></td>
        </tr>
      `).join("");
      tb.querySelectorAll(".btn-bm-del").forEach((btn) => btn.addEventListener("click", async () => {
        try {
          await apiPost("/api/bookmark/remove", { case_path: S.casePath, bookmark_id: Number(btn.dataset.id) });
          loadBookmarks();
        } catch (e) { setNotice(e.message, "bad"); }
      }));
    } catch (e) { setNotice(e.message, "bad"); }
  }

  $("btnCreateBookmark").addEventListener("click", async () => {
    try {
      const entryId = $("inpBmEntryId").value.trim() ? Number($("inpBmEntryId").value.trim()) : null;
      await apiPost("/api/bookmark/quick", {
        case_path: requireCase(),
        folder_name: $("inpBmFolder").value.trim() || "Key Findings",
        title: $("inpBmTitle").value.trim() || "Examiner Bookmark",
        comment: $("inpBmComment").value.trim() || null,
        entry_id: entryId,
        bookmark_type: entryId ? "notable_file" : "record"
      });
      $("inpBmTitle").value = "";
      $("inpBmComment").value = "";
      loadBookmarks();
      setNotice("Bookmark saved.", "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });
  $("btnRefreshBookmarks").addEventListener("click", loadBookmarks);

  $("btnPreviewReport").addEventListener("click", async () => {
    try {
      const rep = await apiGet("/api/workbench/reports/preview", { case_path: requireCase() });
      const incomplete = rep.is_complete === false || !!rep.has_incomplete_jobs;
      const lims = rep.partial_limitations || rep.limitations || [];
      $("repIntegrityPill").textContent = `SHA-256 ${String(rep.sha256_integrity || "").slice(0, 16)}...`;
      $("repIntegrityPill").className = "pill " + (incomplete ? "warn" : "good");
      const lim = $("repLimitationsBox");
      if (lims.length) {
        lim.hidden = false;
        lim.textContent = "Honest completion disclosures: " + lims.join(" | ");
      } else {
        lim.hidden = true;
      }
      $("repPreviewBody").innerHTML = [
        ["Case Name", rep.case_name],
        ["Examiner", rep.examiner_name || "-"],
        ["Case Number", rep.case_number || "-"],
        ["Evidence Sources", String(rep.evidence_count)],
        ["Bookmarked Items", String(rep.bookmark_count)],
        ["Incomplete Jobs", incomplete ? "Yes (disclosed above)" : "None"],
        ["Preview Integrity SHA-256", rep.sha256_integrity]
      ].map(([k, v]) => `<span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span>`).join("");
      setNotice("Loaded read-only report preview.", "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  $("btnExportReport").addEventListener("click", async () => {
    try {
      const casePath = requireCase();
      const dest = $("inpReportDest").value.trim() || (casePath + ".report-" + Date.now() + ".html");
      const res = await apiPost("/api/workbench/reports/export", {
        case_path: casePath,
        destination: dest,
        examiner: $("inpReportExaminer").value.trim() || null
      });
      const box = $("repDownloadBox");
      box.hidden = false;
      const dlUrl = `/api/workbench/exports/download?path=${encodeURIComponent(res.destination)}`;
      box.innerHTML = `Report exported (SHA-256 <span class="mono">${esc(res.sha256)}</span>). <a href="${dlUrl}" download>Download approved report</a>`;
      setNotice("Report exported and registered as approved download.", "good");
    } catch (e) { setNotice(e.message, "bad"); }
  });

  // ---- Shared 4-Tab Forensic Lower Pane ----
  const EVTX_FILE_OFFSET_BASIS = "byte offset within original logical EVTX file; not filesystem/media/container offset";

  function invalidateInspectorSelections() {
    for (const insp of Object.values(S.inspectors)) {
      insp.reqSeq++;
      insp.target = null;
      insp.bytesResp = insp.textResp = insp.stringsResp = insp.detailResp = null;
      insp.selStart = insp.selEnd = null;
      insp.sourceDisclosure = "";
    }
    renderLowerPane();
  }

  function verifiedSourceWindow(reference, pageLength = 512) {
    const offset = reference.evtx_record_file_offset;
    const length = reference.evtx_record_length;
    const exact = reference.evtx_record_offset_exact === true
      && reference.evtx_record_offset_basis === EVTX_FILE_OFFSET_BASIS
      && Number.isSafeInteger(offset) && offset >= 0
      && Number.isSafeInteger(length) && length >= 28
      && Number.isSafeInteger(offset + length);
    if (!exact) return {
      offset: 0, selectionLength: 0,
      disclosure: reference.source_diagnostic || "Verified record range unavailable; source file-level fallback at offset 0 is not the selected event location."
    };
    return {
      offset, selectionLength: Math.min(length, pageLength, 512),
      disclosure: `Selected EVTX record: original logical-file offset ${fmtHex(offset)}, ${length} bytes (bounded page highlight). Not a filesystem/media/container coordinate.`
    };
  }

  function inspectorRequestIsCurrent(insp, seq, target, casePath, generation) {
    return seq === insp.reqSeq && insp.target === target
      && S.casePath === casePath && S.caseGeneration === generation;
  }

  function inspectTarget(target, initialOffset = 0, window = null) {
    const insp = currentInspector();
    if (!insp) return;
    ++insp.reqSeq; // Invalidate even when the next tab already has cached data.
    insp.target = { ...target, caseGeneration: target.caseGeneration ?? S.caseGeneration };
    insp.offset = Math.max(0, Number(initialOffset || 0));
    insp.bytesResp = null;
    insp.textResp = null;
    insp.stringsResp = null;
    insp.detailResp = null;
    insp.selStart = window && window.selectionLength > 0 ? insp.offset : null;
    insp.selEnd = insp.selStart == null ? null : insp.offset + window.selectionLength - 1;
    insp.sourceDisclosure = window ? window.disclosure : "";
    if (S.lowerCollapsed) {
      S.lowerCollapsed = false;
      $("lowerPane").classList.remove("collapsed");
      $("btnLowerToggle").textContent = "Collapse";
    }
    renderLowerPane();
    ensureInspectorTabLoaded(insp);
  }

  async function ensureInspectorTabLoaded(insp) {
    if (!insp || !insp.target || !S.casePath) return;
    const seq = ++insp.reqSeq;
    const t = insp.target;
    const casePath = S.casePath;
    const generation = t.caseGeneration;
    const isCurrent = () => inspectorRequestIsCurrent(insp, seq, t, casePath, generation);
    const payload = {
      case_path: casePath,
      evidence_id: t.evidenceId,
      entry_id: t.entryId,
      source_record_entry_id: t.sourceRecordEntryId || null,
      expected_generation: generation,
      volume_index: t.volumeIndex || 0,
      logical_path: t.logicalPath,
      raw_media: !!t.rawMedia,
      offset: insp.offset,
      length: insp.length
    };
    try {
      if (insp.tab === "hex" && !insp.bytesResp) {
        const res = await apiPost("/api/workbench/bytes/read", payload);
        if (!isCurrent()) return;
        insp.bytesResp = res;
        if (insp.selStart != null && res.byte_stream_available !== false) {
          const end = Number(res.returned_offset) + (res.bytes || []).length - 1;
          if (end < insp.selStart) insp.selStart = insp.selEnd = null;
          else insp.selEnd = Math.min(insp.selEnd, end);
        }
      } else if (insp.tab === "text" && !insp.textResp) {
        const res = await apiPost("/api/workbench/bytes/text-preview", payload);
        if (!isCurrent()) return;
        insp.textResp = res;
      } else if (insp.tab === "strings" && !insp.stringsResp) {
        const res = await apiPost("/api/workbench/bytes/strings", payload);
        if (!isCurrent()) return;
        insp.stringsResp = res;
      } else if (insp.tab === "properties" && !insp.detailResp && t.entryId) {
        const res = await apiGet("/api/workbench/entry/detail", {
          case_path: casePath,
          entry_id: t.entryId,
          evidence_id: t.evidenceId,
          expected_generation: generation
        });
        if (!isCurrent()) return;
        insp.detailResp = res;
      }
      if (currentInspector() === insp) renderLowerPane();
    } catch (e) {
      if (!isCurrent() || currentInspector() !== insp) return;
      $("lowerPaneBody").innerHTML = `<div class="disclosure warn">${esc(e.message)}</div>`;
    }
  }

  function renderSyntheticDisclosure(resp, insp) {
    const selectedTarget = insp.target;
    const selectedGeneration = S.caseGeneration;
    const selectedCase = S.casePath;
    const window = verifiedSourceWindow(resp, insp.length);
    const hasSafeSourceId = Number.isSafeInteger(resp.source_entry_id) && resp.source_entry_id > 0
      && Number.isSafeInteger(resp.entry_id) && resp.entry_id > 0;
    const srcBtn = hasSafeSourceId
      ? `<button class="secondary sm" id="btnOpenVerifiedSource" type="button">Open Verified Source (#${resp.source_entry_id})</button>`
      : "";
    $("lowerPaneBody").innerHTML = `
      <div class="disclosure info">
        <strong>Synthetic Parsed Record:</strong> ${esc(resp.message)}
        ${resp.source_logical_path ? `<div class="mono tiny muted" style="margin-top:4px;">Verified source: ${esc(resp.source_logical_path)}</div>` : ""}
        <div class="tiny muted">${esc(window.disclosure)}</div>
        <div style="margin-top:8px;">${srcBtn}</div>
      </div>`;
    const btn = $("btnOpenVerifiedSource");
    if (btn && hasSafeSourceId) {
      btn.addEventListener("click", () => {
        if (insp.target !== selectedTarget || S.casePath !== selectedCase || S.caseGeneration !== selectedGeneration) {
          return setNotice("Artifact selection is stale; refresh before opening source bytes.", "warn");
        }
        inspectTarget({
          evidenceId: resp.evidence_id,
          entryId: resp.source_entry_id,
          sourceRecordEntryId: resp.entry_id,
          caseGeneration: resp.case_generation,
          volumeIndex: resp.source_volume_index || 0,
          logicalPath: resp.source_logical_path || "",
          displayName: resp.source_logical_path || `Entry #${resp.source_entry_id}`,
          rawMedia: false
        }, window.offset, window);
      });
    }
  }

  function renderLowerPane() {
    const insp = currentInspector();
    if (!insp) return;
    document.querySelectorAll(".lower-tab").forEach((b) => b.classList.toggle("active", b.dataset.ltab === insp.tab));
    $("lowerSelectionTitle").textContent = insp.target
      ? `[${S.section}] ${insp.target.displayName || insp.target.logicalPath} ${insp.target.entryId ? "(#" + insp.target.entryId + ")" : ""}`
      : "No item selected";
    const body = $("lowerPaneBody");
    if (!insp.target) {
      body.innerHTML = `<div class="muted tiny">Select a file or parsed artifact in this view to inspect Hex/ASCII, Text Preview, Strings, and Properties.</div>`;
      return;
    }

    if (insp.tab === "hex") {
      if (!insp.bytesResp) { body.innerHTML = `<div class="muted tiny">Loading bounded byte window...</div>`; return; }
      if (insp.bytesResp.byte_stream_available === false) { renderSyntheticDisclosure(insp.bytesResp, insp); return; }
      renderHexTab(insp, body);
    } else if (insp.tab === "text") {
      if (!insp.textResp) { body.innerHTML = `<div class="muted tiny">Loading bounded text preview...</div>`; return; }
      if (insp.textResp.byte_stream_available === false) { renderSyntheticDisclosure(insp.textResp, insp); return; }
      const r = insp.textResp;
      body.innerHTML = `
        <div class="hex-toolbar">
          <span class="pill accent">${esc(r.encoding)}</span>
          <span class="muted tiny">Offset ${fmtHex(r.offset)} | Scanned ${fmtBytes(r.bytes_scanned)} of ${fmtBytes(r.total_logical_size)}${r.truncated ? " (bounded preview)" : ""}</span>
          ${r.binary_likely ? `<span class="pill warn">Binary content detected</span>` : ""}
        </div>
        <pre class="text-preview-box">${esc(r.text)}</pre>`;
    } else if (insp.tab === "strings") {
      if (!insp.stringsResp) { body.innerHTML = `<div class="muted tiny">Extracting bounded strings...</div>`; return; }
      if (insp.stringsResp.byte_stream_available === false) { renderSyntheticDisclosure(insp.stringsResp, insp); return; }
      const r = insp.stringsResp;
      const rowsHtml = r.strings.length
        ? r.strings.map((s) => `<tr data-soff="${s.offset}"><td class="mono">${fmtHex(s.offset)}</td><td><span class="pill">${esc(s.encoding)}</span></td><td class="mono">${s.length}</td><td class="mono">${esc(s.value)}</td></tr>`).join("")
        : `<tr><td colspan="4" class="muted">No printable ASCII / UTF-16LE strings found in this bounded window.</td></tr>`;
      body.innerHTML = `
        <div class="muted tiny">Scanned ${fmtBytes(r.bytes_scanned)} from ${fmtHex(r.offset)} (${r.strings.length} strings; click a row to jump to offset in Hex).</div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Logical Offset</th><th>Encoding</th><th>Bytes</th><th>String</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>`;
      body.querySelectorAll("tr[data-soff]").forEach((tr) => tr.addEventListener("click", () => {
        insp.tab = "hex";
        insp.offset = Number(tr.dataset.soff);
        insp.bytesResp = null;
        renderLowerPane();
        ensureInspectorTabLoaded(insp);
      }));
    } else if (insp.tab === "properties") {
      if (!insp.target.entryId) {
        body.innerHTML = `<div class="kv-grid">
          <span class="kv-k">Logical Path</span><span class="kv-v">${esc(insp.target.logicalPath)}</span>
          <span class="kv-k">Source</span><span class="kv-v">Live browse item (not indexed in case DB)</span>
        </div>`;
        return;
      }
      if (!insp.detailResp) { body.innerHTML = `<div class="muted tiny">Loading Properties...</div>`; return; }
      const d = insp.detailResp.detail;
      const kv = [
        ["Entry ID", String(d.entry_id)],
        ["Display Name", d.display_name],
        ["Source Path", d.source_path || d.logical_path],
        ["Logical Key", d.logical_path],
        ["Evidence", `${d.evidence_display_name || "#" + d.evidence_id} (${d.source_kind || ""})`],
        ["Kind / Status", `${d.entry_kind}${d.artifact_kind ? " / " + d.artifact_kind : ""} | ${d.is_deleted ? "Deleted" : "Allocated"}`],
        ["Size", fmtBytes(d.size_bytes)],
        ["Synthetic Record", insp.detailResp.is_synthetic_record ? "Yes (no independent byte stream)" : "No (byte-backed)"]
      ];
      if (insp.detailResp.source_entry_id) kv.push(["Verified Source Entry", `#${insp.detailResp.source_entry_id} (${insp.detailResp.source_logical_path || ""})`]);
      if (d.completeness && d.completeness.detail) kv.push(["Coverage / Completeness", d.completeness.detail]);
      for (const ts of (d.timestamps || [])) {
        const val = ts.raw_value || ts.value || "-";
        kv.push([ts.label, ts.basis ? `${val} (${ts.basis})` : val]);
      }
      for (const h of (d.hashes || [])) kv.push([h.label || h.algorithm, h.value || h.scope || "-"]);
      for (const c of (d.coordinates || [])) {
        const coordText = c.value
          ? `${c.value}${c.unit ? " " + c.unit : ""}${c.exact ? " [exact]" : ""} (${c.namespace})`
          : (c.warning || c.basis || `Unavailable (${c.namespace})`);
        kv.push([c.label, coordText]);
      }
      for (const p of (d.provenance || [])) kv.push([p.label, p.value]);
      for (const f of (d.fields || [])) kv.push([f.label, f.value]);
      for (const w of (d.warnings || [])) kv.push(["Warning", w]);
      body.innerHTML = `<div class="kv-grid">${kv.map(([k, v]) => `<span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span>`).join("")}</div>`;
    }
  }

  function renderHexTab(insp, body) {
    const r = insp.bytesResp;
    const bytes = r.bytes || [];
    const baseOff = Number(r.returned_offset || 0);
    const hasSel = insp.selStart != null && insp.selEnd != null;
    const sLo = hasSel ? Math.min(insp.selStart, insp.selEnd) : null;
    const sHi = hasSel ? Math.max(insp.selStart, insp.selEnd) : null;
    const selCount = hasSel ? (sHi - sLo + 1) : 0;

    let rowsHtml = "";
    for (let i = 0; i < bytes.length; i += 16) {
      const rowOff = baseOff + i;
      let hexCells = "";
      let ascCells = "";
      for (let j = 0; j < 16; j++) {
        const idx = i + j;
        if (idx < bytes.length) {
          const b = bytes[idx];
          const abs = baseOff + idx;
          const cls = hasSel && abs >= sLo && abs <= sHi ? " sel" : "";
          hexCells += `<span class="hb${cls}" data-off="${abs}">${b.toString(16).toUpperCase().padStart(2, "0")}</span>`;
          const ch = b >= 0x20 && b <= 0x7e ? esc(String.fromCharCode(b)) : ".";
          ascCells += `<span class="ha${cls}" data-off="${abs}">${ch}</span>`;
        } else {
          hexCells += `<span class="hb">&nbsp;&nbsp;</span>`;
          ascCells += `<span class="ha">&nbsp;</span>`;
        }
      }
      rowsHtml += `<div class="hex-row"><span class="hex-off">${fmtHex(rowOff)}</span><span class="hex-bytes">${hexCells}</span><span class="hex-ascii">${ascCells}</span></div>`;
    }

    const selSummary = hasSel
      ? `Selected: ${fmtHex(sLo)}..${fmtHex(sHi)} (${selCount} byte(s))`
      : `Logical offset ${fmtHex(baseOff)} | ${bytes.length} B of ${fmtBytes(r.total_logical_size)}`;

    body.innerHTML = `
      ${insp.sourceDisclosure ? `<div class="tiny muted">${esc(insp.sourceDisclosure)}</div>` : ""}
      <div class="hex-toolbar">
        <span id="hexSelSummary" class="mono tiny">${esc(selSummary)}</span>
        <input id="inpHexJump" class="mono" style="width:120px" placeholder="0x0 or dec">
        <button id="btnHexJump" class="secondary sm" type="button">Jump</button>
        <button id="btnHexPrev" class="secondary sm" type="button" ${baseOff === 0 ? "disabled" : ""}>Prev Page</button>
        <button id="btnHexNext" class="secondary sm" type="button" ${r.eof ? "disabled" : ""}>Next Page</button>
        <button id="btnCopyHex" class="ghost sm" type="button">Copy Hex</button>
        <button id="btnCopyAscii" class="ghost sm" type="button">Copy ASCII</button>
        <button id="btnCopyCoords" class="ghost sm" type="button">Copy With Coordinates</button>
        <button id="btnClearSel" class="ghost sm" type="button" ${hasSel ? "" : "disabled"}>Clear</button>
      </div>
      <div class="tiny muted">${esc(r.provenance)} | ${esc(r.coordinate_disclosure)}</div>
      <div id="hexGridBox" class="hex-grid">${rowsHtml || '<span class="muted">Empty byte window (0 bytes).</span>'}</div>`;

    const grid = $("hexGridBox");
    const updateSelectionInPlace = () => {
      const active = insp.selStart != null && insp.selEnd != null;
      const lo = active ? Math.min(insp.selStart, insp.selEnd) : null;
      const hi = active ? Math.max(insp.selStart, insp.selEnd) : null;
      grid.querySelectorAll(".hb[data-off], .ha[data-off]").forEach((cell) => {
        const off = Number(cell.dataset.off);
        cell.classList.toggle("sel", active && off >= lo && off <= hi);
      });
      const sumEl = $("hexSelSummary");
      if (sumEl) {
        sumEl.textContent = active
          ? `Selected: ${fmtHex(lo)}..${fmtHex(hi)} (${hi - lo + 1} byte(s))`
          : `Logical offset ${fmtHex(baseOff)} | ${bytes.length} B of ${fmtBytes(r.total_logical_size)}`;
      }
      const clr = $("btnClearSel");
      if (clr) clr.disabled = !active;
    };
    grid.querySelectorAll(".hb[data-off], .ha[data-off]").forEach((el) => {
      el.addEventListener("mousedown", (e) => {
        e.preventDefault();
        const off = Number(el.dataset.off);
        insp.selStart = off;
        insp.selEnd = off;
        insp.draggingSel = true;
        updateSelectionInPlace();
        window.addEventListener("mouseup", () => { insp.draggingSel = false; }, { once: true });
      });
      el.addEventListener("mouseenter", () => {
        if (!insp.draggingSel) return;
        const off = Number(el.dataset.off);
        if (insp.selEnd !== off) {
          insp.selEnd = off;
          updateSelectionInPlace();
        }
      });
    });

    const sliceSel = () => {
      if (insp.selStart == null || insp.selEnd == null) return bytes;
      const lo = Math.min(insp.selStart, insp.selEnd);
      const hi = Math.max(insp.selStart, insp.selEnd);
      return bytes.slice(Math.max(0, lo - baseOff), Math.min(bytes.length, hi - baseOff + 1));
    };

    $("btnHexJump").addEventListener("click", () => {
      const raw = $("inpHexJump").value.trim();
      const parsed = raw.toLowerCase().startsWith("0x") ? parseInt(raw, 16) : parseInt(raw, 10);
      if (Number.isNaN(parsed) || parsed < 0) return setNotice("Invalid hex/decimal offset.", "bad");
      insp.offset = parsed;
      insp.bytesResp = null;
      insp.selStart = null;
      insp.selEnd = null;
      ensureInspectorTabLoaded(insp);
    });
    $("btnHexPrev").addEventListener("click", () => {
      insp.offset = Math.max(0, baseOff - insp.length);
      insp.bytesResp = null;
      insp.selStart = insp.selEnd = null;
      ensureInspectorTabLoaded(insp);
    });
    $("btnHexNext").addEventListener("click", () => {
      insp.offset = baseOff + insp.length;
      insp.bytesResp = null;
      insp.selStart = insp.selEnd = null;
      ensureInspectorTabLoaded(insp);
    });
    $("btnCopyHex").addEventListener("click", () => {
      const hex = sliceSel().map((b) => b.toString(16).toUpperCase().padStart(2, "0")).join(" ");
      navigator.clipboard?.writeText(hex);
      setNotice("Copied Hex bytes to clipboard.", "good");
    });
    $("btnCopyAscii").addEventListener("click", () => {
      const asc = sliceSel().map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".")).join("");
      navigator.clipboard?.writeText(asc);
      setNotice("Copied ASCII preview to clipboard.", "good");
    });
    $("btnCopyCoords").addEventListener("click", () => {
      const sel = sliceSel();
      const hex = sel.map((b) => b.toString(16).toUpperCase().padStart(2, "0")).join(" ");
      const active = insp.selStart != null && insp.selEnd != null;
      const startOff = active ? Math.min(insp.selStart, insp.selEnd) : baseOff;
      const endOff = active ? Math.max(insp.selStart, insp.selEnd) : (baseOff + Math.max(0, sel.length - 1));
      const report = [
        `Path: ${insp.target.logicalPath || insp.target.displayName}`,
        `Logical Offset: ${fmtHex(startOff)}..${fmtHex(endOff)} (${sel.length} bytes)`,
        `Partition Start: ${r.partition_start != null ? fmtHex(r.partition_start) : "unavailable"}`,
        `Decoded-Media Offset: ${r.absolute_media_offset != null ? fmtHex(r.absolute_media_offset) : "unavailable (not fabricated)"}`,
        `Provenance: ${r.provenance}`,
        `Hex: ${hex}`
      ].join("\n");
      navigator.clipboard?.writeText(report);
      setNotice("Copied bytes with honest forensic coordinates.", "good");
    });
    $("btnClearSel").addEventListener("click", () => {
      insp.selStart = null;
      insp.selEnd = null;
      renderHexTab(insp, body);
    });
  }

  // ---- Auto-open pinned --case argument on startup ----
  if (S.casePath) {
    loadCaseSummary(S.casePath).catch((e) => setNotice(e.message, "bad"));
  }
})();
