"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

// Test the exact production navigation functions, with only DOM/network edges
// replaced. No browser, external traffic, evidence files, or case databases.
const source = fs.readFileSync(path.join(__dirname, "../src/frontend/workbench.js"), "utf8");
const start = source.indexOf("  const EVTX_FILE_OFFSET_BASIS =");
const end = source.indexOf("  function renderLowerPane()", start);
assert.ok(start >= 0 && end > start);
const basis = "byte offset within original logical EVTX file; not filesystem/media/container offset";

function harness(fetchResponse = async () => ({ bytes: [42], returned_offset: 4608 })) {
  const elements = new Map();
  const notices = [];
  const requests = [];
  const insp = { tab: "hex", target: null, reqSeq: 0, length: 512 };
  const S = { casePath: "synthetic.kdft", caseGeneration: 7, lowerCollapsed: false, inspectors: { artifacts: insp } };
  const $ = id => {
    if (!elements.has(id)) elements.set(id, {
      innerHTML: "", textContent: "", listeners: {},
      addEventListener(event, callback) { this.listeners[event] = callback; }
    });
    return elements.get(id);
  };
  const context = vm.createContext({
    $, S, Number, Math, Object,
    currentInspector: () => insp,
    renderLowerPane: () => {},
    apiPost: async (url, request) => { requests.push({ url, request }); return fetchResponse(request); },
    apiGet: async (url, request) => { requests.push({ url, request }); return fetchResponse(request); },
    fmtHex: n => `0x${n.toString(16).toUpperCase()}`,
    esc: String,
    setNotice: (...args) => notices.push(args)
  });
  vm.runInContext(source.slice(start, end), context);
  return { context, S, insp, $, notices, requests };
}

function reference(overrides = {}) {
  return {
    entry_id: 20, evidence_id: 1, source_entry_id: 10,
    source_logical_path: "/Security.evtx", source_volume_index: 3,
    case_generation: 7, evtx_record_file_offset: 4608, evtx_record_length: 640,
    evtx_record_offset_exact: true, evtx_record_offset_basis: basis,
    message: "Synthetic parsed record", ...overrides
  };
}

test("verified original-file range opens its source and highlights only one bounded page", async () => {
  const h = harness(async request => ({ byte_stream_available: true, returned_offset: request.offset, bytes: Array(100).fill(42) }));
  h.insp.target = { entryId: 20, evidenceId: 1, caseGeneration: 7 };
  h.context.renderSyntheticDisclosure(reference(), h.insp);
  h.$("btnOpenVerifiedSource").listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.insp.target.entryId, 10);
  assert.equal(h.insp.target.sourceRecordEntryId, 20);
  assert.equal(h.insp.offset, 4608);
  assert.equal(h.insp.selStart, 4608);
  assert.equal(h.insp.selEnd, 4707); // clipped to the actual returned bytes
  const request = h.requests[0].request;
  assert.equal(request.offset, 4608);
  assert.equal(request.expected_generation, 7);
  assert.equal(request.source_record_entry_id, 20);
  assert.equal(request.volume_index, 3);
  assert.equal(request.raw_media, false);
  assert.match(h.insp.sourceDisclosure, /Not a filesystem\/media\/container coordinate/);
});

test("missing, invalid, inexact, unsafe, or media-relative ranges disclose file-level fallback", () => {
  const h = harness();
  for (const override of [
    { evtx_record_offset_exact: false }, { evtx_record_file_offset: null },
    { evtx_record_file_offset: -1 }, { evtx_record_file_offset: "4608" },
    { evtx_record_file_offset: Number.MAX_SAFE_INTEGER },
    { evtx_record_length: 0 }, { evtx_record_length: 27 },
    { evtx_record_offset_basis: "decoded media" }
  ]) {
    const window = h.context.verifiedSourceWindow(reference(override));
    assert.equal(window.offset, 0);
    assert.equal(window.selectionLength, 0);
    assert.match(window.disclosure, /file-level fallback/);
  }
  assert.equal(h.context.verifiedSourceWindow(reference({ evtx_record_length: 120 })).selectionLength, 120);
});

test("late byte replies cannot populate a newer selection or another case/generation", async () => {
  let release;
  const h = harness(() => new Promise(resolve => { release = resolve; }));
  const target = { entryId: 20, evidenceId: 1, caseGeneration: 7 };
  h.insp.target = target;
  const pending = h.context.ensureInspectorTabLoaded(h.insp);
  h.insp.target = { entryId: 21, evidenceId: 1, caseGeneration: 7 };
  release({ bytes: [1, 2, 3], returned_offset: 4608 });
  await pending;
  assert.equal(h.insp.bytesResp, undefined);
  h.insp.target = target;
  const next = h.context.ensureInspectorTabLoaded(h.insp);
  h.S.caseGeneration = 8;
  release({ bytes: [9], returned_offset: 4608 });
  await next;
  assert.equal(h.insp.bytesResp, undefined);
  assert.equal(h.context.inspectorRequestIsCurrent(h.insp, h.insp.reqSeq, target, "another.kdft", 8), false);
});

test("stale verified-source buttons and case invalidation never open an old source", () => {
  const h = harness();
  h.insp.target = { entryId: 20, evidenceId: 1, caseGeneration: 7 };
  h.context.renderSyntheticDisclosure(reference(), h.insp);
  h.S.caseGeneration = 8;
  h.$("btnOpenVerifiedSource").listeners.click();
  assert.equal(h.requests.length, 0);
  assert.match(h.notices[0][0], /stale/);
  const oldSeq = h.insp.reqSeq;
  h.context.invalidateInspectorSelections();
  assert.equal(h.insp.target, null);
  assert.equal(h.insp.reqSeq, oldSeq + 1);
});
