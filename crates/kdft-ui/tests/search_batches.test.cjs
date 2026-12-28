"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

// Execute the exact function embedded in the binary, with only its DOM/network
// boundary mocked. No browser dependency, real cases, or external traffic.
const source = fs.readFileSync(path.join(__dirname, "../src/frontend/workbench.js"), "utf8");
const start = source.indexOf("  async function runDeepSearch(");
const end = source.indexOf('  $("btnRunSearch").addEventListener', start);
assert.ok(start >= 0 && end > start);

function harness(fetchBatch) {
  const elements = new Map();
  const notices = [];
  const $ = id => {
    if (!elements.has(id)) elements.set(id, {
      value: id === "inpSearchQuery" ? "synthetic needle" : "",
      checked: true, disabled: false, textContent: "", innerHTML: "",
      querySelectorAll: () => []
    });
    return elements.get(id);
  };
  const S = { search: { reqSeq: 0, cursor: null, rows: [], abort: null } };
  const context = vm.createContext({
    $, S, AbortController, Date, JSON,
    requireCase: () => "synthetic.kdft",
    apiPost: (url, request, signal) => fetchBatch(request, signal, S),
    setNotice: (...args) => notices.push(args),
    esc: String, fmtHex: n => `0x${n.toString(16)}`
  });
  vm.runInContext(source.slice(start, end), context);
  return { run: () => context.runDeepSearch(false), S, $, notices };
}

const hit = { entry_id: 1, evidence_id: 1, display_name: "synthetic.txt", logical_path: "/synthetic.txt", snippet: "synthetic needle" };
const page = (results, cursor, complete) => ({ results, next_cursor: cursor, complete, raw_sectors_disclosure: "Indexed sources only" });

test("continues empty batches until the late match and completion", async () => {
  let calls = 0;
  const h = harness(async request => {
    calls += 1;
    assert.equal(request.max_results, 150);
    return calls < 4 ? page([], { row: calls }, false) : page([hit], null, true);
  });
  await h.run();
  assert.equal(calls, 4);
  assert.equal(h.S.search.rows.length, 1);
  assert.equal(h.S.search.rows[0].entry_id, 1);
  assert.match(h.$("searchHeading").textContent, /complete/);
  assert.equal(h.$("btnSearchNext").disabled, true);
  assert.equal(h.notices.length, 0);
});

test("only shows no matches after the entire scan is complete", async () => {
  let calls = 0;
  const h = harness(async () => {
    calls += 1;
    assert.doesNotMatch(h.$("tbSearch").innerHTML, /No indexed matches/);
    return page([], calls < 3 ? { row: calls } : null, calls === 3);
  });
  await h.run();
  assert.equal(calls, 3);
  assert.match(h.$("tbSearch").innerHTML, /No indexed matches/);
});

test("bounds one accumulated page and preserves its continuation", async () => {
  let calls = 0;
  const h = harness(async () => {
    calls += 1;
    return page(Array.from({ length: 150 }, () => hit), { row: 150 }, false);
  });
  await h.run();
  assert.equal(calls, 1);
  assert.equal(h.S.search.rows.length, 150);
  assert.equal(h.S.search.cursor.row, 150);
  assert.equal(h.$("btnSearchNext").disabled, false);
});

test("cancellation stops batch continuation without claiming no matches", async () => {
  let calls = 0;
  const h = harness(async (request, signal, S) => {
    calls += 1;
    if (calls === 2) S.search.abort.abort();
    signal.throwIfAborted();
    return page([], { row: calls }, false);
  });
  await h.run();
  assert.equal(calls, 2);
  assert.match(h.$("searchHeading").textContent, /cancelled.*incomplete/);
  assert.doesNotMatch(h.$("tbSearch").innerHTML, /No indexed matches/);
  assert.equal(h.$("btnRunSearch").disabled, false);
  assert.equal(h.$("btnCancelSearch").disabled, true);
});

test("a non-advancing continuation fails instead of looping forever", async () => {
  let calls = 0;
  const h = harness(async () => {
    calls += 1;
    return page([], { row: 1 }, false);
  });
  await h.run();
  assert.equal(calls, 2);
  assert.match(h.notices[0][0], /did not advance/);
  assert.equal(h.$("btnRunSearch").disabled, false);
});
