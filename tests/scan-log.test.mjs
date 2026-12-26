import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { logLines } = await import("@/lib/scanLog");
const at = (second, micro = "") => `2026-12-25T10:00:${String(second).padStart(2, "0")}${micro && `.${micro}`}+00:00`;
let id = 0;
const old = (stage, status, second, metadata = {}, level = "info") => ({ id: `row-${id++}`, stage, level, message: `Stage ${stage} ${status}`, metadata, created_at: at(second) });
const now = (event, message, second, more = {}) => ({ id: `row-${id++}`, level: "info", stage: null, message, created_at: at(second), ...more, metadata: { event, ...more.metadata } });

test("old logs: hundreds of 'running' rows become one line with the latest numbers", () => {
  const rows = [old("nikto", "running", 0, { hosts: 45 })];
  for (let done = 1; done < 45; done++) rows.push(old("nikto", "running", done, { done, hosts: 45, findings: done * 2 }), old("nuclei", "running", done, { hosts: 45 }));
  const lines = logLines(rows.reverse());
  assert.deepEqual(lines.map((line) => [line.stages[0], line.text]), [["nuclei", "Started on 45 sites."], ["nikto", "44 of 45 sites done, 88 findings so far."]]);
  assert.equal(lines[1].since, at(0));
  assert.equal(lines[1].status, "running");
});

test("old logs: results and their warnings in words", () => {
  const [started, done, failed, refused] = logLines([
    old("nuclei", "running", 0, { hosts: 45 }), old("nuclei", "done", 5, { urls: 45, findings: 13, warning: "stopped at the 60 minute limit; results are partial" }),
    old("wayback", "failed", 6, { error: "HTTP 503" }, "error"), old("nmap", "refused", 7, { detail: "not on the allowlist" }),
  ]);
  assert.equal(started.status, "started", "a check that ended is not shown as running");
  assert.deepEqual([done.text, done.level], ["Finished: 13 findings on 45 URLs. Stopped at the 60 minute limit; results are partial.", "warning"]);
  assert.deepEqual([failed.text, failed.level], ["Failed: HTTP 503.", "error"]);
  assert.deepEqual([refused.text, refused.level], ["Not allowed: not on the allowlist.", "warning"]);
});

test("rows with one time keep a sensible order, doubles go", () => {
  const rows = [old("cve", "done", 1), old("subfinder", "done", 1, { count: 3 }), old("subfinder", "running", 1), old("cve", "running", 1)];
  const lines = logLines([...rows, rows[1]]);
  assert.deepEqual(lines.map((line) => `${line.stages[0]} ${line.text}`), ["subfinder Started.", "subfinder Finished: 3 found.", "cve Started.", "cve Finished."]);
});

test("microseconds count, also when the database left out the last zeros", () => {
  const rows = [["c", "12341"], ["a", "1234"], ["b", "123401"], ["first", ""]].map(([message, micro]) => ({ id: message, message, created_at: at(1, micro) }));
  assert.deepEqual(logLines(rows).map((line) => line.text), ["first", "a", "b", "c"]);
});

test("new logs: the sentence is kept, the name of the check is not repeated", () => {
  const name = { name: "Known Flaws" };
  const lines = logLines([
    now("scan_started", "Full scan of example.com started: 28 checks, at most 120 minutes.", 0),
    now("stage_started", "Known Flaws started on 45 sites.", 1, { stage: "nuclei", metadata: name }),
    now("progress", "Known Flaws: 12 of 45 sites done.", 2, { stage: "nuclei", metadata: { ...name, done: 12 } }),
    now("progress", "Known Flaws: 24 of 45 sites done.", 3, { stage: "nuclei", metadata: { ...name, done: 24 } }),
    now("stage_failed", "Known Flaws failed after 3 min: it broke.", 4, { stage: "nuclei", level: "error", metadata: name }),
    now("scan_requeued", "The scan server is restarting.", 5, { level: "warning" }),
  ]);
  assert.deepEqual(lines.map((line) => [line.status, line.level, line.text]), [
    ["started", "info", "Full scan of example.com started: 28 checks, at most 120 minutes."], ["started", "info", "Started on 45 sites."],
    ["started", "info", "24 of 45 sites done."], ["failed", "error", "Failed after 3 min: it broke."], ["waiting", "warning", "The scan server is restarting."],
  ]);
});

test("checks refused for the same reason share a line", () => {
  const refused = (stage, name, second) => now("stage_refused", `${name} not allowed: nothing is on the allowlist.`, second, { stage, level: "warning", metadata: { name } });
  const lines = logLines([refused("nmap", "Open Ports", 1), refused("dirs", "Hidden Folders", 2), now("note", "Something else.", 3), refused("nikto", "Web Server Flaws", 4)]);
  assert.deepEqual(lines.map((line) => line.stages), [["nmap", "dirs"], [], ["nikto"]]);
  assert.equal(lines[0].text, "Not allowed: nothing is on the allowlist.");
});

test("rows this app does not know are shown as they are", () => {
  const [line] = logLines([{ message: "hello", created_at: at(1), stage: "newcheck", metadata: null }]);
  assert.deepEqual([line.text, line.status, line.level, line.stages], ["hello", "note", "info", ["newcheck"]]);
});
