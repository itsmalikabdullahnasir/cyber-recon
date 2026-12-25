import "./setup.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const { parseTarget, isPublicIp } = await import("@/lib/target");
const { allowTargets, detectScope, loadScopeFor, scopeVerdict } = await import("@/lib/scope");
const vectors = JSON.parse(readFileSync(new URL("../worker/tests/scope_vectors.json", import.meta.url), "utf8"));
const value = (input) => parseTarget(input)?.value ?? null;

test("targets: same answers as the worker", () => {
  for (const { input, kind, value: expected } of vectors.targets) {
    assert.deepEqual(parseTarget(input), expected && { kind, value: expected }, JSON.stringify(input));
  }
});

test("scope: same answers as the worker", () => {
  for (const { name, entries, target, allowed } of vectors.scope) {
    assert.equal(scopeVerdict(parseTarget(target), entries) === "allowed", allowed, name);
  }
});

test("targets: pasted addresses keep only the host", () => {
  assert.equal(value("https://Example.com/path?x=1"), "example.com");
  assert.equal(value("https://user:secret@example.com:8443/"), "example.com");
  assert.equal(value("example.com:8443"), "example.com");
  assert.equal(value("https://[2606:4700:4700::1111]:443/"), "2606:4700:4700::1111");
  assert.equal(value("http://169.254.169.254/latest"), null);
  assert.equal(value("8.8.8.0/24"), null, "a network is not one address");
});

test("addresses: tunnels to private networks are not public", () => {
  for (const ip of ["64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::", "::ffff:10.0.0.1", "fe80::1%eth0", "nonsense"]) assert.equal(isPublicIp(ip), false, ip);
  for (const ip of ["8.8.8.8", "2606:4700::1"]) assert.equal(isPublicIp(ip), true, ip);
});

test("allowlist box: works out what was typed", () => {
  assert.deepEqual(detectScope("https://App.Example.com/login"), { kind: "domain", value: "app.example.com" });
  assert.deepEqual(detectScope("*.Example.com"), { kind: "wildcard", value: "*.example.com" });
  assert.deepEqual(detectScope("8.8.8.8"), { kind: "ip", value: "8.8.8.8" });
  assert.deepEqual(detectScope("8.8.8.0/24"), { kind: "cidr", value: "8.8.8.0/24" });
  assert.deepEqual(detectScope("8.8.8.8/32"), { kind: "ip", value: "8.8.8.8" });
  assert.deepEqual(detectScope("2606:4700::/32"), { kind: "cidr", value: "2606:4700::/32" });
  assert.equal(detectScope("  "), null);
  for (const bad of ["0.0.0.0/0", "8.0.0.0/7", "10.0.0.0/8", "8.8.8.0/33", "192.168.1.1", "*.", "*", "hello"]) assert.ok(detectScope(bad).error, bad);
});

/** Just enough of the database client: filters, pages, and the 1,000-row limit. */
function fakeDatabase(rows) {
  const writes = [];
  const query = () => {
    let found = rows, patch = null;
    const answer = (from = 0, to = 999) => ({ data: found.slice(from, Math.min(to + 1, from + 1000)), error: null });
    const self = {
      select: () => self, order: () => self,
      eq: (column, wanted) => { if (column === "id") found = found.filter((row) => row.id === wanted); return self; },
      in: (column, wanted) => { found = found.filter((row) => wanted.includes(row[column])); return self; },
      range: async (from, to) => answer(from, to),
      upsert: async (added, options) => { writes.push({ added, options }); return { error: null }; },
      update: (change) => { patch = change; return self; },
      then: (done) => { if (patch) writes.push({ patch, ids: found.map((row) => row.id) }); done(answer()); },
    };
    return self;
  };
  return { from: query, writes };
}

test("scope: finds an entry past the first 1,000", async () => {
  const names = Array.from({ length: 13_000 }, (_, i) => ({ kind: "domain", value: `h${i}.example` }));
  const addresses = Array.from({ length: 1_500 }, (_, i) => ({ kind: "ip", value: `8.${i >> 8}.${i & 255}.1` }));
  const db = fakeDatabase([...names, { kind: "domain", value: "late.example" }, ...addresses, { kind: "cidr", value: "9.9.9.0/24" }]);
  for (const target of ["late.example", "9.9.9.9"].map((input) => parseTarget(input))) {
    assert.equal(scopeVerdict(target, await loadScopeFor(db, "group", [target])), "allowed");
  }
});

test("scope: permission renews an expired entry", async () => {
  const old = "2020-01-01T00:00:00Z";
  const rows = [
    { id: "1", kind: "domain", value: "old.example", effect: "allow", expires_at: old },
    { id: "2", kind: "domain", value: "ban-over.example", effect: "deny", expires_at: old },
    { id: "3", kind: "domain", value: "other.example", effect: "allow", expires_at: old },
  ];
  const db = fakeDatabase(rows);
  await allowTargets(db, "group", [parseTarget("old.example"), parseTarget("ban-over.example")], rows, "someone");
  assert.equal(db.writes[0].options.ignoreDuplicates, true);
  assert.deepEqual(db.writes.slice(1), [{ patch: { expires_at: null }, ids: ["1"] }, { patch: { expires_at: null, effect: "allow" }, ids: ["2"] }]);
});
