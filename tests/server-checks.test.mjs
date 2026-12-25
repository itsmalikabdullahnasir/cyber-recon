import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { assertPublicUrl, pinnedLookup, RefusedUrlError } = await import("@/lib/ssrfGuard");
const { checkSecurityHeaders } = await import("@/lib/checks/web");
const { startScans } = await import("@/app/api/_lib/startScans");

test("web addresses: internal ones are refused, whatever the notation", async () => {
  for (const url of ["http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://169.254.169.254/", "http://[::1]/", "http://[::ffff:10.0.0.1]/", "file:///etc/hosts"]) {
    await assert.rejects(assertPublicUrl(url), RefusedUrlError, url);
  }
  assert.equal((await assertPublicUrl("https://8.8.8.8/")).ip, "8.8.8.8");
});

test("web addresses: the connection only goes to the address that was checked", () => {
  pinnedLookup("8.8.8.8")("example.com", { all: true }, (_error, list) => assert.deepEqual(list, [{ address: "8.8.8.8", family: 4 }]));
  pinnedLookup("8.8.8.8")("example.com", {}, (_error, address, family) => assert.deepEqual([address, family], ["8.8.8.8", 4]));
});

test("headers: a value that protects nothing does not pass", () => {
  const good = (headers) => checkSecurityHeaders(headers).filter((header) => header.good).map((header) => header.name);
  assert.deepEqual(good({ "strict-transport-security": "max-age=0", "x-frame-options": "ALLOWALL" }), []);
  assert.deepEqual(good({ "strict-transport-security": "max-age=31536000", "x-frame-options": "DENY" }), ["Strict-Transport-Security", "Clickjacking protection"]);
});

/** Just enough of Supabase for startScans, remembering every write. */
function fakeDatabase({ scope, entries = [], missingFunction = false }) {
  const writes = [];
  const query = (table) => {
    let result = { data: table === "scope_entries" ? entries : [], error: null };
    const chain = new Proxy({}, {
      get: (_, name) => {
        if (name === "then") return (done) => done(result);
        return (...args) => {
          if (["insert", "update", "upsert", "delete"].includes(name)) writes.push({ table, name, rows: args[0] });
          if (name === "insert") result = { data: args[0].map((row, i) => ({ id: `scan-${i}`, input: row.input })), error: null };
          if (name === "single") result = { data: { scope }, error: null };
          return chain;
        };
      },
    });
    return chain;
  };
  const rpc = async (_name, { p_items }) => {
    if (missingFunction) return { data: null, error: { code: "PGRST202", message: "not found" } };
    writes.push({ table: "scans", name: "rpc", rows: p_items });
    return { data: { accepted: p_items.map((target) => ({ target, scan_id: "scan" })), duplicate: [], refused: [] }, error: null };
  };
  return { from: query, rpc, writes };
}
const start = (database, mode, authorize) => startScans(database, {
  targetId: "group", items: [{ target: "example.com", mode }], authorize, pipeline: null, profileId: null, user: { email: "someone@example.com" },
});

test("starting a scan never changes the group's scope", async () => {
  const database = fakeDatabase({ scope: "Out of Scope" });
  const [result] = await start(database, "full", true);
  assert.equal(result.status, "out_of_scope");
  assert.deepEqual(database.writes, []);
});

test("a full test needs permission first, a passive scan does not", async () => {
  const database = fakeDatabase({ scope: "In Scope" });
  assert.equal((await start(database, "full", false))[0].status, "refused");
  assert.deepEqual(database.writes, []);
  assert.equal((await start(database, "passive", false))[0].status, "accepted");
  assert.equal((await start(database, "full", true))[0].status, "accepted");
  assert.deepEqual(database.writes.filter((write) => write.table !== "scans").map((write) => [write.table, write.name]), [["scope_entries", "upsert"]]);
});

test("a deny entry wins over the user's permission", async () => {
  const database = fakeDatabase({ scope: "In Scope", entries: [{ id: "1", kind: "domain", value: "example.com", effect: "deny", expires_at: null }] });
  assert.equal((await start(database, "full", true))[0].status, "blocked");
  assert.deepEqual(database.writes, []);
});
