import assert from "node:assert/strict";
import fs from "node:fs";
import { apply, NEW_FILES, open } from "./setup.mjs";

const db = await open();
const A = "11111111-1111-1111-1111-111111111111", B = "22222222-2222-2222-2222-222222222222", C = "33333333-3333-3333-3333-333333333333";
const OUT = "44444444-4444-4444-4444-444444444444";
const people = { [A]: "a@example.com", [B]: "b@example.com", [C]: "c@example.com", [OUT]: "stranger@example.com" };

const rows = async (sql, params = []) => (await db.query(sql, params)).rows;
const one = async (sql, params) => Object.values((await rows(sql, params))[0] ?? { none: undefined })[0];
/** Run as a signed-in person (or as a role without one), the way the API does. */
async function as(who, sql, params = []) {
  const role = people[who] ? "authenticated" : who;
  const claims = people[who] ? { sub: who, email: people[who], role } : { role };
  await db.query("select set_config('request.jwt.claims', $1, false)", [JSON.stringify(claims)]);
  await db.exec(`set role ${role}`);
  try {
    return (await db.query(sql, params)).rows;
  } finally {
    await db.exec("reset role; reset request.jwt.claims");
  }
}
const val = async (who, sql, params) => Object.values((await as(who, sql, params))[0] ?? { none: undefined })[0];
const denied = (promise, pattern = /row-level security|permission denied/) => assert.rejects(promise, pattern);

let failed = 0, passed = 0;
async function test(name, body) {
  try {
    await body();
    passed++;
    console.log(`ok   ${name}`);
  } catch (error) {
    failed++;
    console.log(`FAIL ${name}\n     ${error.message.split("\n").slice(0, 12).join("\n     ")}${error.where ? `\n     ${error.where}` : ""}`);
  }
}

// ---- data from before the migrations -----------------------------------------------------------
await db.exec(`insert into auth.users values ('${A}','a@example.com',now()),('${B}','b@example.com',null),('${C}','c@example.com',null)`);
const target = async (name, extra = {}) => one("insert into targets(name, scope, is_console) values ($1,$2,$3) returning id", [name, extra.scope ?? "In Scope", extra.console ?? false]);
const T = await target("Shared"), T2 = await target("Other"), CONSOLE = await target("Console", { console: true });
const scan = async (who, input, extra = {}) => one(
  "insert into scans(target_id,input,mode,status,requested_by,requested_by_email,created_at,finished_at,priority) values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning id",
  [extra.target ?? T, input, extra.mode ?? "passive", extra.status ?? "queued", who, people[who], extra.at ?? new Date(), extra.finished ?? null, extra.priority ?? 0]);
const host = async (ip, t = T, scanId = null) => one("insert into hosts(target_id,ip,scan_id) values ($1,$2,$3) returning id", [t, ip, scanId]);
const sub = async (name, ip, t = T, scanId = null) => one("insert into subdomains(target_id,name,ip,scan_id) values ($1,$2,$3,$4) returning id", [t, name, ip, scanId]);
let n = 0;
const finding = async (f) => one(
  "insert into findings(target_id,host_id,subdomain_id,scan_id,title,severity,status,cve_id,affected_url,source,evidence,owner_id,fingerprint,occurrence_count,finding_notes) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) returning id",
  [f.target ?? T, f.host ?? null, f.sub ?? null, f.scan ?? null, f.title, f.severity ?? "Medium", f.status ?? "New", f.cve ?? null, f.url ?? null, f.source ?? "web_headers", f.evidence ?? null, f.owner ?? A, `old-${++n}`, f.count ?? 1, f.notes ?? null]);
const oldHost = await host("203.0.113.10"), oldSub = await sub("www.example.com", "203.0.113.10");
const oldFinding = await finding({ host: oldHost, sub: oldSub, title: "Missing HSTS", url: "https://www.example.com", status: "Confirmed", notes: "checked" });

const LAST = ["20261225001900_after_deploy.sql", "20261225001950_validate_host_reference_after_deploy.sql"];
const BEFORE = NEW_FILES.filter((f) => !LAST.includes(f));
for (const file of BEFORE) await apply(db, file);

await test("old website and old worker still work before the deploy", async () => {
  const id = await val(A, `insert into scans(target_id,input,mode,status,requested_by_email) values ('${T}','old.example.com','passive','queued','A@example.com') returning id`);
  assert.ok(id);
  await as(A, `insert into findings(target_id,title) values ('${T}','By hand')`);
  // The old claim, progress, and both kinds of finding writes.
  await as("service_role", "update scans set status='running', started_at=now() where id=$1 and status='queued'", [id]);
  await as("service_role", `insert into findings(target_id,title,owner_id,fingerprint,scan_id) values ('${T}','Old style','${A}','abc123','${id}') on conflict (fingerprint) do nothing`);
  const f = await one("select id from findings where fingerprint='abc123'");
  await as("service_role", `insert into findings(id,target_id,title,occurrence_count,last_seen_at) values ('${f}','${T}','Old style',2,now()) on conflict (id) do update set occurrence_count=excluded.occurrence_count, last_seen_at=excluded.last_seen_at, title=excluded.title`);
  await as("service_role", "update scans set status='done', finished_at=now() where id=$1", [id]);
  assert.equal(await one("select occurrence_count from findings where id=$1", [f]), 2);
  assert.equal(await one("select owner_id from findings where id=$1", [f]), A);
  const h = await val(A, `insert into hosts(target_id,ip) values ('${T}','203.0.113.99') returning id`);
  await as(A, "delete from hosts where id=$1", [h]);
  await as(A, "update scans set status='failed', error='cancelled by user' where target_id=$1 and status in ('queued','running')", [T]);
  await as(A, "select get_findings_groups(p_search => null, p_page => 1, p_page_size => 25)");
  await as(A, "select update_findings_groups(p_group_ids => array['x'], p_status => 'Fixed')");
});

for (const file of LAST) await apply(db, file);
for (const file of NEW_FILES) await apply(db, file);
await db.exec(`insert into auth.users values ('${OUT}','stranger@example.com',null)`);
await apply(db, "20261225000800_team_and_roles.sql");

await test("schema is complete", async () => {
  const health = await val(A, "select get_database_health()");
  assert.deepEqual(health.checks.filter((c) => !c.ready), []);
  assert.deepEqual(await rows("select conname from pg_constraint where not convalidated"), []);
  assert.deepEqual(await rows("select indexrelid::regclass::text i from pg_index where not indisvalid"), []);
  assert.deepEqual((await rows("select tablename t from pg_publication_tables where pubname='supabase_realtime' order by 1")).map((r) => r.t), ["notifications", "scan_logs", "scans"]);
  assert.deepEqual(await rows("select relname from pg_class where relnamespace='public'::regnamespace and relkind='r' and not relrowsecurity"), []);
});

await test("no function is open to anon, and definer functions pin their search path", async () => {
  const own = "p.pronamespace='public'::regnamespace and not exists (select 1 from pg_depend d where d.objid=p.oid and d.deptype='e')";
  assert.deepEqual(await rows(`select proname from pg_proc p where ${own} and has_function_privilege('anon', p.oid, 'execute')`), []);
  assert.deepEqual(await rows(`select proname from pg_proc p where ${own} and prosecdef and not coalesce(proconfig::text, '') like '%search_path=%'`), []);
  const workerOnly = ["claim_scan", "heartbeat_scan", "reap_expired_scans", "upsert_findings", "record_daily_metrics", "recon_prune"];
  assert.deepEqual(await rows(`select proname from pg_proc p where ${own} and proname = any($1) and has_function_privilege('authenticated', p.oid, 'execute')`, [workerOnly]), []);
  assert.deepEqual(await rows(`select proname from pg_proc p where ${own} and proname = any($1) and not has_function_privilege('service_role', p.oid, 'execute')`, [workerOnly]), []);
  assert.deepEqual(await rows(`select proname from pg_proc p where ${own} group by proname having count(*) > 1`), []);
  assert.deepEqual(await rows("select relname from pg_class c where relnamespace='public'::regnamespace and relkind in ('r','v') and has_table_privilege('anon', c.oid, 'select')"), []);
});

await test("team: existing accounts stay, strangers see nothing", async () => {
  assert.equal(await one("select count(*)::int from team_members"), 3);
  for (const t of ["targets", "findings", "scans", "scope_entries", "audit_logs", "worker_heartbeats"]) {
    assert.equal(await val(OUT, `select count(*)::int from ${t}`), 0, t);
  }
  await denied(as(OUT, `insert into scope_entries(target_id,kind,value) values ('${T}','domain','x.example.com')`));
  await assert.rejects(as(OUT, "select get_members()"), /not on the team/);
  assert.deepEqual(await val(OUT, "select get_target_stats()"), []);
  assert.equal((await val(OUT, "select get_findings_groups()")).total, 0);
  await denied(as("anon", "select * from targets"));
  assert.equal(await val(A, "select recon_role()"), "analyst");
  assert.equal(await val(A, "select recon_is_admin()"), false);
});

await test("shared reads, triage by the team, delete by the owner", async () => {
  assert.equal(await val(B, "select count(*)::int from findings where id=$1", [oldFinding]), 1);
  await as(B, "update findings set assigned_to='b@example.com' where id=$1", [oldFinding]);
  assert.equal(await one("select assigned_to from findings where id=$1", [oldFinding]), "b@example.com");
  assert.equal((await as(B, "delete from findings where id=$1 returning id", [oldFinding])).length, 0);
  await assert.rejects(as(B, `update findings set owner_id='${B}' where id=$1`, [oldFinding]), /reporter/);
  const comment = await val(B, "select add_finding_comment($1,'looks real')", [oldFinding]);
  assert.equal(await one("select author_email from finding_comments where id=$1", [comment]), "b@example.com");
  const group = await val(A, "select finding_group_id(null,'Missing HSTS',$1,'https://www.example.com')", [oldHost]);
  assert.equal((await val(A, "select get_finding_comments($1)", [group])).length, 1);
  const s = await scan(A, "read.example.com");
  assert.equal((await as(B, "select * from get_scan_history($1)", [s])).length, 1);
  assert.equal((await as(B, "update scans set status='failed' where id=$1 returning id", [s])).length, 0);
  assert.equal((await as(B, "delete from scans where id=$1 returning id", [s])).length, 0);
  assert.equal(await val(B, "select cancel_scan($1)", [s]), false);
  assert.equal(await val(A, "select cancel_scan($1)", [s]), true);
});

await test("notifications are private and cannot be written by people", async () => {
  await db.exec("insert into notifications(user_email,title,message) values ('A@Example.com','t','m'),('b@example.com','t','m')");
  assert.equal(await val(A, "select count(*)::int from notifications"), 1);
  await as(A, "update notifications set read=true");
  assert.equal(await one("select count(*)::int from notifications where read"), 1);
  await denied(as(A, "insert into notifications(user_email,title,message) values ('b@example.com','x','y')"));
});

await test("audit entries and comments carry the real author and time", async () => {
  await as(A, "insert into audit_logs(actor_email,action,created_at) values ('b@example.com','fake','2020-01-01')");
  const entry = (await rows("select * from audit_logs where action='fake'"))[0];
  assert.equal(entry.actor_email, "a@example.com");
  assert.ok(new Date(entry.created_at) > new Date("2026-01-01") || Date.now() - new Date(entry.created_at) < 60000);
  await as(A, `insert into finding_comments(finding_id,author_email,body) values ('${oldFinding}','b@example.com','hi')`);
  assert.equal(await one("select author_email from finding_comments where body='hi'"), "a@example.com");
  assert.deepEqual((await as(A, "select email from get_team_members()")).map((r) => r.email), ["a@example.com", "b@example.com", "c@example.com"]);
});

await test("scope changes are audited", async () => {
  await db.exec("delete from audit_logs");
  await as(A, `insert into scope_entries(target_id,kind,value) values ('${T}','domain','s1.example.com'),('${T}','domain','s2.example.com')`);
  await as(A, `insert into scope_entries(target_id,kind,value) values ('${T}','domain','s1.example.com') on conflict do nothing`);
  await as(A, "update scope_entries set effect='deny' where value='s2.example.com'");
  await as(A, "delete from scope_entries where value like 's_.example.com'");
  await as(A, "update targets set scope='Out of Scope' where id=$1", [T2]);
  await as(A, "update targets set scope='In Scope' where id=$1", [T2]);
  const log = await rows("select action, metadata->>'count' n, actor_email from audit_logs order by created_at");
  assert.deepEqual(log.map((r) => [r.action, r.n]), [["scope_added", "2"], ["scope_changed", "1"], ["scope_removed", "2"], ["target_scope_changed", null], ["target_scope_changed", null]]);
  assert.ok(log.every((r) => r.actor_email === "a@example.com"));
});

await test("scope answers match the shared vectors", async () => {
  const file = new URL("../../worker/tests/scope_vectors.json", import.meta.url);
  if (!fs.existsSync(file)) return console.log("     (scope_vectors.json not found, skipped)");
  const vectors = JSON.parse(fs.readFileSync(file, "utf8"));
  for (const v of vectors.scope) {
    const t = await target(`v ${v.name}`, { scope: v.target_scope ?? "In Scope" });
    for (const e of v.entries) {
      // One value can be listed once per group, so a repeated one replaces the first here.
      const clash = await one("select id from scope_entries where target_id=$1 and kind=$2 and value=$3", [t, e.kind, e.value]);
      const value = clash ? `${e.value} ` : e.value;
      await db.query("insert into scope_entries(target_id,kind,value,effect,expires_at) values ($1,$2,$3,$4,$5)", [t, e.kind, value, e.effect ?? "allow", e.expires_at ?? null]);
    }
    assert.equal(await val(A, "select scope_allows($1,$2)", [t, v.target]), v.allowed, v.name);
    await db.query("delete from targets where id=$1", [t]);
  }
  for (const v of vectors.targets) {
    if (/[^\x20-\x7e]/.test(v.input)) continue; // names with accents are converted before they get here
    assert.equal(await one("select _clean_target($1)", [v.input]), v.value, v.input);
  }
});

await test("a deny entry nobody can read blocks everything", async () => {
  const t = await target("bad deny");
  await db.query("insert into scope_entries(target_id,kind,value,effect) values ($1,'domain','ok.example.com','allow'),($1,'cidr','nonsense','deny')", [t]);
  assert.equal(await val(A, "select scope_allows($1,'ok.example.com')", [t]), false);
  assert.match((await val(A, "select enqueue_scans($1,'full',array['ok.example.com'])", [t])).refused[0].reason, /cannot be read/);
});

await test("enqueue: accepts, dedupes, refuses, keeps order", async () => {
  await db.query("insert into scope_entries(target_id,kind,value) values ($1,'wildcard','*.example.com')", [T2]);
  const go = (mode, items, who = A) => val(who, "select enqueue_scans($1,$2,$3)", [T2, mode, items]);
  let r = await go("full", ["b.example.com", "A.example.com.", "a.example.com", "example.net", "not a host", "203.0.113.7", " "]);
  assert.deepEqual(r.accepted.map((x) => x.target), ["b.example.com", "a.example.com"]);
  assert.deepEqual(r.refused.map((x) => x.target), ["example.net", "not a host", "203.0.113.7"]);
  assert.match(r.refused[0].reason, /allowlist/);
  r = await go("full", ["a.example.com"], B);
  assert.deepEqual(r.duplicate, ["a.example.com"]);
  r = await go("passive", ["example.net", "a.example.com"], B);
  assert.deepEqual([r.accepted.length, r.duplicate], [1, ["a.example.com"]]);
  const s = (await rows("select * from scans where input='example.net'"))[0];
  assert.deepEqual([s.requested_by, s.requested_by_email, s.status], [B, "b@example.com", "queued"]);
  await as(A, "update targets set scope='Out of Scope' where id=$1", [T2]);
  assert.match((await go("full", ["c.example.com"])).refused[0].reason, /Out of Scope/);
  await as(A, "update targets set scope='In Scope' where id=$1", [T2]);
  await assert.rejects(go("enrich", ["c.example.com"]), /passive or a full/);
  await assert.rejects(go("passive", Array(5001).fill("x.example.com")), /5,000/);
  await assert.rejects(val(A, "select enqueue_scans($1,'passive',array['x.example.com'],'{\"id\":1}'::jsonb)", [T2]), /modules/);
  await denied(as(A, `insert into scans(target_id,input,mode) values ('${T}','direct.example.com','passive')`));
  await db.exec("delete from scans");
});

await test("enqueue: 5,000 at once and the limit of 10,000", async () => {
  const names = (k) => Array.from({ length: 5000 }, (_, i) => `h${k}-${i}.example.com`);
  const started = Date.now();
  assert.equal((await val(A, "select enqueue_scans($1,'full',$2)", [T2, names(1)])).accepted.length, 5000);
  console.log(`     5,000 full scans queued in ${Date.now() - started} ms`);
  await val(A, "select enqueue_scans($1,'passive',$2)", [T2, names(2)]);
  const r = await val(A, "select enqueue_scans($1,'passive',array['last.example.com'])", [T2]);
  assert.match(r.refused[0].reason, /10,000/);
  assert.equal((await val(B, "select enqueue_scans($1,'passive',array['last.example.com'])", [T2])).accepted.length, 1);
});

await test("cancel a long queue in one call", async () => {
  await db.exec("delete from scans where id in (select id from scans where status='queued' and requested_by_email='a@example.com' limit 8000)");
  assert.equal(await val(A, "select cancel_queued_scans(true)"), 2000);
  const started = Date.now();
  assert.equal(await val(A, "select cancel_queued_scans()"), 2000);
  const ms = Date.now() - started;
  console.log(`     2,000 cancelled in ${ms} ms`);
  assert.ok(ms < 4000);
  assert.equal(await one("select count(*)::int from scans where status='queued'"), 1);
  await db.exec("delete from scans");
});

const claim = (worker = "w1", modes = null, busy = null) => as("service_role", "select * from claim_scan($1,$2,$3,90)", [worker, modes, busy]);

await test("claim order, busy inputs, run_after and modes", async () => {
  const at = (minutes) => new Date(Date.now() - minutes * 60000);
  const a1 = await scan(A, "a1.example.com", { at: at(50) }), a2 = await scan(A, "a2.example.com", { at: at(40) });
  const b1 = await scan(B, "b1.example.com", { at: at(10), mode: "full" }), top = await scan(B, "top.example.com", { at: at(5), priority: 9 });
  const dup = await scan(B, "TOP.example.com", { at: at(60), priority: 1 });
  await db.query("update scans set run_after=now()+interval '1 hour' where id=$1", [a2]);
  assert.deepEqual((await claim("w1", ["full"])).map((s) => s.id), [b1]);
  const first = (await claim())[0];
  assert.deepEqual([first.id, first.status, first.claimed_by], [top, "running", "w1"]);
  assert.ok(first.lease_expires_at > new Date());
  // dup has the higher priority but its input is being scanned right now.
  assert.equal((await claim("w1", null, ["a1.example.com"])).length, 0);
  assert.equal((await claim())[0].id, a1);
  assert.equal((await claim()).length, 0);
  await db.query("update scans set run_after=null where id=$1", [a2]);
  await db.query("update scans set status='done', finished_at=now() where id=$1", [top]);
  assert.equal((await claim())[0].id, dup);
  await db.exec("delete from scans");
  // Same priority: the person with fewer running scans goes first.
  await scan(A, "r1.example.com", { status: "running", at: at(90) });
  await scan(A, "q1.example.com", { at: at(50) });
  const fair = await scan(B, "q2.example.com", { at: at(5) });
  const life = await as(A, "select * from get_scan_lifecycle()");
  assert.equal(Number(life.find((x) => x.scan_id === fair).queue_position), 1);
  assert.equal((await claim())[0].id, fair);
  await db.exec("delete from scans");
});

await test("heartbeat, lease and recovery after a crash", async () => {
  const s = await scan(A, "crash.example.com");
  const beat = (worker) => val("service_role", "select heartbeat_scan($1,$2,90)", [s, worker]);
  await claim("w1");
  assert.equal(await beat("w1"), "running");
  assert.equal(await beat("w2"), null, "another worker must stop");
  assert.equal(await val("service_role", "select reap_expired_scans()"), 0);
  await db.query("update scans set retry_count=1 where id=$1", [s]);
  for (let crash = 1; crash <= 4; crash++) {
    await db.query("update scans set lease_expires_at=now()-interval '1 minute' where id=$1", [s]);
    assert.equal(await val("service_role", "select reap_expired_scans()"), 1);
    const row = (await rows("select * from scans where id=$1", [s]))[0];
    assert.equal(row.retry_count, 1);
    if (crash === 4) { assert.equal(row.status, "failed"); assert.ok(row.finished_at); break; }
    assert.equal(row.status, "queued");
    assert.equal(Math.round((row.run_after - Date.now()) / 60000), 2 ** crash);
    assert.equal(await beat("w1"), "queued", "the old worker learns it lost the scan");
    assert.equal((await claim()).length, 0);
    await db.query("update scans set run_after=null where id=$1", [s]);
    assert.equal((await claim())[0].id, s);
  }
  assert.equal(await val(A, "select retry_scan($1)", [s]), true);
  assert.deepEqual((await rows("select retry_count, crash_count, status, error from scans where id=$1", [s]))[0], { retry_count: 2, crash_count: 0, status: "queued", error: null });
  await claim();
  await val(A, "select cancel_scan($1)", [s]);
  assert.equal(await beat("w1"), "failed");
  await db.query("delete from scans where id=$1", [s]);
  assert.equal(await beat("w1"), null);
});

await test("retry budget and re-scan", async () => {
  const s = await scan(A, "budget.example.com", { status: "done", finished: new Date() });
  await db.query("update scans set retry_count=3, findings_created=7 where id=$1", [s]);
  assert.equal(await val(B, "select retry_scan($1)", [s]), false);
  assert.equal(await val(A, "select requeue_scan($1,'retry')", [s]), false);
  assert.equal(await val(A, "select retry_scan($1)", [s]), true);
  assert.deepEqual((await rows("select retry_count, findings_created, status from scans where id=$1", [s]))[0], { retry_count: 0, findings_created: 0, status: "queued" });
  await db.query("update scans set status='failed', retry_count=2, finished_at=now(), error='boom' where id=$1", [s]);
  assert.equal(await val(A, "select retry_failed_scans(true)"), 1);
  assert.equal(await val(A, "select retry_failed_scans()"), 1);
  await db.query("update scans set status='failed' where id=$1", [s]);
  assert.equal(await val(A, "select retry_scan($1)", [s]), false, "budget used up");
  await assert.rejects(as(A, "update scans set retry_count=0 where id=$1", [s]), /cannot be changed/);
  await assert.rejects(as(A, "update scans set priority=1000 where id=$1", [s]), /Priority/);
  const run = await scan(A, "run.example.com", { status: "running" });
  await assert.rejects(as(A, "update scans set status='queued' where id=$1", [run]), /Stop it first/);
  const long = await scan(A, "again.example.com", { status: "done", at: new Date("2026-01-01"), finished: new Date() });
  await scan(A, "old.example.com", { status: "done", at: new Date("2020-01-01"), finished: new Date("2020-01-01") });
  assert.equal(await val(A, "select clear_old_scans(7)"), 1);
  assert.ok(await one("select id from scans where id=$1", [long]));
  await db.exec("delete from scans");
});

const upsert = (list) => as("service_role", "select * from upsert_findings($1::jsonb)", [JSON.stringify(list)]);
const row = (extra) => ({ target_id: T, scan_id: null, host_id: null, subdomain_id: null, owner_id: B, title: "x", type: "web", severity: "Medium", affected_url: null,
  evidence: null, remediation: null, found_by: "recon-worker", source: "web_headers", tags: ["t"], cvss: null, cwe: null, cve_id: null, finding_priority: "Low", verification: "unverified", ...extra });

await test("upsert: adopts the old row, keeps triage, never duplicates", async () => {
  const s1 = await scan(B, "s1.example.com"), s2 = await scan(B, "s2.example.com");
  const newIp = await host("203.0.113.20");
  const r = row({ title: "Missing HSTS", affected_url: "https://www.example.com/", host_id: newIp, subdomain_id: oldSub, scan_id: s1, dedupe_key: "web_headers|www.example.com|hsts" });
  let out = await upsert([r]);
  assert.deepEqual(out, [{ id: oldFinding, dedupe_key: r.dedupe_key, outcome: "seen", severity: "Medium" }]);
  let f = (await rows("select * from findings where id=$1", [oldFinding]))[0];
  assert.deepEqual([f.status, f.finding_notes, f.assigned_to, f.owner_id, f.host_id, f.occurrence_count, f.dedupe_key], ["Confirmed", "checked", "b@example.com", A, newIp, 2, r.dedupe_key]);
  await upsert([r]);
  assert.equal(await one("select occurrence_count from findings where id=$1", [oldFinding]), 2, "one scan counts once");
  out = await upsert([{ ...r, scan_id: s2, title: "HSTS header is missing", affected_url: "http://www.example.com" }]);
  assert.equal(out[0].id, oldFinding);
  assert.equal(await one("select occurrence_count from findings where id=$1", [oldFinding]), 3);
  assert.equal(await one("select count(*)::int from findings where title ilike '%HSTS%'"), 1);
});

await test("upsert: old titles with changing text, TLS checks and CVEs", async () => {
  const h = await host("203.0.113.30"), sb = await sub("tls.example.com", "203.0.113.30"), base = { host_id: h, subdomain_id: sb };
  const kev = await finding({ host: h, sub: sb, title: "\u{1f525} KEV CVE-2024-0001: nginx 1.18.0", cve: "CVE-2024-0001", source: "cve-local", url: "https://tls.example.com" });
  const other = await finding({ host: h, sub: sb, title: "CVE-2024-0001: openssl 3.0.1", cve: "CVE-2024-0001", source: "cve-local", url: "https://tls.example.com" });
  const tls = await finding({ host: h, sub: sb, title: "TLS: expires < 60 days (59)", source: "testssl", evidence: "testssl.sh cert_expirationStatus: expires < 60 days (59)" });
  const chain = await finding({ host: h, sub: sb, title: "TLS cert_trust: chain incomplete", source: "testssl" });
  const count = await finding({ host: h, sub: sb, title: "Cookies without flags (3)", url: "https://tls.example.com" });
  const out = await upsert([
    row({ ...base, title: "Unrelated new thing", affected_url: "https://tls.example.com", dedupe_key: "web_headers|tls.example.com|new" }),
    row({ ...base, title: "CVE-2024-0001: openssl", cve_id: "CVE-2024-0001", source: "cve-local", affected_url: "https://tls.example.com", dedupe_key: "cve-local|tls.example.com|CVE-2024-0001:openssl" }),
    row({ ...base, title: "CVE-2024-0001: nginx", cve_id: "CVE-2024-0001", source: "cve-local", affected_url: "https://tls.example.com", dedupe_key: "cve-local|tls.example.com|CVE-2024-0001:nginx" }),
    row({ ...base, title: "TLS certificate expires soon", source: "testssl", evidence: "expires in 58 days", dedupe_key: "testssl|tls.example.com|cert_expirationStatus" }),
    row({ ...base, title: "TLS certificate chain is incomplete", source: "testssl", dedupe_key: "testssl|tls.example.com|cert_trust" }),
    row({ ...base, title: "Cookies without flags", affected_url: "https://tls.example.com", dedupe_key: "web_headers|tls.example.com|cookies" }),
  ]);
  assert.deepEqual(out.map((o) => o.outcome), ["new", "seen", "seen", "seen", "seen", "seen"]);
  assert.deepEqual(out.slice(1).map((o) => o.id), [other, kev, tls, chain, count]);
  // A CVE whose title was reworded completely is still the old row.
  const reworded = await finding({ host: h, title: "Outdated server: CVE-2023-9999", cve: "CVE-2023-9999", source: "cve-local" });
  assert.equal((await upsert([row({ host_id: h, title: "CVE-2023-9999: lighttpd", cve_id: "CVE-2023-9999", source: "cve-local", dedupe_key: "cve-local|203.0.113.30|CVE-2023-9999" })]))[0].id, reworded);
});

await test("upsert: other hosts are other findings; one result per input row", async () => {
  const key = { title: "Same title", affected_url: "https://one.example.com", dedupe_key: "m|one.example.com|k" };
  const out = await upsert([row(key), row({ ...key, dedupe_key: "m|two.example.com|k", affected_url: "https://two.example.com" }), row(key), row({ ...key, target_id: T2 })]);
  assert.deepEqual(out.map((o) => o.outcome), ["new", "new", "seen", "new"]);
  assert.equal(out[0].id, out[2].id);
  assert.equal(new Set(out.map((o) => o.id)).size, 3);
  assert.deepEqual(await upsert([]), []);
  assert.equal((await upsert([row({ title: "No key given", affected_url: "https://[2606:4700::1]:8443/a" })]))[0].dedupe_key, "web_headers|2606:4700::1|no key given");
  // A host deleted during the scan does not lose the finding.
  assert.equal((await upsert([row({ title: "gone", host_id: A, dedupe_key: "m|gone|k" })]))[0].outcome, "new");
});

await test("upsert: reopens fixed and expired acceptances only", async () => {
  const id = (await upsert([row({ title: "Life", dedupe_key: "m|life|k" })]))[0].id;
  const again = async () => (await upsert([row({ title: "Life", dedupe_key: "m|life|k", severity: "High" })]))[0];
  const state = async () => (await rows("select status::text, accepted_until, accepted_reason from findings where id=$1", [id]))[0];
  await db.query("update findings set status='Fixed' where id=$1", [id]);
  assert.deepEqual([(await again()).outcome, (await state()).status], ["reopened", "New"]);
  await db.query("update findings set status='False Positive' where id=$1", [id]);
  assert.deepEqual([(await again()).outcome, (await state()).status], ["seen", "False Positive"]);
  await as(B, "update findings set status='Accepted Risk', accepted_reason='ok', accepted_until=now()+interval '1 day' where id=$1", [id]);
  assert.deepEqual([(await again()).outcome, (await state()).status], ["seen", "Accepted Risk"]);
  await db.query("update findings set accepted_until=now()-interval '1 day' where id=$1", [id]);
  assert.equal((await again()).outcome, "reopened");
  assert.deepEqual(await state(), { status: "New", accepted_until: null, accepted_reason: null });
  await db.query("update findings set verification='confirmed' where id=$1", [id]);
  await again();
  assert.equal(await one("select verification from findings where id=$1", [id]), "confirmed");
});

await test("accepting a risk through the group function", async () => {
  const id = (await upsert([row({ title: "Accept me", dedupe_key: "m|accept|k" })]))[0].id;
  const group = await val(A, "select finding_group_id(null,'Accept me',null,null)");
  const set = (args) => val(A, `select update_findings_group(p_group_id => $1, ${args})`, [group]);
  await assert.rejects(set("p_status => 'Accepted Risk'"), /why/);
  assert.equal(await set("p_status => 'Accepted Risk', p_accepted_reason => 'legacy box', p_accepted_until => now() + interval '30 days'"), 1);
  const f = (await rows("select * from findings where id=$1", [id]))[0];
  assert.deepEqual([f.status, f.accepted_reason], ["Accepted Risk", "legacy box"]);
  assert.equal((await val(A, "select get_findings_groups(p_search => 'Accept me')")).total, 0);
  const all = await val(A, "select get_findings_groups(p_search => 'Accept me', p_unresolved_only => false, p_target_id => $1)", [T]);
  assert.deepEqual([all.total, all.rows[0].accepted_reason, all.rows[0].verification, all.rows[0].tags], [1, "legacy box", "unverified", ["t"]]);
  assert.equal((await val(A, "select get_findings_groups(p_search => 'Accept me', p_unresolved_only => false, p_target_id => $1)", [T2])).total, 0);
  assert.equal((await val(A, "select get_findings_export(p_search => 'Accept me', p_unresolved_only => false, p_target_id => $1)", [T]))[0].accepted_reason, "legacy box");
  await set("p_status => 'Confirmed'");
  assert.equal(await one("select accepted_reason from findings where id=$1", [id]), null);
});

await test("a viewer cannot put an old scan back in the queue", async () => {
  const id = await one("insert into scans(target_id,input,mode,status,requested_by) values ($1,'viewer.example.com','full','done',$2) returning id", [T, B]);
  const before = (await rows("select role from user_roles where user_id=$1", [B]))[0]?.role;
  const role = (name) => db.query("insert into user_roles(user_id,role) values ($1,$2) on conflict (user_id) do update set role=excluded.role", [B, name]);
  await role("viewer");
  await as(B, "update scans set status='queued' where id=$1", [id]);
  assert.equal(await one("select status from scans where id=$1", [id]), "done");
  await denied(as(B, "select clear_old_scans(1, true)"), /look but not change/);
  await role("analyst");
  await denied(as(B, "update scans set status='queued' where id=$1", [id]));  // 20261225001900: only retry_scan() may
  await db.query("update scans set status='queued' where id=$1", [id]);
  await as(B, "update scans set status='failed' where id=$1", [id]);
  assert.equal(await one("select status from scans where id=$1", [id]), "failed");
  if (before) await role(before); else await db.query("delete from user_roles where user_id=$1", [B]);
  await db.query("delete from scans where id=$1", [id]);
});

await test("triage stays inside its own target", async () => {
  const add = (target) => as(A, "insert into findings(target_id,title,severity) values ($1,'Same name twice','Low') returning id", [target]);
  const [mine, other] = [(await add(T))[0].id, (await add(T2))[0].id];
  const group = await val(A, "select finding_group_id(null,'Same name twice',null,null)");
  assert.equal(await val(A, "select update_findings_groups(p_group_ids => array[$1], p_status => 'Fixed', p_target_ids => array[$2::uuid])", [group, T]), 1);
  assert.equal(await val(A, "select set_finding_sla(p_group_id => $1, p_due_at => now(), p_target_id => $2)", [group, T]), 1);
  assert.equal(await one("select status from findings where id=$1", [mine]), "Fixed");
  assert.deepEqual((await rows("select status, sla_due_at from findings where id=$1", [other]))[0], { status: "New", sla_due_at: null });
  await db.query("delete from findings where title='Same name twice'");
});

let rule;
await test("suppression: preview equals applied, new rows, undo", async () => {
  await upsert(["a", "b"].map((x) => row({ title: `Noise ${x}`, source: "noisy", affected_url: `https://${x}.cdn.example.com/x`, dedupe_key: `noisy|${x}|k` })));
  await upsert([row({ title: "Noise c", source: "noisy", severity: "Critical", affected_url: "https://c.cdn.example.com", dedupe_key: "noisy|c|k" }), row({ title: "Noise d", source: "noisy", affected_url: "https://cdn.example.org", dedupe_key: "noisy|d|k" })]);
  const match = JSON.stringify({ source: "noisy", host_pattern: "*.cdn.example.com", severity_max: "High" });
  assert.equal(await val(A, "select preview_suppression($1,$2)", [T, match]), 2);
  const create = (m, until = "30 days") => val(A, `select create_suppression_rule($1,$2,'accepted_risk','CDN noise', now()+interval '${until}')`, [T, m]);
  await assert.rejects(create("{\"severity_max\":\"High\"}"), /too broad/);
  await assert.rejects(create("{\"host_pattern\":\"*\"}"), /too broad/);
  await assert.rejects(create(match, "400 days"), /12 months/);
  rule = await create(match);
  assert.equal(await one("select hits from suppression_rules where id=$1", [rule]), 2);
  assert.equal((await upsert([row({ title: "Noise e", source: "noisy", affected_url: "https://e.cdn.example.com", dedupe_key: "noisy|e|k" })]))[0].outcome, "new");
  const e = (await rows("select status::text, accepted_reason, suppressed_by_rule from findings where title='Noise e'"))[0];
  assert.deepEqual(e, { status: "Accepted Risk", accepted_reason: "CDN noise", suppressed_by_rule: rule });
  assert.equal(await one("select status::text from findings where title='Noise c'"), "New");
  await db.exec("update findings set status='Confirmed' where title='Noise a'");
  assert.equal((await as(B, "delete from suppression_rules where id=$1 returning id", [rule])).length, 0);
  assert.equal((await as(A, "delete from suppression_rules where id=$1 returning id", [rule])).length, 1);
  assert.deepEqual((await rows("select status::text s from findings where source='noisy' order by title")).map((x) => x.s), ["Confirmed", "New", "New", "New", "New"]);
});

await test("numbers ignore closed findings and agree with each other", async () => {
  const t = await target("Stats");
  for (const [i, status] of ["New", "Fixed", "False Positive", "Accepted Risk", "Confirmed"].entries()) await finding({ target: t, title: `s${i}`, severity: "Critical", status });
  await finding({ target: t, title: "version", severity: "Critical", source: "cve-local" });
  const [s] = await val(A, "select get_target_stats($1)", [t]);
  assert.deepEqual([s.findings, s.critical, s.open_critical, s.open_high, s.resolved, s.risk_score], [6, 3, 3, 0, 3, 82]);
  const d = await val(B, "select get_dashboard_data()");
  assert.equal(d.totals.findings, Object.values(d.totals.severity).reduce((x, y) => x + y, 0));
  assert.equal(d.totals.active_scans, d.queue.queued + d.queue.running);
  assert.deepEqual(Object.keys(d).sort(), ["activities", "findings", "hosts", "queue", "running_scan", "scan_activity", "scan_activity_24h", "scan_series", "scans", "targets", "totals"]);
  assert.deepEqual([d.scan_series.length, d.scan_activity.length, d.scan_activity_24h.length], [24, 30, 24]);
  await db.query("delete from targets where id=$1", [t]);
});

await test("dashboard scans: running, next 20 in line, newest finished", async () => {
  await db.exec("delete from scans");
  const at = (i) => new Date(Date.now() - i * 60000);
  for (let i = 0; i < 40; i++) await scan(A, `q${i}.example.com`, { at: at(1000 - i) });
  for (let i = 0; i < 50; i++) await scan(B, `d${i}.example.com`, { status: "done", at: at(2000), finished: at(i) });
  for (let i = 0; i < 3; i++) await scan(B, `r${i}.example.com`, { status: "running", at: at(3000) });
  const { scans, queue } = await val(A, "select get_dashboard_data()");
  assert.equal(scans.length, 60);
  assert.deepEqual(scans.map((s) => s.status), [...Array(3).fill("running"), ...Array(20).fill("queued"), ...Array(37).fill("done")]);
  assert.deepEqual([scans[3].input, scans[22].input, scans[23].input], ["q0.example.com", "q19.example.com", "d0.example.com"]);
  assert.deepEqual(queue, { queued: 40, running: 3, done: 50, failed: 0 });
  assert.equal((await as(B, "select * from get_scan_summaries()")).length, 53);
  await db.exec("delete from scans");
});

await test("move: conflicts merge, shared hosts are copied, findings follow", async () => {
  const [from, to] = [await target("From"), await target("To")];
  const h1 = await host("203.0.113.40", from), h2 = await host("203.0.113.41", from), shared = await host("203.0.113.42", from);
  const s1 = await sub("m1.example.com", "203.0.113.40", from), s2 = await sub("m2.example.com", "203.0.113.41", from);
  const s3 = await sub("m3.example.com", "203.0.113.42", from); await sub("stays.example.com", "203.0.113.42", from);
  const dh = await host("203.0.113.40", to), ds = await sub("m1.example.com", "203.0.113.40", to);
  const kept = await finding({ target: from, host: h1, sub: s1, title: "Dup", url: "https://m1.example.com", owner: B, status: "Confirmed", count: 2 });
  await finding({ target: to, host: dh, sub: ds, title: "Dup", url: "https://m1.example.com", owner: A, count: 3 });
  const f2 = await finding({ target: from, host: h2, title: "Host level", owner: B });
  const f3 = await finding({ target: from, host: shared, sub: s3, title: "On shared", url: "https://m3.example.com" });
  const f4 = await finding({ target: from, host: shared, title: "Shared host level" });
  await db.query("insert into endpoints(target_id,host,url,kind) values ($1,'m1.example.com','https://m1.example.com/a','page'),($2,'m1.example.com','https://m1.example.com/a','page')", [from, to]);
  const r = await val(A, "select move_assets($1,$2,$3)", [[s1, s2, s3], [], to]);
  assert.deepEqual(r, { moved: true, subdomains: 3, hosts: 2, copied_hosts: 1, merged_assets: 2, findings: 3, merged_findings: 1 });
  const merged = (await rows("select * from findings where title='Dup'"));
  assert.equal(merged.length, 1);
  assert.deepEqual([merged[0].id, merged[0].target_id, merged[0].host_id, merged[0].subdomain_id, merged[0].occurrence_count], [kept, to, dh, ds, 5]);
  assert.equal(await one("select target_id from findings where id=$1", [f2]), to);
  assert.equal(await one("select h.target_id from findings f join hosts h on h.id=f.host_id where f.id=$1", [f3]), to);
  assert.equal(await one("select target_id from findings where id=$1", [f4]), from);
  assert.equal(await one("select count(*)::int from findings f join hosts h on h.id=f.host_id where f.target_id<>h.target_id"), 0);
  assert.equal(await one("select count(*)::int from host_history x join hosts h on h.id=x.host_id where x.target_id<>h.target_id"), 0);
  assert.equal(await one("select count(*)::int from endpoints where target_id=$1", [to]), 1);
  assert.equal(await one("select count(*)::int from hosts where target_id=$1", [from]), 1);
});

await test("move keeps the dedupe identity", async () => {
  const to = await target("Key target"), sb = await sub("key.example.com", null);
  const r = row({ title: "Keyed", subdomain_id: sb, affected_url: "https://key.example.com", dedupe_key: "m|key.example.com|k" });
  const id = (await upsert([r]))[0].id;
  await val(A, "select move_assets($1,null,$2)", [[sb], to]);
  const out = await upsert([{ ...r, target_id: to }]);
  assert.deepEqual([out[0].id, out[0].outcome], [id, "seen"]);
  assert.equal((await upsert([{ ...r, subdomain_id: null }]))[0].outcome, "new");
});

await test("move a scan: named conflicts, then all of it", async () => {
  const [from, to] = [await target("Scan from"), await target("Scan to")];
  const s = await scan(A, "ms.example.com", { target: from, status: "done", finished: new Date() });
  const h = await host("203.0.113.50", from, s), sb = await sub("ms.example.com", "203.0.113.50", from, s);
  const f = await finding({ target: from, host: h, sub: sb, scan: s, title: "Moves", owner: B }), loose = await finding({ target: from, scan: s, title: "Loose" });
  const block = await host("203.0.113.50", to);
  const move = (who) => val(who, "select move_scan_to_group($1,$2)", [s, to]);
  assert.match((await move(B)).reason, /Only the person/);
  let r = await move(A);
  assert.deepEqual([r.moved, r.conflicts], [false, ["203.0.113.50"]]);
  assert.equal(await one("select target_id from subdomains where id=$1", [sb]), from);
  await db.query("delete from hosts where id=$1", [block]);
  r = await move(A);
  assert.deepEqual([r.moved, r.conflicts], [true, []]);
  for (const [t, id] of [["scans", s], ["hosts", h], ["subdomains", sb], ["findings", f], ["findings", loose]]) assert.equal(await one(`select target_id from ${t} where id=$1`, [id]), to, t);
});

await test("delete assets and hosts: never another person's findings", async () => {
  const t = await target("Delete");
  const h1 = await host("203.0.113.60", t), s1 = await sub("d1.example.com", "203.0.113.60", t), s2 = await sub("d2.example.com", "203.0.113.61", t);
  const s3 = await sub("d3.example.com", "203.0.113.62", t); await sub("d4.example.com", "203.0.113.62", t); await host("203.0.113.62", t);
  await finding({ target: t, host: h1, sub: s1, title: "mine", owner: A });
  await finding({ target: t, sub: s2, title: "theirs", owner: B });
  const r = await val(A, "select delete_assets($1,$2)", [[s1, s2, s3], []]);
  assert.deepEqual([r.deleted, r.subdomains, r.hosts, r.findings, r.kept_shared_hosts, r.blocked], [true, 2, 1, 1, 1, ["d2.example.com"]]);
  const h2 = await host("203.0.113.63", t), f = await finding({ target: t, host: h2, title: "x", owner: B });
  assert.equal((await val(A, "select delete_host($1)", [h2])).deleted, false);
  await assert.rejects(as(A, "delete from hosts where id=$1", [h2]), /foreign key/);
  assert.equal((await val(B, "select delete_host($1)", [h2])).deleted, true);
  assert.equal(await one("select count(*)::int from findings where id=$1", [f]), 0);
});

await test("delete a group: guarded, then with an admin", async () => {
  const t = await target("Team work"), mine = await target("Mine only");
  const h = await host("203.0.113.70", t), sb = await sub("g.example.com", "203.0.113.70", t);
  await finding({ target: t, host: h, sub: sb, title: "b's", owner: B }); await scan(B, "g.example.com", { target: t });
  await db.query("insert into scope_entries(target_id,kind,value) values ($1,'domain','g.example.com')", [t]);
  await db.query("insert into suppression_rules(target_id,match,action,reason,expires_at,created_by) values ($1,'{\"source\":\"x\"}','false_positive','r',now()+interval '1 day',$2)", [t, A]);
  await finding({ target: mine, title: "a's", owner: A }); await scan(A, "mine.example.com", { target: mine });
  const del = (who, id, confirm = false) => val(who, "select delete_target($1,$2)", [id, confirm]);
  let r = await del(A, t, true);
  assert.deepEqual([r.deleted, r.others_scans, r.others_findings], [false, 1, 1]);
  await assert.rejects(as(A, "delete from targets where id=$1", [t]), /other people/);
  await assert.rejects(as(A, "delete from targets where id=$1", [CONSOLE]), /console/);
  await assert.rejects(as(A, "update targets set is_console=false where id=$1", [CONSOLE]), /console/);
  assert.match((await del(A, CONSOLE)).reason, /console/);
  assert.equal((await del(A, mine)).deleted, true);
  // First admin is made by hand.
  await db.query("insert into user_roles(user_id,role) values ($1,'admin')", [C]);
  r = await del(C, t);
  assert.deepEqual([r.deleted, /Confirm/.test(r.reason)], [false, true]);
  assert.equal((await del(C, t, true)).deleted, true);
  assert.equal(await one("select count(*)::int from findings where target_id=$1", [t]), 0);
  assert.equal(await one("select count(*)::int from audit_logs where action='target_deleted'"), 2);
});

await test("roles: viewer looks, admin grants, last admin stays", async () => {
  await assert.rejects(as(A, "select set_user_role($1,'viewer')", [B]), /Only an admin/);
  await assert.rejects(as(C, "select set_user_role($1,'analyst')", [C]), /last admin/);
  assert.equal(await val(C, "select set_user_role($1,'viewer')", [B]), true);
  assert.ok(await val(B, "select count(*)::int from findings") > 0);
  assert.equal((await as(B, "update findings set assigned_to='x' returning id")).length, 0);
  await denied(as(B, `insert into hosts(target_id,ip) values ('${T}','203.0.113.200')`));
  await assert.rejects(as(B, "select enqueue_scans($1,'passive',array['v.example.com'])", [T]), /look but not change/);
  await assert.rejects(as(B, "select add_finding_comment($1,'x')", [oldFinding]), /look but not change/);
  await denied(as(B, "insert into user_roles(user_id,role) values (auth.uid(),'admin') on conflict (user_id) do update set role='admin'"));
  const members = await as(C, "select * from get_members()");
  assert.deepEqual(members.map((m) => [m.email, m.role, m.is_me]), [["a@example.com", "analyst", false], ["b@example.com", "viewer", false], ["c@example.com", "admin", true], ["stranger@example.com", "none", false]]);
  await val(C, "select set_user_role($1,'analyst')", [OUT]);
  assert.ok(await val(OUT, "select count(*)::int from targets") > 0);
  await db.query("delete from user_roles where user_id=$1", [B]);
});

await test("search finds each kind, escapes wildcards and links", async () => {
  const s = await scan(A, "find-me.example.com"); await sub("find-me.example.com", "203.0.113.80"); await host("203.0.113.80");
  await finding({ title: "find-me & 100% odd_title" });
  const hits = await as(B, "select * from search_all('find-me')");
  assert.deepEqual(hits.map((h) => h.kind), ["subdomain", "finding", "scan"]);
  assert.equal(hits[2].href, `/scans/${s}`);
  assert.match(hits[1].href, /q=find-me%20%26%20100%25%20odd_title$/);
  assert.equal((await as(B, "select * from search_all('203.0.113.80')"))[0].kind, "host");
  assert.equal((await as(B, "select * from search_all('100%')")).length, 1);
  assert.equal((await as(B, "select * from search_all('__')")).length, 0);
  assert.equal((await as(B, "select * from search_all('Shared')"))[0].href, `/targets/${T}`);
  assert.equal((await as(B, "select * from search_all('example', 3)")).length, 3);
});

await test("asset table: filters, sorting, pages, addresses without a name", async () => {
  const t = await target("Assets");
  const h = await host("203.0.113.90", t); await db.query("update hosts set risk_score=80 where id=$1", [h]);
  const bare = await host("203.0.113.91", t), a = await sub("as1.example.com", "203.0.113.90", t);
  for (let i = 2; i < 8; i++) await sub(`as${i}.example.com`, null, t);
  await finding({ target: t, sub: a, title: "h", severity: "High" }); await finding({ target: t, sub: a, title: "c", severity: "Critical", status: "Fixed" });
  const get = (args = "") => val(A, `select get_target_assets(p_target_id => $1 ${args})`, [t]);
  const all = await get();
  assert.equal(all.total, 8);
  assert.deepEqual([all.rows[0].name, all.rows[0].host.risk_score, all.rows[0].findings], ["as1.example.com", 80, { critical: 0, high: 1, medium: 0, low: 0, info: 0 }]);
  const line = all.rows.find((r) => r.name === "203.0.113.91");
  assert.deepEqual([line.id, line.host.id], [null, bare]);
  assert.equal((await get(", p_min_risk => 50")).total, 1);
  assert.equal((await get(", p_search => 'AS3'")).rows[0].name, "as3.example.com");
  assert.deepEqual((await get(", p_sort => 'name', p_page => 2, p_page_size => 3")).rows.map((r) => r.name), ["as3.example.com", "as4.example.com", "as5.example.com"]);
});

await test("scan differences and comparison", async () => {
  const at = (d) => new Date(Date.now() - d * 86400000);
  const [s1, s2, s3] = [await scan(A, "diff.example.com", { status: "done", at: at(3) }), await scan(A, "diff.example.com", { status: "done", at: at(2) }), await scan(A, "diff.example.com", { status: "done", at: at(1) })];
  await as("service_role", `insert into asset_events(target_id,scan_id,kind,asset_type,asset_key,severity) values ('${T}','${s2}','port_opened','host','203.0.113.1:22','Low'),('${T}','${s3}','host_new','host','203.0.113.2','Info'),('${T}','${s3}','finding_new','finding','x','High')`);
  assert.equal((await val(B, "select get_scan_diff($1)", [s1])).baseline, true);
  const d = await val(B, "select get_scan_diff($1)", [s3]);
  assert.deepEqual([d.baseline, d.counts, d.events[0].kind], [false, { host_new: 1, finding_new: 1 }, "finding_new"]);
  const c = await val(B, "select compare_scans($1,$2)", [s3, s1]);
  assert.deepEqual([c.comparable, c.a.id, c.events.length], [true, s1, 3]);
  await denied(as(A, `insert into asset_events(target_id,kind,asset_type,asset_key) values ('${T}','host_new','host','x')`));
});

await test("worker status, metrics, clean-up, schedules", async () => {
  assert.equal((await val(A, "select get_worker_status()")).online, false);
  await as("service_role", "insert into worker_heartbeats(worker_id,info) values ('w1','{\"running\":1}') on conflict (worker_id) do update set at=now()");
  assert.deepEqual([(await val(A, "select get_worker_status()")).online, (await val(A, "select get_worker_status()")).info.running], [true, 1]);
  await db.exec("update worker_heartbeats set at=now()-interval '181 seconds'");
  assert.equal((await val(A, "select get_worker_status()")).online, false);
  await db.exec("update findings set status='Fixed' where title='Same title'");
  const count = await val("service_role", "select record_daily_metrics()");
  assert.equal(await val("service_role", "select record_daily_metrics()"), count);
  assert.equal(await one("select fixed_findings from metrics_daily where target_id=$1", [T]), 2);
  await db.exec("insert into notifications(user_email,title,message,read,created_at) values ('a@example.com','o','m',true,now()-interval '31 days'),('a@example.com','o','m',false,now()-interval '31 days')");
  assert.equal((await val("service_role", "select recon_prune()")).notifications, 1);
  const add = (cols, vals) => as(A, `insert into scan_schedules(target_id,inputs,every_hours${cols}) values ('${T}',array['x.example.com'],24${vals}) returning owner_id, owner_email`);
  assert.deepEqual(await add("", ""), [{ owner_id: A, owner_email: "a@example.com" }]);
  await denied(add(",owner_id", `,'${B}'`));
  await denied(add(",owner_email", ",'b@example.com'"));
  await assert.rejects(add(",mode", ",'full'"), /check constraint/);
  assert.equal((await as(B, "update scan_schedules set enabled=false returning id")).length, 0);
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
