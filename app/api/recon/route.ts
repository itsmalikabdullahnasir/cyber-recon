import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { inScope, loadScopeFor } from "@/lib/scope";
import { parseTarget } from "@/lib/target";

// Node runtime: we talk to the worker over HTTPS and need Node's fetch timeout.
export const runtime = "nodejs";
export const maxDuration = 20; // stay under Vercel's 25s wall; the scan itself runs on the VM

type Mode = "passive" | "full";

export async function POST(request: Request) {
  const workerUrl = process.env.RECON_WORKER_URL;
  const workerSecret = process.env.RECON_WORKER_SECRET;
  if (!workerUrl || !workerSecret) {
    return NextResponse.json({ error: "Worker is not configured" }, { status: 503 });
  }

  // 1. Must be logged in (same Supabase session the rest of the app uses).
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  }

  // 1b. Rate limiting: max 5 scans created per minute per user to protect worker capacity
  const oneMinuteAgo = new Date(Date.now() - 60000).toISOString();
  const { count: recentScanCount } = await supabase
    .from("scans")
    .select("id", { count: "exact", head: true })
    .eq("requested_by", user.id)
    .gte("created_at", oneMinuteAgo);

  if (recentScanCount !== null && recentScanCount >= 5) {
    return NextResponse.json(
      { error: "Rate limit exceeded: maximum 5 scans per minute per user. Please wait before queuing more scans." },
      { status: 429 }
    );
  }

  // 2. Parse and validate the request.
  let body: { target_id?: string; target?: string; mode?: Mode; authorize?: boolean };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }
  const mode: Mode = body.mode === "full" ? "full" : "passive";
  if (!body.target_id || typeof body.target_id !== "string") {
    return NextResponse.json({ error: "target_id is required" }, { status: 400 });
  }

  // 3. Load the target (RLS still applies — the user can only read their own).
  const { data: target, error: targetErr } = await supabase
    .from("targets")
    .select("id, domain, scope")
    .eq("id", body.target_id)
    .single();
  if (targetErr || !target) {
    return NextResponse.json({ error: "Target not found" }, { status: 404 });
  }

  // 4. Decide what to scan: explicit target wins, else the target's domain.
  const rawInput = (body.target || target.domain || "").trim();
  const parsed = parseTarget(rawInput);
  if (!parsed) {
    return NextResponse.json(
      { error: "Provide a valid domain or public IP (the target has none set)" },
      { status: 400 },
    );
  }

  // 5. SCOPE GATE for active scans. The worker enforces this again, but we
  //    refuse early so an out-of-scope "full" scan never even creates a row.
  if (mode === "full") {
    if (target.scope !== "In Scope") {
      return NextResponse.json(
        { error: "Active scan refused: target is not marked In Scope" },
        { status: 403 },
      );
    }
    try {
      const entries = await loadScopeFor(supabase, target.id, [parsed]);
      if (!inScope(parsed, entries)) {
        if (body.authorize !== true) {
          return NextResponse.json(
            { error: `${parsed.value} is not on this target's allowlist yet`, code: "needs_authorization", target: parsed.value },
            { status: 403 },
          );
        }
        // The user confirmed they may test this host: allow exactly this one.
        const { error } = await supabase.from("scope_entries").upsert(
          { target_id: target.id, kind: parsed.kind, value: parsed.value, note: `allowed by ${user.email ?? "a user"} when starting a scan` },
          { onConflict: "target_id,kind,value", ignoreDuplicates: true },
        );
        if (error) throw new Error(error.message);
      }
    } catch (e) {
      return NextResponse.json({ error: `Could not check the allowlist: ${e instanceof Error ? e.message : "unknown error"}` }, { status: 500 });
    }
  }

  // 6. Create the scan row as this user. requested_by defaults to auth.uid()
  //    via the column default + RLS insert policy.
  const { data: scan, error: scanErr } = await supabase
    .from("scans")
    .insert({
      target_id: target.id,
      input: parsed.value,
      mode,
      status: "queued",
      requested_by_email: user.email ?? null,
    })
    .select("id")
    .single();
  if (scanErr || !scan) {
    return NextResponse.json({ error: scanErr?.message ?? "Could not create scan" }, { status: 500 });
  }

  // Audit log scan creation. Supabase query builders are lazy thenables: a bare
  // `void builder.insert(...)` is never awaited, so in a serverless function the
  // request often returns and the runtime freezes before the insert ever fires —
  // the audit row silently never lands. Await it, but don't let an audit-log
  // failure block the scan itself.
  const { error: auditErr } = await supabase.from("audit_logs").insert({
    actor_id: user.id,
    actor_email: user.email,
    action: "create_scan",
    target_id: target.id,
    metadata: { scan_id: scan.id, input: parsed.value, mode },
  });
  if (auditErr) {
    console.error("audit log insert failed for scan", scan.id, auditErr.message);
  }

  // 7. Nudge the worker. It takes queued rows from the database by itself, so an
  //    unreachable worker only means the scan waits: never mark it failed here.
  let workerOnline = false;
  try {
    const res = await fetch(`${workerUrl.replace(/\/$/, "")}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Worker-Secret": workerSecret },
      body: JSON.stringify({ target: parsed.value, scan_id: scan.id, mode }),
      signal: AbortSignal.timeout(8000),
    });
    workerOnline = res.ok;
    if (res.status === 400) {
      const detail = (await res.text().catch(() => "")).slice(0, 200);
      await supabase.from("scans").update({ status: "failed", error: `Worker rejected the target: ${detail}` }).eq("id", scan.id).eq("status", "queued");
      return NextResponse.json({ error: "The worker rejected this target", detail }, { status: 400 });
    }
  } catch {
    // Offline or slow: the row stays queued.
  }

  return NextResponse.json({ status: "accepted", scan_id: scan.id, mode, input: parsed.value, worker_online: workerOnline }, { status: 202 });
}
