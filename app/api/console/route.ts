import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { parseTarget } from "@/lib/target";

export const runtime = "nodejs";
export const maxDuration = 25;

type Mode = "passive" | "full";
const MAX_BULK = 50;
interface PipelineModule {
  id: string;
  enabled: boolean;
  config?: Record<string, unknown>;
}

interface ScopeEntry {
  kind: "domain" | "wildcard" | "ip" | "cidr";
  value: string;
}

export async function POST(request: Request) {
  const workerUrl = process.env.RECON_WORKER_URL;
  if (!workerUrl) {
    return NextResponse.json({ error: "Worker is not configured" }, { status: 503 });
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });

  let body: { targets?: unknown; mode?: Mode; group_id?: string; authorize?: boolean; profile_id?: string | null; pipeline?: PipelineModule[] | null };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }
  const mode: Mode = body.mode === "full" ? "full" : "passive";
  const authorize = body.authorize === true;
  const pipeline = Array.isArray(body.pipeline)
    ? body.pipeline.filter((m): m is PipelineModule => !!m && typeof m.id === "string" && typeof m.enabled === "boolean")
    : null;

  // Accept: ["a","b"] or [{target,mode}] or a single string.
  const rawList = normalizeTargets(body.targets);
  if (rawList.length === 0) {
    return NextResponse.json({ error: "No targets provided" }, { status: 400 });
  }
  if (rawList.length > MAX_BULK) {
    return NextResponse.json({ error: `Too many targets (max ${MAX_BULK})` }, { status: 400 });
  }

  // Scan into the chosen engagement group, or fall back to the console bucket.
  let consoleTargetId: string | null = null;
  if (body.group_id) {
    const { data: grp } = await supabase.from("targets").select("id").eq("id", body.group_id).maybeSingle();
    consoleTargetId = grp?.id ?? null;
    if (!consoleTargetId) {
      return NextResponse.json({ error: "Group not found" }, { status: 404 });
    }
  } else {
    consoleTargetId = await ensureConsoleTarget(supabase);
  }
  if (!consoleTargetId) {
    return NextResponse.json({ error: "Could not resolve the target group" }, { status: 500 });
  }

  // When authorizing active scans, make sure the group is In Scope so the
  // worker's gate passes (new/console groups already are).
  if (authorize) {
    await supabase.from("targets").update({ scope: "In Scope" }).eq("id", consoleTargetId);
  }

  // Allowlist (scope_entries of the destination group) — only needed for active scans.
  let entries: ScopeEntry[] = [];
  if (rawList.some((r) => (r.mode ?? mode) === "full")) {
    const { data } = await supabase
      .from("scope_entries")
      .select("kind, value")
      .eq("target_id", consoleTargetId);
    entries = (data ?? []) as ScopeEntry[];
  }

  const results: { target: string; status: string; scan_id?: string; error?: string }[] = [];

  const valid = new Map<string, { kind: "domain" | "ip"; value: string; mode: Mode }>();
  for (const item of rawList) {
    const itemMode: Mode = item.mode ?? mode;
    const parsed = parseTarget(item.target);
    if (!parsed) {
      results.push({ target: item.target, status: "invalid", error: "not a valid domain or public IP" });
    } else if (itemMode === "full" && !authorize && !inScope(parsed, entries)) {
      results.push({
        target: parsed.value,
        status: "refused",
        error: "add this target to the selected group's authorized scope before running an active scan",
      });
    } else if (!valid.has(parsed.value)) {
      valid.set(parsed.value, { ...parsed, mode: itemMode });
    }
  }

  // User confirmed they're authorized: auto-allow exactly what they typed.
  const toAuthorize = authorize ? [...valid.values()].filter((t) => t.mode === "full") : [];
  if (toAuthorize.length) {
    const { error } = await supabase.from("scope_entries").upsert(
      toAuthorize.map((t) => ({ target_id: consoleTargetId, kind: t.kind, value: t.value, note: "auto-authorized from console" })),
      { onConflict: "target_id,kind,value", ignoreDuplicates: true },
    );
    if (error) return NextResponse.json({ error: `Could not save the authorized scope: ${error.message}` }, { status: 500 });
  }

  if (valid.size) {
    const { data: active, error: activeError } = await supabase
      .from("scans")
      .select("id, input")
      .eq("target_id", consoleTargetId)
      .in("input", [...valid.keys()])
      .in("status", ["queued", "running"]);
    if (activeError) return NextResponse.json({ error: activeError.message }, { status: 500 });
    for (const scan of active ?? []) {
      if (valid.delete(scan.input)) {
        results.push({ target: scan.input, status: "duplicate", scan_id: scan.id, error: "already queued or running" });
      }
    }
  }

  // The worker picks queued rows up from the database and checks target and
  // scope again itself, so all rows are saved at once. If the worker is offline
  // they simply wait for it.
  let workerOnline = true;
  if (valid.size) {
    const [{ data: created, error: scanErr }, online] = await Promise.all([
      supabase.from("scans").insert([...valid.values()].map((t) => ({
        target_id: consoleTargetId,
        input: t.value,
        mode: t.mode,
        status: "queued",
        requested_by_email: user.email ?? null,
        profile_id: body.profile_id || null,
        pipeline,
      }))).select("id, input"),
      fetch(`${workerUrl.replace(/\/$/, "")}/health`, { cache: "no-store", signal: AbortSignal.timeout(5000) })
        .then((res) => res.ok, () => false),
    ]);
    if (scanErr) return NextResponse.json({ error: scanErr.message }, { status: 500 });
    for (const scan of created ?? []) results.push({ target: scan.input, status: "accepted", scan_id: scan.id });
    workerOnline = online;
  }

  const accepted = results.filter((r) => r.status === "accepted").length;
  await supabase.from("audit_logs").insert({
    actor_email: user.email ?? null,
    target_id: consoleTargetId,
    action: "scan_batch_requested",
    metadata: { total: rawList.length, accepted, results },
  });
  return NextResponse.json({ accepted, total: rawList.length, results, worker_online: workerOnline }, { status: accepted > 0 ? 202 : 400 });
}

function normalizeTargets(raw: unknown): { target: string; mode?: Mode }[] {
  const out: { target: string; mode?: Mode }[] = [];
  const push = (t: unknown, m?: unknown) => {
    if (typeof t === "string" && t.trim()) {
      out.push({ target: t.trim(), mode: m === "full" ? "full" : m === "passive" ? "passive" : undefined });
    }
  };
  if (typeof raw === "string") push(raw);
  else if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === "string") push(item);
      else if (item && typeof item === "object") {
        const o = item as Record<string, unknown>;
        push(o.target ?? o.domain ?? o.ip ?? o.host, o.mode);
      }
    }
  }
  // Dedupe by target, keeping the first (active beats passive if both given).
  const seen = new Set<string>();
  return out.filter((r) => (seen.has(r.target) ? false : seen.add(r.target)));
}

async function ensureConsoleTarget(
  supabase: Awaited<ReturnType<typeof createClient>>,
): Promise<string | null> {
  const { data: existing } = await supabase
    .from("targets")
    .select("id")
    .eq("is_console", true)
    .maybeSingle();
  if (existing?.id) return existing.id;

  const { data: created, error } = await supabase
    .from("targets")
    .insert({
      name: "Scan Console",
      category: "Console",
      scope: "In Scope",
      status: "Recon",
      is_console: true,
      description: "Ad-hoc scans launched from the Scan Console. Scope entries here are the active-scan allowlist.",
    })
    .select("id")
    .single();
  if (created?.id) return created.id;

  // Lost a race against a concurrent create — re-read.
  if (error) {
    const { data: again } = await supabase.from("targets").select("id").eq("is_console", true).maybeSingle();
    return again?.id ?? null;
  }
  return null;
}

function inScope(parsed: { kind: "domain" | "ip"; value: string }, entries: ScopeEntry[]): boolean {
  if (parsed.kind === "domain") {
    return entries.some((e) => {
      if (e.kind === "domain") return e.value.toLowerCase() === parsed.value;
      if (e.kind === "wildcard") return parsed.value.endsWith("." + e.value.toLowerCase().replace(/^\*\./, ""));
      return false;
    });
  }
  return entries.some((e) => {
    if (e.kind === "ip") return e.value.trim() === parsed.value;
    if (e.kind === "cidr") return ipInCidr(parsed.value, e.value.trim());
    return false;
  });
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [range, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw);
  if (ip.includes(":") || range.includes(":")) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const toInt = (a: string) => a.split(".").reduce((acc, oct) => (acc << 8) + (Number(oct) & 255), 0) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}
