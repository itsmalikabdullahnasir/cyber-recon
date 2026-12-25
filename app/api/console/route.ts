import { NextResponse } from "next/server";
import { cleanModules, isUuid } from "@/app/api/_lib/modules";
import { startScans, workerOnline, type Mode, type ScanResult } from "@/app/api/_lib/startScans";
import { createClient } from "@/lib/supabase/server";

export const runtime = "nodejs";
export const maxDuration = 25;

const MAX_BATCH = 500; // The console sends longer lists in several requests.

const fail = (error: string, status: number) => NextResponse.json({ error }, { status });

// POST /api/console -> start scans of one or many targets in a group.
export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return fail("Not authenticated", 401);

  const body = await request.json().catch(() => null) as {
    targets?: unknown; mode?: unknown; group_id?: unknown; authorize?: unknown; profile_id?: unknown; pipeline?: unknown;
  } | null;
  if (!body) return fail("Invalid JSON", 400);
  const pipeline = body.pipeline ? cleanModules(body.pipeline) : null;
  if (body.pipeline && !pipeline?.some((module) => module.enabled)) return fail("This workflow has no checks turned on. Pick another one.", 400);

  // Accept: ["a","b"] or [{target,mode}] or a single string.
  const items = normalizeTargets(body.targets, body.mode === "full" ? "full" : "passive");
  if (!items.length) return fail("Enter at least one domain or IP address.", 400);
  if (items.length > MAX_BATCH) return fail(`Send at most ${MAX_BATCH} targets at once.`, 400);

  // Scan into the chosen group, or fall back to the console's own.
  let groupId: string | null;
  if (body.group_id) {
    const { data } = isUuid(body.group_id) ? await supabase.from("targets").select("id").eq("id", body.group_id).maybeSingle() : { data: null };
    if (!data) return fail("This group does not exist any more. Pick another one.", 404);
    groupId = data.id;
  } else {
    groupId = await ensureConsoleTarget(supabase);
  }
  if (!groupId) return fail("Could not find the group for this scan. Reload the page and try again.", 500);

  let results: ScanResult[], online: boolean;
  try {
    [results, online] = await Promise.all([
      startScans(supabase, {
        targetId: groupId, items, authorize: body.authorize === true, pipeline,
        profileId: isUuid(body.profile_id) ? body.profile_id : null, user,
      }),
      workerOnline(),
    ]);
  } catch (e) {
    return fail(`Could not start the scans: ${e instanceof Error ? e.message : "unknown error"}`, 500);
  }
  const accepted = results.filter((r) => r.status === "accepted").length;
  return NextResponse.json({ accepted, total: items.length, results, worker_online: online }, { status: accepted > 0 ? 202 : 400 });
}

function normalizeTargets(raw: unknown, fallback: Mode): { target: string; mode: Mode }[] {
  const out = new Map<string, { target: string; mode: Mode }>();
  for (const item of Array.isArray(raw) ? raw : [raw]) {
    const o = (item && typeof item === "object" ? item : { target: item }) as Record<string, unknown>;
    const target = o.target ?? o.domain ?? o.ip ?? o.host;
    if (typeof target !== "string" || !target.trim() || out.has(target.trim())) continue;
    out.set(target.trim(), { target: target.trim(), mode: o.mode === "full" || o.mode === "passive" ? o.mode : fallback });
  }
  return [...out.values()];
}

async function ensureConsoleTarget(
  supabase: Awaited<ReturnType<typeof createClient>>,
): Promise<string | null> {
  const find = async () => (await supabase.from("targets").select("id").eq("is_console", true).maybeSingle()).data?.id ?? null;
  const existing = await find();
  if (existing) return existing;
  const { data: created } = await supabase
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
  // Lost a race against a concurrent create: read it again.
  return created?.id ?? await find();
}
