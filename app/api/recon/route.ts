import { NextResponse } from "next/server";
import { cleanModules, isUuid } from "@/app/api/_lib/modules";
import { startScans, workerOnline, type Mode } from "@/app/api/_lib/startScans";
import { createClient } from "@/lib/supabase/server";
import { parseTarget } from "@/lib/target";

export const runtime = "nodejs";
export const maxDuration = 20; // stay under Vercel's 25s wall; the scan itself runs on the VM

const fail = (error: string, status: number, more: object = {}) => NextResponse.json({ error, ...more }, { status });

// POST /api/recon -> start one scan of a target's own domain, or of an address given for it.
export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return fail("Not authenticated", 401);

  // At most 5 scans per minute per user, to protect the worker's capacity.
  const { count: recent } = await supabase
    .from("scans")
    .select("id", { count: "exact", head: true })
    .eq("requested_by", user.id)
    .gte("created_at", new Date(Date.now() - 60_000).toISOString());
  if ((recent ?? 0) >= 5) return fail("You started 5 scans in the last minute. Wait a minute, then try again.", 429);

  const body = await request.json().catch(() => null) as {
    target_id?: unknown; target?: unknown; mode?: unknown; authorize?: unknown; profile_id?: unknown; pipeline?: unknown;
  } | null;
  if (!body) return fail("Invalid JSON", 400);
  if (!isUuid(body.target_id)) return fail("target_id is required", 400);
  const mode: Mode = body.mode === "full" ? "full" : "passive";
  const pipeline = body.pipeline ? cleanModules(body.pipeline) : null;
  if (body.pipeline && !pipeline?.some((module) => module.enabled)) return fail("This workflow has no checks turned on. Pick another one.", 400);

  const { data: target, error: targetErr } = await supabase.from("targets").select("id, domain").eq("id", body.target_id).single();
  if (targetErr || !target) return fail("Target not found", 404);

  // An address in the request wins, otherwise it is the target's own domain.
  const parsed = parseTarget(typeof body.target === "string" && body.target.trim() ? body.target : target.domain ?? "");
  if (!parsed) return fail("Enter a domain or a public IP address to scan.", 400);

  try {
    const [[result], online] = await Promise.all([
      startScans(supabase, {
        targetId: target.id, items: [{ target: parsed.value, mode }], authorize: body.authorize === true,
        pipeline, profileId: isUuid(body.profile_id) ? body.profile_id : null, user,
      }),
      workerOnline(),
    ]);
    if (result.status === "refused") return fail(`${result.target} is not on this target's allowlist yet`, 403, { code: "needs_authorization", target: result.target });
    if (result.status !== "accepted") return fail(`${result.target}: ${result.error}`, result.status === "duplicate" ? 409 : 403);
    return NextResponse.json({ status: "accepted", scan_id: result.scan_id, mode, input: result.target, worker_online: online }, { status: 202 });
  } catch (e) {
    return fail(`Could not start the scan: ${e instanceof Error ? e.message : "unknown error"}`, 500);
  }
}
