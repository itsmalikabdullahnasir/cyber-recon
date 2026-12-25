import type { SupabaseClient } from "@supabase/supabase-js";
import { allowTargets, loadScopeFor, scopeVerdict, type Entry } from "@/lib/scope";
import { parseTarget } from "@/lib/target";
import type { PipelineModule } from "@/lib/types";

export type Mode = "passive" | "full";
/** "refused" is the one the user can answer: "I have permission". */
export type Status = "accepted" | "duplicate" | "refused" | "blocked" | "out_of_scope" | "invalid" | "error";
export interface ScanResult { target: string; status: Status; scan_id?: string; error?: string }

interface Batch {
  targetId: string;
  items: { target: string; mode: Mode }[];
  /** The user said they may test these: put them on the allowlist and start them. */
  authorize: boolean;
  pipeline: PipelineModule[] | null;
  profileId: string | null;
  user: { email?: string };
}

/** Checks, authorizes and queues scans. Used by every route that starts one. */
export async function startScans(supabase: SupabaseClient, batch: Batch): Promise<ScanResult[]> {
  // Active scans need a group that is In Scope. Starting a scan never switches
  // a group back on: someone may have marked it Out of Scope on purpose.
  const { data: group, error: groupError } = await supabase.from("targets").select("scope").eq("id", batch.targetId).single();
  if (groupError) throw new Error(groupError.message);
  const groupInScope = group.scope === "In Scope";

  const results: ScanResult[] = [];
  const valid = new Map<string, NonNullable<ReturnType<typeof parseTarget>> & { mode: Mode }>();
  for (const item of batch.items) {
    const parsed = parseTarget(item.target);
    if (!parsed) results.push({ target: item.target, status: "invalid", error: "Not a valid domain or public IP address" });
    else if (item.mode === "full" && !groupInScope) {
      results.push({ target: parsed.value, status: "out_of_scope", error: "This group is marked Out of Scope, so full tests are off. Change it on the group's page first" });
    } else if (!valid.has(parsed.value)) valid.set(parsed.value, { ...parsed, mode: item.mode });
  }

  const active = [...valid.values()].filter((target) => target.mode === "full");
  const entries: Entry[] = active.length ? await loadScopeFor(supabase, batch.targetId, active) : [];
  const toAllow: typeof active = [];
  for (const target of active) {
    const verdict = scopeVerdict(target, entries);
    if (verdict === "allowed") continue;
    if (verdict === "not_listed" && batch.authorize) {
      toAllow.push(target);
      continue;
    }
    valid.delete(target.value);
    results.push(verdict === "denied"
      ? { target: target.value, status: "blocked", error: "The allowlist says never to test this. Remove that entry first if it is wrong" }
      : { target: target.value, status: "refused", error: "Not on the allowlist yet" });
  }
  await allowTargets(supabase, batch.targetId, toAllow, entries, batch.user.email ?? "a user");

  for (const mode of ["passive", "full"] as const) {
    const names = [...valid.values()].filter((target) => target.mode === mode).map((target) => target.value);
    if (names.length) results.push(...await enqueue(supabase, batch, mode, names));
  }
  return results;
}

const WAITING = "Already waiting or running";

async function enqueue(supabase: SupabaseClient, batch: Batch, mode: Mode, names: string[]): Promise<ScanResult[]> {
  const { data, error } = await supabase.rpc("enqueue_scans", {
    p_target_id: batch.targetId, p_mode: mode, p_items: names, p_pipeline: batch.pipeline, p_profile_id: batch.profileId,
  });
  if (error) throw new Error(error.message);
  const answer = data as { accepted?: { target: string; scan_id: string }[]; duplicate?: string[]; refused?: { target: string; reason: string }[] };
  // So the user can be sent to the scan that is already there.
  const { data: open } = answer.duplicate?.length
    ? await supabase.from("scans").select("id, input").eq("target_id", batch.targetId).in("input", answer.duplicate.slice(0, 100)).in("status", ["queued", "running"])
    : { data: [] };
  const openIds = new Map((open ?? []).map((scan) => [scan.input as string, scan.id as string]));
  return [
    ...(answer.accepted ?? []).map((scan): ScanResult => ({ ...scan, status: "accepted" })),
    ...(answer.duplicate ?? []).map((target): ScanResult => ({ target, status: "duplicate", scan_id: openIds.get(target), error: WAITING })),
    // The allowlist was checked above, so asking for permission again would not help.
    ...(answer.refused ?? []).map(({ target, reason }): ScanResult => ({ target, status: "error", error: reason })),
  ];
}

/** Scans wait in the database, so an offline worker only means they start later. */
export async function workerOnline(): Promise<boolean> {
  const url = process.env.RECON_WORKER_URL?.replace(/\/$/, "");
  if (!url) return false;
  return fetch(`${url}/health`, { cache: "no-store", signal: AbortSignal.timeout(5000) }).then((res) => res.ok, () => false);
}
