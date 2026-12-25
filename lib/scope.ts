import type { SupabaseClient } from "@supabase/supabase-js";
import { ipBytes, type TargetKind } from "@/lib/target";
import { selectAll } from "@/lib/supabase/selectAll";

// The active-scan gate, used by every route that starts scans. Keep it in step
// with worker/app/scope.py: the worker checks again before each active stage.

export interface ScanTarget { kind: TargetKind; value: string }
interface Entry { kind: "domain" | "wildcard" | "ip" | "cidr"; value: string }

const bare = (value: string) => value.trim().toLowerCase().replace(/^\*\./, "");

/** Every parent of a name: a.b.example.com -> b.example.com, example.com. */
function parents(name: string): string[] {
  const labels = name.split(".");
  return labels.slice(1, -1).map((_, i) => labels.slice(i + 1).join("."));
}

/**
 * The scope entries that could cover these targets. Asks the database for the
 * matching values only: a group can hold more entries than one response returns
 * (1,000), and reading just the first page refused targets that were listed.
 */
export async function loadScopeFor(supabase: SupabaseClient, targetId: string, targets: ScanTarget[]): Promise<Entry[]> {
  const names = targets.filter((t) => t.kind === "domain").map((t) => t.value);
  const candidates = [...new Set(names.flatMap((n) => [n, ...parents(n).flatMap((p) => [`*.${p}`, p])]))];
  const entries: Entry[] = [];
  for (let i = 0; i < candidates.length; i += 100) {
    const { data, error } = await supabase.from("scope_entries").select("kind, value")
      .eq("target_id", targetId).in("kind", ["domain", "wildcard"]).in("value", candidates.slice(i, i + 100));
    if (error) throw new Error(error.message);
    entries.push(...((data ?? []) as Entry[]));
  }
  if (targets.some((t) => t.kind === "ip")) {
    entries.push(...await selectAll<Entry>((from, to) => supabase.from("scope_entries").select("kind, value")
      .eq("target_id", targetId).in("kind", ["ip", "cidr"]).order("id").range(from, to)));
  }
  return entries;
}

export function inScope(target: ScanTarget, entries: Entry[]): boolean {
  if (target.kind === "domain") {
    return entries.some((e) =>
      e.kind === "domain" ? bare(e.value) === target.value
        : e.kind === "wildcard" && target.value.endsWith(`.${bare(e.value)}`));
  }
  return entries.some((e) => (e.kind === "ip" || e.kind === "cidr") && ipInNetwork(target.value, e.value));
}

export function ipInNetwork(ip: string, network: string): boolean {
  const [range, bitsRaw] = network.trim().split("/");
  const a = ipBytes(ip), b = ipBytes(range);
  if (!a || !b || a.length !== b.length) return false;
  const bits = bitsRaw === undefined ? a.length * 8 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > a.length * 8) return false;
  return a.every((byte, i) => {
    const keep = Math.min(8, Math.max(0, bits - i * 8));
    const mask = (0xff << (8 - keep)) & 0xff;
    return (byte & mask) === (b[i] & mask);
  });
}
