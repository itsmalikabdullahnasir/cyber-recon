import type { SupabaseClient } from "@supabase/supabase-js";
import { ipBytes, parseTarget, type TargetKind } from "@/lib/target";
import { selectAll } from "@/lib/supabase/selectAll";
import type { ScopeKind } from "@/lib/types";

// The active-scan gate, used by every route that starts scans. Keep it in step
// with worker/app/scope.py: the worker checks again before each active stage.
// Both sides are tested with worker/tests/scope_vectors.json.

export interface ScanTarget { kind: TargetKind; value: string }
export interface Entry { id?: string; kind: ScopeKind; value: string; effect?: "allow" | "deny"; expires_at?: string | null }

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
    const { data, error } = await supabase.from("scope_entries").select("*")
      .eq("target_id", targetId).in("kind", ["domain", "wildcard"]).in("value", candidates.slice(i, i + 100));
    if (error) throw new Error(error.message);
    entries.push(...((data ?? []) as Entry[]));
  }
  if (targets.some((t) => t.kind === "ip")) {
    entries.push(...await selectAll<Entry>((from, to) => supabase.from("scope_entries").select("*")
      .eq("target_id", targetId).in("kind", ["ip", "cidr"]).order("id").range(from, to)));
  }
  return entries;
}

export const isExpired = (entry: Pick<Entry, "expires_at">, now = Date.now()) =>
  !!entry.expires_at && Date.parse(entry.expires_at) <= now;

function covers(entry: Entry, target: ScanTarget): boolean {
  const value = entry.value.trim().toLowerCase().replace(/\.$/, "");
  if (entry.kind === "ip" || entry.kind === "cidr") return target.kind === "ip" && ipInNetwork(target.value, value);
  if (target.kind !== "domain") return false;
  const starred = value.startsWith("*.");
  // "*.name" saved as a plain domain is clear enough for a ban, too loose for a permission.
  if (entry.kind === "domain" && !(starred && entry.effect === "deny")) return value === target.value;
  return target.value.endsWith(`.${starred ? value.slice(2) : value}`);
}

/** "denied" wins over "allowed"; entries past their end date count for nothing. */
export function scopeVerdict(target: ScanTarget, entries: Entry[], now = Date.now()): "allowed" | "denied" | "not_listed" {
  const matching = entries.filter((entry) => !isExpired(entry, now) && covers(entry, target));
  if (matching.some((entry) => entry.effect === "deny")) return "denied";
  return matching.length ? "allowed" : "not_listed";
}

export const inScope = (target: ScanTarget, entries: Entry[]) => scopeVerdict(target, entries) === "allowed";

/**
 * Put exactly these targets on the allowlist, because the user said they may test
 * them. The caller has already left out everything a current entry forbids.
 */
export async function allowTargets(supabase: SupabaseClient, targetId: string, targets: ScanTarget[], loaded: Entry[], who: string) {
  if (!targets.length) return;
  const { error } = await supabase.from("scope_entries").upsert(
    targets.map((t) => ({ target_id: targetId, kind: t.kind, value: t.value, note: `allowed by ${who} when starting a scan` })),
    { onConflict: "target_id,kind,value", ignoreDuplicates: true },
  );
  if (error) throw new Error(error.message);
  // The upsert skips an entry that is there but expired, so the target would be refused again.
  const listed = new Set(targets.map((t) => `${t.kind} ${t.value}`));
  const expired = loaded.filter((entry) => entry.id && isExpired(entry) && listed.has(`${entry.kind} ${entry.value}`));
  for (const entry of expired) {
    const change = entry.effect === "deny" ? { expires_at: null, effect: "allow" } : { expires_at: null };
    const renewed = await supabase.from("scope_entries").update(change).eq("id", entry.id!);
    if (renewed.error) throw new Error(renewed.error.message);
  }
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

/** Works out what someone typed for the allowlist: a name, "*.name", an address or a network. */
export function detectScope(raw: string): { kind: ScopeKind; value: string } | { error: string } | null {
  const text = raw.trim().toLowerCase();
  if (!text) return null;
  if (text.startsWith("*.")) {
    const parent = parseTarget(text.slice(2));
    return parent?.kind === "domain" ? { kind: "wildcard", value: `*.${parent.value}` } : { error: "Write a wildcard like *.example.com." };
  }
  const network = text.match(/^([0-9a-f.:]+)\/(\d{1,3})$/);
  const bytes = network && ipBytes(network[1]);
  if (network && bytes) {
    const bits = Number(network[2]), size = bytes.length * 8;
    if (bits > size) return { error: `The number after the slash can be ${size} at most.` };
    if (bits < (size === 32 ? 8 : 16)) return { error: "That network is too large. Add the smaller networks you may test." };
    const address = parseTarget(network[1]);
    if (!address) return { error: "That is a private or reserved network, and scans only reach public addresses." };
    return bits === size ? { kind: "ip", value: address.value } : { kind: "cidr", value: `${address.value}/${bits}` };
  }
  const target = parseTarget(text);
  if (target) return target;
  return ipBytes(text)
    ? { error: "That is a private or reserved address, and scans only reach public addresses." }
    : { error: "Enter a domain, *.domain, IP address or network, like 203.0.113.0/24." };
}
