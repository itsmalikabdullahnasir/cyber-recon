import type { Parsed } from "@/components/console/parse";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";

/** Adds rows that are not there yet and says how many were new. Safe to repeat after a failure. */
async function addNew(table: "engagement_group_members" | "subdomains" | "hosts", rows: object[], unique: string) {
  let added = 0;
  for (let i = 0; i < rows.length; i += 500) {
    const { data, error } = await createClient().from(table).upsert(rows.slice(i, i + 500), { onConflict: unique, ignoreDuplicates: true }).select("id");
    if (error) throw new Error(error.message);
    added += data?.length ?? 0;
  }
  return added;
}

/** One row per key. A row that knows an address wins over one that does not. */
function onePer<T>(rows: T[], key: (row: T) => string, better: (row: T) => boolean) {
  const result = new Map<string, T>();
  for (const row of rows) if (!result.has(key(row)) || better(row)) result.set(key(row), row);
  return [...result.values()];
}

/**
 * Keeps targets in a group: as saved targets, and as subdomains and hosts when the
 * list came with addresses. Never changes the group's scope or its allowlist.
 */
export async function saveTargets(groupId: string, { targets, hosts, invalid }: Parsed) {
  // Addresses of a CDN belong to the CDN, so they are not targets of their own.
  const own = hosts.flatMap((row) => (row.ip && !row.cdn ? [row.ip] : []));
  const members = [...new Set([...targets, ...own])];
  const added = await addNew("engagement_group_members", members.map((value) => ({ group_id: groupId, value, kind: parseTarget(value)!.kind })), "group_id,value");

  const cdn = (row: { cdn: boolean }) => ({ is_cdn: row.cdn, cdn_name: row.cdn ? "Cloudflare" : null });
  const names = onePer(hosts.filter((row) => row.name), (row) => row.name!, (row) => !!row.ip);
  await addNew("subdomains", names.map((row) => ({
    target_id: groupId, name: row.name, ip: row.ip, resolved_ips: row.ip ? [row.ip] : null, ...cdn(row),
    status: row.ip ? "Active" : "Unknown", discovered_by: "import",
  })), "target_id,name");
  const addresses = onePer(hosts.filter((row) => row.ip), (row) => row.ip!, () => false);
  await addNew("hosts", addresses.map((row) => ({ target_id: groupId, ip: row.ip, status: "Live", ...cdn(row), hostname: row.name, checked_by: "import" })), "target_id,ip");

  return { added, known: members.length - added, invalid: invalid.length };
}
