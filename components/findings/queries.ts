import type { SupabaseClient } from "@supabase/supabase-js";
import { NOT_YOURS, type Filters, type FindingRow } from "@/components/findings/types";
import { ATTENTION } from "@/lib/attention";
import { OPEN_STATUSES } from "@/lib/risk";

export const PAGE_SIZE = 25;
/** A finding with what `FindingRow` needs. */
export const COLUMNS = "*, targets(name, domain), hosts(ip, hostname, ports)";

/** "Contains this text": the user's own % and _ count as plain characters. */
export const likePattern = (text: string) => `%${text.trim().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;

/** The same, quoted for use inside an `or` filter. */
export const contains = (text: string) => `"${likePattern(text).replace(/[\\"]/g, (c) => `\\${c}`)}"`;

/** The findings of one target (or of all) that need attention, worst first. */
export function attentionQuery(supabase: SupabaseClient, targetId?: string, count?: "exact") {
  let query = supabase.from("findings").select(COLUMNS, { count }).in("status", OPEN_STATUSES).or(ATTENTION).neq("verification", "not_confirmed");
  if (targetId) query = query.eq("target_id", targetId);
  return query;
}

/** Hosts and targets are other tables, so a search first finds the ones that match. */
async function searchFilter(supabase: SupabaseClient, text: string, targetId?: string) {
  const like = contains(text);
  let hosts = supabase.from("hosts").select("id").or(`ip.ilike.${like},hostname.ilike.${like}`).limit(100);
  if (targetId) hosts = hosts.eq("target_id", targetId);
  const [hostResult, targetResult] = await Promise.all([
    hosts,
    targetId ? null : supabase.from("targets").select("id").or(`name.ilike.${like},domain.ilike.${like}`).limit(100),
  ]);
  const ids = (result: { data: { id: string }[] | null } | null) => (result?.data ?? []).map((row) => row.id).join(",");
  const parts = ["title", "cve_id", "affected_url"].map((column) => `${column}.ilike.${like}`);
  if (ids(hostResult)) parts.push(`host_id.in.(${ids(hostResult)})`);
  if (ids(targetResult)) parts.push(`target_id.in.(${ids(targetResult)})`);
  return parts.join(",");
}

const searchOf = (supabase: SupabaseClient, filters: Filters, targetId?: string) =>
  filters.query.trim() ? searchFilter(supabase, filters.query, targetId) : null;

/** Not async: awaiting a query runs it, so it must be returned as it is. */
function filtered(supabase: SupabaseClient, filters: Filters, search: string | null, targetId?: string, count?: "exact") {
  let query = filters.view === "attention"
    ? attentionQuery(supabase, targetId, count)
    : supabase.from("findings").select(COLUMNS, { count });
  if (filters.view === "all") {
    if (targetId) query = query.eq("target_id", targetId);
    // Choosing a status shows it, even when closed findings are hidden.
    if (filters.status !== "All") query = query.eq("status", filters.status);
    else if (filters.unresolvedOnly) query = query.in("status", OPEN_STATUSES);
  }
  if (search) query = query.or(search);
  if (filters.severity !== "All") query = query.eq("severity", filters.severity);
  if (filters.priority === "None") query = query.or("finding_priority.is.null,finding_priority.eq.None");
  else if (filters.priority !== "All") query = query.eq("finding_priority", filters.priority);
  if (filters.assignee === "Unassigned") query = query.is("assigned_to", null);
  else if (filters.assignee !== "All") query = query.eq("assigned_to", filters.assignee);
  if (filters.recurrence === "recurring") query = query.gt("occurrence_count", 1);
  else if (filters.recurrence === "new") query = query.lte("occurrence_count", 1);
  if (filters.verification !== "All") query = query.eq("verification", filters.verification);
  if (filters.scan) query = query.eq("scan_id", filters.scan);
  return query;
}

export type FindingsPage = { rows: FindingRow[]; total: number; pastEnd: boolean };

export async function loadFindings(supabase: SupabaseClient, filters: Filters, page: number, targetId?: string): Promise<FindingsPage> {
  let query = filtered(supabase, filters, await searchOf(supabase, filters, targetId), targetId, "exact");
  if (filters.sort === "severity") query = query.order("severity", { ascending: false });
  if (filters.sort === "cvss") query = query.order("cvss", { ascending: false, nullsFirst: false });
  const from = (page - 1) * PAGE_SIZE;
  const { data, count, error } = await query
    .order(filters.sort === "newest" ? "created_at" : "last_seen_at", { ascending: false, nullsFirst: false }).order("id")
    .range(from, from + PAGE_SIZE - 1);
  // The API answers "range not satisfiable" when the list became shorter than this page.
  if (error?.code === "PGRST103") return { rows: [], total: 0, pastEnd: true };
  if (error) throw new Error(error.message);
  return { rows: (data ?? []) as FindingRow[], total: count ?? 0, pastEnd: page > 1 && !data?.length };
}

/** Every finding that matches, read 1,000 at a time (the most the API returns). */
export async function loadAllFindings(supabase: SupabaseClient, filters: Filters, targetId: string | undefined, onProgress: (count: number) => void) {
  const rows: FindingRow[] = [];
  const search = await searchOf(supabase, filters, targetId);
  for (;;) {
    const { data, error } = await filtered(supabase, filters, search, targetId).order("id").range(rows.length, rows.length + 999);
    if (error) throw new Error(error.message);
    rows.push(...((data ?? []) as FindingRow[]));
    onProgress(rows.length);
    if ((data?.length ?? 0) < 1000) return rows;
  }
}

/** CVEs matched only by a version number that nobody has confirmed or closed. */
export function versionQuery(supabase: SupabaseClient, targetId?: string, options: { count?: "exact"; head?: boolean } = {}) {
  let query = supabase.from("findings").select(COLUMNS, options).eq("source", "cve-local").in("status", ["New", "Reported"]).neq("verification", "confirmed");
  if (targetId) query = query.eq("target_id", targetId);
  return query;
}

/** The worst 1,000 of them: more than anybody can go through one by one. */
export async function loadVersionMatches(supabase: SupabaseClient, text: string, targetId?: string) {
  let query = versionQuery(supabase, targetId, { count: "exact" });
  if (text.trim()) query = query.or(await searchFilter(supabase, text, targetId));
  const { data, count, error } = await query.order("severity", { ascending: false }).order("cvss", { ascending: false, nullsFirst: false }).order("id").limit(1000);
  if (error) throw new Error(error.message);
  return { rows: (data ?? []) as FindingRow[], total: count ?? 0 };
}

/** The id the triage, due date and comment functions know a finding by. */
export async function groupIds(supabase: SupabaseClient, rows: FindingRow[]): Promise<string[]> {
  const results = await Promise.all(rows.map((row) => supabase.rpc("finding_group_id", {
    p_cve: row.cve_id, p_title: row.title, p_host: row.host_id, p_url: row.affected_url,
  })));
  return results.map(({ data, error }) => {
    if (error) throw new Error(error.message);
    return data as string;
  });
}

/** Undefined leaves a field as it is; an empty text clears it. */
export type Triage = { status?: string; priority?: string; notes?: string; assignee?: string; acceptedReason?: string; acceptedUntil?: string };

/** Saves the change on every row. Throws with a message for the user when it did not work. */
export async function saveTriage(supabase: SupabaseClient, rows: FindingRow[], change: Triage) {
  const { status, priority, notes, assignee, acceptedReason, acceptedUntil } = change;
  const { data, error } = await supabase.rpc("update_findings_groups", {
    p_group_ids: await groupIds(supabase, rows),
    p_target_ids: [...new Set(rows.map((row) => row.target_id))],
    p_status: status ?? null,
    p_priority: priority ?? null,
    p_notes: notes ?? null,
    p_assigned_to: assignee ?? null,
    ...(status === "Accepted Risk" ? { p_accepted_reason: acceptedReason, p_accepted_until: acceptedUntil } : {}),
  });
  if (error) throw new Error(`Could not save: ${error.message}`);
  if (!data) throw new Error(NOT_YOURS);
}

export const messageOf = (error: unknown) => (error instanceof Error ? error.message : "Something went wrong. Try again.");
