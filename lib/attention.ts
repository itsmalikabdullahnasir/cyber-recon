import type { SupabaseClient } from "@supabase/supabase-js";
import { OPEN_STATUSES } from "@/lib/risk";
import type { Finding } from "@/lib/types";

/**
 * Worth a person's time now: Critical or High unless it is only a version
 * match, anything attackers are known to use, and Medium ones a re-check confirmed.
 */
export const ATTENTION = "and(severity.in.(Critical,High),or(source.is.null,source.neq.cve-local)),tags.cs.{kev},and(verification.eq.confirmed,severity.eq.Medium),status.eq.Confirmed";

export type AttentionFinding = Pick<Finding, "id" | "title" | "severity" | "target_id" | "cve_id" | "created_at">;
export type Attention = { count: number | null; findings: AttentionFinding[] };

/** The worst of them over the whole database, by the same rule as the findings page. */
export async function loadAttention(supabase: SupabaseClient): Promise<Attention> {
  const { data, count, error } = await supabase
    .from("findings")
    .select("id, title, severity, target_id, cve_id, created_at", { count: "exact" })
    .in("status", OPEN_STATUSES)
    .or(ATTENTION)
    .neq("verification", "not_confirmed")
    .order("severity", { ascending: false })
    .order("created_at", { ascending: false })
    .limit(60);
  return error ? { count: null, findings: [] } : { count, findings: (data ?? []) as AttentionFinding[] };
}
