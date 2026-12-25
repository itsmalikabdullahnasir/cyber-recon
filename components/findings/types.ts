import type { Finding, PortInfo, Severity } from "@/lib/types";

/** A finding with the names of what it belongs to, as the list reads it. */
export type FindingRow = Finding & {
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  occurrence_count?: number | null;
  finding_priority?: string | null;
  finding_notes?: string | null;
  assigned_to?: string | null;
  sla_due_at?: string | null;
  targets?: { name: string; domain: string | null } | null;
  hosts?: { ip: string; hostname: string | null; ports: PortInfo[] | null } | null;
};
export type TeamMember = { email: string; display_name: string };

/** What to look at first, everything, or the CVEs guessed from version numbers. */
export type View = "attention" | "all" | "versions";

export type Filters = {
  view: View;
  query: string;
  severity: Severity | "All";
  status: string;
  priority: string;
  recurrence: "All" | "recurring" | "new";
  assignee: string;
  verification: string;
  unresolvedOnly: boolean;
  sort: "severity" | "newest" | "cvss";
  scan: string;
};
export const NO_FILTERS: Omit<Filters, "view"> = {
  query: "", severity: "All", status: "All", priority: "All", recurrence: "All", assignee: "All",
  verification: "All", unresolvedOnly: true, sort: "severity", scan: "",
};

/** The name each filter has in the address bar. */
const PARAM: Record<Exclude<keyof Filters, "unresolvedOnly">, string> = {
  view: "view", query: "q", severity: "severity", status: "status", priority: "priority", recurrence: "seen",
  assignee: "who", verification: "check", sort: "sort", scan: "scan",
};
const CLOSED_PARAM = "closed";

export function filtersFrom(params: { get: (name: string) => string | null }): Filters {
  const filters: Record<string, unknown> = { ...NO_FILTERS, unresolvedOnly: params.get(CLOSED_PARAM) !== "1" };
  let narrowed = !filters.unresolvedOnly;
  for (const [key, name] of Object.entries(PARAM)) {
    const value = params.get(name);
    if (!value) continue;
    filters[key] = value;
    if (key !== "view" && key !== "sort") narrowed = true;
  }
  // A link that searches for something must find it, so it opens the full list.
  if (!["attention", "all", "versions"].includes(String(filters.view))) filters.view = narrowed ? "all" : "attention";
  return filters as Filters;
}

/** The change as address bar values. Defaults are left out to keep links short. */
export function paramsFrom(change: Partial<Filters>): Record<string, string | null> {
  const result: Record<string, string | null> = {};
  for (const [key, name] of Object.entries(PARAM) as [Exclude<keyof Filters, "unresolvedOnly">, string][]) {
    const value = change[key];
    if (value === undefined) continue;
    result[name] = key !== "view" && value === NO_FILTERS[key] ? null : value;
  }
  if (change.unresolvedOnly !== undefined) result[CLOSED_PARAM] = change.unresolvedOnly ? null : "1";
  return result;
}

export const STATUSES = ["New", "Confirmed", "Reported", "Fixed", "False Positive", "Accepted Risk"];
export const PRIORITIES = ["None", "Low", "Medium", "High", "Critical"];
export const NOT_YOURS = "Nothing was changed. Your role may not allow it, or somebody deleted the finding. Reload the page and try again.";
