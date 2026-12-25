import type { Severity } from "@/lib/types";

export type Occurrence = {
  id: string;
  scan_id: string | null;
  scan_input: string | null;
  scan_created_at: string | null;
  source: string | null;
  status: string;
  cvss: number | null;
  created_at: string;
};
export type HostPort = {
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
};
/** The same problem on the same asset, however many scans have seen it. */
export type FindingGroup = {
  group_id: string;
  title: string;
  severity: Severity;
  status: string;
  cve_id: string | null;
  cvss: number | null;
  cwe: string | null;
  evidence: string | null;
  remediation: string | null;
  affected_url: string | null;
  target_name?: string | null;
  target_domain?: string | null;
  host_ip?: string | null;
  host_hostname?: string | null;
  host_ports?: HostPort[] | null;
  occurrence_count: number;
  is_recurring: boolean;
  first_seen_at: string;
  last_seen_at: string;
  occurrences: Occurrence[];
  assigned_to?: string | null;
  finding_priority?: string | null;
  finding_notes?: string | null;
  source?: string | null;
  sla_due_at?: string | null;
};
export type TeamMember = { email: string; display_name: string };

export type Filters = {
  query: string;
  severity: Severity | "All";
  status: string;
  priority: string;
  recurrence: "All" | "recurring" | "new";
  assignee: string;
  unresolvedOnly: boolean;
  sort: "severity" | "newest" | "cvss";
};
export const NO_FILTERS: Filters = {
  query: "", severity: "All", status: "All", priority: "All", recurrence: "All", assignee: "All", unresolvedOnly: true, sort: "severity",
};

export const STATUSES = ["New", "Confirmed", "Reported", "Fixed", "False Positive"];
export const PRIORITIES = ["None", "Low", "Medium", "High", "Critical"];
export const NOT_YOURS = "Nothing was changed: you can only update findings from your own scans.";
