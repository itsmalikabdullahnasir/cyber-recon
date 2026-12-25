"use client";

import { useCallback, useEffect, useState, useRef } from "react";
import type { ReactNode } from "react";
import type { Finding, Severity } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { LocalTime } from "@/components/LocalTime";
import { downloadFile, toCsv } from "@/lib/csv";

type Sort = "severity" | "newest" | "cvss";
type Occurrence = {
  id: string;
  scan_id: string | null;
  scan_input: string | null;
  scan_created_at: string | null;
  source: string | null;
  status: string;
  cvss: number | null;
  created_at: string;
};
type HostPort = {
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
};
type FindingGroup = {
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

const STATUSES = ["New", "Confirmed", "Reported", "Fixed", "False Positive"];
const PRIORITIES = ["None", "Low", "Medium", "High", "Critical"];
const UNASSIGN = "__unassign";

const SEVERITY_TEXT: Record<Severity, string> = {
  Critical: "text-rose-400",
  High: "text-orange-400",
  Medium: "text-amber-400",
  Low: "text-blue-400",
  Info: "text-muted-dim",
};

const STATUS_CHIP: Record<string, string> = {
  Confirmed: "bg-rose-500/15 text-rose-300",
  Reported: "bg-blue-500/15 text-blue-300",
  Fixed: "bg-emerald-500/15 text-emerald-300",
  "False Positive": "bg-white/10 text-muted",
};

const PAGE_SIZE = 25;
const EXPORT_PAGE = 5000; // the most the database returns per request

function downloadRows(rows: FindingGroup[], format: "json" | "csv", filename = "recon-findings") {
  const values = rows.map((finding) => ({
    title: finding.title,
    severity: finding.severity,
    status: finding.status,
    priority: finding.finding_priority ?? "None",
    assignee: finding.assigned_to ?? "Unassigned",
    sla_due: finding.sla_due_at ?? "None",
    ip: finding.host_ip,
    domain: finding.target_domain,
    hostname: finding.host_hostname,
    url: finding.affected_url,
    cve: finding.cve_id,
    cvss: finding.cvss,
    occurrences: finding.occurrence_count,
    first_seen: finding.first_seen_at,
    last_seen: finding.last_seen_at,
  }));
  if (format === "json") {
    downloadFile(`${filename}.json`, JSON.stringify(values, null, 2), "application/json");
  } else {
    downloadFile(`${filename}.csv`, toCsv(Object.keys(values[0] ?? {}), values.map((row) => Object.values(row))), "text/csv");
  }
}

function facets(status: string, priority: string, recurrence: string, assignee: string) {
  const value = (choice: string) => (choice === "All" ? null : choice);
  return { p_status: value(status), p_priority: value(priority), p_recurrence: value(recurrence), p_assignee: value(assignee) };
}

export function FindingsWorkbench({
  findings: initialFindings,
  refreshSignal,
}: {
  findings: Finding[];
  refreshSignal: number;
}) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "All">("All");
  const [statusFilter, setStatusFilter] = useState("All");
  const [priorityFilter, setPriorityFilter] = useState("All");
  const [recurrenceFilter, setRecurrenceFilter] = useState<"All" | "recurring" | "new">("All");
  const [assigneeFilter, setAssigneeFilter] = useState("All");
  const [unresolvedOnly, setUnresolvedOnly] = useState(true);
  const [sort, setSort] = useState<Sort>("severity");
  const [page, setPage] = useState(1);
  const [rows, setRows] = useState<FindingGroup[]>([]);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<FindingGroup | null>(null);
  const [selectedGroups, setSelectedGroups] = useState<Set<string>>(new Set());
  const [teamMembers, setTeamMembers] = useState<Array<{ email: string; display_name: string }>>([]);

  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [actionPriority, setActionPriority] = useState("");
  const [actionNotes, setActionNotes] = useState("");
  const [actionAssignee, setActionAssignee] = useState("");
  const [actionLoading, setActionLoading] = useState(false);
  const [total, setTotal] = useState(initialFindings.length);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Fetch team members list for assignments
  useEffect(() => {
    let active = true;
    void createClient()
      .rpc("get_team_members")
      .then(({ data }) => {
        if (!active) return;
        if (data && Array.isArray(data)) {
          setTeamMembers(data as Array<{ email: string; display_name: string }>);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const exportFiltered = async (format: "json" | "csv") => {
    setError(null);
    setExported(0);
    const supabase = createClient();
    // Keyed by group, in case a running scan moves a finding to a later page.
    const found = new Map<string, FindingGroup>();
    try {
      for (let offset = 0; ; offset += EXPORT_PAGE) {
        const { data, error: exportError } = await supabase.rpc("get_findings_export", {
          p_search: query || null,
          p_severity: severity === "All" ? null : severity,
          p_unresolved_only: unresolvedOnly,
          ...facets(statusFilter, priorityFilter, recurrenceFilter, assigneeFilter),
          p_offset: offset,
          p_limit: EXPORT_PAGE,
        });
        if (exportError) {
          setError(`Export failed: ${exportError.message}`);
          return;
        }
        const batch = (data as FindingGroup[]) ?? [];
        for (const row of batch) found.set(row.group_id, row);
        setExported(found.size);
        if (batch.length < EXPORT_PAGE) break;
      }
      downloadRows([...found.values()], format, "recon-findings-filtered");
    } finally {
      setExported(null);
    }
  };

  const exportSelected = (format: "json" | "csv") => {
    const selectedRows = rows.filter((r) => selectedGroups.has(r.group_id));
    if (selectedRows.length) {
      downloadRows(selectedRows, format, `recon-findings-selected-${selectedRows.length}`);
    }
  };

  const [exported, setExported] = useState<number | null>(null);
  const loadId = useRef(0);
  const load = useCallback(async () => {
    const id = ++loadId.current;
    setLoading(true);
    setError(null);
    const supabase = createClient();
    const { data, error: rpcError } = await supabase.rpc("get_findings_groups", {
      p_search: query || null,
      p_severity: severity === "All" ? null : severity,
      p_unresolved_only: unresolvedOnly,
      p_sort: sort,
      p_page: page,
      p_page_size: PAGE_SIZE,
      ...facets(statusFilter, priorityFilter, recurrenceFilter, assigneeFilter),
    });
    // A newer search has started; ignore this older answer.
    if (id !== loadId.current) return;
    if (rpcError || !data) {
      setError(rpcError?.message ?? "Could not load findings.");
    } else {
      const result = data as { rows?: FindingGroup[]; total?: number };
      setRows(result.rows ?? []);
      setTotal(result.total ?? 0);
      setSelectedGroups(new Set());
    }
    setLoading(false);
  }, [page, query, severity, sort, unresolvedOnly, statusFilter, priorityFilter, recurrenceFilter, assigneeFilter]);

  useEffect(() => {
    const timer = setTimeout(() => void load(), refreshSignal > 0 ? 0 : 250);
    return () => clearTimeout(timer);
  }, [load, refreshSignal]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const hasBulkChange = Boolean(actionStatus || actionPriority || actionAssignee || actionNotes.trim());

  // Only the fields that were set are sent; null leaves a field as it is.
  const applyBulk = async () => {
    setActionLoading(true);
    setError(null);
    const { data: changed, error: actionError } = await createClient().rpc("update_findings_groups", {
      p_group_ids: [...selectedGroups],
      p_status: actionStatus,
      p_priority: actionPriority || null,
      p_notes: actionNotes.trim() || null,
      p_assigned_to: actionAssignee === UNASSIGN ? "" : actionAssignee || null,
    });
    if (actionError) setError(actionError.message);
    else if (!changed) setError("Nothing was changed: you can only update findings from your own scans.");
    else {
      setActionStatus(null);
      setActionPriority("");
      setActionNotes("");
      setActionAssignee("");
      await load();
    }
    setActionLoading(false);
  };

  const filtersActive =
    Boolean(query) || severity !== "All" || statusFilter !== "All" || priorityFilter !== "All" ||
    recurrenceFilter !== "All" || assigneeFilter !== "All" || !unresolvedOnly;

  const clearFilters = () => {
    setQuery("");
    setSeverity("All");
    setStatusFilter("All");
    setPriorityFilter("All");
    setRecurrenceFilter("All");
    setAssigneeFilter("All");
    setUnresolvedOnly(true);
    setPage(1);
  };

  const selectAllVisible = () => {
    if (selectedGroups.size === rows.length) {
      setSelectedGroups(new Set());
    } else {
      setSelectedGroups(new Set(rows.map((r) => r.group_id)));
    }
  };

  return (
    <section id="workbench" className="card p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Workbench</p>
          <h3 className="mt-1 text-lg font-semibold">Findings</h3>
          <p className="mt-1 text-xs text-muted-dim">
            {total.toLocaleString()} match your filters · {rows.length} on this page
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {selectedGroups.size > 0 && (
            <>
              <button
                type="button"
                onClick={() => exportSelected("csv")}
                className="rounded-md border border-accent/40 bg-accent/15 px-2.5 py-1.5 text-[11px] text-accent"
              >
                Export Selected ({selectedGroups.size}) CSV
              </button>
              <button
                type="button"
                onClick={() => exportSelected("json")}
                className="rounded-md border border-accent/40 bg-accent/15 px-2.5 py-1.5 text-[11px] text-accent"
              >
                Export Selected JSON
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => downloadRows(rows, "csv")}
            disabled={!rows.length}
            className="rounded-md border border-white/10 px-2.5 py-1.5 text-[11px] text-muted hover:text-foreground disabled:opacity-40"
          >
            Page CSV
          </button>
          <button
            type="button"
            onClick={() => downloadRows(rows, "json")}
            disabled={!rows.length}
            className="rounded-md border border-white/10 px-2.5 py-1.5 text-[11px] text-muted hover:text-foreground disabled:opacity-40"
          >
            Page JSON
          </button>
          <button
            type="button"
            onClick={() => void exportFiltered("csv")}
            disabled={loading || exported !== null}
            className="rounded-md border border-accent/20 px-2.5 py-1.5 text-[11px] text-accent hover:bg-accent/10 disabled:opacity-40"
          >
            {exported === null ? "All Filtered CSV" : `Exporting ${exported.toLocaleString()} of ${total.toLocaleString()}…`}
          </button>
          <button
            type="button"
            onClick={() => void exportFiltered("json")}
            disabled={loading || exported !== null}
            className="rounded-md border border-accent/20 px-2.5 py-1.5 text-[11px] text-accent hover:bg-accent/10 disabled:opacity-40"
          >
            All Filtered JSON
          </button>
        </div>
      </div>

      {/* Filter and Search Controls */}
      <div className="mt-4 flex flex-wrap gap-2 text-xs">
        <input
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setPage(1);
          }}
          placeholder="Search CVE, title, host, domain, URL..."
          className="min-w-[200px] flex-1 rounded-lg border border-white/10 bg-background px-3 py-2 outline-none focus:border-accent/40"
        />

        <select
          aria-label="Severity"
          value={severity}
          onChange={(event) => {
            setSeverity(event.target.value as Severity | "All");
            setPage(1);
          }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Info">Info</option>
        </select>

        <select
          aria-label="Status"
          value={statusFilter}
          onChange={(event) => { setStatusFilter(event.target.value); setPage(1); }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="All">All Statuses</option>
          <option value="New">New</option>
          <option value="Confirmed">Confirmed</option>
          <option value="Reported">Reported</option>
          <option value="Fixed">Fixed</option>
          <option value="False Positive">False Positive</option>
        </select>

        <select
          aria-label="Priority"
          value={priorityFilter}
          onChange={(event) => { setPriorityFilter(event.target.value); setPage(1); }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="All">All Priorities</option>
          <option value="Critical">Critical Priority</option>
          <option value="High">High Priority</option>
          <option value="Medium">Medium Priority</option>
          <option value="Low">Low Priority</option>
          <option value="None">No Priority</option>
        </select>

        <select
          aria-label="Recurrence"
          value={recurrenceFilter}
          onChange={(event) => { setRecurrenceFilter(event.target.value as "All" | "recurring" | "new"); setPage(1); }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="All">All Recurrences</option>
          <option value="recurring">Recurring Only</option>
          <option value="new">First Seen Only</option>
        </select>

        <select
          aria-label="Assignee"
          value={assigneeFilter}
          onChange={(event) => { setAssigneeFilter(event.target.value); setPage(1); }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="All">All Assignees</option>
          <option value="Unassigned">Unassigned Only</option>
          {teamMembers.map((m) => (
            <option key={m.email} value={m.email}>
              {m.display_name} ({m.email})
            </option>
          ))}
        </select>

        <select
          aria-label="Sort by"
          value={sort}
          onChange={(event) => {
            setSort(event.target.value as Sort);
            setPage(1);
          }}
          className="rounded-lg border border-white/10 bg-background px-3 py-2"
        >
          <option value="severity">Highest Severity</option>
          <option value="newest">Newest First</option>
          <option value="cvss">Highest CVSS</option>
        </select>

        <label className="flex items-center gap-2 rounded-lg border border-white/10 px-3 py-2 text-muted">
          <input
            type="checkbox"
            checked={unresolvedOnly && statusFilter === "All"}
            disabled={statusFilter !== "All"}
            onChange={(event) => {
              setUnresolvedOnly(event.target.checked);
              setPage(1);
            }}
          />
          Unresolved Only
        </label>
        {filtersActive && (
          <button type="button" onClick={clearFilters} className="rounded-lg px-3 py-2 text-accent hover:bg-accent/10">
            Clear filters
          </button>
        )}
      </div>

      {/* Bulk Update Bar */}
      {selectedGroups.size > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-accent/20 bg-accent/5 p-2.5 text-xs">
          <span className="font-semibold text-accent">{selectedGroups.size} findings selected</span>
          <select
            value={actionStatus ?? ""}
            onChange={(event) => setActionStatus(event.target.value || null)}
            className="rounded border border-white/10 bg-background px-2 py-1"
          >
            <option value="">Keep status</option>
            {STATUSES.map((value) => <option key={value}>{value}</option>)}
          </select>

          <select
            value={actionPriority}
            onChange={(event) => setActionPriority(event.target.value)}
            className="rounded border border-white/10 bg-background px-2 py-1"
          >
            <option value="">Keep priority</option>
            {PRIORITIES.map((value) => <option key={value} value={value}>Priority: {value}</option>)}
          </select>

          <select
            value={actionAssignee}
            onChange={(event) => setActionAssignee(event.target.value)}
            className="rounded border border-white/10 bg-background px-2 py-1"
          >
            <option value="">Keep assignee</option>
            <option value={UNASSIGN}>Unassign</option>
            {teamMembers.map((m) => (
              <option key={m.email} value={m.email}>
                {m.display_name}
              </option>
            ))}
          </select>

          <input
            value={actionNotes}
            onChange={(event) => setActionNotes(event.target.value)}
            placeholder="Replace note (optional)"
            className="min-w-40 rounded border border-white/10 bg-background px-2 py-1"
          />

          <button
            type="button"
            disabled={actionLoading || !hasBulkChange}
            onClick={() => void applyBulk()}
            className="rounded bg-accent px-3 py-1 font-semibold text-white disabled:opacity-40"
          >
            {actionLoading ? "Applying..." : "Apply Bulk Changes"}
          </button>
        </div>
      )}

      {error && <p className="mt-3 text-xs text-rose-300">{error}</p>}

      {/* Select All Toggle Header */}
      {rows.length > 0 && (
        <div className="mt-4 flex items-center justify-between border-b border-white/5 pb-2 text-xs text-muted-dim">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={selectedGroups.size > 0 && selectedGroups.size === rows.length}
              onChange={selectAllVisible}
            />
            <span>Select all {rows.length} on page</span>
          </label>
          <span className="hidden sm:inline">Click a finding for details</span>
        </div>
      )}

      {/* Findings List */}
      <div className={`mt-2 space-y-2 transition-opacity ${loading ? "opacity-60" : ""}`} aria-busy={loading}>
        {loading && rows.length === 0 && <p className="py-6 text-center text-xs text-muted-dim">Loading findings...</p>}

        {rows.map((finding) => (
            <div
              key={finding.group_id}
              className={`rounded-lg border px-3.5 py-2.5 transition-colors ${
                selectedGroups.has(finding.group_id)
                  ? "border-accent/30 bg-accent/[0.04]"
                  : "border-white/5 bg-background/20 hover:border-white/10"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-[10px] text-muted-dim cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedGroups.has(finding.group_id)}
                    onChange={(event) =>
                      setSelectedGroups((current) => {
                        const next = new Set(current);
                        if (event.target.checked) next.add(finding.group_id);
                        else next.delete(finding.group_id);
                        return next;
                      })
                    }
                  />
                  <span className="sr-only">Select {finding.title}</span>
                  <span>
                    First seen <LocalTime value={finding.first_seen_at} show="date" /> · last seen{" "}
                    <LocalTime value={finding.last_seen_at} show="date" />
                  </span>
                </label>

                <div className="flex flex-wrap items-center justify-end gap-2 text-[10px]">
                  {finding.status !== "New" && (
                    <span className={`rounded px-1.5 py-0.5 font-medium ${STATUS_CHIP[finding.status] ?? "bg-white/5 text-muted"}`}>
                      {finding.status}
                    </span>
                  )}
                  {finding.finding_priority && finding.finding_priority !== "None" && (
                    <span className="rounded bg-white/5 px-1.5 py-0.5 text-muted">{finding.finding_priority} priority</span>
                  )}
                  {finding.sla_due_at && <SlaChip due={finding.sla_due_at} closed={["Fixed", "False Positive"].includes(finding.status)} />}
                  {finding.assigned_to && (
                    <span className="rounded bg-white/5 px-1.5 py-0.5 text-muted">
                      Assigned: {finding.assigned_to.split("@")[0]}
                    </span>
                  )}
                  <span
                    className={`rounded px-1.5 py-0.5 text-[9px] uppercase font-bold ${
                      finding.is_recurring ? "bg-amber-500/15 text-amber-300" : "bg-emerald-500/15 text-emerald-300"
                    }`}
                  >
                    {finding.is_recurring ? "Recurring" : "New"}
                  </span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setSelected(finding)}
                className="mt-1 flex w-full flex-wrap items-center gap-3 text-left"
              >
                <span
                  className={`w-16 text-[10px] font-bold uppercase ${SEVERITY_TEXT[finding.severity]}`}
                >
                  {finding.severity}
                </span>

                <div className="min-w-0 basis-full sm:flex-1 sm:basis-0">
                  <p className="truncate text-xs font-semibold text-foreground">{finding.title}</p>
                  <p className="mt-0.5 truncate text-[10px] text-muted-dim">
                    Asset:{" "}
                    <span className="font-mono text-muted">
                      {finding.host_ip ?? finding.host_hostname ?? "Unknown host"}
                    </span>{" "}
                    · Target:{" "}
                    <span className="text-muted">
                      {finding.target_domain ?? finding.target_name ?? "Unknown target"}
                    </span>
                  </p>
                  <p className="truncate text-[10px] text-muted-dim">
                    {finding.affected_url ? (
                      <span className="font-mono">{finding.affected_url}</span>
                    ) : (
                      "No affected URL recorded"
                    )}
                  </p>
                </div>

                {finding.cve_id && (
                  <span className="rounded bg-accent/10 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                    {finding.cve_id}
                  </span>
                )}
                {finding.cvss !== null && (
                  <span className="text-[10px] text-muted-dim">CVSS {finding.cvss}</span>
                )}
                <span className="text-[10px] text-muted-dim">
                  Seen {finding.occurrence_count}×
                </span>
                <span className="rounded border border-white/10 px-2 py-0.5 text-[10px] text-muted">
                  Details →
                </span>
              </button>

              {finding.occurrences.length > 1 && (
              <div className="mt-1 flex justify-end text-[10px]">
                <button
                  type="button"
                  onClick={() =>
                    setExpanded((current) => {
                      const next = new Set(current);
                      if (next.has(finding.group_id)) next.delete(finding.group_id);
                      else next.add(finding.group_id);
                      return next;
                    })
                  }
                  className="text-accent hover:underline"
                >
                  {expanded.has(finding.group_id) ? "Hide history" : `Show history (${finding.occurrences.length})`}
                </button>
              </div>
              )}

              {expanded.has(finding.group_id) && (
                <div className="mt-2.5 space-y-1.5 rounded bg-black/30 p-2 font-mono text-[10px]">
                  {finding.occurrences.map((occurrence) => (
                    <div
                      key={occurrence.id}
                      className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.03] pb-1 text-muted"
                    >
                      <span className="text-foreground">{occurrence.scan_input ?? "Target scan"}</span>
                      <span>Source: {occurrence.source ?? "worker"}</span>
                      <span className="capitalize">{occurrence.status}</span>
                      <LocalTime value={occurrence.created_at} />
                      <span className="text-muted-dim">Scan: {occurrence.scan_id?.slice(0, 8)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}

        {!loading && !error && !rows.length && (
          <p className="py-10 text-center text-xs text-muted-dim">
            No findings match the current filter criteria.
          </p>
        )}
      </div>

      {selected && (
        <FindingDetail
          finding={selected}
          teamMembers={teamMembers}
          onClose={() => setSelected(null)}
          onUpdated={() => void load()}
        />
      )}

      {/* Pagination Footer */}
      <div className="mt-4 flex items-center justify-between text-xs text-muted-dim">
        <span>
          Page {page.toLocaleString()} of {totalPages.toLocaleString()} ({total.toLocaleString()} findings)
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1 || loading}
            onClick={() => setPage((v) => v - 1)}
            className="rounded border border-white/10 px-3 py-1 text-xs text-muted hover:text-foreground disabled:opacity-40"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={page >= totalPages || loading}
            onClick={() => setPage((v) => v + 1)}
            className="rounded border border-white/10 px-3 py-1 text-xs text-muted hover:text-foreground disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}

function SlaChip({ due, closed }: { due: string; closed: boolean }) {
  const [now] = useState(() => Date.now());
  const late = !closed && new Date(due).getTime() < now;
  return (
    <span className={`rounded px-1.5 py-0.5 font-medium ${late ? "bg-rose-500/15 text-rose-300" : "bg-amber-500/10 text-amber-300"}`}>
      {late ? "Overdue: " : "Due "}<LocalTime value={due} show="date" />
    </span>
  );
}

/** "2026-12-25T14:30" in the viewer's own time, which is what the date field expects. */
function toLocalInput(value: string | null | undefined) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function asMarkdown(finding: FindingGroup) {
  const asset = [finding.host_hostname, finding.host_ip].filter(Boolean).join(" / ") || "Unknown";
  return [
    `## ${finding.title}`,
    "",
    `- **Severity:** ${finding.severity}${finding.cvss !== null ? ` (CVSS ${finding.cvss})` : ""}`,
    finding.cve_id ? `- **CVE:** ${finding.cve_id}` : null,
    finding.cwe ? `- **Weakness:** ${finding.cwe}` : null,
    `- **Asset:** ${asset}`,
    finding.affected_url ? `- **URL:** ${finding.affected_url}` : null,
    `- **Status:** ${finding.status}`,
    `- **First seen:** ${finding.first_seen_at.slice(0, 10)}, **last seen:** ${finding.last_seen_at.slice(0, 10)}`,
    finding.evidence ? `\n### Evidence\n\n${finding.evidence}` : null,
    finding.remediation ? `\n### How to fix\n\n${finding.remediation}` : null,
  ].filter((line) => line !== null).join("\n");
}

function FindingDetail({
  finding,
  teamMembers,
  onClose,
  onUpdated,
}: {
  finding: FindingGroup;
  teamMembers: Array<{ email: string; display_name: string }>;
  onClose: () => void;
  onUpdated?: () => void;
}) {
  const [status, setStatus] = useState(finding.status);
  const [priority, setPriority] = useState(finding.finding_priority ?? "None");
  const [notes, setNotes] = useState(finding.finding_notes ?? "");
  const [assignee, setAssignee] = useState(finding.assigned_to ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comments, setComments] = useState<
    Array<{ id: string; author_email?: string; body: string; created_at: string }>
  >([]);
  const [comment, setComment] = useState("");
  const [slaDueAt, setSlaDueAt] = useState(toLocalInput(finding.sla_due_at));
  const [copied, setCopied] = useState(false);
  const [commentSaving, setCommentSaving] = useState(false);
  const [commentsLoading, setCommentsLoading] = useState(true);

  useEffect(() => {
    let active = true;
    if (!finding.group_id) {
      setComments([]);
      setCommentsLoading(false);
      return;
    }
    void createClient()
      .rpc("get_finding_comments", { p_group_id: finding.group_id })
      .then(({ data, error: loadError }) => {
        if (!active) return;
        if (loadError) setError(loadError.message);
        setComments((data as typeof comments) ?? []);
        setCommentsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [finding.group_id]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const changes = {
    p_status: status !== finding.status ? status : null,
    p_priority: priority !== (finding.finding_priority ?? "None") ? priority : null,
    p_notes: notes !== (finding.finding_notes ?? "") ? notes : null,
    p_assigned_to: assignee !== (finding.assigned_to ?? "") ? assignee : null,
  };
  const fieldsChanged = Object.values(changes).some((value) => value !== null);
  const slaChanged = slaDueAt !== toLocalInput(finding.sla_due_at);

  // Only what was changed here is sent, so a teammate's edit isn't overwritten.
  const save = async () => {
    setSaving(true);
    setError(null);
    const supabase = createClient();
    let message: string | null = null;
    if (fieldsChanged) {
      const { data, error: saveError } = await supabase.rpc("update_findings_group", { p_group_id: finding.group_id, ...changes });
      message = saveError?.message ?? (data ? null : "Nothing was changed: you can only update findings from your own scans.");
    }
    if (!message && slaChanged) {
      const { error: slaError } = await supabase.rpc("set_finding_sla", {
        p_group_id: finding.group_id,
        p_due_at: slaDueAt ? new Date(slaDueAt).toISOString() : null,
      });
      message = slaError?.message ?? null;
    }

    setError(message);
    setSaving(false);
    if (!message) {
      if (onUpdated) onUpdated();
      onClose();
    }
  };

  const addComment = async () => {
    const findingId = finding.occurrences[0]?.id;
    if (!findingId || !comment.trim()) return;
    setCommentSaving(true);
    const { error: commentError } = await createClient().rpc("add_finding_comment", {
      p_finding_id: findingId,
      p_body: comment.trim(),
    });
    if (commentError) setError(commentError.message);
    else {
      setComment("");
      const { data } = await createClient().rpc("get_finding_comments", {
        p_group_id: finding.group_id,
      });
      setComments((data as typeof comments) ?? []);
    }
    setCommentSaving(false);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-label="Finding details"
      onClick={onClose}
    >
      <aside
        className="h-full w-full max-w-xl overflow-y-auto border-l border-white/10 bg-background p-6 shadow-2xl"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-white/5 pb-4">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">
              Finding
            </p>
            <h3 className="mt-1 text-lg font-semibold text-foreground">{finding.title}</h3>
            <p className="mt-1 text-xs text-muted-dim">
              {finding.cve_id ?? "No CVE"} · {finding.severity} · Status: {finding.status}
            </p>
          </div>
          <div className="flex shrink-0 gap-2">
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(asMarkdown(finding)).then(
                  () => { setCopied(true); setTimeout(() => setCopied(false), 2000); },
                  () => setError("The browser blocked copying."),
                );
              }}
              title="Copy this finding as Markdown for a report or ticket"
              className="rounded border border-white/10 px-2.5 py-1 text-xs text-muted hover:text-foreground"
            >
              {copied ? "Copied" : "Copy report"}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-white/10 px-2.5 py-1 text-xs text-muted hover:text-foreground"
            >
              Close
            </button>
          </div>
        </div>

        {/* Finding Metadata Grid */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2">
          <Detail label="Target Host IP" value={finding.host_ip} />
          <Detail label="Hostname" value={finding.host_hostname} />
          <Detail label="Target Domain" value={finding.target_domain ?? finding.target_name} />
          <Detail label="Affected URL" value={finding.affected_url} />
          <Detail label="CVSS Score" value={finding.cvss?.toString()} />
          <Detail label="CWE Reference" value={finding.cwe} />
          <Detail label="First Seen" value={<LocalTime value={finding.first_seen_at} />} />
          <Detail label="Last Seen" value={<LocalTime value={finding.last_seen_at} />} />
        </div>

        <DetailBlock label="Vulnerability Evidence" value={finding.evidence} />
        <DetailBlock label="Remediation Guidance" value={finding.remediation} />

        {/* Lifecycle & Assignment Actions */}
        <section className="mt-6 rounded-lg border border-white/5 bg-surface/50 p-4 space-y-3">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-dim">
            Triage
          </h4>
          <div className="grid gap-2 sm:grid-cols-2">
            <div>
              <label className="text-[10px] uppercase tracking-wider text-muted-dim">Status</label>
              <select
                value={status}
                onChange={(event) => setStatus(event.target.value)}
                className="mt-1 w-full rounded border border-white/10 bg-background px-2 py-1.5 text-xs"
              >
                {STATUSES.map((value) => <option key={value}>{value}</option>)}
              </select>
            </div>

            <div>
              <label className="text-[10px] uppercase tracking-wider text-muted-dim">Priority</label>
              <select
                value={priority}
                onChange={(event) => setPriority(event.target.value)}
                className="mt-1 w-full rounded border border-white/10 bg-background px-2 py-1.5 text-xs"
              >
                {PRIORITIES.map((value) => <option key={value}>{value}</option>)}
              </select>
            </div>

            <div>
              <label className="text-[10px] uppercase tracking-wider text-muted-dim">Assignee</label>
              <select
                value={assignee}
                onChange={(event) => setAssignee(event.target.value)}
                className="mt-1 w-full rounded border border-white/10 bg-background px-2 py-1.5 text-xs"
              >
                <option value="">Unassigned</option>
                {teamMembers.map((m) => (
                  <option key={m.email} value={m.email}>
                    {m.display_name} ({m.email})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-[10px] uppercase tracking-wider text-muted-dim">Fix due by</label>
              <input
                type="datetime-local"
                value={slaDueAt}
                onChange={(event) => setSlaDueAt(event.target.value)}
                className="mt-1 w-full rounded border border-white/10 bg-background px-2 py-1.5 text-xs"
              />
            </div>
          </div>

          <div>
            <label className="text-[10px] uppercase tracking-wider text-muted-dim">Investigation Notes</label>
            <textarea
              value={notes}
              onChange={(event) => setNotes(event.target.value)}
              placeholder="Add internal notes on root cause or remediation steps..."
              rows={2}
              className="mt-1 w-full rounded border border-white/10 bg-background p-2 text-xs"
            />
          </div>

          {error && <p className="text-xs text-rose-300">{error}</p>}

          <button
            type="button"
            disabled={saving || (!fieldsChanged && !slaChanged)}
            onClick={() => void save()}
            className="rounded bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:bg-accent/90 disabled:opacity-40"
          >
            {saving ? "Saving Changes..." : "Save Changes"}
          </button>
        </section>

        {/* Team Collaboration Comments */}
        <section className="mt-6 space-y-3">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-dim">
            Team Activity &amp; Comments
          </h4>
          <textarea
            value={comment}
            onChange={(event) => setComment(event.target.value)}
            rows={2}
            placeholder="Add an investigation comment or finding note..."
            className="w-full rounded border border-white/10 bg-background p-2 text-xs"
          />
          <button
            type="button"
            disabled={commentSaving || !comment.trim()}
            onClick={() => void addComment()}
            className="rounded border border-accent/20 px-3 py-1.5 text-xs text-accent hover:bg-accent/10 disabled:opacity-40"
          >
            {commentSaving ? "Posting..." : "Post Comment"}
          </button>

          <div className="mt-3 space-y-2 text-xs">
            {commentsLoading ? (
              <p className="text-muted-dim">Loading discussion...</p>
            ) : comments.length ? (
              comments.map((item) => (
                <div key={item.id} className="rounded border border-white/5 bg-background/30 p-2.5">
                  <p className="text-muted leading-relaxed">{item.body}</p>
                  <p className="mt-1.5 text-[10px] text-muted-dim">
                    {item.author_email ?? "Team member"} · <LocalTime value={item.created_at} />
                  </p>
                </div>
              ))
            ) : (
              <p className="text-muted-dim">No comments recorded yet.</p>
            )}
          </div>
        </section>

        {/* Associated Ports & Services */}
        <section className="mt-6 border-t border-white/5 pt-4">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-dim">
            Host Ports &amp; Detected Services
          </h4>
          <div className="mt-2 space-y-1 text-xs text-muted">
            {finding.host_ports && finding.host_ports.length ? (
              finding.host_ports.map((port) => (
                <div
                  key={`${port.port}-${port.protocol}`}
                  className="flex items-center justify-between rounded border border-white/5 bg-background/20 px-2 py-1"
                >
                  <span className="font-mono">
                    {port.port}/{port.protocol}
                  </span>
                  <span>{port.service ?? "unknown service"}</span>
                  <span className="text-muted-dim">
                    {port.product} {port.version}
                  </span>
                </div>
              ))
            ) : (
              <p className="text-muted-dim">No open port telemetry recorded for this host.</p>
            )}
          </div>
        </section>
      </aside>
    </div>
  );
}

function Detail({ label, value }: { label: string; value?: ReactNode }) {
  return (
    <div className="rounded border border-white/5 bg-background/20 p-2.5">
      <p className="text-[10px] uppercase tracking-wider text-muted-dim">{label}</p>
      <p className="mt-0.5 truncate text-xs font-medium text-foreground">{value || "—"}</p>
    </div>
  );
}

function DetailBlock({ label, value }: { label: string; value?: string | null }) {
  if (!value) return null;
  return (
    <div className="mt-4 rounded border border-white/5 bg-background/20 p-3">
      <p className="text-[10px] uppercase tracking-wider text-muted-dim">{label}</p>
      <pre className="mt-1.5 whitespace-pre-wrap break-words font-mono text-[11px] text-muted">
        {value}
      </pre>
    </div>
  );
}
