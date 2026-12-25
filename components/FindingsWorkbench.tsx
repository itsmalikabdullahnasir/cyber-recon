"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { downloadFile, toCsv } from "@/lib/csv";
import type { Scan } from "@/lib/types";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { BulkBar } from "@/components/findings/BulkBar";
import { ExportMenu, type ExportFormat, type ExportScope } from "@/components/findings/ExportMenu";
import { FindingDetail } from "@/components/findings/FindingDetail";
import { activeFilters, FindingFilters } from "@/components/findings/FindingFilters";
import { FindingsTable } from "@/components/findings/FindingsTable";
import { NO_FILTERS, type Filters, type FindingGroup, type TeamMember } from "@/components/findings/types";

const PAGE_SIZE = 25;
const EXPORT_PAGE = 5000; // the most the database returns per request

function downloadRows(rows: FindingGroup[], format: ExportFormat, filename = "recon-findings") {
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

/** The filters as both list functions in the database expect them. */
function filterParams(filters: Filters) {
  const value = (choice: string) => (choice === "All" ? null : choice);
  return {
    p_search: filters.query || null,
    p_severity: value(filters.severity),
    p_unresolved_only: filters.unresolvedOnly,
    p_status: value(filters.status),
    p_priority: value(filters.priority),
    p_recurrence: value(filters.recurrence),
    p_assignee: value(filters.assignee),
  };
}

export function FindingsWorkbench({ initialSearch = "" }: { initialSearch?: string }) {
  const [filters, setFilters] = useState<Filters>({ ...NO_FILTERS, query: initialSearch });
  const [page, setPage] = useState(1);
  const [rows, setRows] = useState<FindingGroup[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [opened, setOpened] = useState<FindingGroup | null>(null);
  const [members, setMembers] = useState<TeamMember[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ text: string; canRetry?: boolean } | null>(null);
  const [exported, setExported] = useState<number | null>(null);
  const [scanFinished, setScanFinished] = useState(false);

  // Fetch team members list for assignments
  useEffect(() => {
    let active = true;
    void createClient()
      .rpc("get_team_members")
      .then(({ data }) => {
        if (active && Array.isArray(data)) setMembers(data as TeamMember[]);
      });
    return () => {
      active = false;
    };
  }, []);

  const loadId = useRef(0);
  const load = useCallback(async () => {
    const id = ++loadId.current;
    setLoading(true);
    setError(null);
    setScanFinished(false);
    const { data, error: rpcError } = await createClient().rpc("get_findings_groups", {
      ...filterParams(filters),
      p_sort: filters.sort,
      p_page: page,
      p_page_size: PAGE_SIZE,
    });
    // A newer search has started; ignore this older answer.
    if (id !== loadId.current) return;
    if (rpcError || !data) {
      setError({ text: `Could not load findings${rpcError ? `: ${rpcError.message}` : "."}`, canRetry: true });
    } else {
      const result = data as { rows?: FindingGroup[]; total?: number };
      setRows(result.rows ?? []);
      setTotal(result.total ?? 0);
      setSelected(new Set());
    }
    setLoading(false);
  }, [page, filters]);

  useEffect(() => {
    const timer = setTimeout(() => void load(), 250);
    return () => clearTimeout(timer);
  }, [load]);

  // A finished scan may have added findings.
  useEffect(() => {
    const supabase = createClient();
    const statuses = new Map<string, string>();
    // Opening another search from a link starts this component again before the old channel has
    // closed. Under one fixed name it would be handed that closing channel and hear nothing.
    const channel = supabase
      .channel(`findings-live:${Date.now()}`)
      .on("postgres_changes", { event: "*", schema: "public", table: "scans" }, (payload) => {
        const scan = payload.new as Scan;
        if (!scan?.id) return;
        if (scan.status === "done" && statuses.get(scan.id) !== "done") setScanFinished(true);
        statuses.set(scan.id, scan.status);
      })
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, []);

  // Load them, unless that would drop someone's selection or change what they have open. Then offer them.
  const inUse = selected.size > 0 || opened !== null;
  useEffect(() => {
    if (!scanFinished || inUse) return;
    const timer = setTimeout(() => void load(), 1500);
    return () => clearTimeout(timer);
  }, [scanFinished, inUse, load]);

  const changeFilters = (change: Partial<Filters>) => {
    setFilters((current) => ({ ...current, ...change }));
    setPage(1);
  };
  const clearFilters = () => changeFilters({ ...NO_FILTERS, sort: filters.sort });

  const exportAll = async (format: ExportFormat) => {
    setError(null);
    setExported(0);
    const supabase = createClient();
    // Keyed by group, in case a running scan moves a finding to a later page.
    const found = new Map<string, FindingGroup>();
    try {
      for (let offset = 0; ; offset += EXPORT_PAGE) {
        const { data, error: exportError } = await supabase.rpc("get_findings_export", {
          ...filterParams(filters),
          p_offset: offset,
          p_limit: EXPORT_PAGE,
        });
        if (exportError) {
          setError({ text: `Export failed: ${exportError.message}` });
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

  const exportFindings = (scope: ExportScope, format: ExportFormat) => {
    if (scope === "all") void exportAll(format);
    else if (scope === "page") downloadRows(rows, format);
    else {
      const chosen = rows.filter((row) => selected.has(row.group_id));
      if (chosen.length) downloadRows(chosen, format, `recon-findings-selected-${chosen.length}`);
    }
  };

  const closeDetail = useCallback(() => setOpened(null), []);
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="flex flex-col gap-4">
      <FindingFilters filters={filters} members={members} onChange={changeFilters} onClear={clearFilters} />

      <Card id="workbench">
        <CardHeader
          icon="findings"
          title="Results"
          sub={rows.length ? `${rows.length} of ${total.toLocaleString()} that match` : loading ? "Loading findings" : "No matches"}
          className="relative"
          action={
            <>
              <span role="status">
                {scanFinished && inUse && (
                  <button type="button" onClick={() => void load()} className="btn btn-sm animate-fade-in border-accent/45 text-accent">
                    <Icon name="refresh" size={13} /> A scan finished. Load new findings
                  </button>
                )}
              </span>
              <ExportMenu selected={selected.size} onPage={rows.length} total={total} loading={loading} exported={exported} onExport={exportFindings} />
            </>
          }
        />

        {error && (
          <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
            {error.text}
            {error.canRetry && <button type="button" onClick={() => void load()} className="btn btn-sm">Try again</button>}
          </p>
        )}

        <div aria-busy={loading} className={`mt-3 transition-opacity ${loading && rows.length ? "opacity-60" : ""}`}>
          {rows.length > 0 ? (
            <FindingsTable rows={rows} selected={selected} onSelect={setSelected} onOpen={setOpened} />
          ) : loading ? (
            <p className="py-14 text-center text-sm text-muted">Loading findings</p>
          ) : !error && (
            <Empty
              icon="shield"
              title="No findings match these filters"
              action={activeFilters(filters, members).length > 0 && <button type="button" onClick={clearFilters} className="btn btn-sm">Clear filters</button>}
            >
              Change or clear a filter to see more. Finished scans add what they find here.
            </Empty>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-xs text-muted">
          <span className="tabular-nums">Page {page.toLocaleString()} of {totalPages.toLocaleString()} ({total.toLocaleString()} {total === 1 ? "finding" : "findings"})</span>
          <div className="flex gap-2">
            <button type="button" disabled={page <= 1 || loading} onClick={() => setPage((value) => value - 1)} className="btn btn-sm">
              <Icon name="chevron-left" size={13} /> Previous
            </button>
            <button type="button" disabled={page >= totalPages || loading} onClick={() => setPage((value) => value + 1)} className="btn btn-sm">
              Next <Icon name="chevron-right" size={13} />
            </button>
          </div>
        </div>

        {selected.size > 0 && (
          <BulkBar groupIds={[...selected]} members={members} onChanged={load} onClear={() => setSelected(new Set())} />
        )}
      </Card>

      {opened && <FindingDetail key={opened.group_id} finding={opened} members={members} onClose={closeDetail} onUpdated={() => void load()} />}
    </div>
  );
}
