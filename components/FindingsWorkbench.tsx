"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { downloadFile, toCsv } from "@/lib/csv";
import { SEVERITY_ORDER, type Scan } from "@/lib/types";
import { CVE_ID } from "@/lib/cve";
import { Card, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { BulkBar } from "@/components/findings/BulkBar";
import { ExportMenu, type ExportFormat, type ExportScope } from "@/components/findings/ExportMenu";
import { FindingDetail } from "@/components/findings/FindingDetail";
import { activeFilters, ActiveFilters, MoreFilters } from "@/components/findings/FindingFilters";
import { FindingsTable } from "@/components/findings/FindingsTable";
import { titleOf, useTeamMembers } from "@/components/findings/parts";
import { loadAllFindings, loadFindings, messageOf, PAGE_SIZE, versionQuery } from "@/components/findings/queries";
import { filtersFrom, NO_FILTERS, paramsFrom, type Filters, type FindingRow, type View } from "@/components/findings/types";
import { pageFrom, useSearchDraft, useUrlState } from "@/components/findings/urlState";
import { VersionMatches } from "@/components/findings/VersionMatches";

const VIEWS: { id: View; label: string }[] = [
  { id: "attention", label: "Needs attention" },
  { id: "all", label: "All findings" },
  { id: "versions", label: "Version matches" },
];

function downloadRows(rows: FindingRow[], format: ExportFormat, filename = "recon-findings") {
  const values = rows.map((finding) => ({
    title: titleOf(finding),
    severity: finding.severity,
    status: finding.status,
    recheck: finding.verification ?? "unverified",
    source: finding.source,
    priority: finding.finding_priority ?? "None",
    assignee: finding.assigned_to ?? "Unassigned",
    due: finding.sla_due_at ?? "None",
    target: finding.targets?.name,
    ip: finding.hosts?.ip,
    hostname: finding.hosts?.hostname,
    url: finding.affected_url,
    cve: finding.cve_id,
    cvss: finding.cvss,
    times_seen: finding.occurrence_count ?? 1,
    first_seen: finding.first_seen_at ?? finding.created_at,
    last_seen: finding.last_seen_at ?? finding.created_at,
  }));
  if (format === "json") downloadFile(`${filename}.json`, JSON.stringify(values, null, 2), "application/json");
  else downloadFile(`${filename}.csv`, toCsv(Object.keys(values[0] ?? {}), values.map((row) => Object.values(row))), "text/csv");
}

type Loaded = { key: string; rows: FindingRow[]; total: number; error?: string };

/** The findings of every target, or of one. Everything that narrows the list lives in the address bar. */
export function FindingsWorkbench({ targetId }: { targetId?: string }) {
  const [params, setParams] = useUrlState();
  const filters = filtersFrom(params);
  const page = pageFrom(params.get("page"));
  const [tick, setTick] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [opened, setOpened] = useState<FindingRow | null>(null);
  const members = useTeamMembers();
  const [versions, setVersions] = useState<number | null>(null);
  const [showFilters, setShowFilters] = useState(false);
  const [exported, setExported] = useState<number | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [scanFinished, setScanFinished] = useState(false);

  const change = (part: Partial<Filters>, how?: "push") => setParams({ ...paramsFrom(part), page: null }, how);
  const [draft, setDraft] = useSearchDraft(filters.query, (query) => change({ query, view: filters.view }));
  const refresh = () => {
    setScanFinished(false);
    setTick((value) => value + 1);
  };

  useEffect(() => {
    let active = true;
    void versionQuery(createClient(), targetId, { count: "exact", head: true }).then(({ count }) => {
      if (active) setVersions(count);
    });
    return () => {
      active = false;
    };
  }, [targetId, tick]);

  const filterKey = JSON.stringify(filters);
  const key = JSON.stringify([filterKey, page, targetId, tick]);
  const loading = loaded?.key !== key;
  useEffect(() => {
    const wanted = JSON.parse(filterKey) as Filters;
    if (wanted.view === "versions") return;
    let active = true;
    loadFindings(createClient(), wanted, page, targetId).then(
      ({ rows, total, pastEnd }) => {
        if (!active) return;
        // The list got shorter than this page, for example because findings were closed.
        if (pastEnd && page > 1) {
          setParams({ page: null });
          return;
        }
        setLoaded({ key, rows, total });
        // Whatever is still listed stays selected.
        const ids = new Set(rows.map((row) => row.id));
        setSelected((current) => new Set([...current].filter((id) => ids.has(id))));
      },
      (error) => {
        if (active) setLoaded((current) => ({ key, rows: current?.rows ?? [], total: current?.total ?? 0, error: messageOf(error) }));
      },
    );
    return () => {
      active = false;
    };
    // setParams only touches the address bar; `key` covers everything that is read here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  // A finished scan may have added findings.
  useEffect(() => {
    const supabase = createClient();
    const statuses = new Map<string, string>();
    const channel = supabase
      .channel(`findings-live:${Date.now()}`)
      .on("postgres_changes", { event: "*", schema: "public", table: "scans", ...(targetId ? { filter: `target_id=eq.${targetId}` } : {}) }, (payload) => {
        const scan = payload.new as Scan;
        if (!scan?.id) return;
        if (scan.status === "done" && statuses.get(scan.id) !== "done") setScanFinished(true);
        statuses.set(scan.id, scan.status);
      })
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [targetId]);

  // Load them, unless that would change a list somebody is working on. Then offer them.
  const inUse = selected.size > 0 || opened !== null;
  useEffect(() => {
    if (!scanFinished || inUse) return;
    const timer = setTimeout(() => {
      setScanFinished(false);
      setTick((value) => value + 1);
    }, 1500);
    return () => clearTimeout(timer);
  }, [scanFinished, inUse]);

  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const active = activeFilters(filters, members);
  const clearFilters = () => change({ ...NO_FILTERS, sort: filters.sort, view: filters.view });

  const exportFindings = async (scope: ExportScope, format: ExportFormat) => {
    if (scope === "page") return downloadRows(rows, format);
    if (scope === "selected") return downloadRows(rows.filter((row) => selected.has(row.id)), format, `recon-findings-selected-${selected.size}`);
    setExportError(null);
    setExported(0);
    try {
      const everything = await loadAllFindings(createClient(), filters, targetId, setExported);
      everything.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.created_at.localeCompare(a.created_at));
      downloadRows(everything, format, "recon-findings-filtered");
    } catch (error) {
      setExportError(`Export failed: ${messageOf(error)}`);
    }
    setExported(null);
  };

  return (
    <>
      <Card id="workbench">
        <div className="relative flex flex-wrap items-center justify-between gap-3">
          <div role="group" aria-label="Which findings" className="seg max-w-full max-sm:flex-nowrap max-sm:justify-between max-sm:gap-0">
            {VIEWS.map(({ id, label }) => (
              <button key={id} type="button" aria-pressed={filters.view === id} data-active={filters.view === id} onClick={() => change({ ...NO_FILTERS, view: id }, "push")} className="seg-item min-h-10 max-sm:px-2 max-sm:text-xs">
                {label}
              </button>
            ))}
          </div>
          {filters.view !== "versions" && (
            <ExportMenu selected={selected.size} onPage={rows.length} total={total} loading={loading} exported={exported} onExport={(scope, format) => void exportFindings(scope, format)} />
          )}
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <label className="relative min-w-0 flex-1 basis-56">
            <span className="sr-only">Search findings</span>
            <Icon name="search" size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
            <input type="search" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder={targetId ? "Search by title, CVE, host or URL" : "Search by title, CVE, host, URL or target"} className="field min-h-10 w-full !pl-10" />
          </label>
          {filters.view === "all" && (
            <button type="button" aria-expanded={showFilters} aria-controls="more-filters" onClick={() => setShowFilters(!showFilters)} className="btn min-h-10">
              <Icon name="filter" size={14} /> Filters
            </button>
          )}
        </div>
        {filters.view === "all" && showFilters && <MoreFilters filters={filters} members={members} onChange={(part) => change({ ...part, view: "all" })} />}
        <ActiveFilters active={active} onChange={(part) => change({ ...part, view: filters.view })} onClear={clearFilters} />

        {scanFinished && inUse && (
          <p role="status" className="mt-4">
            <button type="button" onClick={refresh} className="btn btn-sm min-h-10 animate-fade-in border-accent/45 text-accent"><Icon name="refresh" size={13} /> A scan finished. Load new findings</button>
          </p>
        )}
        {exportError && <p role="alert" className="mt-4 text-[13px] text-danger">{exportError}</p>}

        {filters.view === "versions" ? (
          <VersionMatches query={filters.query} targetId={targetId} refresh={tick} onOpen={setOpened} onChanged={refresh} />
        ) : (
          <>
            {loaded?.error && !loading && (
              <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
                Could not load the findings: {loaded.error}
                <button type="button" onClick={refresh} className="btn btn-sm min-h-10">Try again</button>
              </p>
            )}
            <div aria-busy={loading} className={`mt-3 transition-opacity ${loading && rows.length ? "opacity-60" : ""}`}>
              {rows.length > 0 ? (
                <FindingsTable rows={rows} selected={selected} showTarget={!targetId} onSelect={setSelected} onOpen={setOpened} />
              ) : loading ? (
                <p className="py-14 text-center text-sm text-muted">Loading findings</p>
              ) : !loaded?.error && (
                CVE_ID.test(filters.query.trim().toUpperCase()) ? (
                  <Empty icon="search" title="No finding names this CVE" action={<Link href={`/cve/${filters.query.trim().toUpperCase()}`} className="btn min-h-10">Look it up</Link>}>See what it is and whether our scans look for it.</Empty>
                ) : active.length > 0 ? (
                  <Empty icon="search" title="No findings match" action={<button type="button" onClick={clearFilters} className="btn min-h-10">Clear filters</button>}>Change the search or remove a filter to see more.</Empty>
                ) : filters.view === "attention" ? (
                  <Empty icon="shield" title="Nothing needs your attention" action={<button type="button" onClick={() => change({ view: "all" }, "push")} className="btn min-h-10">See all findings</button>}>
                    No open finding is critical, high or confirmed. New ones from finished scans appear here.
                  </Empty>
                ) : (
                  <Empty icon="shield" title="No open findings">Scans add what they find here. Open Filters to include closed findings.</Empty>
                )
              )}
            </div>
            {pages > 1 && (
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-xs text-muted">
                <span className="tabular-nums">Page {page.toLocaleString()} of {pages.toLocaleString()} ({total.toLocaleString()} findings)</span>
                <div className="flex gap-2">
                  <button type="button" disabled={page <= 1 || loading} onClick={() => setParams({ page: page > 2 ? String(page - 1) : null })} className="btn btn-sm min-h-10"><Icon name="chevron-left" size={13} /> Previous</button>
                  <button type="button" disabled={page >= pages || loading} onClick={() => setParams({ page: String(page + 1) })} className="btn btn-sm min-h-10">Next <Icon name="chevron-right" size={13} /></button>
                </div>
              </div>
            )}
            {pages === 1 && total > 0 && <p className="mt-3 text-xs tabular-nums text-muted">{total} {total === 1 ? "finding" : "findings"}</p>}
            {filters.view === "attention" && !!versions && (
              <p className="mt-4 border-t border-border pt-3 text-xs text-muted">
                {versions.toLocaleString()} more {versions === 1 ? "is" : "are"} only a match on a version number, and not confirmed.{" "}
                <button type="button" onClick={() => change({ ...NO_FILTERS, view: "versions" }, "push")} className="min-h-10 text-accent hover:underline">See them by product</button>
              </p>
            )}
            {selected.size > 0 && (
              <BulkBar
                rows={rows.filter((row) => selected.has(row.id))}
                members={members}
                onChanged={async () => { setSelected(new Set()); refresh(); }}
                onClear={() => setSelected(new Set())}
              />
            )}
          </>
        )}
      </Card>

      {opened && <FindingDetail key={opened.id} finding={opened} members={members} onClose={() => setOpened(null)} onUpdated={refresh} />}
    </>
  );
}
