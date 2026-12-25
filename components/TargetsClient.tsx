"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { FilterChips } from "@/components/FilterChips";
import { LiveToasts } from "@/components/LiveToasts";
import { SearchBar } from "@/components/SearchBar";
import { TargetCard } from "@/components/TargetCard";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { RefreshStatus } from "@/components/dashboard/RefreshStatus";
import { TimeAgo } from "@/components/LocalTime";
import type { DashboardInitial } from "@/lib/dashboardShape";
import { groupBy, useDashboard } from "@/lib/useDashboard";

const RISK_FROM = { All: 0, Critical: 80, High: 60, Medium: 40, Low: 20 };
type Risk = keyof typeof RISK_FROM;
const SORTS = { risk: "Riskiest first", newest: "Newest first", name: "Name" };
type Sort = keyof typeof SORTS;
const PAGE = 24;
const SCAN_PAGE = 10;

export function TargetsClient({ initial }: { initial: DashboardInitial }) {
  const live = useDashboard(initial);
  const { targets, statsById, hosts, findings, scans } = live;
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("All");
  const [risk, setRisk] = useState<Risk>("All");
  const [sort, setSort] = useState<Sort>("risk");
  const [visible, setVisible] = useState(PAGE);
  const [visibleScans, setVisibleScans] = useState(SCAN_PAGE);

  const categories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const target of targets) counts.set(target.category, (counts.get(target.category) ?? 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1]).map(([cat, count]) => ({ cat, count }));
  }, [targets]);

  const hostsByTarget = useMemo(() => groupBy(hosts, (host) => host.target_id), [hosts]);
  const findingsByTarget = useMemo(() => groupBy(findings, (finding) => finding.target_id), [findings]);
  const scansByTarget = useMemo(() => groupBy(scans, (scan) => scan.target_id), [scans]);
  const q = search.trim().toLowerCase();

  const filtered = useMemo(() => {
    const has = (...values: (string | null | undefined)[]) => values.some((value) => value?.toLowerCase().includes(q));
    return targets.filter((target) => {
      const score = statsById.get(target.id)?.risk_score ?? 0;
      if (filter === "High risk" ? score < 60 : filter !== "All" && target.category !== filter) return false;
      if (score < RISK_FROM[risk]) return false;
      if (!q || has(target.name, target.domain, target.ip_range)) return true;
      return (hostsByTarget.get(target.id) ?? []).some((host) => has(host.ip, host.hostname))
        || (findingsByTarget.get(target.id) ?? []).some((finding) => has(finding.title, finding.cve_id))
        || (scansByTarget.get(target.id) ?? []).some((scan) => has(`${scan.input} ${scan.mode} ${scan.status}`));
    }).sort((a, b) => {
      if (sort === "newest") return b.created_at.localeCompare(a.created_at);
      const urgent = (id: string) => (statsById.get(id)?.critical ?? 0) * 1000 + (statsById.get(id)?.high ?? 0);
      const byRisk = sort === "risk" ? (statsById.get(b.id)?.risk_score ?? 0) - (statsById.get(a.id)?.risk_score ?? 0) || urgent(b.id) - urgent(a.id) : 0;
      return byRisk || a.name.localeCompare(b.name);
    });
  }, [targets, filter, risk, q, hostsByTarget, findingsByTarget, scansByTarget, statsById, sort]);

  // Scans run from the console belong to no target, so a search shows them separately.
  const matchingScans = useMemo(
    () => (q ? scans.filter((scan) => `${scan.input} ${scan.mode} ${scan.status} ${scan.requested_by_email ?? ""}`.toLowerCase().includes(q)) : []),
    [scans, q],
  );

  const reset = () => {
    setVisible(PAGE);
    setVisibleScans(SCAN_PAGE);
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <div className="flex flex-wrap items-center gap-3">
          <SearchBar value={search} onChange={(value) => { setSearch(value); reset(); }} placeholder="Search targets, IPs, findings" />
          <select value={risk} onChange={(event) => { setRisk(event.target.value as Risk); reset(); }} aria-label="Lowest risk to show" className="field field-sm min-h-10 w-auto max-sm:flex-1">
            <option value="All">Any risk</option>
            <option value="Critical">Critical</option>
            <option value="High">High and up</option>
            <option value="Medium">Medium and up</option>
            <option value="Low">Low and up</option>
          </select>
          <select value={sort} onChange={(event) => { setSort(event.target.value as Sort); reset(); }} aria-label="Sort targets" className="field field-sm min-h-10 w-auto max-sm:flex-1">
            {Object.entries(SORTS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
          <span className="text-xs text-muted">{filtered.length} of {targets.length} targets</span>
          <Link href="/targets/new" className="btn btn-accent ml-auto min-h-10 max-sm:ml-0 max-sm:w-full"><Icon name="plus" size={15} strokeWidth={2.2} /> Add target</Link>
        </div>
        <div className="mt-4">
          <FilterChips categories={categories} active={filter} onSelect={(value) => { setFilter(value); reset(); }} />
        </div>
      </Card>

      {filtered.length > 0 ? (
        <div className="grid gap-4 sm:grid-cols-2 2xl:grid-cols-3">
          {filtered.slice(0, visible).map((target) => <TargetCard key={target.id} target={target} stats={statsById.get(target.id)} />)}
        </div>
      ) : (
        <Card>
          <Empty
            icon="target"
            title={targets.length ? "No targets match" : "No targets yet"}
            action={targets.length
              ? <button type="button" onClick={() => { setSearch(""); setFilter("All"); setRisk("All"); reset(); }} className="btn min-h-10">Clear filters</button>
              : <Link href="/targets/new" className="btn btn-accent min-h-10">Add a target</Link>}
          >
            {targets.length ? "Try another search, or show every risk level." : "A target is one organisation or system you test. Its names, scans and findings are kept together."}
          </Empty>
        </Card>
      )}
      {filtered.length > visible && (
        <button type="button" onClick={() => setVisible((count) => count + PAGE)} className="btn mx-auto min-h-10">Show {Math.min(PAGE, filtered.length - visible)} more</button>
      )}

      {matchingScans.length > 0 && (
        <Card>
          <CardHeader icon="scan" title="Matching scans" sub={`${Math.min(visibleScans, matchingScans.length)} of ${matchingScans.length} recent scans that match “${search.trim()}”`} />
          <ul className="mt-3 divide-y divide-border">
            {matchingScans.slice(0, visibleScans).map((scan) => (
              <li key={scan.id}>
                <Link href={`/scans/${scan.id}`} className="-mx-2 flex min-h-11 items-center gap-3 rounded-xl px-2 py-2.5 hover:bg-tint">
                  <ScanStatusIcon status={scan.status} />
                  <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{scan.input}</span>
                  <span className="text-xs text-muted"><TimeAgo value={scan.created_at} /></span>
                </Link>
              </li>
            ))}
          </ul>
          {matchingScans.length > visibleScans && (
            <button type="button" onClick={() => setVisibleScans((count) => count + SCAN_PAGE)} className="btn mx-auto mt-3 flex min-h-10">Show more scans</button>
          )}
        </Card>
      )}
      <RefreshStatus error={live.dataError} lastUpdated={live.lastUpdated} refreshing={live.refreshing} onRefresh={live.refresh} />
      <LiveToasts toasts={live.toasts} />
    </div>
  );
}
