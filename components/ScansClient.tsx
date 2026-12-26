"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useMemo, useState } from "react";
import { DashboardQueue } from "@/components/DashboardQueue";
import { RefreshStatus } from "@/components/dashboard/RefreshStatus";
import { LiveToasts } from "@/components/LiveToasts";
import { SearchBar } from "@/components/SearchBar";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import type { DashboardInitial } from "@/lib/dashboardShape";
import { useDashboard } from "@/lib/useDashboard";

const ScanRow = dynamic(() => import("@/components/ScanRow").then((module) => module.ScanRow), {
  loading: () => <div className="h-24 animate-pulse rounded-2xl bg-inset" />,
});

/** The queue with its controls, then the latest scans with their results. */
export function ScansClient({ initial }: { initial: DashboardInitial }) {
  const live = useDashboard(initial);
  const { scans, scanRiskById, summaryById, findingsByScan, targetNameById } = live;
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState("date-desc");
  const [visible, setVisible] = useState(6);
  const assignTargets = useMemo(() => live.targets.map((target) => ({ id: target.id, name: target.name })), [live.targets]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const found = scans.filter((scan) => !q ||
      [scan.input, scan.mode, scan.status, scan.requested_by_email ?? "", targetNameById.get(scan.target_id) ?? ""].join(" ").toLowerCase().includes(q));
    const [key, direction] = sort.split("-");
    const sign = direction === "asc" ? 1 : -1;
    const findingCount = (id: string) => summaryById.get(id)?.finding_count ?? findingsByScan.get(id)?.length ?? 0;
    return found.sort((a, b) => sign * (
      key === "risk" ? (scanRiskById.get(a.id) ?? 0) - (scanRiskById.get(b.id) ?? 0)
        : key === "findings" ? findingCount(a.id) - findingCount(b.id)
          : key === "group" ? (targetNameById.get(a.target_id) ?? "").localeCompare(targetNameById.get(b.target_id) ?? "")
            : a.created_at.localeCompare(b.created_at)));
  }, [scans, search, sort, scanRiskById, findingsByScan, summaryById, targetNameById]);

  return (
    <div className="flex flex-col gap-4">
      <DashboardQueue queue={live.queue} scans={scans} onRefresh={live.refresh} />
      <RefreshStatus error={live.dataError} lastUpdated={live.lastUpdated} refreshing={live.refreshing} onRefresh={live.refresh} />

      <Card id="recent">
        <CardHeader
          icon="list-checks"
          title="Recent scans"
          sub={rows.length ? `${Math.min(visible, rows.length)} of ${rows.length}, select one to see what happened` : undefined}
          action={
            <>
              <SearchBar value={search} onChange={(value) => { setSearch(value); setVisible(6); }} placeholder="Search these scans" />
              <select value={sort} onChange={(event) => setSort(event.target.value)} aria-label="Sort scans" className="field field-sm min-h-10 w-auto max-sm:flex-1">
                <option value="date-desc">Newest first</option>
                <option value="date-asc">Oldest first</option>
                <option value="risk-desc">Riskiest first</option>
                <option value="risk-asc">Least risky first</option>
                <option value="findings-desc">Most findings</option>
                <option value="findings-asc">Fewest findings</option>
                <option value="group-asc">Target, A to Z</option>
                <option value="group-desc">Target, Z to A</option>
              </select>
              <Link href="/console" className="btn btn-accent min-h-10"><Icon name="plus" size={15} strokeWidth={2.2} /> New scan</Link>
            </>
          }
        />
        {rows.length === 0 ? (
          <Empty icon="scan" className="mt-5" title={search ? `No scans match “${search}”` : "No scans yet"} action={search ? undefined : <Link href="/console" className="btn btn-accent min-h-10">Start a scan</Link>}>
            {search ? "This searches the latest 40 scans." : "A scan finds names, servers and known problems. It takes a few minutes."}
          </Empty>
        ) : (
          <div className="mt-5 grid items-start gap-3 xl:grid-cols-2">
            {rows.slice(0, visible).map((scan) => (
              <ScanRow
                key={scan.id}
                scan={scan}
                assignTargets={assignTargets}
                scanHosts={live.hostsByScan.get(scan.id) ?? []}
                scanFindings={findingsByScan.get(scan.id) ?? []}
                scanSummary={summaryById.get(scan.id)}
              />
            ))}
          </div>
        )}
        {rows.length > visible && (
          <button type="button" onClick={() => setVisible((count) => count + 10)} className="btn mx-auto mt-5 flex min-h-10">Show more scans</button>
        )}
      </Card>
      <LiveToasts toasts={live.toasts} />
    </div>
  );
}
