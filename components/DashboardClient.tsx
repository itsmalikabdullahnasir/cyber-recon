"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { ActivityFeed } from "@/components/dashboard/ActivityFeed";
import { CalendarCard } from "@/components/dashboard/CalendarCard";
import { QueueCard } from "@/components/dashboard/QueueCard";
import { RecentScans } from "@/components/dashboard/RecentScans";
import { RefreshStatus } from "@/components/dashboard/RefreshStatus";
import { RiskMatrix } from "@/components/dashboard/RiskMatrix";
import { ScanBars } from "@/components/dashboard/ScanBars";
import { SeverityRing } from "@/components/dashboard/SeverityRing";
import { StatTile, fmt } from "@/components/dashboard/StatTile";
import { TopFindings } from "@/components/dashboard/TopFindings";
import { WorkerCard } from "@/components/dashboard/WorkerCard";
import { NextSteps } from "@/components/home/NextSteps";
import { StartScan } from "@/components/home/StartScan";
import { LiveToasts } from "@/components/LiveToasts";
import { Icon } from "@/components/ui/Icon";
import { loadAttention, type Attention } from "@/lib/attention";
import type { DashboardInitial } from "@/lib/dashboardShape";
import { createClient } from "@/lib/supabase/client";
import { useDashboard } from "@/lib/useDashboard";

const WEIGHT: Record<string, number> = { Critical: 25, High: 15, Medium: 8, Low: 3, Info: 0 };

/** Start something, see what needs you, see what is running. Charts are one click away. */
export function DashboardClient({ initial, initialAttention }: { initial: DashboardInitial; initialAttention: Attention }) {
  const live = useDashboard(initial);
  const { counts, countErrors, queue, lastUpdated } = live;
  const [attention, setAttention] = useState(initialAttention);
  const [showCharts, setShowCharts] = useState(false);

  // Every refresh of the page's numbers also refreshes the list of what needs a look.
  const latest = useRef<string | null>(null);
  useEffect(() => {
    if (!lastUpdated) return;
    latest.current = lastUpdated;
    void loadAttention(createClient()).then((next) => {
      if (latest.current === lastUpdated && next.count !== null) setAttention(next);
    });
  }, [lastUpdated]);

  const averageSeverity = useMemo(() => {
    if (!counts.findings) return 0;
    const score = Object.entries(counts.severity).reduce((sum, [name, count]) => sum + (WEIGHT[name] ?? 0) * (count ?? 0), 0);
    return Math.min(100, Math.round((score / (counts.findings * 10)) * 100));
  }, [counts]);

  return (
    <div className="flex flex-col gap-4">
      {live.dataError && (
        <div role="alert" className="flex flex-wrap items-center gap-3 rounded-2xl border border-danger/35 bg-danger/10 px-4 py-3 text-sm">
          <p className="min-w-0 flex-1 basis-64">
            <span className="font-medium text-danger">Some of this page could not be loaded.</span>{" "}
            <span className="text-muted [overflow-wrap:anywhere]">{live.dataError}</span>
          </p>
          <button type="button" onClick={live.refresh} disabled={live.refreshing} className="btn btn-sm">{live.refreshing ? "Trying…" : "Try again"}</button>
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[1.45fr_1fr]">
        <StartScan order={0} />
        <NextSteps order={1} attention={attention} scans={live.scans} queue={queue} />
      </div>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <StatTile order={2} icon="activity" label="Running" href="/scans" live={queue.running > 0} value={counts.activeScans} error={countErrors.activeScans} onRetry={() => void live.retryMetric("activeScans")}
          strong={`${fmt(queue.running)} now`} rest={`${fmt(queue.queued)} waiting`} />
        <StatTile order={3} icon="findings" label="Findings" href="/findings" value={counts.findings} error={countErrors.findings} onRetry={() => void live.retryMetric("findings")}
          strong={attention.count === null ? undefined : fmt(attention.count)} rest={attention.count === null ? "" : "serious and open"} />
        <StatTile order={4} icon="target" label="Targets" href="/targets" value={counts.targets} error={countErrors.targets} onRetry={() => void live.retryMetric("targets")} strong={fmt(counts.hosts)} rest="hosts in all" />
        <StatTile order={5} icon="globe" label="Live hosts" href="/targets" value={counts.liveHosts} error={countErrors.liveHosts} onRetry={() => void live.retryMetric("liveHosts")}
          strong={counts.hosts && counts.liveHosts !== null ? `${Math.round((counts.liveHosts / counts.hosts) * 100)}%` : undefined} rest={counts.hosts ? "of known hosts answer" : "No hosts yet"} />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_1.5fr]">
        <QueueCard order={6} running={live.runningScans} scans={live.scans} queue={queue} loading={live.runningScanLoading} error={live.runningScanError} onRetry={live.retryRunningScan} />
        <RecentScans order={7} scans={live.scans} summaryById={live.summaryById} riskById={live.scanRiskById} nameById={live.targetNameById} />
      </div>

      <TopFindings order={8} findings={attention.findings} nameById={live.targetNameById} />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <button type="button" aria-expanded={showCharts} aria-controls="charts" onClick={() => setShowCharts(!showCharts)} className="btn">
          <Icon name="bars" size={15} /> {showCharts ? "Hide charts" : "Show charts and activity"}
          <Icon name="chevron-down" size={14} className={`transition-transform ${showCharts ? "rotate-180" : ""}`} />
        </button>
        <RefreshStatus error={live.dataError} lastUpdated={lastUpdated} refreshing={live.refreshing} onRefresh={live.refresh} />
      </div>

      <div id="charts" hidden={!showCharts}>
        {showCharts && (
          <div className="flex flex-col gap-4">
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              <CalendarCard order={0} activity={live.scanActivity} />
              <SeverityRing order={1} score={averageSeverity} counts={counts.severity} total={counts.findings} />
              <div className="grid md:col-span-2 xl:col-span-1"><WorkerCard order={2} activity={live.scanActivity} activity24h={live.scanActivity24h} /></div>
            </div>
            <div className="grid gap-4 lg:grid-cols-[1fr_1.35fr]">
              <ScanBars order={3} activity={live.scanActivity} activity24h={live.scanActivity24h} allTime={counts.scans} />
              <RiskMatrix order={4} targets={live.targets} statsById={live.statsById} />
            </div>
            <ActivityFeed order={5} activities={live.activities} />
          </div>
        )}
      </div>
      <LiveToasts toasts={live.toasts} />
    </div>
  );
}
