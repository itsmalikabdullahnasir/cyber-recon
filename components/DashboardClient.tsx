"use client";

import { useMemo } from "react";
import { ActionDock } from "@/components/dashboard/ActionDock";
import { ActivityFeed } from "@/components/dashboard/ActivityFeed";
import { CalendarCard } from "@/components/dashboard/CalendarCard";
import { QueueCard } from "@/components/dashboard/QueueCard";
import { RecentScans } from "@/components/dashboard/RecentScans";
import { RiskMatrix } from "@/components/dashboard/RiskMatrix";
import { ScanBars } from "@/components/dashboard/ScanBars";
import { SeverityRing } from "@/components/dashboard/SeverityRing";
import { StatTile, fmt } from "@/components/dashboard/StatTile";
import { TopFindings } from "@/components/dashboard/TopFindings";
import { WorkerCard } from "@/components/dashboard/WorkerCard";
import { LiveToasts } from "@/components/LiveToasts";
import { LocalTime } from "@/components/LocalTime";
import type { DashboardInitial } from "@/lib/dashboardShape";
import { useDashboard } from "@/lib/useDashboard";

const WEIGHT: Record<string, number> = { Critical: 25, High: 15, Medium: 8, Low: 3, Info: 0 };

export function DashboardClient({ initial }: { initial: DashboardInitial }) {
  const live = useDashboard(initial);
  const { counts, countErrors, findings, queue } = live;

  const severity = useMemo(() => {
    const values = Object.values(counts.severity);
    // Older deployed dashboard RPCs can return null/zero aggregate fields even
    // while returning the latest findings list. Never render a misleading empty chart.
    if (findings.length > 0 && (values.some((value) => value === null) || values.every((value) => (value ?? 0) === 0))) {
      return findings.reduce<Record<string, number>>((result, finding) => {
        result[finding.severity] = (result[finding.severity] ?? 0) + 1;
        return result;
      }, { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 });
    }
    return counts.severity;
  }, [counts.severity, findings]);

  const totalFindings = counts.findings ?? (findings.length || null);
  const averageSeverity = useMemo(() => {
    if (!totalFindings) return 0;
    const score = Object.entries(severity).reduce((sum, [name, count]) => sum + (WEIGHT[name] ?? 0) * (count ?? 0), 0);
    return Math.min(100, Math.round((score / (totalFindings * 10)) * 100));
  }, [totalFindings, severity]);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <StatTile order={0} icon="target" label="Targets" href="/targets" value={counts.targets} error={countErrors.targets} onRetry={() => void live.retryMetric("targets")} strong={fmt(counts.hosts)} rest="hosts in all" />
        <StatTile order={1} icon="globe" label="Live hosts" href="/targets" value={counts.liveHosts} error={countErrors.liveHosts} onRetry={() => void live.retryMetric("liveHosts")}
          strong={counts.hosts && counts.liveHosts !== null ? `${Math.round((counts.liveHosts / counts.hosts) * 100)}%` : undefined} rest={counts.hosts ? "of known hosts answer" : "No hosts yet"} />
        <StatTile order={2} icon="findings" label="Findings" href="/findings" value={totalFindings} error={countErrors.findings} onRetry={() => void live.retryMetric("findings")}
          strong={counts.criticalFindings === null ? undefined : fmt(counts.criticalFindings)} rest={counts.criticalFindings === null ? "" : "critical or high"} />
        <StatTile order={3} icon="activity" label="Active scans" href="/scans" highlight live={queue.running > 0} value={counts.activeScans} error={countErrors.activeScans} onRetry={() => void live.retryMetric("activeScans")}
          strong={`${queue.running} running`} rest={`${fmt(queue.queued)} waiting`} />
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-[1.05fr_1.25fr_.9fr]">
        <CalendarCard order={4} activity={live.scanActivity} />
        <QueueCard order={5} running={live.runningScans} scans={live.scans} queue={queue} loading={live.runningScanLoading} error={live.runningScanError} onRetry={live.retryRunningScan} />
        <div className="grid md:col-span-2 xl:col-span-1">
          <WorkerCard order={6} activity={live.scanActivity} activity24h={live.scanActivity24h} />
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
        <RecentScans order={7} scans={live.scans} summaryById={live.summaryById} riskById={live.scanRiskById} nameById={live.targetNameById} />
        <SeverityRing order={8} score={averageSeverity} counts={severity} total={totalFindings} />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.45fr_1fr]">
        <TopFindings order={9} findings={findings} nameById={live.targetNameById} />
        <ActivityFeed order={10} activities={live.activities} />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_1.35fr]">
        <ScanBars order={11} activity={live.scanActivity} activity24h={live.scanActivity24h} allTime={counts.scans} />
        <RiskMatrix order={12} targets={live.targets} statsById={live.statsById} />
      </div>

      <ActionDock order={13} refreshing={live.refreshing} onRefresh={live.refresh} />
      <p className={`text-center text-xs ${live.dataError ? "text-danger" : "text-muted"}`}>
        {live.dataError ? `Could not refresh: ${live.dataError}` : live.lastUpdated ? <>Updated at <LocalTime value={live.lastUpdated} show="time" /></> : "Updates by itself while scans run"}
      </p>
      <LiveToasts toasts={live.toasts} />
    </div>
  );
}
