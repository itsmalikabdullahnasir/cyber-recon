import type { Activity, Finding, Host, Scan, Target, TargetStats } from "@/lib/types";

export type ActivityPoint = { date: string; queued: number; running: number; done: number; failed: number };
export type QueueCounts = { queued: number; running: number; done: number; failed: number };
export type MetricKey = "targets" | "hosts" | "liveHosts" | "findings" | "criticalFindings" | "scans" | "activeScans";
export type Totals = Record<MetricKey, number | null> & { severity: Record<string, number | null> };
export type CountErrors = Record<MetricKey, string | null> & { severity: Record<string, string | null> };

/** Everything the dashboard, scans and targets pages start from. */
export type DashboardInitial = {
  targets: Target[];
  hosts: Host[];
  findings: Finding[];
  activities: Activity[];
  scans: Scan[];
  runningScan: Scan | null;
  runningScanError: string | null;
  queue: QueueCounts;
  totals: Totals;
  countErrors: CountErrors;
  scanSeries: number[];
  scanActivity: ActivityPoint[];
  scanActivity24h: ActivityPoint[];
  targetStats: TargetStats[];
  /** Set when the page could not load all of its data. */
  error: string | null;
};

/** What the get_dashboard_data() database function returns. */
export type DashboardData = {
  targets: Target[];
  hosts: Host[];
  findings: Finding[];
  activities: Activity[];
  scans: Scan[];
  running_scan: Scan | null;
  queue: QueueCounts | null;
  scan_series: number[];
  scan_activity?: ActivityPoint[];
  scan_activity_24h?: ActivityPoint[];
  totals: {
    targets: number;
    hosts: number;
    live_hosts: number;
    findings: number;
    critical_findings: number;
    scans: number;
    active_scans: number;
    severity: Record<string, number>;
  };
};

export const NO_COUNT_ERRORS: CountErrors = {
  targets: null, hosts: null, liveHosts: null, findings: null,
  criticalFindings: null, scans: null, activeScans: null,
  severity: { Critical: null, High: null, Medium: null, Low: null, Info: null },
};

export function totalsFrom(totals: DashboardData["totals"]): Totals {
  return {
    targets: totals.targets,
    hosts: totals.hosts,
    liveHosts: totals.live_hosts,
    findings: totals.findings,
    criticalFindings: totals.critical_findings,
    scans: totals.scans,
    activeScans: totals.active_scans,
    severity: {
      Critical: totals.severity.Critical ?? null,
      High: totals.severity.High ?? null,
      Medium: totals.severity.Medium ?? null,
      Low: totals.severity.Low ?? null,
      Info: totals.severity.Info ?? null,
    },
  };
}

/** Older versions of the database function don't return the queue. */
export function queueFrom(dashboard: Pick<DashboardData, "queue" | "running_scan" | "totals">): QueueCounts {
  return dashboard.queue ?? {
    queued: Math.max(0, dashboard.totals.active_scans - (dashboard.running_scan ? 1 : 0)),
    running: dashboard.running_scan ? 1 : 0,
    done: 0,
    failed: 0,
  };
}
