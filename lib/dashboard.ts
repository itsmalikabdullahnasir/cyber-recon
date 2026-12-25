import { createClient } from "@/lib/supabase/server";
import { NO_COUNT_ERRORS, queueFrom, totalsFrom } from "@/lib/dashboardShape";
import type { DashboardData, DashboardInitial } from "@/lib/dashboardShape";
import type { TargetStats } from "@/lib/types";

const NOTHING: DashboardInitial = {
  targets: [], hosts: [], findings: [], activities: [], scans: [],
  runningScan: null, runningScanError: null,
  queue: { queued: 0, running: 0, done: 0, failed: 0 },
  totals: {
    targets: null, hosts: null, liveHosts: null, findings: null, criticalFindings: null, scans: null, activeScans: null,
    severity: { Critical: null, High: null, Medium: null, Low: null, Info: null },
  },
  countErrors: NO_COUNT_ERRORS,
  scanSeries: [], scanActivity: [], scanActivity24h: [], targetStats: [],
  error: null,
};

/** Row-level security applies to every query here, so nothing leaks if the user check fails. */
export async function loadDashboard(): Promise<DashboardInitial> {
  const supabase = await createClient();
  const [{ data, error }, stats] = await Promise.all([
    supabase.rpc("get_dashboard_data"),
    supabase.rpc("get_target_stats"),
  ]);
  if (error || !data) {
    // Say so on the page. Asking a struggling database more questions would make it worse.
    return { ...NOTHING, error: error?.message ?? "The database returned no data" };
  }
  const dashboard = data as DashboardData;
  return {
    targets: dashboard.targets ?? [],
    hosts: dashboard.hosts ?? [],
    findings: dashboard.findings ?? [],
    activities: dashboard.activities ?? [],
    scans: dashboard.scans ?? [],
    runningScan: dashboard.running_scan,
    runningScanError: null,
    queue: queueFrom(dashboard),
    totals: totalsFrom(dashboard.totals),
    countErrors: NO_COUNT_ERRORS,
    scanSeries: dashboard.scan_series ?? [],
    scanActivity: dashboard.scan_activity ?? [],
    scanActivity24h: dashboard.scan_activity_24h ?? [],
    targetStats: (stats.data as TargetStats[] | null) ?? [],
    error: stats.error ? `Risk scores could not be loaded (${stats.error.message})` : null,
  };
}
