import { createClient } from "@/lib/supabase/server";
import { NO_COUNT_ERRORS, queueFrom, totalsFrom } from "@/lib/dashboardShape";
import type { DashboardData, DashboardInitial } from "@/lib/dashboardShape";
import type { TargetStats } from "@/lib/types";


/** Row-level security applies to every query here, so nothing leaks if the user check fails. */
export async function loadDashboard(): Promise<DashboardInitial> {
  const supabase = await createClient();
  const [{ data: rpcData }, { data: targetStatsData }] = await Promise.all([
    supabase.rpc("get_dashboard_data"),
    supabase.rpc("get_target_stats"),
  ]);
  const targetStats = (targetStatsData as TargetStats[] | null) ?? [];

  if (rpcData) {
    const dashboard = rpcData as DashboardData;
    return {
      targets: dashboard.targets,
      hosts: dashboard.hosts,
      findings: dashboard.findings,
      activities: dashboard.activities,
      scans: dashboard.scans,
      runningScan: dashboard.running_scan,
      runningScanError: null,
      queue: queueFrom(dashboard),
      totals: totalsFrom(dashboard.totals),
      countErrors: NO_COUNT_ERRORS,
      scanSeries: dashboard.scan_series,
      scanActivity: dashboard.scan_activity ?? [],
      scanActivity24h: dashboard.scan_activity_24h ?? [],
      targetStats,
    };
  }

  // Only used when the dashboard function is missing from the database.
  const [
    { data: targets },
    targetCountResult,
    hostCountResult,
    findingCountResult,
    liveHostCountResult,
    criticalFindingCountResult,
    highFindingCountResult,
    scanCountResult,
    activeScanCountResult,
    queuedScanCountResult,
    runningScanCountResult,
    doneScanCountResult,
    failedScanCountResult,
    criticalCountResult,
    highCountResult,
    mediumCountResult,
    lowCountResult,
    infoCountResult,
    runningScanResult,
    hostsResult,
    findingsResult,
    activitiesResult,
    scansResult,
    scanActivityResult,
  ] = await Promise.all([
    supabase.from("targets").select("*").order("created_at", { ascending: false }).range(0, 199),
    supabase.from("targets").select("id", { count: "exact", head: true }).eq("is_console", false),
    supabase.from("hosts").select("id", { count: "exact", head: true }),
    supabase.from("findings").select("id", { count: "exact", head: true }),
    supabase.from("hosts").select("id", { count: "exact", head: true }).eq("status", "Live"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "Critical"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "High"),
    supabase.from("scans").select("id", { count: "exact", head: true }),
    supabase.from("scans").select("id", { count: "exact", head: true }).in("status", ["queued", "running"]),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("status", "queued"),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("status", "running"),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("status", "done"),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("status", "failed"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "Critical"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "High"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "Medium"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "Low"),
    supabase.from("findings").select("id", { count: "exact", head: true }).eq("severity", "Info"),
    supabase.from("scans").select("*").eq("status", "running").order("started_at", { ascending: false }).limit(1).maybeSingle(),
    supabase.from("hosts").select("*").range(0, 199),
    supabase.from("findings").select("*").order("created_at", { ascending: false }).range(0, 199),
    supabase.from("activities").select("*").order("created_at", { ascending: false }).limit(20),
    supabase.from("scans").select("*").order("created_at", { ascending: false }).range(0, 39),
    // Server-side time bounds keep this fallback query small when the RPC
    // migration has not been applied yet.
    supabase.from("scans").select("created_at").gte("created_at", new Date(Date.now() - 6 * 86400000).toISOString()),
  ]);

  const scanSeries = new Array(7).fill(0);
  const scanActivity = Array.from({ length: 30 }, (_, index) => {
    const date = new Date(Date.now() - (29 - index) * 86400000).toISOString().slice(0, 10);
    const dayScans = (scansResult.data ?? []).filter((scan) => scan.created_at.slice(0, 10) === date);
    return {
      date,
      queued: dayScans.filter((scan) => scan.status === "queued").length,
      running: dayScans.filter((scan) => scan.status === "running").length,
      done: dayScans.filter((scan) => scan.status === "done").length,
      failed: dayScans.filter((scan) => scan.status === "failed").length,
    };
  });
  const scanActivity24h = Array.from({ length: 24 }, (_, index) => {
    const hour = new Date(Date.now() - (23 - index) * 3600000);
    const key = hour.toISOString().slice(0, 13);
    const hourScans = (scansResult.data ?? []).filter((scan) => scan.created_at.slice(0, 13) === key);
    return {
      date: hour.toISOString(),
      queued: hourScans.filter((scan) => scan.status === "queued").length,
      running: hourScans.filter((scan) => scan.status === "running").length,
      done: hourScans.filter((scan) => scan.status === "done").length,
      failed: hourScans.filter((scan) => scan.status === "failed").length,
    };
  });
  const now = Date.now();
  for (const scan of scanActivityResult.data ?? []) {
    const age = Math.floor((now - new Date(scan.created_at).getTime()) / 86400000);
    if (age >= 0 && age < 7) scanSeries[6 - age]++;
  }

  return {
    targets: targets ?? [],
    hosts: hostsResult.data ?? [],
    findings: findingsResult.data ?? [],
    activities: activitiesResult.data ?? [],
    scans: scansResult.data ?? [],
    runningScan: runningScanResult.data,
    runningScanError: runningScanResult.error?.message ?? null,
    queue: {
      queued: queuedScanCountResult.count ?? 0,
      running: runningScanCountResult.count ?? 0,
      done: doneScanCountResult.count ?? 0,
      failed: failedScanCountResult.count ?? 0,
    },
    totals: {
      targets: targetCountResult.count,
      hosts: hostCountResult.count,
      liveHosts: liveHostCountResult.count,
      findings: findingCountResult.count,
      criticalFindings: criticalFindingCountResult.error || highFindingCountResult.error
        ? null
        : (criticalFindingCountResult.count ?? 0) + (highFindingCountResult.count ?? 0),
      scans: scanCountResult.count,
      activeScans: activeScanCountResult.count,
      severity: {
        Critical: criticalCountResult.count,
        High: highCountResult.count,
        Medium: mediumCountResult.count,
        Low: lowCountResult.count,
        Info: infoCountResult.count,
      },
    },
    countErrors: {
      targets: targetCountResult.error?.message ?? null,
      hosts: hostCountResult.error?.message ?? null,
      liveHosts: liveHostCountResult.error?.message ?? null,
      findings: findingCountResult.error?.message ?? null,
      criticalFindings: criticalFindingCountResult.error?.message ?? highFindingCountResult.error?.message ?? null,
      scans: scanCountResult.error?.message ?? null,
      activeScans: activeScanCountResult.error?.message ?? null,
      severity: {
        Critical: criticalCountResult.error?.message ?? null,
        High: highCountResult.error?.message ?? null,
        Medium: mediumCountResult.error?.message ?? null,
        Low: lowCountResult.error?.message ?? null,
        Info: infoCountResult.error?.message ?? null,
      },
    },
    scanSeries,
    scanActivity,
    scanActivity24h,
    targetStats,
  };
}
