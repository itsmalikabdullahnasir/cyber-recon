"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { NO_COUNT_ERRORS, queueFrom, totalsFrom } from "@/lib/dashboardShape";
import type { DashboardData, DashboardInitial, MetricKey } from "@/lib/dashboardShape";
import { scanRiskScore } from "@/lib/risk";
import type { Finding, Scan, TargetStats } from "@/lib/types";

export type ScanSummary = {
  scan_id: string;
  finding_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  host_count: number;
  live_count: number;
  risk_score: number;
};
type ScanLifecycle = {
  scan_id: string;
  lifecycle_status: string;
  last_stage_at: string | null;
  total_stages: number;
  completed_stages: number;
  queue_position: number | null;
};
export type Toast = { id: string; text: string; kind: "ok" | "err" };

/** Changes when a scan moves on, not when the worker only reports that it is alive. */
const progressKey = (scan: Scan) => `${scan.status}:${scan.stage ?? ""}:${scan.priority ?? 0}`;

function withLifecycle(scans: Scan[], lifecycle: ScanLifecycle[]) {
  const byId = new Map(lifecycle.map((item) => [item.scan_id, item]));
  return scans.map((scan) => ({ ...scan, ...(byId.get(scan.id) ?? {}) }));
}

/** Starts from the server's data and keeps it current while scans run. */
export function useDashboard(initial: DashboardInitial) {
  const [targetsAll, setTargetsAll] = useState(initial.targets);
  const [hosts, setHosts] = useState(initial.hosts);
  const [findings, setFindings] = useState<Finding[]>(initial.findings);
  const [findingsRevision, setFindingsRevision] = useState(0);
  const [activities, setActivities] = useState(initial.activities);
  const [targetStats, setTargetStats] = useState(initial.targetStats);
  const [scans, setScans] = useState<Scan[]>(initial.scans);
  const [scanSummaries, setScanSummaries] = useState<ScanSummary[]>([]);
  const [runningScan, setRunningScan] = useState<Scan | null>(initial.runningScan);
  const [runningScanError, setRunningScanError] = useState(initial.runningScanError);
  const [runningScanLoading, setRunningScanLoading] = useState(false);
  const [queue, setQueue] = useState(initial.queue);
  const [counts, setCounts] = useState(initial.totals);
  const [countErrors, setCountErrors] = useState(initial.countErrors);
  const [scanSeries, setScanSeries] = useState(initial.scanSeries);
  const [scanActivity, setScanActivity] = useState(initial.scanActivity);
  const [scanActivity24h, setScanActivity24h] = useState(initial.scanActivity24h);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [dataError, setDataError] = useState<string | null>(initial.error);
  const [toasts, setToasts] = useState<Toast[]>([]);

  const scanStatus = useRef(new Map(initial.scans.map((scan) => [scan.id, progressKey(scan)])));
  const doneToasts = useRef(new Set(initial.scans.filter((scan) => scan.status === "done" || scan.status === "failed").map((scan) => scan.id)));
  const findingSnapshot = useRef(initial.findings.map((finding) => finding.id).join(","));
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshPending = useRef(false);
  const refreshRunning = useRef(false);
  const retryingMetric = useRef<MetricKey | null>(null);
  const activeScansRef = useRef(initial.queue.queued + initial.queue.running > 0);
  const scheduleRefreshRef = useRef<() => void>(() => {});

  function pushToast(kind: Toast["kind"], text: string) {
    const id = Math.random().toString(36).slice(2);
    setToasts((current) => [...current, { id, text, kind }].slice(-4));
    setTimeout(() => setToasts((current) => current.filter((toast) => toast.id !== id)), 6000);
  }

  const retryMetric = async (key: MetricKey) => {
    if (retryingMetric.current === key) return;
    retryingMetric.current = key;
    const supabase = createClient();
    const queries = {
      targets: supabase.from("targets").select("id", { count: "exact", head: true }).eq("is_console", false),
      hosts: supabase.from("hosts").select("id", { count: "exact", head: true }),
      liveHosts: supabase.from("hosts").select("id", { count: "exact", head: true }).eq("status", "Live"),
      findings: supabase.from("findings").select("id", { count: "exact", head: true }),
      criticalFindings: supabase.from("findings").select("id", { count: "exact", head: true }).in("severity", ["Critical", "High"]),
      scans: supabase.from("scans").select("id", { count: "exact", head: true }),
      activeScans: supabase.from("scans").select("id", { count: "exact", head: true }).in("status", ["queued", "running"]),
    };
    const result = await queries[key];
    setCounts((current) => ({ ...current, [key]: result.count }));
    setCountErrors((current) => ({ ...current, [key]: result.error?.message ?? null }));
    retryingMetric.current = null;
  };

  const retryRunningScan = () => {
    setRunningScanLoading(true);
    void createClient().from("scans").select("*").eq("status", "running").order("started_at", { ascending: false }).limit(1).maybeSingle()
      .then((result) => {
        setRunningScan(result.data);
        setRunningScanError(result.error?.message ?? null);
        setRunningScanLoading(false);
      });
  };

  // Live events are grouped (1.5 s); a click on Refresh runs straight away.
  const scheduleRefresh = (delay = 1500) => {
    refreshPending.current = true;
    // A hidden tab catches up when it is looked at again.
    if (document.visibilityState !== "visible") return;
    if (delay === 0) {
      setRefreshing(true);
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      refreshTimer.current = null;
    }
    // One refresh at a time, so an older answer can never replace a newer one.
    if (refreshTimer.current || refreshRunning.current) return;
    setRunningScanLoading(true);
    refreshTimer.current = setTimeout(async () => {
      refreshTimer.current = null;
      refreshPending.current = false;
      refreshRunning.current = true;
      const supabase = createClient();
      try {
        const [
          { data, error },
          { data: summaryData, error: summaryError },
          { data: lifecycleData, error: lifecycleError },
          { data: targetStatsData, error: targetStatsError },
        ] = await Promise.all([
          supabase.rpc("get_dashboard_data"),
          supabase.rpc("get_scan_summaries"),
          supabase.rpc("get_scan_lifecycle"),
          supabase.rpc("get_target_stats"),
        ]);
        if (error || !data) {
          const message = error?.message ?? "The database returned no dashboard data";
          setDataError(message);
          setRunningScanError(message);
          return;
        }
        const dashboard = data as DashboardData;
        if (Array.isArray(dashboard.targets)) setTargetsAll(dashboard.targets);
        if (Array.isArray(dashboard.hosts)) setHosts(dashboard.hosts);
        if (Array.isArray(dashboard.findings)) {
          const snapshot = dashboard.findings.map((finding) => finding.id).join(",");
          if (snapshot !== findingSnapshot.current) {
            findingSnapshot.current = snapshot;
            setFindingsRevision((revision) => revision + 1);
          }
          setFindings(dashboard.findings);
        }
        if (Array.isArray(dashboard.activities)) setActivities(dashboard.activities);
        if (!summaryError && Array.isArray(summaryData)) setScanSummaries(summaryData as ScanSummary[]);
        if (!targetStatsError && Array.isArray(targetStatsData)) setTargetStats(targetStatsData as TargetStats[]);
        setScans(
          !lifecycleError && Array.isArray(lifecycleData)
            ? withLifecycle(dashboard.scans, lifecycleData as ScanLifecycle[])
            : dashboard.scans,
        );
        setQueue(queueFrom(dashboard));
        setScanSeries(dashboard.scan_series);
        setScanActivity(dashboard.scan_activity ?? initial.scanActivity);
        setScanActivity24h(dashboard.scan_activity_24h ?? initial.scanActivity24h);
        setRunningScan(dashboard.running_scan);
        setRunningScanError(null);
        setDataError(null);
        setLastUpdated(new Date().toISOString());
        setCounts(totalsFrom(dashboard.totals));
        setCountErrors(NO_COUNT_ERRORS);
        const line = queueFrom(dashboard);
        activeScansRef.current = line.queued + line.running > 0;
      } catch (error) {
        const message = error instanceof Error ? error.message : "Could not refresh dashboard data.";
        setDataError(message);
        setRunningScanError(message);
      } finally {
        refreshRunning.current = false;
        setRefreshing(false);
        setRunningScanLoading(false);
        if (refreshPending.current) scheduleRefreshRef.current();
      }
    }, delay);
  };
  useEffect(() => {
    // The ref keeps the polling callback current without recreating the timer.
    scheduleRefreshRef.current = scheduleRefresh;
  });

  useEffect(() => {
    let cancelled = false;
    const supabase = createClient();
    void Promise.all([
      supabase.rpc("get_scan_summaries"),
      supabase.rpc("get_scan_lifecycle"),
    ]).then(([summary, lifecycle]) => {
      if (cancelled) return;
      if (!summary.error && Array.isArray(summary.data)) setScanSummaries(summary.data as ScanSummary[]);
      if (!lifecycle.error && Array.isArray(lifecycle.data)) {
        const values = lifecycle.data as ScanLifecycle[];
        setScans((current) => withLifecycle(current, values));
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    // A safety net for missed live events, not the main way the page updates.
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && activeScansRef.current) scheduleRefreshRef.current();
    }, 30000);
    return () => clearInterval(timer);
  }, []);

  // Live updates are grouped so a busy worker queue cannot trigger a render
  // for every host/finding/scan row written to Supabase.
  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel("dashboard-live")
      .on("postgres_changes", { event: "*", schema: "public", table: "scans" }, (payload) => {
        const row = payload.new as Scan;
        if (!row?.id) {
          scheduleRefreshRef.current();
          return;
        }
        const ended = row.status === "done" || row.status === "failed";
        if (ended && !doneToasts.current.has(row.id)) {
          doneToasts.current.add(row.id);
          const stopped = row.status === "failed" && /cancel|stopped/i.test(row.error ?? "");
          pushToast(row.status === "done" ? "ok" : "err", `${row.input}: ${row.status === "done" ? "scan finished" : stopped ? "scan stopped" : "scan failed"}`);
        } else if (!ended) {
          doneToasts.current.delete(row.id);
        }
        // The worker touches the row every few seconds to say it is alive. Only real progress is worth a reload.
        const key = progressKey(row);
        if (scanStatus.current.get(row.id) === key) return;
        scanStatus.current.set(row.id, key);
        scheduleRefreshRef.current();
      })
      .subscribe();
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible" && (refreshPending.current || activeScansRef.current)) scheduleRefreshRef.current();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      supabase.removeChannel(channel);
    };
  }, []);

  // The hidden Scan Console bucket is not a target people work on.
  const targets = useMemo(() => targetsAll.filter((target) => !target.is_console), [targetsAll]);
  const targetNameById = useMemo(() => new Map(targets.map((target) => [target.id, target.name])), [targets]);
  const statsById = useMemo(() => new Map(targetStats.map((item) => [item.target_id, item])), [targetStats]);
  const summaryById = useMemo(() => new Map(scanSummaries.map((item) => [item.scan_id, item])), [scanSummaries]);
  const hostsByScan = useMemo(() => groupBy(hosts.filter((host) => host.scan_id), (host) => host.scan_id as string), [hosts]);
  const findingsByScan = useMemo(() => groupBy(findings.filter((finding) => finding.scan_id), (finding) => finding.scan_id as string), [findings]);
  const scanRiskById = useMemo(
    () => new Map(scans.map((scan) => [
      scan.id,
      summaryById.get(scan.id)?.risk_score ?? scanRiskScore(hostsByScan.get(scan.id) ?? [], findingsByScan.get(scan.id) ?? []),
    ])),
    [scans, summaryById, hostsByScan, findingsByScan],
  );
  const runningScans = useMemo(() => {
    const running = scans.filter((scan) => scan.status === "running");
    return running.length || !runningScan ? running : [runningScan];
  }, [scans, runningScan]);

  // The stored total only changes when a scan ends; the queue is always current.
  const liveCounts = useMemo(() => (counts.activeScans === null ? counts : { ...counts, activeScans: queue.queued + queue.running }), [counts, queue]);

  return {
    targets, hosts, findings, findingsRevision, activities, scans, runningScans, runningScanError, runningScanLoading,
    queue, counts: liveCounts, countErrors, scanSeries, scanActivity, scanActivity24h, lastUpdated, refreshing, dataError, toasts,
    targetNameById, statsById, summaryById, hostsByScan, findingsByScan, scanRiskById,
    refresh: () => scheduleRefresh(0), retryMetric, retryRunningScan,
  };
}

export function groupBy<T>(items: T[], key: (item: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const k = key(item);
    const list = map.get(k);
    if (list) list.push(item);
    else map.set(k, [item]);
  }
  return map;
}
