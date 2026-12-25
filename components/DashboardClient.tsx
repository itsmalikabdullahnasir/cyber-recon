"use client";

import { useState, useMemo, useEffect, useRef } from "react";
import Link from "next/link";
import type { Target, TargetStats, Host, Finding, Activity, Scan } from "@/lib/types";
import { TargetCard } from "@/components/TargetCard";
import { SearchBar } from "@/components/SearchBar";
import { FilterChips } from "@/components/FilterChips";
import { EncryptButton } from "@/components/EncryptButton";
import { scanRiskScore } from "@/lib/risk";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { AreaChart } from "@/components/charts";
import { DashboardQueue } from "@/components/DashboardQueue";
import { FindingsWorkbench } from "@/components/FindingsWorkbench";
import { LocalTime, TimeAgo } from "@/components/LocalTime";
import { STAGE_LABELS } from "@/lib/stages";
import dynamic from "next/dynamic";
import { DeploymentHealth } from "@/components/DeploymentHealth";

const DashboardCharts = dynamic(
  () => import("@/components/DashboardCharts").then((module) => module.DashboardCharts),
  { loading: () => <div className="h-[184px] animate-pulse rounded-xl bg-surface" /> },
);
const DashboardScanRow = dynamic(
  () => import("@/components/ScanRow").then((module) => module.ScanRow),
  { loading: () => <div className="h-24 animate-pulse rounded-xl bg-surface" /> },
);

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#3b82f6",
  Info: "#71717a",
};
type MetricKey = "targets" | "hosts" | "liveHosts" | "findings" | "criticalFindings" | "scans" | "activeScans";
type ScanSummary = {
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

function NowScanning({ scans, queue, loading, error, onRetry }: {
  scans: Scan[];
  queue: { queued: number; running: number; done: number; failed: number };
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
}) {
  const scan = scans[0] ?? null;

  return (
    <div className={`rounded-xl border p-4 ${scan ? "border-amber-500/30 bg-amber-500/[0.08]" : "border-white/5 bg-surface"}`}>
      <div className="flex flex-wrap items-center gap-3">
        <span className={`h-2 w-2 rounded-full ${scan ? "animate-pulse bg-amber-400" : "bg-muted-dim"}`} />
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Now scanning</p>
          <p className={`mt-1 text-sm font-semibold ${scan ? "text-amber-200" : "text-muted"}`}>
            {loading && !scan ? "Checking scan status…" : error ? "Couldn’t load scan status" : scan ? `${scans.length} scan${scans.length === 1 ? "" : "s"} running` : queue.queued > 0 ? "Waiting for the worker" : "No scan running"}
          </p>
        </div>
        {error && (
          <div className="ml-auto flex items-center gap-2 text-[10px] text-rose-300">
            <span title={error}>Query failed</span>
            <button type="button" onClick={onRetry} className="underline underline-offset-2 hover:text-rose-200">Retry</button>
          </div>
        )}
        {scan && !error && (
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            {scans.map((item) => (
              <Link key={item.id} href={`/scans/${item.id}`} className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-amber-200 hover:bg-amber-500/20">
                <span className="font-mono font-medium">{item.input}</span>
                <span className="text-amber-300/80"> · {item.stage ? STAGE_LABELS[item.stage] ?? item.stage : "starting"}</span>
              </Link>
            ))}
          </div>
        )}
        {!error && queue.queued > 0 && (
          <div className="ml-auto text-[11px] text-muted-dim">
            {queue.queued.toLocaleString()} queued · {queue.running} running
          </div>
        )}
      </div>
    </div>
  );
}

export function DashboardClient({
  targets: initialTargets,
  hosts: initialHosts,
  findings: initialFindings,
  activities: initialActivities,
  scans: scansInit,
  runningScan: runningScanInit,
  queue,
  totals,
  countErrors: initialCountErrors,
  runningScanError: runningScanErrorInit,
  scanSeries: scanSeriesInit,
  scanActivity: scanActivityInit,
  scanActivity24h: scanActivity24hInit,
  userName,
  deploymentHealth,
  dataQuality,
  targetStats: initialTargetStats = [],
}: {
  targets: Target[];
  hosts: Host[];
  findings: Finding[];
  activities: Activity[];
  scans: Scan[];
  runningScan: Scan | null;
  queue: { queued: number; running: number; done: number; failed: number };
  totals: {
    targets: number | null;
    hosts: number | null;
    liveHosts: number | null;
    findings: number | null;
    criticalFindings: number | null;
    scans: number | null;
    activeScans: number | null;
    severity: Record<string, number | null>;
  };
  countErrors: Record<MetricKey, string | null> & { severity: Record<string, string | null> };
  runningScanError: string | null;
  scanSeries?: number[];
  scanActivity: { date: string; queued: number; running: number; done: number; failed: number }[];
  scanActivity24h: { date: string; queued: number; running: number; done: number; failed: number }[];
  userName: string;
  deploymentHealth?: Record<string, unknown> | null;
  dataQuality?: Record<string, unknown> | null;
  targetStats?: TargetStats[];
}) {
  const [targetsAll, setTargetsAll] = useState(initialTargets);
  const [hosts, setHosts] = useState(initialHosts);
  const [findings, setFindings] = useState<Finding[]>(initialFindings);
  const [activities, setActivities] = useState(initialActivities);
  const [targetStats, setTargetStats] = useState(initialTargetStats);
  const [findingsRevision, setFindingsRevision] = useState(0);
  // Hide the hidden Scan Console bucket (works even before migration 2 adds the column).
  const targets = targetsAll.filter((t) => !t.is_console);
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [filter, setFilter] = useState("All");
  const [risk, setRisk] = useState<"All" | "Critical" | "High" | "Medium" | "Low">("All");
  const [scanSort, setScanSort] = useState("date-desc");
  const [visible, setVisible] = useState(20);
  const [visibleScanResults, setVisibleScanResults] = useState(20);
  const [visibleRecent, setVisibleRecent] = useState(6);
  const [scans, setScans] = useState<Scan[]>(scansInit);
  const [runningScan, setRunningScan] = useState<Scan | null>(runningScanInit);
  const [queueState, setQueueState] = useState(queue);
  const [counts, setCounts] = useState(totals);
  const [countErrors, setCountErrors] = useState(initialCountErrors);
  const [countLoading, setCountLoading] = useState(false);
  const [runningScanError, setRunningScanError] = useState(runningScanErrorInit);
  const [runningScanLoading, setRunningScanLoading] = useState(false);
  const [scanSeriesOverride, setScanSeriesOverride] = useState<number[] | null>(scanSeriesInit ?? null);
  const [scanActivity, setScanActivity] = useState(scanActivityInit);
  const [scanActivity24h, setScanActivity24h] = useState(scanActivity24hInit);
  const [scanSummaries, setScanSummaries] = useState<ScanSummary[]>([]);
  const [, setScanLifecycle] = useState<ScanLifecycle[]>([]);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<{ id: string; text: string; kind: "ok" | "err" }[]>([]);
  const scanStatus = useRef<Map<string, string>>(new Map(scansInit.map((s) => [s.id, s.status])));
  const findingSnapshot = useRef(initialFindings.map((finding) => finding.id).join(","));
  const router = useRouter();
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshPending = useRef(false);
  const retryingMetric = useRef<MetricKey | null>(null);
  const runningScanRef = useRef(Boolean(runningScanInit));
  const activeScansRef = useRef((totals.activeScans ?? 0) > 0);
  const scheduleRefreshRef = useRef<() => void>(() => {});

  function pushToast(kind: "ok" | "err", text: string) {
    const id = Math.random().toString(36).slice(2);
    setToasts((t) => [...t, { id, text, kind }].slice(-4));
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }

  const applyDashboardTotals = (totals: {
    targets: number;
    hosts: number;
    live_hosts: number;
    findings: number;
    critical_findings: number;
    scans: number;
    active_scans: number;
    severity: Record<string, number>;
  }) => {
    setCounts({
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
    });
    activeScansRef.current = totals.active_scans > 0;
    setCountErrors({
      targets: null,
      hosts: null,
      liveHosts: null,
      findings: null,
      criticalFindings: null,
      scans: null,
      activeScans: null,
      severity: { Critical: null, High: null, Medium: null, Low: null, Info: null },
    });
    setCountLoading(false);
  };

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

  // Live events are grouped (1.5 s); a click on Refresh runs straight away.
  const scheduleRefresh = (delay = 1500) => {
    if (document.visibilityState !== "visible") return;
    refreshPending.current = true;
    setRunningScanLoading(true);
    if (refreshTimer.current) return;
    if (delay === 0) setRefreshing(true);
    refreshTimer.current = setTimeout(async () => {
      refreshTimer.current = null;
      if (!refreshPending.current) return;
      refreshPending.current = false;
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
        const dashboard = data as {
          targets?: Target[];
          hosts?: Host[];
          findings?: Finding[];
          activities?: Activity[];
          scans: Scan[];
          running_scan: Scan | null;
          queue: typeof queue;
          scan_series: number[];
          scan_activity?: typeof scanActivityInit;
          scan_activity_24h?: typeof scanActivity24hInit;
          totals: Parameters<typeof applyDashboardTotals>[0];
        };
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
        if (!summaryError && Array.isArray(summaryData)) {
          setScanSummaries(summaryData as ScanSummary[]);
        }
        if (!targetStatsError && Array.isArray(targetStatsData)) {
          setTargetStats(targetStatsData as TargetStats[]);
        }
        if (!lifecycleError && Array.isArray(lifecycleData)) {
          const lifecycle = lifecycleData as ScanLifecycle[];
          setScanLifecycle(lifecycle);
          const byId = new Map(lifecycle.map((item) => [item.scan_id, item]));
          setScans(dashboard.scans.map((scan) => ({ ...scan, ...(byId.get(scan.id) ?? {}) })));
        } else {
          setScans(dashboard.scans);
        }
        setQueueState(dashboard.queue ?? {
          queued: Math.max(0, dashboard.totals.active_scans - (dashboard.running_scan ? 1 : 0)),
          running: dashboard.running_scan ? 1 : 0,
          done: 0,
          failed: 0,
        });
        setScanSeriesOverride(dashboard.scan_series);
        setScanActivity(dashboard.scan_activity ?? scanActivityInit);
        setScanActivity24h(dashboard.scan_activity_24h ?? scanActivity24hInit);
        setRunningScan(dashboard.running_scan);
        setRunningScanError(null);
        setDataError(null);
        setLastUpdated(new Date().toISOString());
        applyDashboardTotals(dashboard.totals);
      } catch (error) {
        const message = error instanceof Error ? error.message : "Could not refresh dashboard data.";
        setDataError(message);
        setRunningScanError(message);
      } finally {
        setRefreshing(false);
        setRunningScanLoading(false);
      }
    }, delay);
  };
  useEffect(() => {
    scheduleRefreshRef.current = scheduleRefresh;
    // The ref keeps the polling callback current without recreating the timer.
  }, [scheduleRefresh]);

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
        setScanLifecycle(values);
        const byId = new Map(values.map((item) => [item.scan_id, item]));
        setScans((current) => current.map((scan) => ({ ...scan, ...(byId.get(scan.id) ?? {}) })));
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    runningScanRef.current = Boolean(runningScan);
  }, [runningScan]);

  useEffect(() => {
    // Poll every 30 s (down from 10 s) — the Supabase Realtime channel already
    // triggers an immediate refresh on scan/finding changes, so this is just a
    // safety net for missed events, not the primary refresh mechanism.
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && activeScansRef.current) {
        scheduleRefreshRef.current();
      }
    }, 30000);
    return () => clearInterval(timer);
  }, []);

  // Live updates are coalesced so a busy worker queue cannot trigger a render
  // for every host/finding/scan row written to Supabase.
  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel("dashboard-live")
      .on("postgres_changes", { event: "*", schema: "public", table: "scans" }, (payload) => {
        const row = payload.new as Scan;
        if (!row?.id) return;
        const prevStatus = scanStatus.current.get(row.id);
        if (prevStatus !== row.status && (row.status === "done" || row.status === "failed")) {
          pushToast(
            row.status === "done" ? "ok" : "err",
            row.status === "done" ? `✅ ${row.input} — scan complete` : `❌ ${row.input} — scan failed`,
          );
        }
        scanStatus.current.set(row.id, row.status);
        if (runningScanRef.current || row.status === "queued" || row.status === "running") {
          scheduleRefreshRef.current();
        }
      })
      .on("postgres_changes", { event: "INSERT", schema: "public", table: "findings" }, () => {
        if (runningScanRef.current) scheduleRefreshRef.current();
      })
      .subscribe();
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible" && runningScanRef.current) scheduleRefreshRef.current();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      supabase.removeChannel(channel);
    };
  }, [userName]);

  // Lightly debounce the search box so filtering doesn't run on every keystroke.
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 200);
    return () => clearTimeout(t);
  }, [search]);

  const hostsByTarget = useMemo(() => groupBy(hosts, (h) => h.target_id), [hosts]);
  const findingsByTarget = useMemo(() => groupBy(findings, (f) => f.target_id), [findings]);
  const scansByTarget = useMemo(() => groupBy(scans, (s) => s.target_id), [scans]);
  // Group hosts/findings by the scan that produced them → per-scan risk + counts.
  const hostsByScan = useMemo(() => groupBy(hosts.filter((h) => h.scan_id), (h) => h.scan_id as string), [hosts]);
  const findingsByScan = useMemo(() => groupBy(findings.filter((f) => f.scan_id), (f) => f.scan_id as string), [findings]);
  const targetNameById = useMemo(() => new Map(targets.map((t) => [t.id, t.name])), [targets]);

  const categories = useMemo(() => {
    const cats = new Map<string, number>();
    for (const t of targets) cats.set(t.category, (cats.get(t.category) ?? 0) + 1);
    return Array.from(cats.entries()).sort((a, b) => b[1] - a[1]);
  }, [targets]);

  const statsById = useMemo(() => new Map(targetStats.map((item) => [item.target_id, item])), [targetStats]);
  // Risk (0–100) over all of the target's hosts and open findings.
  const groupRisk = (id: string) => statsById.get(id)?.risk_score ?? 0;

  const filtered = useMemo(() => {
    let result = targets;
    if (filter === "High risk") {
      // "High risk" tab → groups scoring 60+.
      result = result.filter((t) => groupRisk(t.id) >= 60);
    } else if (filter !== "All") {
      result = result.filter((t) => t.category === filter);
    }
    if (risk !== "All") {
      // Dropdown thresholds on the 0–100 score (Critical 80+, High 60+, Medium 40+, Low 20+).
      const min = { Critical: 80, High: 60, Medium: 40, Low: 20 }[risk];
      result = result.filter((t) => groupRisk(t.id) >= min);
    }
    const q = debouncedSearch.trim().toLowerCase();
    if (q) {
      result = result.filter((t) => {
        if (t.name.toLowerCase().includes(q) || t.domain?.toLowerCase().includes(q) || t.ip_range?.toLowerCase().includes(q)) return true;
        if ((hostsByTarget.get(t.id) ?? []).some((h) => h.ip.toLowerCase().includes(q) || h.hostname?.toLowerCase().includes(q))) return true;
        if ((findingsByTarget.get(t.id) ?? []).some((f) => f.title.toLowerCase().includes(q) || f.cve_id?.toLowerCase().includes(q))) return true;
        if ((scansByTarget.get(t.id) ?? []).some((s) => `${s.input} ${s.mode} ${s.status}`.toLowerCase().includes(q))) return true;
        return false;
      });
    }
    return result;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targets, filter, risk, debouncedSearch, hostsByTarget, findingsByTarget, scansByTarget, statsById]);

  const runningScans = useMemo(() => {
    const running = scans.filter((scan) => scan.status === "running");
    return running.length || !runningScan ? running : [runningScan];
  }, [scans, runningScan]);
  const liveHosts = counts.liveHosts;
  const criticalFindings = counts.criticalFindings;
  const activeScans = counts.activeScans;

  const displayedSeverity = useMemo(() => {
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

  const displayedFindings = counts.findings ?? (findings.length || null);
  const severityData = useMemo(() => {
    // Worst first; the database returns the keys in its own order.
    return ["Critical", "High", "Medium", "Low", "Info"]
      .flatMap((label) => {
        const value = displayedSeverity[label];
        return value === null || value === undefined ? [] : [{ label, value, color: SEVERITY_COLORS[label] }];
      });
  }, [displayedSeverity]);

  const riskScore = useMemo(() => {
    if (!displayedFindings) return 0;
    const w = { Critical: 25, High: 15, Medium: 8, Low: 3, Info: 0 };
    const score = Object.entries(displayedSeverity).reduce((s, [severity, count]) => s + (w[severity as keyof typeof w] ?? 0) * (count ?? 0), 0);
    return Math.min(100, Math.round((score / (displayedFindings * 10)) * 100));
  }, [displayedFindings, displayedSeverity]);

  // Scan activity over the last 7 days.
  const derivedScanSeries = useMemo(() => {
    const days = 7;
    const buckets = new Array(days).fill(0);
    const now = scans.reduce((latest, scan) => Math.max(latest, new Date(scan.created_at).getTime()), 0);
    for (const s of scans) {
      const age = Math.floor((now - new Date(s.created_at).getTime()) / 86400000);
      if (age >= 0 && age < days) buckets[days - 1 - age]++;
    }
    return buckets;
  }, [scans]);
  const scanSeries = scanSeriesOverride ?? derivedScanSeries;

  const summaryById = useMemo(() => new Map(scanSummaries.map((item) => [item.scan_id, item])), [scanSummaries]);
  const assignTargets = useMemo(() => targetsAll.filter((t) => !t.is_console).map((t) => ({ id: t.id, name: t.name })), [targetsAll]);

  const scanRiskById = useMemo(() => {
    const m = new Map<string, number>();
    for (const s of scans) {
      const summary = summaryById.get(s.id);
      m.set(s.id, summary?.risk_score ?? scanRiskScore(hostsByScan.get(s.id) ?? [], findingsByScan.get(s.id) ?? []));
    }
    return m;
  }, [scans, summaryById, hostsByScan, findingsByScan]);

  const filteredScans = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const base = q
      ? scans.filter((scan) =>
          [scan.input, scan.mode, scan.status, scan.requested_by_email ?? "", targetNameById.get(scan.target_id) ?? ""]
            .join(" ")
            .toLowerCase()
            .includes(q),
        )
      : scans.slice();
    // FEATURE 4 — sort finished + running scans by the chosen key/direction.
    const [key, dirStr] = scanSort.split("-");
    const dir = dirStr === "asc" ? 1 : -1;
    base.sort((a, b) => {
      if (key === "risk") return ((scanRiskById.get(a.id) ?? 0) - (scanRiskById.get(b.id) ?? 0)) * dir;
      if (key === "findings") {
        const aCount = summaryById.get(a.id)?.finding_count ?? findingsByScan.get(a.id)?.length ?? 0;
        const bCount = summaryById.get(b.id)?.finding_count ?? findingsByScan.get(b.id)?.length ?? 0;
        return (aCount - bCount) * dir;
      }
      if (key === "group") return (targetNameById.get(a.target_id) ?? "").localeCompare(targetNameById.get(b.target_id) ?? "") * dir;
      return a.created_at.localeCompare(b.created_at) * dir; // date
    });
    return base;
  }, [scans, debouncedSearch, scanSort, scanRiskById, findingsByScan, summaryById, targetNameById]);

  useEffect(() => {
    // This resets pagination when filters change; it intentionally synchronizes
    // the visible result window with the selected filters.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setVisible(20);
    setVisibleScanResults(20);
  }, [search, filter, risk]);

  return (
    <div className="flex flex-col gap-6">
      {/* Hero */}
      <div className="relative overflow-hidden rounded-2xl border border-white/5 bg-surface p-6">
        <div className="pointer-events-none absolute inset-0 grid-bg opacity-60" />
        <div className="relative flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="text-[11px] uppercase tracking-[0.2em] text-muted-dim">Recon workspace</p>
            <h2 className="mt-1 text-2xl font-bold tracking-tight">
              Welcome back, <span className="gradient-text">{userName.split("@")[0]}</span>
            </h2>
            <p className="mt-1 text-xs text-muted">
              {fmt(counts.targets)} targets · {fmt(counts.hosts)} hosts · {fmt(counts.findings)} findings
              {(activeScans ?? 0) > 0 && (
                <span className="text-amber-400">
                  {" · "}{activeScans} active scan{(activeScans ?? 0) > 1 ? "s" : ""}
                </span>
              )}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" disabled={refreshing} onClick={() => scheduleRefresh(0)} className="btn">{refreshing ? "Refreshing…" : "Refresh"}</button>
            <EncryptButton text="Launch a scan" onClick={() => router.push("/console")} />
          </div>
        </div>
        <p className="relative mt-3 text-[10px] text-muted-dim">
          {dataError ? `Data refresh failed: ${dataError}` : lastUpdated ? <>Last updated <LocalTime value={lastUpdated} show="time" /></> : "Live — updates by itself while scans run"}
        </p>
      </div>
      {(runningScans.length > 0 || queueState.queued > 0 || runningScanError) && (
      <NowScanning
        scans={runningScans}
        queue={queueState}
        loading={runningScanLoading}
        error={runningScanError}
        onRetry={() => {
          setRunningScanLoading(true);
          const supabase = createClient();
          void supabase.from("scans").select("*").eq("status", "running").order("started_at", { ascending: false }).limit(1).maybeSingle()
            .then((result) => {
              setRunningScan(result.data);
              setRunningScanError(result.error?.message ?? null);
              setRunningScanLoading(false);
            });
        }}
      />
      )}

      {/* KPI row */}
      <div className="animate-fade-in grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiCard label="Targets" value={counts.targets} error={countErrors.targets} loading={countLoading} onRetry={() => void retryMetric("targets")} color="#7c74f2" />
        <KpiCard label="Live hosts" value={liveHosts} error={countErrors.liveHosts} loading={countLoading} onRetry={() => void retryMetric("liveHosts")} sub={counts.hosts === null ? undefined : `${fmt(counts.hosts)} total`} color="#7c74f2" />
        <KpiCard label="Findings" value={displayedFindings} error={countErrors.findings} loading={countLoading} onRetry={() => void retryMetric("findings")} sub={criticalFindings === null ? undefined : `${fmt(criticalFindings)} critical or high`} color="#7c74f2" />
        <KpiCard label="Active scans" value={activeScans} error={countErrors.activeScans} loading={countLoading} onRetry={() => void retryMetric("activeScans")} sub={counts.scans === null ? undefined : `${queueState.running} running · ${fmt(counts.scans)} all time`} color="#7c74f2" live={queueState.running > 0} series={scanSeries} />
      </div>

      {/* Charts */}
      <DashboardCharts
        severityData={severityData}
        findings={displayedFindings}
        scanCount={counts.scans}
        riskScore={riskScore}
        activity={scanActivity}
        activity24h={scanActivity24h}
      />

      <DashboardQueue queue={queueState} scans={scans} onRefresh={() => scheduleRefresh(0)} />

      {/* Live scan feed */}
      {scans.length > 0 && (
        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between">
            <p className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-widest text-muted-dim">
              Recent scans
              {(activeScans ?? 0) > 0 && <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-amber-400 text-amber-400" />}
            </p>
            <div className="flex items-center gap-3">
              <select
                value={scanSort}
                onChange={(e) => setScanSort(e.target.value)}
                className="rounded-lg border border-white/10 bg-background px-2 py-1 text-[10px] outline-none focus:border-accent/40"
                title="Sort scans"
              >
                <option value="date-desc">Newest first</option>
                <option value="date-asc">Oldest first</option>
                <option value="risk-desc">Risk (high → low)</option>
                <option value="risk-asc">Risk (low → high)</option>
                <option value="findings-desc">Findings (most)</option>
                <option value="findings-asc">Findings (fewest)</option>
                <option value="group-asc">Group (A → Z)</option>
                <option value="group-desc">Group (Z → A)</option>
              </select>
              <span className="text-[10px] text-muted-dim">{Math.min(visibleRecent, filteredScans.length)} of latest {filteredScans.length}</span>
              <Link href="/console" className="text-[10px] text-accent hover:text-accent-dim">
                Open console →
              </Link>
            </div>
          </div>
          {filteredScans.length === 0 ? (
            <p className="rounded-xl border border-dashed border-white/10 px-4 py-8 text-center text-sm text-muted-dim">
              No scans match &quot;{search}&quot;.
            </p>
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
            {filteredScans.slice(0, visibleRecent).map((s) => (
              <DashboardScanRow
                key={s.id}
                scan={s}
                assignTargets={assignTargets}
                scanHosts={hostsByScan.get(s.id) ?? []}
                scanFindings={findingsByScan.get(s.id) ?? []}
                scanSummary={summaryById.get(s.id)}
              />
            ))}
            </div>
          )}
          {filteredScans.length > visibleRecent && (
            <button type="button" onClick={() => setVisibleRecent((v) => v + 10)} className="btn mx-auto mt-4 flex">
              Show more scans
            </button>
          )}
        </div>
      )}

      <FindingsWorkbench findings={findings} refreshSignal={findingsRevision} />

      {/* Targets + activity */}
      <div className="flex flex-col gap-4 lg:flex-row lg:gap-5">
        <div className="flex flex-1 flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <SearchBar value={search} onChange={setSearch} />
            <select
              value={risk}
              onChange={(e) => { setRisk(e.target.value as typeof risk); setVisible(50); }}
              className="rounded-lg border border-white/10 bg-surface px-2.5 py-2.5 text-xs outline-none focus:border-accent/40"
            >
              <option value="All">All risk</option>
              <option value="Critical">Critical</option>
              <option value="High">High+</option>
              <option value="Medium">Medium+</option>
              <option value="Low">Low+</option>
            </select>
            <span className="text-[11px] text-muted-dim">
              {filtered.length + (filtered.length === 0 ? filteredScans.length : 0)} results
            </span>
          </div>
          <FilterChips
            categories={categories.map(([cat, count]) => ({ cat, count }))}
            active={filter}
            onSelect={setFilter}
          />

          {filtered.length === 0 && filteredScans.length > 0 ? (
            <div className="flex flex-col gap-3">
              <div>
                <p className="text-sm font-medium text-foreground">Scan results</p>
                <p className="mt-1 text-[11px] text-muted-dim">
                  Showing scanned IPs and domains matching &quot;{search || "recent scans"}&quot;.
                </p>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                {filteredScans.slice(0, visibleScanResults).map((scan) => (
                  <DashboardScanRow
                    key={`result-${scan.id}`}
                    scan={scan}
                    assignTargets={assignTargets}
                    scanHosts={hostsByScan.get(scan.id) ?? []}
                    scanFindings={findingsByScan.get(scan.id) ?? []}
                    scanSummary={summaryById.get(scan.id)}
                  />
                ))}
              </div>
              {filteredScans.length > visibleScanResults && (
                <button
                  onClick={() => setVisibleScanResults((v) => v + 20)}
                  className="mx-auto rounded-lg border border-white/10 px-4 py-1.5 text-xs text-muted transition-colors hover:text-foreground"
                >
                  Load more scan results ({filteredScans.length - visibleScanResults} more)
                </button>
              )}
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/10 px-8 py-20 text-center">
              <div className="mb-3 text-4xl opacity-20">🎯</div>
              <p className="text-sm font-medium text-muted">No targets found</p>
              <Link href="/targets/new" className="mt-4 inline-flex rounded-lg bg-accent px-5 py-2 text-xs font-semibold text-white transition hover:bg-accent-dim">
                + Add target
              </Link>
            </div>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {filtered.slice(0, visible).map((t) => (
                  <div key={t.id} className="card-hover rounded-2xl">
                    <TargetCard target={t} stats={statsById.get(t.id)} />
                  </div>
                ))}
              </div>
              {filtered.length > visible && (
                <button
                  onClick={() => setVisible((v) => v + 20)}
                  className="mx-auto mt-1 rounded-lg border border-white/10 px-4 py-1.5 text-xs text-muted transition-colors hover:text-foreground"
                >
                  Load more ({filtered.length - visible} more)
                </button>
              )}
            </>
          )}
        </div>

        <div className="w-full flex-shrink-0 lg:w-72">
          <div className="card sticky top-6 overflow-hidden">
            <div className="flex items-center justify-between border-b border-white/5 px-4 py-3">
              <span className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Activity</span>
              <span className="text-[10px] text-muted-dim">{activities.length} events</span>
            </div>
            <div className="max-h-[420px] overflow-y-auto">
              {activities.length === 0 ? (
                <div className="px-4 py-10 text-center">
                  <div className="mb-2 text-2xl opacity-20">📡</div>
                  <p className="text-xs text-muted-dim">No activity yet</p>
                </div>
              ) : (
                activities.slice(0, 18).map((a) => (
                  <div key={a.id} className="flex gap-3 border-b border-white/[0.03] px-4 py-2.5 last:border-0 hover:bg-surface-hover">
                    <div className="mt-1.5 h-1.5 w-1.5 flex-shrink-0 rounded-full bg-accent/50" />
                    <div className="min-w-0 flex-1">
                      <p className="text-xs leading-relaxed">
                        <span className="font-medium">{a.user_name ?? "system"}</span> <span className="text-muted">{a.action}</span>
                      </p>
                      {a.detail && <p className="mt-0.5 text-[10px] text-muted-dim line-clamp-1">{a.detail}</p>}
                      <p className="mt-0.5 font-mono text-[10px] text-muted-dim"><TimeAgo value={a.created_at} /></p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      <DeploymentHealth health={deploymentHealth as Parameters<typeof DeploymentHealth>[0]["health"]} quality={dataQuality as Parameters<typeof DeploymentHealth>[0]["quality"]} />

      <Link
        href="/targets/new"
        aria-label="Add target"
        className="fixed bottom-6 right-6 z-40 flex h-12 w-12 items-center justify-center rounded-full bg-accent text-2xl font-semibold text-white shadow-lg transition hover:bg-accent-dim"
      >
        +
      </Link>

      {/* Live toasts */}
      <div className="fixed bottom-6 left-6 z-50 flex flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`animate-slide-in flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-2xl ${
              t.kind === "ok"
                ? "border-emerald-500/40 bg-surface-raised text-emerald-300"
                : "border-rose-500/40 bg-surface-raised text-rose-300"
            }`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
}

function KpiCard({
  label, value, sub, color, series, live, loading, error, onRetry,
}: {
  label: string; value: number | null; sub?: string; color: string; series?: number[]; live?: boolean;
  loading?: boolean; error?: string | null; onRetry?: () => void;
}) {
  return (
    <div className="card card-hover relative overflow-hidden p-4">
      <div className="flex items-center justify-between">
        <span className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">{label}</span>
        {live && <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-amber-400 text-amber-400" />}
      </div>
      <div className="mt-1.5 flex items-end justify-between gap-2">
        <span className="animate-count text-3xl font-semibold tracking-tight tabular-nums text-foreground">
          {loading ? <span className="inline-block h-8 w-20 animate-pulse rounded bg-white/10" /> : error ? (
            <button type="button" onClick={onRetry} title={error} className="text-sm font-medium text-rose-300 hover:text-rose-200">
              — <span className="text-[10px] underline underline-offset-2">retry</span>
            </button>
          ) : fmt(value)}
        </span>
        {series?.some((point) => point > 0) && (
          <div className="h-8 w-20 opacity-80" title="Scans per hour, last 24 hours">
            <AreaChart points={series} height={32} color={color} />
          </div>
        )}
      </div>
      {sub && <p className="mt-1 text-[10px] text-muted-dim">{sub}</p>}
    </div>
  );
}

function fmt(value: number | null | undefined) {
  return value === null || value === undefined ? "—" : value.toLocaleString();
}

function groupBy<T>(items: T[], key: (t: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const k = key(item);
    const list = map.get(k) ?? [];
    list.push(item);
    map.set(k, list);
  }
  return map;
}
