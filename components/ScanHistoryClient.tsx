"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS, STAGE_ORDER } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";

type ScanLog = {
  id?: string;
  level?: "info" | "warning" | "error";
  stage?: string;
  message: string;
  metadata?: Record<string, unknown>;
  created_at: string;
};

type StageInfo = {
  status?: string;
  at?: string;
  duration?: number;
  [key: string]: unknown;
};

type ScanHistory = {
  id: string;
  target_id: string;
  input: string;
  status: string;
  mode: string;
  stage?: string | null;
  error?: string | null;
  requested_by_email?: string | null;
  stages?: Record<string, StageInfo>;
  logs?: ScanLog[];
  retry_count?: number;
  max_retries?: number;
  priority?: number;
  worker_heartbeat_at?: string | null;
  duration_seconds?: number | null;
  hosts_discovered?: number;
  findings_created?: number;
  findings_updated?: number;
  findings_resolved?: number;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
};

function downloadReport(scan: ScanHistory, format: "json" | "csv") {
  if (format === "json") {
    const body = JSON.stringify(scan, null, 2);
    const url = URL.createObjectURL(new Blob([body], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `scan-${scan.id}-report.json`;
    anchor.click();
    URL.revokeObjectURL(url);
    return;
  }

  // Format as CSV
  const rows = [
    ["Field", "Value"],
    ["Scan ID", scan.id],
    ["Target Input", scan.input],
    ["Mode", scan.mode],
    ["Status", scan.status],
    ["Stage", scan.stage ?? ""],
    ["Created At", scan.created_at],
    ["Started At", scan.started_at ?? ""],
    ["Finished At", scan.finished_at ?? ""],
    ["Duration Seconds", String(scan.duration_seconds ?? "")],
    ["Hosts Discovered", String(scan.hosts_discovered ?? 0)],
    ["Findings Created", String(scan.findings_created ?? 0)],
    ["Findings Updated", String(scan.findings_updated ?? 0)],
    ["Retries", `${scan.retry_count ?? 0} / ${scan.max_retries ?? 3}`],
    ["Error", scan.error ?? ""],
  ];

  const csvContent = rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",")).join("\n");
  const url = URL.createObjectURL(new Blob([csvContent], { type: "text/csv" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `scan-${scan.id}-summary.csv`;
  anchor.click();
  URL.revokeObjectURL(url);
}

const STATUS: Record<string, { label: string; badge: string; dot: string }> = {
  queued: { label: "Waiting", badge: "border-accent/45 bg-accent/12 text-accent", dot: "bg-accent" },
  running: { label: "Running", badge: "border-warning/40 bg-warning/10 text-warning", dot: "pulse-dot bg-warning text-warning" },
  done: { label: "Finished", badge: "border-success/40 bg-success/10 text-success", dot: "bg-success" },
  failed: { label: "Failed", badge: "border-danger/45 bg-danger/12 text-danger", dot: "bg-danger" },
  cancelled: { label: "Cancelled", badge: "", dot: "bg-muted" },
};

const MODE_LABELS: Record<string, string> = { full: "Full scan", passive: "Passive scan", enrich: "Enrichment" };
const LEVEL_TEXT = { info: "text-muted", warning: "text-warning", error: "text-danger" };

const stageLabel = (id: string) => STAGE_LABELS[id] ?? id;

function formatSeconds(total: number) {
  if (total < 60) return `${total}s`;
  if (total < 3600) return `${Math.floor(total / 60)}m ${total % 60}s`;
  return `${Math.floor(total / 3600)}h ${Math.floor((total % 3600) / 60)}m`;
}

/** Stages in the order they run. The database returns them in no useful order. */
function orderedStages(stages: Record<string, StageInfo>) {
  const place = (id: string) => (STAGE_ORDER.includes(id) ? STAGE_ORDER.indexOf(id) : STAGE_ORDER.length);
  return Object.entries(stages).sort(([a], [b]) => place(a) - place(b));
}

/** The one number worth showing for a stage; every tool reports its own. */
function stageCount(stage: StageInfo) {
  const units = { found: "found", findings: "findings", count: "found", live: "live", scanned: "scanned", done: "done" };
  for (const [key, unit] of Object.entries(units)) {
    const value = stage[key];
    if (typeof value === "number") return `${value.toLocaleString()} ${value === 1 && unit === "findings" ? "finding" : unit}`;
  }
  return null;
}

/** Every way to cancel a scan writes exactly this. Real errors can say "cancel" too, like a database timeout. */
const wasCancelled = (scan: ScanHistory) => scan.status === "failed" && scan.error === "cancelled by user";

/** What went wrong in plain words. The worker's own message is shown under it. */
function explainFailure(scan: ScanHistory, stages: [string, StageInfo][]) {
  const error = scan.error ?? "";
  if (wasCancelled(scan)) {
    return { title: "This scan was cancelled", text: "It stopped before every stage had run, so its results may be incomplete." };
  }
  // When a scan dies the worker leaves its stage marked "running". Several stages
  // can run side by side, so only name one when there is no doubt.
  const open = scan.status === "failed" ? stages.filter(([, stage]) => stage.status === "failed" || stage.status === "running") : [];
  const at = open.length === 1 ? open[0][0] : null;
  return {
    title: at ? `This scan failed at “${stageLabel(at)}”` : scan.status === "failed" ? "This scan failed" : "This scan reported an error",
    text: /time(d)?[ -]?out/i.test(error)
      ? "A tool or the target took too long to answer. Later stages may not have run."
      : "The worker could not get past this step, so later stages may not have run.",
  };
}

export function ScanHistoryClient({ scan: initialScan }: { scan: Record<string, unknown> }) {
  const [scan, setScan] = useState<ScanHistory>(initialScan as unknown as ScanHistory);
  const [logs, setLogs] = useState<ScanLog[]>(((initialScan.logs as ScanLog[]) ?? []));
  const [now, setNow] = useState(() => Date.now());
  const [actionBusy, setActionBusy] = useState(false);
  const hydrated = useHydrated();
  const [actionMessage, setActionMessage] = useState<{ ok: boolean; text: string } | null>(null);

  // Clock tick for heartbeat timing
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Supabase Realtime subscription for live log streaming and scan status updates
  useEffect(() => {
    const supabase = createClient();

    // 1. Listen for new logs
    const logChannel = supabase
      .channel(`scan_logs_${scan.id}`)
      .on(
        "postgres_changes",
        {
          event: "INSERT",
          schema: "public",
          table: "scan_logs",
          filter: `scan_id=eq.${scan.id}`,
        },
        (payload) => {
          const newLog = payload.new as ScanLog;
          setLogs((prev) => [newLog, ...prev]);
        }
      )
      .subscribe();

    // 2. Listen for scan status / stage updates
    const scanChannel = supabase
      .channel(`scan_row_${scan.id}`)
      .on(
        "postgres_changes",
        {
          event: "UPDATE",
          schema: "public",
          table: "scans",
          filter: `id=eq.${scan.id}`,
        },
        (payload) => {
          const updated = payload.new as Partial<ScanHistory>;
          setScan((prev) => ({ ...prev, ...updated }));
        }
      )
      .subscribe();

    return () => {
      void supabase.removeChannel(logChannel);
      void supabase.removeChannel(scanChannel);
    };
  }, [scan.id]);

  const heartbeatAge = useMemo(() => {
    if (!scan.worker_heartbeat_at || scan.status !== "running") return null;
    return Math.max(0, Math.round((now - new Date(scan.worker_heartbeat_at).getTime()) / 1000));
  }, [scan.worker_heartbeat_at, scan.status, now]);

  const isStalled = heartbeatAge !== null && heartbeatAge > 90;

  const cancelThisScan = async () => {
    setActionBusy(true);
    setActionMessage(null);
    const { error } = await createClient().rpc("cancel_scan", { p_scan_id: scan.id });
    if (error) setActionMessage({ ok: false, text: `Could not cancel the scan: ${error.message}` });
    else {
      setActionMessage({ ok: true, text: "Scan cancelled." });
      setScan((prev) => ({ ...prev, status: "failed", error: "cancelled by user" }));
    }
    setActionBusy(false);
  };

  const retryThisScan = async () => {
    setActionBusy(true);
    setActionMessage(null);
    const { error } = await createClient().rpc("retry_scan", { p_scan_id: scan.id });
    if (error) setActionMessage({ ok: false, text: `Could not retry the scan: ${error.message}` });
    else {
      setActionMessage({ ok: true, text: "The scan is back in the queue." });
      setScan((prev) => ({
        ...prev,
        status: "queued",
        error: null,
        retry_count: (prev.retry_count ?? 0) + 1,
      }));
    }
    setActionBusy(false);
  };

  const stages = orderedStages(scan.stages ?? {});
  const active = scan.status === "running" || scan.status === "queued";
  const cancelled = wasCancelled(scan);
  const status = STATUS[cancelled ? "cancelled" : scan.status] ?? { label: scan.status, badge: "", dot: "bg-muted" };
  const retries = scan.retry_count ?? 0;
  const maxRetries = scan.max_retries ?? 3;
  const canRetry = scan.status === "failed" && retries < maxRetries;
  const failure = scan.error || scan.status === "failed" ? explainFailure(scan, stages) : null;

  // A running scan's time keeps moving, so it is only shown in the browser.
  const started = scan.started_at ? new Date(scan.started_at).getTime() : null;
  const ended = scan.finished_at ? new Date(scan.finished_at).getTime() : scan.status === "running" && hydrated ? now : null;
  const seconds = scan.duration_seconds ?? (started !== null && ended !== null ? Math.max(0, Math.round((ended - started) / 1000)) : null);

  return (
    <div className="flex flex-col gap-4">
      <Card glow>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 items-start gap-4">
            <span className="hidden h-14 w-14 shrink-0 items-center justify-center rounded-[20px] border border-border-strong bg-tint-strong text-accent sm:flex">
              <Icon name="scan" size={28} strokeWidth={1.4} />
            </span>
            <div className="min-w-0">
              <h1 className="break-all font-mono text-xl font-medium leading-tight sm:text-2xl">{scan.input}</h1>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className={`badge ${status.badge}`}><span className={`h-1.5 w-1.5 rounded-full ${status.dot}`} />{status.label}</span>
                <span className="badge">{MODE_LABELS[scan.mode] ?? scan.mode}</span>
                {scan.status === "running" && (
                  <span className="text-xs text-muted">
                    {scan.stage ? <>Now at <span className="text-foreground">{stageLabel(scan.stage)}</span></> : "Starting"}
                  </span>
                )}
              </div>
              <p className="mt-2.5 text-xs text-muted">
                {scan.requested_by_email ? `Requested by ${scan.requested_by_email}, ` : "Requested "}<LocalTime value={scan.created_at} />
                {!active && scan.finished_at && <> · {cancelled ? "stopped" : scan.status === "failed" ? "failed" : "finished"} <LocalTime value={scan.finished_at} /></>}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => downloadReport(scan, "json")} className="btn"><Icon name="download" size={15} /> JSON</button>
            <button type="button" onClick={() => downloadReport(scan, "csv")} className="btn"><Icon name="download" size={15} /> CSV summary</button>
            {active && (
              <button type="button" disabled={actionBusy} onClick={() => void cancelThisScan()} className="btn btn-danger">
                <Icon name="stop" size={15} /> Cancel scan
              </button>
            )}
            {canRetry && (
              <button type="button" disabled={actionBusy} onClick={() => void retryThisScan()} className="btn btn-accent">
                <Icon name="refresh" size={15} /> Retry scan ({retries}/{maxRetries})
              </button>
            )}
          </div>
        </div>

        {actionMessage && (
          <p role="status" className={`mt-4 text-sm ${actionMessage.ok ? "text-success" : "text-danger"}`}>{actionMessage.text}</p>
        )}

        <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-5 border-t border-border pt-5 sm:grid-cols-5">
          <Stat label={scan.status === "running" ? "Running for" : "Duration"} value={seconds === null ? "—" : formatSeconds(seconds)} />
          <Stat label="Hosts found" value={(scan.hosts_discovered ?? 0).toLocaleString()} />
          <Stat label="New findings" value={(scan.findings_created ?? 0).toLocaleString()} />
          <Stat label="Updated findings" value={(scan.findings_updated ?? 0).toLocaleString()} />
          <Stat label="Retries used" value={`${retries} of ${maxRetries}`} />
        </dl>
      </Card>

      {failure && (
        <Card className={cancelled ? "" : "border-danger/40"} ariaLabel="Why this scan stopped">
          <CardHeader
            icon="findings"
            title={failure.title}
            sub={failure.text}
            action={scan.status === "failed" && !canRetry ? <Link href="/console" className="btn btn-sm">Start a new scan</Link> : undefined}
          />
          {scan.error && !cancelled && (
            <p className="tile mt-4 max-h-60 overflow-y-auto whitespace-pre-wrap break-words p-3 font-mono text-xs text-danger">{scan.error}</p>
          )}
          {scan.status === "failed" && (
            <p className="mt-3 text-xs text-muted">
              {canRetry ? "Retry runs every stage again from the start." : `All ${maxRetries} retries are used, so this scan cannot run again.`}
            </p>
          )}
        </Card>
      )}

      {isStalled && hydrated && (
        <Card className="border-warning/40" ariaLabel="Worker not answering">
          <CardHeader
            icon="clock"
            title={`The worker has been silent for ${formatSeconds(heartbeatAge ?? 0)}`}
            sub="It should report every 15 seconds. The server may have run out of memory or restarted. Cancel this scan, then retry it."
          />
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <Card>
          <CardHeader
            icon="pipeline"
            title="Stages"
            sub={
              scan.worker_heartbeat_at
                ? <>Worker last seen <LocalTime value={scan.worker_heartbeat_at} show="time" />{heartbeatAge !== null && hydrated ? ` (${formatSeconds(heartbeatAge)} ago)` : ""}</>
                : "No worker signal recorded"
            }
            action={stages.length > 0 ? <span className="text-xs text-muted">{stages.length} {active ? "so far" : "stages"}</span> : undefined}
          />
          {stages.length ? (
            <ol className="mt-4">
              {stages.map(([id, stage], index) => <StageRow key={id} id={id} stage={stage} ended={!active} last={index === stages.length - 1} />)}
            </ol>
          ) : (
            <Empty icon="pipeline" className="mt-4" title={active ? "No stages yet" : "No stages recorded"}>Each stage shows up here as soon as the worker starts it.</Empty>
          )}
        </Card>

        <Card className="flex flex-col">
          <CardHeader
            icon="terminal"
            title="Log"
            sub="Newest first"
            action={
              <span className="flex items-center gap-2 text-xs text-muted">
                {active && <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-success text-success" />}
                {active && "Live · "}{logs.length.toLocaleString()} {logs.length === 1 ? "line" : "lines"}
              </span>
            }
          />
          {logs.length ? (
            // On wide screens the list is as tall as the stages beside it and scrolls inside.
            <ol className="tile mt-4 max-h-96 divide-y divide-border overflow-y-auto font-mono text-xs leading-relaxed lg:h-0 lg:max-h-none lg:min-h-96 lg:grow" tabIndex={0} aria-label="Log lines">
              {logs.map((log, index) => (
                <li key={log.id ?? `${log.created_at}-${index}`} className="flex flex-wrap items-baseline gap-x-3 px-3 py-2 sm:flex-nowrap">
                  <span className="w-[84px] shrink-0 text-[11px] text-muted-dim"><LocalTime value={log.created_at} show="time" /></span>
                  <span className={`w-14 shrink-0 ${LEVEL_TEXT[log.level ?? "info"] ?? "text-muted"}`}>{log.level ?? "info"}</span>
                  {log.stage && <span className="shrink-0 text-accent xl:w-36">{log.stage}</span>}
                  <span className="min-w-0 basis-full break-words [overflow-wrap:anywhere] sm:flex-1 sm:basis-0">{log.message}</span>
                </li>
              ))}
            </ol>
          ) : (
            <Empty icon="terminal" className="mt-4 flex-1" title={active ? "No log lines yet" : "No log lines"}>The worker writes a line each time a stage starts or ends.</Empty>
          )}
        </Card>
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col-reverse justify-end gap-1.5">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="numeral text-[26px]">{value}</dd>
    </div>
  );
}

function StageIcon({ status }: { status?: string }) {
  if (status === "done" || status === "failed" || status === "running") return <ScanStatusIcon status={status} />;
  if (status === "stopped") return <ScanStatusIcon status="failed" />;
  if (status === "refused") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-warning/20 text-warning"><Icon name="lock" size={12} strokeWidth={2.2} /></span>;
  if (status === "skipped") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-tint-strong text-muted"><Icon name="minus" size={12} strokeWidth={2.2} /></span>;
  return <ScanStatusIcon status="queued" />;
}

const STAGE_STATUS: Record<string, { label: string; className: string }> = {
  done: { label: "Done", className: "text-muted" },
  running: { label: "Running", className: "text-warning" },
  failed: { label: "Failed", className: "text-danger" },
  stopped: { label: "Did not finish", className: "text-danger" },
  skipped: { label: "Skipped", className: "text-muted-dim" },
  refused: { label: "Not allowed", className: "text-warning" },
};

function StageRow({ id, stage, ended, last }: { id: string; stage: StageInfo; ended: boolean; last: boolean }) {
  // A stage still marked "running" after the scan ended never finished.
  const state = ended && stage.status === "running" ? "stopped" : stage.status;
  const status = STAGE_STATUS[state ?? ""] ?? { label: state ?? "Unknown", className: "text-muted" };
  const count = stageCount(stage);
  const problem = [stage.error, stage.warning].find((note) => typeof note === "string") as string | undefined;
  const reason = typeof stage.detail === "string" ? stage.detail : undefined;
  return (
    <li className="relative flex gap-3 pb-3.5 last:pb-0">
      {!last && <span aria-hidden className="absolute bottom-0.5 left-[10.5px] top-[25px] w-px bg-border-strong" />}
      <StageIcon status={state} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-3">
          <p className="min-w-0 text-[13px] font-medium leading-[22px]" title={id}>{stageLabel(id)}</p>
          <p className="shrink-0 text-xs tabular-nums text-muted-dim">
            {stage.duration !== undefined && <span className="text-muted">{stage.duration}s · </span>}
            {stage.at ? <LocalTime value={stage.at} show="time" /> : "—"}
          </p>
        </div>
        <p className="text-xs text-muted">
          <span className={status.className}>{status.label}</span>
          {count && ` · ${count}`}
          {reason && ` · ${reason}`}
        </p>
        {problem && <p className={`mt-0.5 break-words text-xs ${stage.status === "failed" ? "text-danger" : "text-warning"}`}>{problem}</p>}
      </div>
    </li>
  );
}
