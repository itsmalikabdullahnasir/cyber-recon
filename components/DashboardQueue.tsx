"use client";

import { useEffect, useMemo, useState } from "react";
import type { Scan } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { STAGE_LABELS } from "@/lib/stages";

type Queue = { queued: number; running: number; done: number; failed: number };
type BulkAction = "cancel" | "retry" | "clear";
type QueueFilter = "active" | "all" | "queued" | "running" | "done" | "failed";
type WorkerState = { ok: boolean; pending?: number | null; latencyMs?: number; error?: string };

function durationMinutes(scan: Scan): number | null {
  if (!scan.started_at || !scan.finished_at) return null;
  const value = (new Date(scan.finished_at).getTime() - new Date(scan.started_at).getTime()) / 60000;
  return Number.isFinite(value) && value >= 0 ? value : null;
}

function formatAge(seconds: number) {
  return seconds < 120 ? `${seconds}s` : seconds < 7200 ? `${Math.floor(seconds / 60)}m` : `${Math.floor(seconds / 3600)}h`;
}

export function DashboardQueue({
  queue,
  scans,
  onRefresh,
}: {
  queue: Queue;
  scans: Scan[];
  onRefresh: () => void;
}) {
  const [filter, setFilter] = useState<QueueFilter>("active");
  const [visibleLimit, setVisibleLimit] = useState(25);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [worker, setWorker] = useState<WorkerState | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [confirming, setConfirming] = useState<{ action: BulkAction; count: number } | null>(null);
  const hydrated = useHydrated();
  const [showWorkerHelp, setShowWorkerHelp] = useState(false);

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const response = await fetch("/api/worker-health", { cache: "no-store" });
        const data = (await response.json()) as WorkerState;
        if (active) setWorker(data);
      } catch {
        if (active) setWorker({ ok: false, error: "Health check failed" });
      }
    };
    void check();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void check();
    }, 60000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  // Only tick while a scan is running, to keep the heartbeat age current.
  useEffect(() => {
    if (queue.running === 0) return;
    const timer = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(timer);
  }, [queue.running]);

  const averageDuration = useMemo(() => {
    const durations = scans.map(durationMinutes).filter((value): value is number => value !== null);
    return durations.length ? durations.reduce((sum, value) => sum + value, 0) / durations.length : 4;
  }, [scans]);

  const estimate = useMemo(() => {
    // The worker runs two scans at once.
    return Math.max(1, Math.ceil((queue.queued * averageDuration) / 2));
  }, [queue.queued, averageDuration]);

  const queuedPosition = useMemo(() => {
    return new Map(
      scans
        .filter((scan): scan is Scan & { queue_position: number } =>
          scan.status === "queued" && scan.queue_position != null,
        )
        .map((scan) => [scan.id, scan.queue_position]),
    );
  }, [scans]);

  const visible = filter === "all"
    ? scans
    : filter === "active"
      ? scans.filter((scan) => scan.status === "queued" || scan.status === "running")
      : scans.filter((scan) => scan.status === filter);
  // Seconds since each running scan last reported. The clock differs between
  // server and browser, so ages only appear in the browser.
  const heartbeatOf = (scan: Scan) =>
    hydrated && scan.status === "running" && scan.worker_heartbeat_at
      ? Math.max(0, Math.round((now - new Date(scan.worker_heartbeat_at).getTime()) / 1000))
      : null;
  const ages = scans.map(heartbeatOf).filter((age): age is number => age !== null);
  const heartbeatAge = ages.length ? Math.max(...ages) : null;

  function bulkRpc(action: BulkAction, preview: boolean) {
    const supabase = createClient();
    return action === "cancel"
      ? supabase.rpc("cancel_queued_scans", { p_preview: preview })
      : action === "retry"
        ? supabase.rpc("retry_failed_scans", { p_preview: preview })
        : supabase.rpc("clear_old_scans", { p_days: 7, p_preview: preview });
  }

  // Step 1: ask the database how many scans would change, then confirm.
  async function askAction(action: BulkAction) {
    setBusy(true);
    setMessage(null);
    setConfirming(null);
    try {
      const { data, error } = await bulkRpc(action, true);
      if (error) setMessage(error.message);
      else if (!data) setMessage(action === "retry" ? "No scans failed in the last 7 days." : "Nothing to change.");
      else setConfirming({ action, count: Number(data) });
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not preview this scan action.");
    } finally {
      setBusy(false);
    }
  }

  async function runAction(action: BulkAction) {
    setBusy(true);
    setMessage(null);
    setConfirming(null);
    try {
      const { data: changed, error } = await bulkRpc(action, false);
      if (error) setMessage(error.message);
      else {
        setMessage(
          `${changed ?? 0} scan${changed === 1 ? "" : "s"} ${
            action === "clear" ? "cleared" : action === "cancel" ? "cancelled" : "re-queued"
          }.`
        );
        onRefresh();
      }
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not apply this scan action.");
    } finally {
      setBusy(false);
    }
  }

  async function cancelIndividualScan(scanId: string) {
    setBusy(true);
    try {
      const { error } = await createClient().rpc("cancel_scan", { p_scan_id: scanId });
      setMessage(error ? error.message : "Scan cancelled.");
      if (!error) onRefresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not cancel this scan.");
    } finally {
      setBusy(false);
    }
  }

  async function retryIndividualScan(scanId: string) {
    setBusy(true);
    try {
      const { error } = await createClient().rpc("retry_scan", { p_scan_id: scanId });
      setMessage(error ? error.message : "Scan re-queued for execution.");
      if (!error) onRefresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not retry this scan.");
    } finally {
      setBusy(false);
    }
  }

  async function setPriority(scanId: string, value: string) {
    const priority = Number(value);
    if (!Number.isInteger(priority) || priority < 0 || priority > 100) {
      setMessage("Priority must be an integer from 0 to 100.");
      return;
    }
    setBusy(true);
    try {
      const { error } = await createClient().rpc("set_scan_priority", {
        p_scan_id: scanId,
        p_priority: priority,
      });
      setMessage(error ? error.message : "Scan priority updated.");
      if (!error) onRefresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not update scan priority.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="mt-1 text-lg font-semibold">Queue and worker</h3>
          <p className="mt-1 text-xs text-muted-dim">
            {queue.queued > 0
              ? `Estimated queue drain: about ${
                  estimate >= 60 ? `${Math.floor(estimate / 60)}h ${estimate % 60}m` : `${estimate}m`
                } based on recent throughput.`
              : "Nothing is waiting."}
          </p>
        </div>

        {/* Worker Status Indicator */}
        <div className="flex flex-col items-end gap-1.5">
          <div
            className={`rounded-lg border px-3 py-2 text-xs flex items-center gap-2 ${
              worker?.ok
                ? "border-emerald-500/20 bg-emerald-500/5 text-emerald-300"
                : worker === null
                  ? "border-white/10 bg-white/[0.02] text-muted-dim"
                  : "border-rose-500/25 bg-rose-500/5 text-rose-300"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                worker?.ok ? "bg-emerald-400" : "bg-rose-400 animate-pulse"
              }`}
            />
            <span className="font-semibold">
              {worker?.ok ? "Worker Online" : worker === null ? "Checking..." : "Worker Offline"}
            </span>
            {worker?.ok ? (
              <span className="text-muted-dim">
                {worker.latencyMs ?? "—"}ms ·{" "}
                {heartbeatAge === null ? "idle" : `last sign of life ${formatAge(heartbeatAge)} ago`}
              </span>
            ) : (
              <span className="text-rose-200">{worker?.error ?? "Scans will queue until reconnect"}</span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setShowWorkerHelp(!showWorkerHelp)}
            className="text-[10px] text-muted hover:text-accent underline"
          >
            {showWorkerHelp ? "Hide restart steps" : "Worker restart steps"}
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy || queue.queued === 0}
            onClick={() => void askAction("cancel")}
            className="rounded-md border border-rose-500/30 px-2.5 py-1.5 text-[11px] text-rose-300 hover:bg-rose-500/10 disabled:opacity-40"
          >
            Cancel queued
          </button>
          <button
            type="button"
            disabled={busy || queue.failed === 0}
            onClick={() => void askAction("retry")}
            className="rounded-md border border-amber-500/30 px-2.5 py-1.5 text-[11px] text-amber-300 hover:bg-amber-500/10 disabled:opacity-40"
          >
            Retry recent failures
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void askAction("clear")}
            className="rounded-md border border-white/10 px-2.5 py-1.5 text-[11px] text-muted hover:text-foreground disabled:opacity-40"
          >
            Clear old scans
          </button>
        </div>
      </div>

      {/* Worker Restart Instructions Banner */}
      {showWorkerHelp && (
        <div className="mt-4 rounded-xl border border-white/10 bg-background/60 p-4 text-xs font-mono text-muted">
          <p className="font-sans font-semibold text-foreground">Worker Host Troubleshooting &amp; Reconnection:</p>
          <p className="mt-1 font-sans text-muted-dim">
            If the worker VM went offline or scans are not progressing, SSH into your scanning host and run:
          </p>
          <pre className="mt-2 rounded bg-black/40 p-2.5 text-[11px] text-emerald-300">
{`# 1. Check systemd service status
sudo systemctl status recon-worker

# 2. Restart the worker daemon
sudo systemctl restart recon-worker

# 3. Follow real-time worker logs
sudo journalctl -u recon-worker -f`}
          </pre>
        </div>
      )}

      {/* Filter Tabs */}
      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-6">
        {(
          [
            ["active", "Active", queue.queued + queue.running],
            ["all", "All", queue.queued + queue.running + queue.done + queue.failed],
            ["queued", "Queued", queue.queued],
            ["running", "Running", queue.running],
            ["done", "Completed", queue.done],
            ["failed", "Failed", queue.failed],
          ] as const
        ).map(([key, label, value]) => (
          <button
            key={key}
            type="button"
            onClick={() => {
              setFilter(key);
              setVisibleLimit(25);
            }}
            className={`rounded-lg border px-3 py-2 text-left transition-colors ${
              filter === key
                ? "border-accent/40 bg-accent/10"
                : "border-white/5 bg-background/20 hover:border-white/10"
            }`}
          >
            <p className="text-[10px] uppercase tracking-widest text-muted-dim">{label}</p>
            <p className="mt-1 text-lg font-bold">{value.toLocaleString()}</p>
          </button>
        ))}
      </div>

      {message && <p role="status" className="mt-3 text-xs text-accent">{message}</p>}

      {confirming && (
        <div role="alertdialog" aria-label="Confirm" className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-rose-500/30 bg-rose-500/5 p-3 text-xs">
          <p className="min-w-[220px] flex-1">
            {confirming.action === "cancel" && <>Cancel <strong>{confirming.count.toLocaleString()}</strong> waiting scan(s)?</>}
            {confirming.action === "retry" && <>Run <strong>{confirming.count.toLocaleString()}</strong> recently failed scan(s) again? Full scans actively probe their targets.</>}
            {confirming.action === "clear" && <>Permanently delete <strong>{confirming.count.toLocaleString()}</strong> finished scan(s) older than 7 days, with their logs? Hosts and findings are kept. This cannot be undone.</>}
          </p>
          <button type="button" autoFocus onClick={() => setConfirming(null)} className="rounded-md border border-white/10 px-3 py-1.5 text-muted hover:text-foreground">Keep</button>
          <button type="button" disabled={busy} onClick={() => void runAction(confirming.action)} className="rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 font-semibold text-rose-300 hover:bg-rose-500/25 disabled:opacity-40">
            {confirming.action === "cancel" ? "Cancel scans" : confirming.action === "retry" ? "Run again" : "Delete scans"}
          </button>
        </div>
      )}

      {/* Scans Table */}
      {visible.length > 0 && (
        <>
        <p className="mt-4 text-[10px] text-muted-dim">
          Showing {Math.min(visibleLimit, visible.length)} of {visible.length} loaded scans. Counts above include all scans.
        </p>
        <div className="mt-2 overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead className="text-[10px] uppercase tracking-widest text-muted-dim">
              <tr>
                <th className="pb-2.5">Target</th>
                <th className="pb-2.5">Status</th>
                <th className="pb-2.5">Position / ETA</th>
                <th className="pb-2.5">Priority</th>
                <th className="pb-2.5">Retries</th>
                <th className="pb-2.5">Pipeline Diagnostics</th>
                <th className="pb-2.5">Created</th>
                <th className="pb-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {visible.slice(0, visibleLimit).map((scan) => {
                const pos = queuedPosition.get(scan.id);
                const isRunning = scan.status === "running";
                const isQueued = scan.status === "queued";
                const isFailed = scan.status === "failed";
                const age = heartbeatOf(scan);
                const scanStalled = age !== null && age > 90;

                return (
                  <tr key={scan.id} className="border-t border-white/[0.04] hover:bg-white/[0.01]">
                    <td className="py-2.5 font-mono">
                      <a
                        href={`/scans/${scan.id}`}
                        onClick={(event) => event.stopPropagation()}
                        className="font-medium text-foreground hover:text-accent hover:underline"
                      >
                        {scan.input}
                      </a>
                      <span className="ml-2 text-[10px] text-muted-dim uppercase tracking-wider">
                        ({scan.mode})
                      </span>
                    </td>
                    <td className="py-2.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] uppercase font-bold tracking-wider ${
                          isRunning
                            ? "bg-amber-500/20 text-amber-300"
                            : scan.status === "done"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : isFailed
                                ? "bg-rose-500/20 text-rose-300"
                                : "bg-blue-500/20 text-blue-300"
                        }`}
                      >
                        {scan.status}
                      </span>
                    </td>
                    <td className="py-2.5 text-muted-dim">
                      {isQueued && pos !== undefined ? (
                        <span>
                          <strong className="text-foreground">#{pos}</strong> (ETA ~
                          {Math.max(1, Math.round((pos * averageDuration) / 2))}m)
                        </span>
                      ) : isQueued ? (
                        <span>Position unavailable</span>
                      ) : isRunning ? (
                        <span className="text-amber-300 font-medium">In Progress</span>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="py-2.5">
                      {isQueued ? (
                        <select
                          value={scan.priority ?? 0}
                          disabled={busy}
                          onChange={(event) => void setPriority(scan.id, event.target.value)}
                          className="rounded border border-white/10 bg-background px-1.5 py-0.5 text-[11px]"
                          title="Higher priority runs earlier in queue"
                        >
                          <option value="0">0 (Normal)</option>
                          <option value="25">25 (Medium)</option>
                          <option value="50">50 (High)</option>
                          <option value="75">75 (Urgent)</option>
                          <option value="100">100 (Immediate)</option>
                        </select>
                      ) : (
                        <span className="text-muted-dim">{scan.priority ?? 0}</span>
                      )}
                    </td>
                    <td className="py-2.5 text-muted-dim">
                      {scan.retry_count ?? 0}/{scan.max_retries ?? 3}
                    </td>
                    <td className="py-2.5">
                      {scanStalled ? (
                        <span className="text-rose-400 font-semibold" title="The worker has stopped reporting on this scan">
                          ⚠ Stalled for {formatAge(age)}
                        </span>
                      ) : isQueued && !worker?.ok ? (
                        <span className="text-amber-300" title="Worker is offline">
                          ⏸ Waiting (Worker Offline)
                        </span>
                      ) : (
                        <span className="text-muted-dim">
                          {scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : isFailed ? (scan.error ?? "failed") : "queued"}
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 text-muted-dim">
                      <LocalTime value={scan.created_at} />
                    </td>
                    <td className="py-2.5 text-right">
                      {isQueued || isRunning ? (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void cancelIndividualScan(scan.id)}
                          className="rounded border border-rose-500/20 px-2 py-0.5 text-[10px] text-rose-300 hover:bg-rose-500/10"
                        >
                          Cancel
                        </button>
                      ) : isFailed && (scan.retry_count ?? 0) < (scan.max_retries ?? 3) ? (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void retryIndividualScan(scan.id)}
                          className="rounded border border-amber-500/20 px-2 py-0.5 text-[10px] text-amber-300 hover:bg-amber-500/10"
                        >
                          Retry
                        </button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {visible.length > visibleLimit && (
          <button
            type="button"
            onClick={() => setVisibleLimit((count) => count + 25)}
            className="btn mx-auto mt-3 flex"
          >
            Show {Math.min(25, visible.length - visibleLimit)} more
          </button>
        )}
        </>
      )}
      {visible.length === 0 && (
        <p className="mt-4 rounded-lg border border-dashed border-white/10 px-4 py-6 text-center text-xs text-muted-dim">
          No {filter === "active" ? "active " : filter === "all" ? "" : `${filter} `}scans in the loaded list.
          {(filter === "active" || filter === "queued") && queue.queued > 0 && " Older queued scans may be outside the recent list."}
        </p>
      )}
    </section>
  );
}
