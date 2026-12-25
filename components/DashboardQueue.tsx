"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { LocalTime, TimeAgo, useHydrated } from "@/components/LocalTime";
import { MODE_LABEL, StateBadge, scanDuration, scanState } from "@/components/ScanBadges";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import type { Scan } from "@/lib/types";
import { useWorkerHealth, type WorkerHealth } from "@/lib/useWorkerHealth";

type Queue = { queued: number; running: number; done: number; failed: number };
type BulkAction = "cancel" | "retry" | "clear";
type QueueFilter = "active" | "all" | "queued" | "running" | "done" | "failed";

const FILTER_WORD: Record<QueueFilter, string> = {
  active: "active ", all: "", queued: "waiting ", running: "running ", done: "finished ", failed: "failed ",
};

function durationMinutes(scan: Scan): number | null {
  if (!scan.started_at || !scan.finished_at) return null;
  const value = (new Date(scan.finished_at).getTime() - new Date(scan.started_at).getTime()) / 60000;
  return Number.isFinite(value) && value >= 0 ? value : null;
}

function formatAge(seconds: number) {
  return seconds < 120 ? `${seconds}s` : seconds < 7200 ? `${Math.floor(seconds / 60)}m` : `${Math.floor(seconds / 3600)}h`;
}

function formatMinutes(minutes: number) {
  return minutes >= 60 ? `${Math.floor(minutes / 60)}h ${minutes % 60}m` : `${minutes}m`;
}

/** Every scan in line, with the controls for the line as a whole. */
export function DashboardQueue({
  queue,
  scans,
  onRefresh,
}: {
  queue: Queue;
  scans: Scan[];
  onRefresh: () => void;
}) {
  const worker = useWorkerHealth();
  const [filter, setFilter] = useState<QueueFilter>("active");
  const [visibleLimit, setVisibleLimit] = useState(25);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [confirming, setConfirming] = useState<{ action: BulkAction; count: number } | null>(null);
  const hydrated = useHydrated();
  const [showWorkerHelp, setShowWorkerHelp] = useState(false);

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
    <Card>
      <CardHeader
        icon="layers"
        title="Queue"
        sub={queue.queued > 0 ? `About ${formatMinutes(estimate)} until it is empty, going by recent scans` : "Nothing is waiting"}
        action={
          <>
            <button type="button" disabled={busy || queue.failed === 0} onClick={() => void askAction("retry")} className="btn btn-sm">
              <Icon name="refresh" size={13} /> Retry recent failures
            </button>
            <button type="button" disabled={busy || queue.queued === 0} onClick={() => void askAction("cancel")} className="btn btn-sm btn-danger">
              Cancel waiting scans
            </button>
            <button type="button" disabled={busy} onClick={() => void askAction("clear")} className="btn btn-sm btn-danger">
              Clear old scans
            </button>
          </>
        }
      />

      {message && <p role="status" className="mt-4 text-[13px] text-accent">{message}</p>}

      {confirming && (
        <div
          role="alertdialog"
          aria-label="Confirm"
          className={`mt-4 flex flex-wrap items-center gap-3 rounded-2xl border p-3.5 text-[13px] ${confirming.action === "retry" ? "border-border-strong bg-tint" : "border-danger/35 bg-danger/10"}`}
        >
          <p className="min-w-[220px] flex-1">
            {confirming.action === "cancel" && <>Cancel <strong>{confirming.count.toLocaleString()}</strong> waiting scan{confirming.count === 1 ? "" : "s"}?</>}
            {confirming.action === "retry" && <>Run <strong>{confirming.count.toLocaleString()}</strong> recently failed scan{confirming.count === 1 ? "" : "s"} again? Full scans actively probe their targets.</>}
            {confirming.action === "clear" && <>Permanently delete <strong>{confirming.count.toLocaleString()}</strong> finished scan{confirming.count === 1 ? "" : "s"} older than 7 days, with their logs? Hosts and findings are kept. This cannot be undone.</>}
          </p>
          <div className="flex gap-2">
            <button type="button" autoFocus onClick={() => setConfirming(null)} className="btn">Keep</button>
            <button type="button" disabled={busy} onClick={() => void runAction(confirming.action)} className={`btn ${confirming.action === "retry" ? "btn-accent" : "btn-danger"}`}>
              {confirming.action === "cancel" ? "Cancel scans" : confirming.action === "retry" ? "Run again" : "Delete scans"}
            </button>
          </div>
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="seg" role="group" aria-label="Filter the queue">
          {(
            [
              ["active", "Active", queue.queued + queue.running],
              ["all", "All", queue.queued + queue.running + queue.done + queue.failed],
              ["queued", "Waiting", queue.queued],
              ["running", "Running", queue.running],
              ["done", "Finished", queue.done],
              ["failed", "Failed", queue.failed],
            ] as const
          ).map(([key, label, value]) => (
            <button
              key={key}
              type="button"
              aria-pressed={filter === key}
              data-active={filter === key}
              onClick={() => {
                setFilter(key);
                setVisibleLimit(25);
              }}
              className="seg-item"
            >
              {label} <span className="ml-1 text-xs font-normal tabular-nums text-muted">{value.toLocaleString()}</span>
            </button>
          ))}
        </div>
        <WorkerLine worker={worker} heartbeatAge={heartbeatAge} helpOpen={showWorkerHelp} onToggleHelp={() => setShowWorkerHelp(!showWorkerHelp)} />
      </div>

      {showWorkerHelp && <WorkerHelp />}

      {visible.length > 0 ? (
        <>
          <div className="mt-4 overflow-x-auto">
            <table className="block w-full text-left text-[13px] lg:table">
              <thead className="hidden text-xs text-muted lg:table-header-group">
                <tr>
                  <th className="pb-2 pr-4 font-normal">Scan</th>
                  <th className="pb-2 pr-4 font-normal">Status</th>
                  <th className="pb-2 pr-4 font-normal">Progress</th>
                  <th className="pb-2 pr-4 font-normal">Priority</th>
                  <th className="hidden pb-2 pr-4 font-normal xl:table-cell">Retries</th>
                  <th className="pb-2 pr-4 font-normal">Added</th>
                  <th className="pb-2 font-normal"><span className="sr-only">Action</span></th>
                </tr>
              </thead>
              <tbody className="block lg:table-row-group">
                {visible.slice(0, visibleLimit).map((scan) => (
                  <QueueRow
                    key={scan.id}
                    scan={scan}
                    position={queuedPosition.get(scan.id)}
                    averageDuration={averageDuration}
                    heartbeatAge={heartbeatOf(scan)}
                    workerOffline={worker?.ok === false}
                    busy={busy}
                    onPriority={(value) => void setPriority(scan.id, value)}
                    onCancel={() => void cancelIndividualScan(scan.id)}
                    onRetry={() => void retryIndividualScan(scan.id)}
                  />
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-xs text-muted">
            Showing {Math.min(visibleLimit, visible.length)} of {visible.length} loaded scans. The counts above include every scan.
          </p>
          {visible.length > visibleLimit && (
            <button type="button" onClick={() => setVisibleLimit((count) => count + 25)} className="btn mx-auto mt-3 flex">
              Show {Math.min(25, visible.length - visibleLimit)} more
            </button>
          )}
        </>
      ) : (
        <Empty icon="queue" className="mt-4" title={`No ${FILTER_WORD[filter]}scans in the loaded list`}>
          {(filter === "active" || filter === "queued") && queue.queued > 0 && "Older waiting scans may be outside the recent list."}
        </Empty>
      )}
    </Card>
  );
}

/** Whether the scanning server answers, and when a running scan last reported. */
function WorkerLine({ worker, heartbeatAge, helpOpen, onToggleHelp }: { worker: WorkerHealth | null; heartbeatAge: number | null; helpOpen: boolean; onToggleHelp: () => void }) {
  const offline = worker?.ok === false;
  return (
    <div className={`flex flex-wrap items-center gap-x-3 gap-y-1 text-xs ${offline ? "w-full rounded-2xl border border-danger/35 bg-danger/10 py-2 pl-3.5 pr-2" : ""}`}>
      <span className={`flex items-center gap-2 font-medium ${offline ? "text-danger" : ""}`}>
        <span className={`h-2 w-2 rounded-full ${worker?.ok ? "bg-success" : offline ? "bg-danger" : "bg-muted-dim"}`} />
        {worker?.ok ? "Worker online" : offline ? "Worker offline" : "Checking the worker"}
      </span>
      {worker?.ok && (
        <span className="text-muted">
          {worker.latencyMs ?? "—"} ms · {heartbeatAge === null ? "idle" : `last sign of life ${formatAge(heartbeatAge)} ago`}
        </span>
      )}
      {offline && <span>{worker?.error ?? "Scans wait until it is back"}</span>}
      <button type="button" aria-expanded={helpOpen} onClick={onToggleHelp} className={`btn btn-sm btn-ghost ${offline ? "ml-auto" : "-mr-2"}`}>
        Restart steps <Icon name="chevron-down" size={13} className={`transition-transform ${helpOpen ? "rotate-180" : ""}`} />
      </button>
    </div>
  );
}

function WorkerHelp() {
  return (
    <div className="tile mt-3 p-4 text-[13px]">
      <p className="font-medium">Restart the worker</p>
      <p className="mt-1 text-xs text-muted">If the worker is offline or scans do not move, sign in to the scanning server over SSH and run:</p>
      <pre className="mt-3 overflow-x-auto rounded-xl bg-tint p-3 font-mono text-xs leading-relaxed">
{`# 1. Check the service
sudo systemctl status recon-worker

# 2. Restart it
sudo systemctl restart recon-worker

# 3. Follow its log
sudo journalctl -u recon-worker -f`}
      </pre>
    </div>
  );
}

/** A table row on wide screens, a stacked row on small ones. */
function QueueRow({
  scan, position, averageDuration, heartbeatAge, workerOffline, busy, onPriority, onCancel, onRetry,
}: {
  scan: Scan; position: number | undefined; averageDuration: number; heartbeatAge: number | null; workerOffline: boolean; busy: boolean;
  onPriority: (value: string) => void; onCancel: () => void; onRetry: () => void;
}) {
  const queued = scan.status === "queued";
  const retries = `${scan.retry_count ?? 0} of ${scan.max_retries ?? 3}`;
  const cell = "lg:py-2.5 lg:pr-4";
  return (
    <tr className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 border-t border-border py-3 transition-colors lg:table-row lg:hover:bg-tint">
      <td className={`${cell} lg:w-full lg:max-w-0 xl:w-2/5`}>
        <Link href={`/scans/${scan.id}`} title={scan.input} className="block truncate font-mono font-medium hover:text-accent hover:underline">{scan.input}</Link>
        <span className="block truncate text-xs text-muted">
          {MODE_LABEL[scan.mode] ?? scan.mode}
          <span className="lg:hidden"> · <TimeAgo value={scan.created_at} /></span>
          <span className="xl:hidden"> · {retries} retries</span>
          {!queued && (scan.priority ?? 0) > 0 && <span className="lg:hidden"> · priority {scan.priority}</span>}
        </span>
      </td>
      <td className={`${cell} justify-self-end`}><StateBadge state={scanState(scan)} /></td>
      <td className={`${cell} ${queued ? "col-span-2" : "row-start-2"} min-w-0 text-xs lg:min-w-44`}>
        <Progress scan={scan} position={position} averageDuration={averageDuration} heartbeatAge={heartbeatAge} workerOffline={workerOffline} />
      </td>
      <td className={`${cell} ${queued ? "" : "hidden lg:table-cell"}`}>
        {queued ? (
          <label className="flex items-center gap-2 text-xs text-muted">
            <span className="lg:sr-only">Priority</span>
            <select
              value={scan.priority ?? 0}
              disabled={busy}
              onChange={(event) => onPriority(event.target.value)}
              className="field field-sm w-auto text-xs"
              title="Higher priority runs earlier in the queue"
            >
              <option value="0">0 (Normal)</option>
              <option value="25">25 (Medium)</option>
              <option value="50">50 (High)</option>
              <option value="75">75 (Urgent)</option>
              <option value="100">100 (Immediate)</option>
            </select>
          </label>
        ) : (
          <span className="text-muted">{scan.priority ?? 0}</span>
        )}
      </td>
      <td className={`${cell} hidden whitespace-nowrap text-muted xl:table-cell`}>{retries}</td>
      <td className={`${cell} hidden whitespace-nowrap text-xs text-muted lg:table-cell`}>
        <span className="xl:hidden"><TimeAgo value={scan.created_at} /></span>
        <span className="hidden xl:inline"><LocalTime value={scan.created_at} /></span>
      </td>
      <td className={`${queued ? "row-start-3" : "row-start-2"} col-start-2 justify-self-end text-right lg:py-2.5`}>
        {queued || scan.status === "running" ? (
          <button type="button" disabled={busy} onClick={onCancel} aria-label={`Cancel the scan of ${scan.input}`} className="btn btn-sm">Cancel</button>
        ) : scan.status === "failed" && (scan.retry_count ?? 0) < (scan.max_retries ?? 3) ? (
          <button type="button" disabled={busy} onClick={onRetry} aria-label={`Retry the scan of ${scan.input}`} className="btn btn-sm">Retry</button>
        ) : null}
      </td>
    </tr>
  );
}

/** Place in line, current step, or how it ended, with anything wrong underneath. */
function Progress({ scan, position, averageDuration, heartbeatAge, workerOffline }: {
  scan: Scan; position: number | undefined; averageDuration: number; heartbeatAge: number | null; workerOffline: boolean;
}) {
  const stage = scan.stage && scan.stage !== "done" ? STAGE_LABELS[scan.stage] ?? scan.stage : null;
  if (scan.status === "queued") {
    return (
      <span className="text-muted">
        {position === undefined ? "Position unknown" : <strong className="font-medium text-foreground">#{position}</strong>}
        {workerOffline
          ? <span className="text-warning"> · worker is offline</span>
          // The worker runs two scans at once.
          : position !== undefined && ` · starts in about ${formatMinutes(Math.max(1, Math.round((position * averageDuration) / 2)))}`}
      </span>
    );
  }
  if (scan.status === "running") {
    return (
      <>
        {stage ?? "Starting"}
        {heartbeatAge !== null && heartbeatAge > 90 && (
          <span className="block text-danger" title="The worker has stopped reporting on this scan">Stalled for {formatAge(heartbeatAge)}</span>
        )}
      </>
    );
  }
  if (scan.status === "failed") {
    return (
      <>
        {stage && <span className="block text-muted">Stopped at {stage}</span>}
        <span className="block max-w-72 truncate" title={scan.error ?? undefined}>{scan.error ?? "No reason was recorded"}</span>
      </>
    );
  }
  const duration = scanDuration(scan);
  return <span className="text-muted">{duration ? `Took ${duration}` : "—"}</span>;
}
