import Link from "next/link";
import { Card, CardHeader, Empty, ViewAll } from "@/components/ui/Card";
import type { QueueCounts } from "@/lib/dashboardShape";
import { STAGE_LABELS } from "@/lib/stages";
import type { Scan } from "@/lib/types";

const SHOWN = 4;

/** What the worker is doing now and what it takes next. */
export function QueueCard({
  running, scans, queue, loading, error, onRetry, order,
}: {
  running: Scan[]; scans: Scan[]; queue: QueueCounts; loading: boolean; error: string | null; onRetry: () => void; order: number;
}) {
  const waiting = scans
    .filter((scan) => scan.status === "queued")
    .sort((a, b) =>
      (a.queue_position ?? Infinity) - (b.queue_position ?? Infinity)
      || (b.priority ?? 0) - (a.priority ?? 0)
      || a.created_at.localeCompare(b.created_at));
  const now = running.slice(0, SHOWN);
  const next = waiting.slice(0, SHOWN - now.length);
  const more = queue.running + queue.queued - now.length - next.length;

  return (
    <Card order={order} className="flex flex-col">
      <CardHeader icon="clock" title="Now and next" action={<ViewAll href="/scans" />} />
      {error ? (
        <div className="mt-4 flex items-center justify-between gap-3 rounded-2xl border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
          <span title={error}>Could not load the running scan.</span>
          <button type="button" onClick={onRetry} className="btn btn-sm btn-danger">Retry</button>
        </div>
      ) : now.length + next.length === 0 ? (
        <Empty
          icon="clock"
          className="mt-4 flex-1"
          title={loading ? "Checking the queue…" : queue.queued > 0 ? "Waiting for the worker" : "Nothing is scanning"}
          action={queue.queued === 0 && !loading ? <Link href="/console" className="btn btn-sm btn-accent">Start a scan</Link> : undefined}
        >
          {queue.queued > 0 ? `${queue.queued.toLocaleString()} scans are queued.` : "Scans you start show up here with their progress."}
        </Empty>
      ) : (
        <ul className="mt-4 flex flex-col gap-2">
          {now.map((scan) => {
            const total = scan.total_stages ?? 0;
            const done = Math.min(scan.completed_stages ?? 0, total);
            return (
              <li key={scan.id}>
                <Link href={`/scans/${scan.id}`} className="tile tile-hover flex items-center gap-3 border-l-[3px] border-l-warning py-2.5 pl-3 pr-3.5">
                  <span className="w-9 shrink-0 text-xs font-medium text-warning">Now</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-[13px] font-medium">{scan.input}</span>
                    <span className="mt-0.5 block truncate text-xs text-muted">
                      {scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : "Starting"}{total > 0 && ` · step ${done} of ${total}`}
                    </span>
                    {total > 0 && (
                      <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-tint-strong">
                        <span className="block h-full rounded-full bg-warning" style={{ width: `${(done / total) * 100}%` }} />
                      </span>
                    )}
                  </span>
                </Link>
              </li>
            );
          })}
          {next.map((scan, index) => (
            <li key={scan.id}>
              <Link href={`/scans/${scan.id}`} className="tile tile-hover flex items-center gap-3 border-l-[3px] border-l-accent py-2.5 pl-3 pr-3.5">
                <span className="w-9 shrink-0 text-xs font-medium tabular-nums text-accent">#{scan.queue_position ?? index + 1}</span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-mono text-[13px] font-medium">{scan.input}</span>
                  <span className="mt-0.5 block truncate text-xs text-muted">
                    {scan.mode === "full" ? "Full scan" : scan.mode === "passive" ? "Passive scan" : "Enrichment"}{(scan.priority ?? 0) > 0 && " · high priority"}
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      {!error && more > 0 && now.length + next.length > 0 && (
        <p className="mt-auto pt-3 text-xs text-muted">{more.toLocaleString()} more waiting</p>
      )}
    </Card>
  );
}
