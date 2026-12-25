import Link from "next/link";
import type { GroupScansState } from "@/components/console/useGroupScans";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS, STAGE_ORDER } from "@/lib/stages";
import type { Scan } from "@/lib/types";

const SHOWN = 5;

function progress(scan: Scan) {
  const total = scan.total_stages || STAGE_ORDER.length;
  const done = Math.min(total, scan.completed_stages
    ?? STAGE_ORDER.filter((key) => ["done", "skipped", "refused"].includes(scan.stages?.[key]?.status)).length);
  return { total, done };
}

function ScanLink({ scan }: { scan: Scan }) {
  const running = scan.status === "running";
  const { total, done } = progress(scan);
  const edge = { running: "border-l-warning", queued: "border-l-accent", done: "border-l-success", failed: "border-l-danger" }[scan.status];
  return (
    <Link href={`/scans/${scan.id}`} className={`tile tile-hover flex min-h-14 items-center gap-3 border-l-[3px] py-2.5 pl-3.5 pr-3 ${edge}`}>
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-[13px] font-medium">{scan.input}</span>
        <span className="mt-0.5 block truncate text-xs text-muted">
          {running ? `${scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : "Starting"}, step ${done} of ${total}`
            : scan.status === "queued" ? "Waiting for its turn"
              : scan.status === "done" ? "Finished. Open it to see the results"
                : scan.error ?? "Did not finish. Open it to see why"}
        </span>
        {running && (
          <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-tint-strong">
            <span className="block h-full rounded-full bg-warning" style={{ width: `${(done / total) * 100}%` }} />
          </span>
        )}
      </span>
      <span className="text-xs text-accent max-sm:sr-only">Open</span>
      <Icon name="chevron-right" size={16} className="text-muted" />
    </Link>
  );
}

/** The scans that run now, the ones just started, and the way to stop them. */
export function RunningCard({ group, started, busy, onStop }: {
  group: GroupScansState; started: string[]; busy: boolean; onStop: () => void;
}) {
  const { scans, active, counts, error } = group;
  // The two lists can be moments apart, so the newest known row decides the status.
  const latest = new Map([...active, ...scans].map((scan) => [scan.id, scan]));
  const isOpen = (scan: Scan) => scan.status === "running" || scan.status === "queued";
  const rows = [...new Set([
    ...[...latest.values()].filter((scan) => scan.status === "running").map((scan) => scan.id),
    ...started.filter((id) => latest.has(id)),
    ...active.map((scan) => scan.id),
  ])].map((id) => latest.get(id)!).filter((scan) => isOpen(scan) || started.includes(scan.id)).slice(0, SHOWN);
  const pending = counts ? counts.queued + counts.running : 0;
  const hidden = pending - rows.filter(isOpen).length;

  return (
    <Card className="flex flex-col">
      <CardHeader
        icon="activity"
        title="Running now"
        action={pending > 0 && (
          <button type="button" onClick={onStop} disabled={busy} className="btn btn-sm btn-danger min-h-9"><Icon name="stop" size={14} /> {pending === 1 ? "Stop" : "Stop all"}</button>
        )}
      />
      {error && (
        <div role="alert" className="mt-4 flex items-center justify-between gap-3 rounded-2xl border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
          <span title={error}>Could not read the scans.</span>
          <button type="button" onClick={() => void group.reload()} className="btn btn-sm btn-danger">Try again</button>
        </div>
      )}
      {rows.length > 0 ? (
        <ul className="mt-4 flex flex-col gap-2">{rows.map((scan) => <li key={scan.id}><ScanLink scan={scan} /></li>)}</ul>
      ) : !error && (
        <Empty icon="scan" className="mt-4 flex-1" title={pending > 0 ? `${pending.toLocaleString()} scans are waiting` : "Nothing is running"}>
          {pending > 0 ? "They start as soon as the scan server is free." : "Scans you start show up here. You can close the page while they run."}
        </Empty>
      )}
      {rows.length > 0 && pending > 0 && (
        <p className="mt-3 text-xs text-muted">
          {hidden > 0 && <><b className="font-medium text-foreground">{hidden.toLocaleString()} more</b> waiting. </>}
          You can leave this page. You get a notification when a scan is done.
        </p>
      )}
    </Card>
  );
}
