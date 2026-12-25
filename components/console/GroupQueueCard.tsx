import Link from "next/link";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS, STAGE_ORDER } from "@/lib/stages";
import type { Scan } from "@/lib/types";

type Counts = Record<"queued" | "running" | "done" | "failed", number | null>;

const COUNTS = [
  { key: "running", label: "Running", dot: "bg-warning" },
  { key: "queued", label: "Waiting", dot: "bg-accent" },
  { key: "done", label: "Done", dot: "bg-success" },
  { key: "failed", label: "Failed", dot: "bg-danger" },
] as const;

function LoadError({ text, detail, disabled, onRetry }: { text: string; detail: string; disabled: boolean; onRetry: () => void }) {
  return (
    <div role="alert" className="flex items-center justify-between gap-3 rounded-2xl border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
      <span title={detail}>{text}</span>
      <button type="button" disabled={disabled} onClick={onRetry} className="btn btn-sm btn-danger">Retry</button>
    </div>
  );
}

const MODE_LABEL: Record<Scan["mode"], string> = { passive: "Passive scan", full: "Full scan", enrich: "Enrichment" };

const SHOWN = 4;

/** What the worker is doing for the chosen group, what waits, and the way to stop it. */
export function GroupQueueCard({
  scans, counts, pending, loading, busy, countError, listError, onStop, onRetryCounts, onRetryList,
}: {
  scans: Scan[]; counts: Counts; pending: number; loading: boolean; busy: boolean;
  countError: string | null; listError: string | null;
  onStop: () => void; onRetryCounts: () => void; onRetryList: () => void;
}) {
  const running = scans.filter((scan) => scan.status === "running").slice(0, SHOWN);
  const next = scans
    .filter((scan) => scan.status === "queued")
    .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || a.created_at.localeCompare(b.created_at))
    .slice(0, SHOWN - running.length);

  return (
    <Card className="flex flex-col gap-4">
      <CardHeader
        icon="clock"
        title="Queue"
        sub="Scans in this group"
        action={pending > 0 && !countError && (
          <button type="button" onClick={onStop} disabled={busy} className="btn btn-sm btn-danger"><Icon name="stop" size={14} /> Stop queue</button>
        )}
      />

      {countError && <LoadError text="Could not load the scan counts." detail={countError} disabled={loading} onRetry={onRetryCounts} />}
      <dl className="grid grid-cols-4 gap-2">
        {COUNTS.map((item) => (
          <div key={item.key} className="tile flex flex-col-reverse items-center gap-1.5 px-1 py-3">
            <dt className="flex items-center gap-1.5 text-[11px] text-muted"><span className={`h-1.5 w-1.5 rounded-full ${item.dot}`} />{item.label}</dt>
            <dd className="numeral text-xl">{loading ? "…" : countError ? "—" : counts[item.key]?.toLocaleString() ?? "…"}</dd>
          </div>
        ))}
      </dl>

      {listError ? (
        <LoadError text="Could not load the running scan." detail={listError} disabled={loading} onRetry={onRetryList} />
      ) : running.length + next.length > 0 ? (
        <ul className="flex flex-col gap-2">
          {running.map((scan) => {
            const total = scan.total_stages || STAGE_ORDER.length;
            const done = Math.min(total, scan.completed_stages
              ?? STAGE_ORDER.filter((key) => ["done", "skipped", "refused"].includes(scan.stages?.[key]?.status)).length);
            return (
              <li key={scan.id}>
                <Link href={`/scans/${scan.id}`} className="tile tile-hover flex items-center gap-3 border-l-[3px] border-l-warning py-2.5 pl-3 pr-3.5">
                  <span className="w-8 shrink-0 text-xs font-medium text-warning">Now</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-[13px] font-medium">{scan.input}</span>
                    <span className="mt-0.5 block truncate text-xs text-muted">
                      {scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : "Starting"} · step {done} of {total}
                    </span>
                    <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-tint-strong">
                      <span className="block h-full rounded-full bg-warning" style={{ width: `${(done / total) * 100}%` }} />
                    </span>
                  </span>
                </Link>
              </li>
            );
          })}
          {next.map((scan) => (
            <li key={scan.id}>
              <Link href={`/scans/${scan.id}`} className="tile tile-hover flex items-center gap-3 border-l-[3px] border-l-accent py-2.5 pl-3 pr-3.5">
                <span className="w-8 shrink-0 text-xs font-medium text-accent">Next</span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-mono text-[13px] font-medium">{scan.input}</span>
                  <span className="mt-0.5 block truncate text-xs text-muted">{MODE_LABEL[scan.mode]}</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="tile px-3.5 py-3 text-[13px] text-muted">
          {pending > 0 ? "Older scans in this group are in the queue." : "Nothing is running. Scans you start show up here."}
        </p>
      )}

      {pending > 0 && !countError && (
        <p className="mt-auto text-xs text-muted">
          <span className="font-medium text-foreground">{pending.toLocaleString()} scan{pending === 1 ? "" : "s"} left.</span>{" "}
          The server runs two at a time. You can add more now, and you get a notification as each one finishes.
        </p>
      )}
    </Card>
  );
}
