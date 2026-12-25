import { SEVERITY_CHIP, riskWord } from "@/lib/severity";
import type { Scan } from "@/lib/types";

export type ScanState = "waiting" | "running" | "stalled" | "finished" | "failed" | "cancelled";

/** One word and one colour for each scan state, the same wherever a scan is listed. */
export const SCAN_STATE: Record<ScanState, { label: string; text: string; badge: string; dot: string }> = {
  waiting: { label: "Waiting", text: "text-muted", badge: "", dot: "bg-muted" },
  running: { label: "Running", text: "text-warning", badge: "border-warning/40 bg-warning/10 text-warning", dot: "bg-warning" },
  stalled: { label: "Stalled", text: "text-danger", badge: "border-danger/40 bg-danger/10 text-danger", dot: "bg-danger" },
  finished: { label: "Finished", text: "text-success", badge: "border-success/40 bg-success/10 text-success", dot: "bg-success" },
  failed: { label: "Failed", text: "text-danger", badge: "border-danger/40 bg-danger/10 text-danger", dot: "bg-danger" },
  cancelled: { label: "Cancelled", text: "text-muted", badge: "", dot: "bg-muted-dim" },
};

/** A scan the user stopped is stored as failed, so it is told apart by its error text. */
export function scanState(scan: Scan): ScanState {
  if (scan.status === "queued") return "waiting";
  if (scan.status === "running") return "running";
  if (scan.status === "done") return "finished";
  return scan.lifecycle_status === "cancelled" || /cancel|stopped/i.test(scan.error ?? "") ? "cancelled" : "failed";
}

/** Time a scan took, or has taken so far when it is still running. */
export function scanDuration(scan: Scan): string | null {
  const start = scan.started_at ?? scan.created_at;
  const end = scan.finished_at ?? (scan.status === "running" ? new Date().toISOString() : null);
  if (!start || !end) return null;
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  const s = Math.round(ms / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

export function StateBadge({ state }: { state: ScanState }) {
  const { label, badge, dot } = SCAN_STATE[state];
  return (
    <span className={`badge ${badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {label}
    </span>
  );
}

export const MODE_LABEL: Record<Scan["mode"], string> = { full: "Full", passive: "Passive", enrich: "Enrichment" };

export function ModeBadge({ mode }: { mode: Scan["mode"] }) {
  return (
    <span className={`badge ${mode === "full" ? "border-accent/40 text-accent" : ""}`} title={mode === "full" ? "Actively probes the target" : undefined}>
      {MODE_LABEL[mode] ?? mode}
    </span>
  );
}

export function RiskBadge({ score }: { score: number }) {
  return (
    <span className={`badge tabular-nums ${SEVERITY_CHIP[riskWord(score)]}`} title={`Scan risk ${score} out of 100, from its hosts and findings`}>
      Risk {score}
    </span>
  );
}
