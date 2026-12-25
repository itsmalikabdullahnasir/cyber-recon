import { diffText } from "@/components/changes/events";
import { SEVERITY_CHIP, riskWord } from "@/lib/severity";
import { inRunOrder, STAGE_LABELS } from "@/lib/stages";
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

export const stageLabel = (id: string) => STAGE_LABELS[id] ?? id;

/** The stages of a scan in one state, in the order they run. */
const stagesIn = (scan: Scan, ...states: string[]) => inRunOrder(Object.keys(scan.stages ?? {}).filter((id) => states.includes(scan.stages[id]?.status)));

const FINAL = ["done", "failed", "skipped", "refused"];
/**
 * How many checks are finished, and out of how many. Both numbers come from the
 * same list of checks, so a scan can never show "19 of 14".
 */
export function scanProgress(scan: Scan) {
  const reported = Object.keys(scan.stages ?? {});
  const planned = (Array.isArray(scan.pipeline) ? scan.pipeline : []).filter((step) => step.enabled).map((step) => step.id);
  const ids = new Set([...planned, ...reported]);
  const done = reported.filter((id) => FINAL.includes(scan.stages[id]?.status)).length;
  return { done, total: Math.max(planned.length ? ids.size : scan.total_stages ?? 0, ids.size, 1) };
}

const listed = (ids: string[]) => ids.slice(0, 3).map(stageLabel).join(", ") + (ids.length > 3 ? ` and ${ids.length - 3} more` : "");
const counted = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`;

/** What happened to a scan in plain words. `problems` lists what the user may want to act on. */
export function scanStory(scan: Scan & { run_after?: string | null }): { title: string; text: string; problems: { kind: "failed" | "refused"; text: string }[] } {
  const state = scanState(scan);
  const problems: { kind: "failed" | "refused"; text: string }[] = [];
  const refused = stagesIn(scan, "refused");
  const failed = stagesIn(scan, "failed");
  if (refused.length) problems.push({ kind: "refused", text: `${counted(refused.length, "check")} did not run, because ${scan.input} is not on the allowlist: ${listed(refused)}.` });
  if (failed.length && state !== "failed") problems.push({ kind: "failed", text: `${counted(failed.length, "check")} failed: ${listed(failed)}. The other results are complete.` });

  if (state === "waiting") {
    const later = scan.run_after && new Date(scan.run_after).getTime() > new Date(scan.created_at).getTime() + 5000;
    return { title: "Waiting to start", text: later ? "The last try stopped early, so it is tried again after a short pause. You do not have to do anything." : "It starts as soon as the scan server is free. You can leave this page.", problems };
  }
  if (state === "running") {
    const { done, total } = scanProgress(scan);
    return { title: scan.stage ? `Running: ${stageLabel(scan.stage)}` : "Starting", text: `${done} of ${total} checks finished. Results appear as they come in, and you can leave this page.`, problems };
  }
  if (state === "cancelled") return { title: "Stopped before it was finished", text: "What it found until then is kept, but some checks did not run.", problems };
  if (state === "failed") {
    // A scan that dies leaves its checks marked "running". Several can run side by side, so one is only named when there is no doubt.
    const open = stagesIn(scan, "failed", "running");
    return {
      title: open.length === 1 ? `Failed at: ${stageLabel(open[0])}` : "Failed",
      text: `${/time(d)?[ -]?out/i.test(scan.error ?? "") ? "A tool or the target took too long to answer." : "The scan server could not go on."} What it found until then is kept, but later checks did not run.`,
      problems,
    };
  }
  const created = scan.findings_created ?? 0;
  const diff = scan.diff as { baseline?: boolean; counts?: Partial<Record<string, number>> } | null | undefined;
  const changes = diff?.baseline ? "" : diffText(diff?.counts);
  return {
    title: "Finished",
    text: [
      `${created ? `Found ${counted(created, "new finding")}` : "Found no new findings"} and saw ${counted(scan.hosts_discovered ?? 0, "host")}.`,
      changes && `Changed since the scan before: ${changes}.`,
    ].filter(Boolean).join(" "),
    problems,
  };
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
