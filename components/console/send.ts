import type { ScanPlan } from "@/components/console/useWorkflows";

/** What to start again when the user answers the message: the same scans, in the same group. */
export interface Batch { targets: string[]; plan: ScanPlan; groupId: string }

export interface Message {
  kind: "ok" | "err";
  lines: string[];
  /** Targets that need "I have permission". */
  ask?: Batch;
  /** Targets that never reached the server. */
  unsent?: Batch;
}

export interface Outcome {
  started: { target: string; id: string }[];
  ask: string[];
  problems: { target: string; status: string; error?: string }[];
  unsent: string[];
  failures: string[];
  workerOnline: boolean;
}

const BATCH = 500;

/** Sends any number of targets, 500 per request, and adds up what happened to all of them. */
export async function sendScans({ targets, plan, groupId }: Batch, authorize: boolean, onProgress: (sent: number) => void): Promise<Outcome> {
  const outcome: Outcome = { started: [], ask: [], problems: [], unsent: [], failures: [], workerOnline: true };
  for (let i = 0; i < targets.length; i += BATCH) {
    const part = targets.slice(i, i + BATCH);
    try {
      const response = await fetch("/api/console", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets: part, group_id: groupId, mode: plan.mode, authorize, profile_id: plan.profileId, pipeline: plan.pipeline }),
      });
      const data = await response.json().catch(() => null) as {
        error?: string; worker_online?: boolean; results?: { target: string; status: string; scan_id?: string; error?: string }[];
      } | null;
      if (!data?.results) throw new Error(data?.error ?? `The app server answered with an error (HTTP ${response.status}).`);
      for (const result of data.results) {
        if (result.status === "accepted") outcome.started.push({ target: result.target, id: result.scan_id ?? "" });
        else if (result.status === "refused") outcome.ask.push(result.target);
        else outcome.problems.push(result);
      }
      if (data.worker_online === false) outcome.workerOnline = false;
    } catch (error) {
      outcome.unsent.push(...part);
      outcome.failures.push(error instanceof TypeError ? "Could not reach the app server. Check your connection." : error instanceof Error ? error.message : "The request failed.");
    }
    onProgress(Math.min(i + BATCH, targets.length));
  }
  return outcome;
}

const targets = (n: number) => `${n.toLocaleString()} target${n === 1 ? "" : "s"}`;

/** The outcome in words, with the buttons that go with it. */
export function describeOutcome(outcome: Outcome, { plan, groupId }: Batch): Message {
  const { started, ask, problems, unsent, failures, workerOnline } = outcome;
  const lines: string[] = [];
  if (started.length) {
    lines.push(started.length === 1 ? `The scan of ${started[0].target} is in line.` : `${started.length.toLocaleString()} scans are in line.`);
    if (!workerOnline) lines.push("The scan server is offline. They start by themselves when it is back.");
  }
  if (ask.length) {
    lines.push(`${ask.length === 1 ? `${ask[0]} is` : `${targets(ask.length)} are`} not on the allowlist yet. ${plan.name} actively tests the target, so confirm that you have permission first.`);
  }
  // Thousands of duplicates are one line, not thousands.
  const waiting = problems.filter((problem) => problem.status === "duplicate");
  if (waiting.length === 1) lines.push(`${waiting[0].target} is already waiting or running.`);
  else if (waiting.length) lines.push(`${targets(waiting.length)} are already waiting or running.`);
  const other = problems.filter((problem) => problem.status !== "duplicate");
  lines.push(...other.slice(0, 5).map((problem) => `${problem.target}: ${problem.error ?? "not started"}`));
  if (other.length > 5) lines.push(`${other.length - 5} more were not started.`);
  if (unsent.length) lines.push(`${targets(unsent.length)} could not be sent: ${[...new Set(failures)].join(" ")}`);
  return {
    kind: started.length && !ask.length && !unsent.length && !other.length ? "ok" : "err",
    lines: lines.length ? lines : ["Nothing was started."],
    ask: ask.length ? { targets: ask, plan, groupId } : undefined,
    unsent: unsent.length ? { targets: unsent, plan, groupId } : undefined,
  };
}

/** What stays in the box: everything that did not start, so nothing typed is lost. */
export const leftOver = (outcome: Outcome, invalid: string[]) =>
  [...outcome.unsent, ...outcome.ask, ...outcome.problems.filter((problem) => problem.status !== "duplicate").map((problem) => problem.target), ...invalid];
