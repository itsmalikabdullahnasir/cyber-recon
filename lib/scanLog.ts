// Turns the rows of scan_logs into the lines of the log on the scan page.
//
// Newer rows hold a finished sentence and say in metadata.event what kind of line they
// are. Older ones only say "Stage nikto running", once per host; those are put into
// words here and a run of them becomes one line.
import { STAGE_ORDER } from "@/lib/stages";

export type LogRow = { id?: string | number; level?: string | null; stage?: string | null; message: string; created_at: string; metadata?: Record<string, unknown> | null };
export type LogStatus = "started" | "running" | "done" | "failed" | "skipped" | "refused" | "stopped" | "waiting" | "note";
export type LogLine = {
  key: string;
  /** When it was last updated, and when it began if that was earlier. */
  at: string;
  since?: string;
  status: LogStatus;
  level: "info" | "warning" | "error";
  /** The checks this line is about: none for the scan itself, several when they say the same. */
  stages: string[];
  text: string;
};

const EVENTS: Record<string, LogStatus> = {
  scan_started: "started", scan_done: "done", scan_failed: "failed", scan_stopped: "stopped", scan_requeued: "waiting",
  stage_started: "running", progress: "running", stage_done: "done", stage_failed: "failed", stage_skipped: "skipped", stage_refused: "refused",
};
const OLD_ROW = /^Stage \S+ (running|done|failed|skipped|refused)$/;

const count = (value: number, one: string) => `${value.toLocaleString("en")} ${one}${value === 1 ? "" : "s"}`;
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const problemsIn = (meta: Record<string, unknown>) =>
  [meta.error, meta.warning, ...(Array.isArray(meta.errors) ? meta.errors.slice(0, 1) : [])].filter((x): x is string => typeof x === "string" && x !== "");

/** An old row in words, from the numbers it carries. */
function oldText(status: string, meta: Record<string, unknown>) {
  const has = (key: string) => (typeof meta[key] === "number" ? (meta[key] as number) : undefined);
  const [key, unit] = [["hosts", "site"], ["queued", "server"], ["names", "name"], ["urls", "URL"]].find(([name]) => has(name) !== undefined) ?? ["", ""];
  const total = has(key);
  const findings = has("findings");
  if (status === "running") {
    if (has("done") !== undefined && total !== undefined) return `${has("done")} of ${count(total, unit)} done${findings === undefined ? "" : `, ${count(findings, "finding")} so far`}`;
    return total === undefined ? "Started" : `Started on ${count(total, unit)}`;
  }
  const problems = problemsIn(meta).join(". ");
  if (status === "failed") return `Failed: ${problems || "no reason was given"}`;
  if (status !== "done") return `${status === "refused" ? "Not allowed" : "Skipped"}${typeof meta.detail === "string" ? `: ${meta.detail}` : ""}`;
  const found = has("found") ?? has("count");
  const results = [
    found !== undefined && `${found.toLocaleString("en")} found`, has("live") !== undefined && count(has("live")!, "live site"),
    has("scanned") !== undefined && `${count(has("scanned")!, "server")} scanned`, findings !== undefined && count(findings, "finding"),
  ].filter(Boolean).join(", ");
  return `Finished${results && `: ${results}`}${results && total !== undefined && (unit === "site" || unit === "URL") ? ` on ${count(total, unit)}` : ""}${problems && `. ${capital(problems)}`}`;
}

function read(row: LogRow) {
  const meta = row.metadata ?? {};
  const old = row.stage ? OLD_ROW.exec(row.message)?.[1] : undefined;
  const status = (old as LogStatus | undefined) ?? EVENTS[String(meta.event)] ?? (row.level === "error" ? "failed" : "note");
  let level: LogLine["level"] = row.level === "error" || row.level === "warning" ? row.level : "info";
  if (old && level === "info" && (old === "refused" || problemsIn(meta).length > 0)) level = "warning";
  let text = old ? `${oldText(old, meta).replace(/\.$/, "")}.` : row.message;
  // The name of the check has its own place in the line.
  if (!old && row.stage && typeof meta.name === "string" && text.startsWith(meta.name)) text = capital(text.slice(meta.name.length).replace(/^[:\s]+/, ""));
  return { status, level, text, repeats: old === "running" || meta.event === "progress", done: typeof meta.done === "number" ? meta.done : 0 };
}

/** Milliseconds and the microseconds below them: Date drops those, and they keep lines in order. */
function moment(value: string): [number, number] {
  return [new Date(value).getTime() || 0, Number((/\.\d{3}(\d{1,3})/.exec(value)?.[1] ?? "").padEnd(3, "0"))];
}

/** The lines of a log, oldest first. `rows` can come in any order and hold doubles. */
export function logLines(rows: LogRow[]): LogLine[] {
  const seen = new Set<string | number>();
  const place = (stage?: string | null) => (stage ? STAGE_ORDER.indexOf(stage) : -1);
  const sorted = rows
    .filter((row) => row.id === undefined || (!seen.has(row.id) && seen.add(row.id)))
    .map((row) => ({ row, at: moment(row.created_at), ...read(row) }))
    // Old rows were written in bunches with one time for all: then the order of the checks decides.
    .sort((a, b) => a.at[0] - b.at[0] || a.at[1] - b.at[1] || place(a.row.stage) - place(b.row.stage)
      || Number(a.status !== "running") - Number(b.status !== "running") || a.done - b.done || String(a.row.id).localeCompare(String(b.row.id)));

  const lines: (LogLine & { repeats: boolean })[] = [];
  const open = new Map<string, LogLine & { repeats: boolean }>(); // the running line of each check
  sorted.forEach(({ row, status, level, text, repeats }, index) => {
    const stage = row.stage ?? "";
    const before = open.get(stage);
    if (status === "running" && before && repeats && before.repeats) {
      // The same line with newer numbers, moved to where it is now.
      lines.splice(lines.indexOf(before), 1);
      lines.push(Object.assign(before, { at: row.created_at, since: before.since ?? before.at, text }));
      return;
    }
    if (before) {
      before.status = "started";
      open.delete(stage);
    }
    const last = lines.at(-1);
    if (last && stage && (status === "skipped" || status === "refused") && last.status === status && last.text === text) {
      last.stages.push(stage);
      last.at = row.created_at;
      return;
    }
    const line = { key: String(row.id ?? `${row.created_at}-${index}`), at: row.created_at, status, level, stages: stage ? [stage] : [], text, repeats };
    lines.push(line);
    if (stage && status === "running") open.set(stage, line);
  });
  return lines.map(({ key, at, since, status, level, stages, text }) => ({ key, at, since, status, level, stages, text }));
}
