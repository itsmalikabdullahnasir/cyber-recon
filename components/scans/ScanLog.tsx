"use client";

import { useMemo, useState } from "react";
import { LocalTime } from "@/components/LocalTime";
import { stageLabel } from "@/components/ScanBadges";
import { Icon, Spinner, type IconName } from "@/components/ui/Icon";
import { logLines, type LogLine, type LogRow, type LogStatus } from "@/lib/scanLog";

const MARK: Record<LogStatus, { icon: IconName; tint: string; label: string }> = {
  started: { icon: "play", tint: "text-muted-dim", label: "Started" },
  running: { icon: "clock", tint: "text-warning", label: "Running" },
  done: { icon: "circle-check", tint: "text-success", label: "Done" },
  failed: { icon: "circle-x", tint: "text-danger", label: "Failed" },
  skipped: { icon: "skip", tint: "text-muted-dim", label: "Skipped" },
  refused: { icon: "ban", tint: "text-warning", label: "Not allowed" },
  stopped: { icon: "circle-stop", tint: "text-warning", label: "Stopped" },
  waiting: { icon: "clock", tint: "text-warning", label: "Waiting" },
  note: { icon: "info", tint: "text-muted-dim", label: "Note" },
};
const ROW = { info: "", warning: "bg-warning/8", error: "bg-danger/8" };
const TEXT = { info: "", warning: "text-warning", error: "text-danger" };

/** What the scan did, in plain words, newest first. */
export function ScanLog({ logs, active }: { logs: LogRow[]; active: boolean }) {
  const [onlyProblems, setOnlyProblems] = useState(false);
  const lines = useMemo(() => logLines(logs).reverse(), [logs]);
  const problems = lines.filter((line) => line.level !== "info");
  if (!lines.length) return <p className="mt-4 text-[13px] text-muted">{active ? "The first lines appear when the scan starts." : "The scan server wrote nothing for this scan. Old logs are cleaned up after a while."}</p>;

  const shown = onlyProblems ? problems : lines;
  return (
    <div className="mt-4">
      <div className="seg" role="group" aria-label="Filter the log">
        {([[false, "All", lines.length], [true, "Problems only", problems.length]] as const).map(([value, label, count]) => (
          <button key={label} type="button" aria-pressed={onlyProblems === value} data-active={onlyProblems === value} onClick={() => setOnlyProblems(value)} className="seg-item min-h-10">
            {label} <span className="ml-1 text-xs tabular-nums text-muted">{count.toLocaleString()}</span>
          </button>
        ))}
      </div>
      {shown.length ? (
        <ol className="tile mt-3 max-h-[28rem] divide-y divide-border overflow-y-auto text-[13px] leading-relaxed" tabIndex={0} aria-label="Log lines, newest first">
          {shown.map((line) => <Line key={line.key} line={line} active={active} />)}
        </ol>
      ) : <p className="mt-3 text-[13px] text-muted">{active ? "No problems so far." : "No problems."}</p>}
    </div>
  );
}

function Line({ line: { at, since, status, level, stages, text }, active }: { line: LogLine; active: boolean }) {
  // A check can only be running while its scan is.
  const mark = MARK[status === "running" && !active ? "started" : status];
  const names = stages.map(stageLabel).join(", ");
  const many = stages.length > 2;
  return (
    <li className={`grid grid-cols-[auto_minmax(0,1fr)_auto] items-start gap-x-2.5 px-3 py-2.5 sm:grid-cols-[auto_11rem_minmax(0,1fr)_auto] ${ROW[level]}`}>
      <span className="flex h-[1.4rem] items-center" title={mark.label}>
        {status === "running" && active ? <Spinner size={15} className={mark.tint} /> : <Icon name={mark.icon} size={15} strokeWidth={2} className={mark.tint} />}
        <span className="sr-only">{mark.label}: </span>
      </span>
      <span className={`min-w-0 break-words ${stages.length ? "text-muted" : "font-medium"}`}>{many ? `${stages.length} checks` : names || "Scan"}</span>
      <span className={`min-w-0 [overflow-wrap:anywhere] max-sm:col-span-2 max-sm:col-start-2 max-sm:row-start-2 ${TEXT[level]}`}>
        {text}
        {many && <span className="block text-xs text-muted">{names}</span>}
        {since && <span className="text-xs text-muted-dim"> (since <LocalTime value={since} show="time" />)</span>}
      </span>
      <span className="pt-0.5 text-right text-[11px] tabular-nums text-muted-dim max-sm:col-start-3 max-sm:row-start-1"><LocalTime value={at} show="time" /></span>
    </li>
  );
}
