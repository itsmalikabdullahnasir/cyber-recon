"use client";

import Link from "next/link";
import { canRepeat, useScanActions } from "@/components/changes/useScanActions";
import { TimeAgo, useHydrated } from "@/components/LocalTime";
import { ModeBadge, RiskBadge, SCAN_STATE, scanDuration, scanProgress, scanState, scanStory, type ScanState } from "@/components/ScanBadges";
import { UserAvatar } from "@/components/UserAvatar";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { Icon } from "@/components/ui/Icon";
import { scanRiskScore } from "@/lib/risk";
import type { Finding, Host, Scan, Target } from "@/lib/types";

const SILENT_FOR = 30 * 60 * 1000;

/** One scan: what it is, how it went, and what you can do with it. The name opens the page with everything about it. */
export function ScanRow({ scan, assignTargets = [], scanHosts, scanFindings, scanSummary }: {
  scan: Scan;
  /** Targets this scan and its results can be moved to. */
  assignTargets?: Pick<Target, "id" | "name">[];
  // What the page has loaded already, to show the risk without another query.
  scanHosts?: Host[];
  scanFindings?: Finding[];
  scanSummary?: { risk_score: number };
}) {
  const { busy, message, stop, repeat, move } = useScanActions(scan);
  const running = scan.status === "running";
  // The clock moves between the server's render and the browser's, so anything
  // measured against "now" waits for the browser.
  const hydrated = useHydrated();
  const signs = [scan.last_stage_at, scan.worker_heartbeat_at, scan.started_at ?? scan.created_at, ...Object.values(scan.stages ?? {}).map((stage) => stage.at)]
    .map((value) => new Date(value ?? NaN).getTime()).filter(Number.isFinite);
  // eslint-disable-next-line react-hooks/purity
  const stalled = running && (scan.lifecycle_status === "stalled" || (hydrated && Date.now() - Math.max(...signs) > SILENT_FOR));
  const state = stalled ? "stalled" : scanState(scan);
  const duration = running && !hydrated ? null : scanDuration(scan);
  const { title, text, problems } = scanStory(scan);
  const { done, total } = scanProgress(scan);
  const risk = scanSummary?.risk_score ?? (scanHosts && scanFindings ? scanRiskScore(scanHosts, scanFindings) : null);
  const others = assignTargets.filter((target) => target.id !== scan.target_id);

  return (
    <article className={`tile tile-hover relative min-w-0 p-4 ${running ? `border-l-[3px] ${stalled ? "border-l-danger" : "border-l-warning"}` : ""}`}>
      <div className="flex items-start gap-3">
        <StateIcon state={state} scan={scan} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
            {/* The link covers the whole card; the controls below lie on top of it. */}
            <h3 className="min-w-0 truncate font-mono text-sm font-medium" title={scan.input}>
              <Link href={`/scans/${scan.id}`} className="after:absolute after:inset-0 after:rounded-[inherit]">{scan.input}</Link>
            </h3>
            <ModeBadge mode={scan.mode} />
            {/* A scan with no results yet has no risk to show. */}
            {risk !== null && (risk > 0 || scan.status === "done") && <RiskBadge score={risk} />}
          </div>
          <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
            <span>
              <span className={SCAN_STATE[state].text}>{SCAN_STATE[state].label}</span>
              {duration && ` ${state === "finished" ? "in" : state === "running" ? "for" : "after"} ${duration}`}
            </span>
            <TimeAgo value={scan.created_at} />
            {scan.requested_by_email && (
              <span className="flex items-center gap-1.5" title={`Started by ${scan.requested_by_email}`}>
                <UserAvatar name={scan.requested_by_email} size={16} />
                {scan.requested_by_email.split("@")[0]}
              </span>
            )}
          </p>
        </div>
      </div>

      {running && (
        <div className="mt-3.5">
          <p className="flex flex-wrap justify-between gap-x-3 text-xs">
            <span className="font-medium">{title}</span>
            <span className="tabular-nums text-muted">{done} of {total} checks</span>
          </p>
          <div role="progressbar" aria-label={`Progress of ${scan.input}`} aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} className="mt-1.5 h-1 overflow-hidden rounded-full bg-tint-strong">
            <div className={`h-full rounded-full ${stalled ? "bg-danger" : "bg-warning"}`} style={{ width: `${(done / total) * 100}%` }} />
          </div>
          {stalled && <p className="mt-2 text-xs text-danger">No sign of life for 30 minutes. Stop it, then run it again.</p>}
        </div>
      )}
      {!running && <p className="mt-3 text-[13px] text-muted">{title !== SCAN_STATE[state].label && <span className="text-foreground">{title}. </span>}{text}</p>}
      {problems.length > 0 && <p className="mt-1.5 text-xs text-warning">{problems.map((problem) => problem.text).join(" ")}</p>}

      <div className="relative z-10 mt-3.5 flex w-fit max-w-full flex-wrap items-center gap-2">
        {(running || scan.status === "queued") && (
          <button type="button" onClick={() => void stop()} disabled={busy} className="btn btn-sm min-h-10" title="It stops at its next step. What it found so far is kept.">
            <Icon name="stop" size={13} /> {busy ? "Stopping" : "Stop"}
          </button>
        )}
        {canRepeat(scan) && (
          <button type="button" onClick={() => void repeat()} disabled={busy} className="btn btn-sm min-h-10" title="Runs every check again. The new result takes the place of this one; findings and assets stay.">
            <Icon name="refresh" size={13} /> {busy ? "Starting" : scan.status === "done" ? "Scan again" : "Try again"}
          </button>
        )}
        {others.length > 0 && !running && (
          <select
            aria-label={`Move the scan of ${scan.input} and its results to a target`}
            value=""
            disabled={busy}
            onChange={(event) => {
              const to = others.find((target) => target.id === event.target.value);
              if (to && confirm(`Move this scan of ${scan.input} with everything it found to ${to.name}?`)) void move(to);
            }}
            className="field field-sm min-h-10 w-auto max-w-44 text-xs"
          >
            <option value="">Move to a target</option>
            {others.map((target) => <option key={target.id} value={target.id}>{target.name}</option>)}
          </select>
        )}
      </div>
      {message && <p role={message.ok ? "status" : "alert"} className={`relative z-10 mt-2.5 break-words text-xs ${message.ok ? "text-success" : "text-danger"}`}>{message.text}</p>}
    </article>
  );
}

/** The dashboard's icons, plus the two states it does not tell apart. */
export function StateIcon({ state, scan }: { state: ScanState; scan: Pick<Scan, "status"> }) {
  if (state === "stalled") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-danger/20 text-danger"><Icon name="findings" size={13} strokeWidth={2.2} /></span>;
  if (state === "cancelled") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-tint-strong text-muted"><Icon name="stop" size={13} strokeWidth={2.4} /></span>;
  return <ScanStatusIcon status={scan.status} />;
}
