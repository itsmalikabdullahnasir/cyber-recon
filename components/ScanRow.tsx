"use client";

import { useCallback, useEffect, useState } from "react";
import { TimeAgo, LocalTime, useHydrated } from "@/components/LocalTime";
import { ModeBadge, RiskBadge, SCAN_STATE, scanDuration, scanState, type ScanState } from "@/components/ScanBadges";
import { ScanDetailModal } from "@/components/ScanDetailModal";
import { StageBody, StageDot, stageCount, type ScanDetails } from "@/components/StageResults";
import { UserAvatar } from "@/components/UserAvatar";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { Icon } from "@/components/ui/Icon";
import { scanRiskScore } from "@/lib/risk";
import { STAGE_LABELS, STAGE_ORDER } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import type { Finding, Host, Scan, Subdomain, Target } from "@/lib/types";

type ScanSummary = { finding_count: number; host_count: number; risk_score: number };

/** One scan: what it is, how far it got, and what you can do with it. Clicking it opens the details. */
export function ScanRow({
  scan,
  assignTargets = [],
  scanHosts,
  scanFindings,
  scanSummary,
}: {
  scan: Scan;
  assignTargets?: Pick<Target, "id" | "name">[];
  // Optional: this scan's already-loaded hosts/findings, used to show its risk
  // without an extra query.
  scanHosts?: Host[];
  scanFindings?: Finding[];
  scanSummary?: ScanSummary;
}) {
  const [busy, setBusy] = useState(false);
  const [detailOpen, setDetailOpen] = useState(false);
  const [stepsToggled, setStepsToggled] = useState<boolean | null>(null);
  const [openStage, setOpenStage] = useState<string | null>(null);
  const [details, setDetails] = useState<ScanDetails | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const [assigned, setAssigned] = useState(false);
  const closeDetail = useCallback(() => setDetailOpen(false), []);

  async function assignToGroup(targetId: string) {
    if (!targetId || targetId === scan.target_id) return;
    setAssigning(true);
    try {
      const supabase = createClient();
      const updates = await Promise.all([
        supabase.from("scans").update({ target_id: targetId }).eq("id", scan.id),
        supabase.from("hosts").update({ target_id: targetId }).eq("scan_id", scan.id),
        supabase.from("subdomains").update({ target_id: targetId }).eq("scan_id", scan.id),
        supabase.from("findings").update({ target_id: targetId }).eq("scan_id", scan.id),
      ]);
      const error = updates.find((result) => result.error)?.error;
      if (error) throw new Error(error.message);
      setAssigned(true);
    } catch (e) {
      alert(`Could not link this scan to the group: ${e instanceof Error ? e.message : "unknown error"}`);
    } finally {
      setAssigning(false);
    }
  }

  // Lazily pull this scan's actual results (hosts/subdomains/findings) the first
  // time any stage is opened, so the panel can show real data.
  useEffect(() => {
    if (!openStage || details) return;
    let cancelled = false;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoadingDetails(true);
    const supabase = createClient();
    Promise.all([
      supabase.from("hosts").select("*").eq("scan_id", scan.id),
      supabase.from("subdomains").select("*").eq("scan_id", scan.id),
      supabase.from("findings").select("*").eq("scan_id", scan.id),
    ])
      .then(([h, s, f]) => {
        if (cancelled) return;
        setDetails({
          hosts: (h.data as Host[]) ?? [],
          subs: (s.data as Subdomain[]) ?? [],
          finds: (f.data as Finding[]) ?? [],
        });
      })
      .finally(() => {
        if (!cancelled) setLoadingDetails(false);
      });
    return () => {
      cancelled = true;
    };
  }, [openStage, details, scan.id]);

  // Stop this one scan. The worker re-reads the row status at each stage
  // boundary and aborts the scan in progress; a queued row simply never gets
  // claimed. Either way the record is kept (status failed, "cancelled by user").
  const stop = async () => {
    setBusy(true);
    const { error } = await createClient().rpc("cancel_scan", { p_scan_id: scan.id });
    if (error) alert(`Could not stop the scan: ${error.message}`);
    setBusy(false);
  };

  // Resume / re-run this exact scan: re-queue it and clear prior progress. The
  // worker's poller claims it again in order. retry_scan returns false when no
  // row matched — e.g. a failed scan that has already hit its retry cap — so
  // report that instead of leaving the click looking like a silent no-op.
  const rerun = async () => {
    setBusy(true);
    const { data, error } = await createClient().rpc("retry_scan", { p_scan_id: scan.id });
    if (error) alert(`Could not re-queue the scan: ${error.message}`);
    else if (data === false) alert("This scan can't be re-queued (it may have hit its retry limit).");
    setBusy(false);
  };

  const stages = scan.stages || {};
  const running = scan.status === "running";
  const stageTimes = Object.values(stages).map((stage) => new Date(stage.at).getTime()).filter(Number.isFinite);
  const lastUpdate = scan.last_stage_at
    ? new Date(scan.last_stage_at).getTime()
    : stageTimes.length ? Math.max(...stageTimes) : new Date(scan.started_at ?? scan.created_at).getTime();
  // The clock moves between the server's render and the browser's, so anything
  // measured against "now" waits for the browser.
  const hydrated = useHydrated();
  // eslint-disable-next-line react-hooks/purity
  const stalled = running && (scan.lifecycle_status === "stalled" || (hydrated && Date.now() - lastUpdate > 30 * 60 * 1000));
  const state = stalled ? "stalled" : scanState(scan);
  const duration = running && !hydrated ? null : scanDuration(scan);
  const stageKeys = STAGE_ORDER.filter((key) => stages[key]);
  const totalStages = scan.total_stages || STAGE_ORDER.length;
  const doneStages = Math.min(
    totalStages,
    scan.completed_stages ?? stageKeys.filter((key) => ["done", "skipped", "refused"].includes(stages[key].status)).length,
  );
  const stepsOpen = stageKeys.length > 0 && (stepsToggled ?? running);
  const risk = scanSummary?.risk_score ?? (scanHosts && scanFindings ? scanRiskScore(scanHosts, scanFindings) : null);

  return (
    <>
      <article
        onClick={() => setDetailOpen(true)}
        className={`tile tile-hover min-w-0 cursor-pointer p-4 ${running ? `border-l-[3px] ${stalled ? "border-l-danger" : "border-l-warning"}` : ""}`}
      >
        <div className="flex items-start gap-3">
          <StateIcon state={state} scan={scan} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
              <h3 className="min-w-0 truncate font-mono text-sm font-medium" title={scan.input}>{scan.input}</h3>
              <ModeBadge mode={scan.mode} />
              {/* A scan with no results yet has no risk to show. */}
              {risk !== null && (risk > 0 || scan.status === "done") && <RiskBadge score={risk} />}
              <span className="ml-auto text-xs text-muted"><TimeAgo value={scan.created_at} /></span>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
              <span>
                <span className={SCAN_STATE[state].text}>{SCAN_STATE[state].label}</span>
                {duration && ` ${state === "finished" ? "in" : state === "running" ? "for" : "after"} ${duration}`}
              </span>
              {running && Number.isFinite(lastUpdate) && <span>Updated <LocalTime value={lastUpdate} show="time" /></span>}
              {scan.requested_by_email && (
                <span className="flex items-center gap-1.5" title={`Started by ${scan.requested_by_email}`}>
                  <UserAvatar name={scan.requested_by_email} size={16} />
                  {scan.requested_by_email.split("@")[0]}
                </span>
              )}
            </div>
          </div>
        </div>

        {running && (
          <div className="mt-3.5">
            <p className="flex flex-wrap justify-between gap-x-3 text-xs">
              <span className="font-medium">
                {scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : "Starting"}
                {stalled && <span className="font-normal text-danger"> · no update for 30 minutes</span>}
              </span>
              <span className="tabular-nums text-muted">Step {doneStages} of {totalStages}</span>
            </p>
            <div
              role="progressbar"
              aria-label={`Progress of ${scan.input}`}
              aria-valuemin={0}
              aria-valuemax={totalStages}
              aria-valuenow={doneStages}
              className="mt-1.5 h-1 overflow-hidden rounded-full bg-tint-strong"
            >
              <div className={`h-full rounded-full ${stalled ? "bg-danger" : "bg-warning"}`} style={{ width: `${(doneStages / totalStages) * 100}%` }} />
            </div>
          </div>
        )}

        {scan.error && <p className={`mt-3 break-words text-xs ${state === "cancelled" ? "text-muted" : "text-danger"}`}>{scan.error}</p>}

        {/* Clicks from here down work the controls and do not open the details. */}
        <div onClick={(event) => event.stopPropagation()} className="mt-3.5 flex cursor-default flex-wrap items-center gap-2">
          {(running || scan.status === "queued") && (
            <button type="button" onClick={() => void stop()} disabled={busy} className="btn btn-sm" title="Stop this scan. A running scan stops at its next step; the record is kept.">
              <Icon name="stop" size={13} /> {busy ? "Stopping…" : "Stop"}
            </button>
          )}
          {(scan.status === "failed" || scan.status === "done") && (
            <button type="button" onClick={() => void rerun()} disabled={busy} className="btn btn-sm" title={scan.status === "done" ? "Run this scan again" : "Put this scan back in the queue and resume it"}>
              <Icon name="refresh" size={13} /> {busy ? "Queuing…" : scan.status === "done" ? "Scan again" : "Resume"}
            </button>
          )}
          <button type="button" onClick={() => setDetailOpen(true)} className="btn btn-sm">Details</button>
          {stageKeys.length > 0 && (
            <button type="button" aria-expanded={stepsOpen} onClick={() => setStepsToggled(!stepsOpen)} className="btn btn-sm btn-ghost">
              Steps <Icon name="chevron-down" size={13} className={`transition-transform ${stepsOpen ? "rotate-180" : ""}`} />
            </button>
          )}
          {assignTargets.length > 0 && (
            <select
              aria-label={`Link ${scan.input} and its results to a group`}
              title="Link this scan and its results to a group"
              defaultValue=""
              disabled={assigning}
              onChange={(event) => { void assignToGroup(event.target.value); event.target.value = ""; }}
              className="field field-sm w-auto min-w-28 flex-1 text-xs sm:ml-auto sm:max-w-44 sm:flex-none"
            >
              <option value="">{assigning ? "Linking…" : assigned ? "Linked to group" : "Link to group"}</option>
              {assignTargets.filter((target) => target.id !== scan.target_id).map((target) => (
                <option key={target.id} value={target.id}>{target.name}</option>
              ))}
            </select>
          )}
        </div>

        {stepsOpen && (
          <div onClick={(event) => event.stopPropagation()} className="mt-3 cursor-default border-t border-border pt-3">
            <ul className="flex flex-wrap gap-1.5">
              {stageKeys.map((key) => {
                const stage = stages[key];
                const count = stageCount(stage);
                const active = openStage === key;
                return (
                  <li key={key}>
                    <button
                      type="button"
                      aria-expanded={active}
                      title={`${stage.status}. Click for results`}
                      onClick={() => {
                        setOpenStage(active ? null : key);
                        setStepsToggled(true); // Keep the results open when the scan finishes.
                      }}
                      className={`btn btn-sm gap-1.5 px-2.5 font-normal ${active ? "border-accent/45 bg-accent/10" : ""}`}
                    >
                      <StageDot status={stage.status} />
                      {STAGE_LABELS[key] ?? key}
                      {count !== undefined && <span className="tabular-nums text-muted">{count.toLocaleString()}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
            {openStage && stages[openStage] && (
              <section aria-label={STAGE_LABELS[openStage] ?? openStage} className="mt-2 rounded-xl bg-tint p-3 text-xs">
                <div className="mb-2 flex items-center gap-2">
                  <StageDot status={stages[openStage].status} />
                  <h4 className="shrink-0 text-[13px] font-medium">{STAGE_LABELS[openStage] ?? openStage}</h4>
                  <span className="text-muted">{stages[openStage].status}, updated <LocalTime value={stages[openStage].at} /></span>
                  <button type="button" onClick={() => setOpenStage(null)} aria-label="Close step results" className="btn btn-icon btn-sm btn-ghost ml-auto">
                    <Icon name="x" size={14} />
                  </button>
                </div>
                <div className="max-h-80 overflow-y-auto">
                  <StageBody name={openStage} stage={stages[openStage]} details={details} loading={loadingDetails} />
                </div>
              </section>
            )}
          </div>
        )}
      </article>
      {detailOpen && <ScanDetailModal scan={scan} onClose={closeDetail} />}
    </>
  );
}

/** The dashboard's icons, plus the two states it does not tell apart. */
function StateIcon({ state, scan }: { state: ScanState; scan: Scan }) {
  if (state === "stalled") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-danger/20 text-danger"><Icon name="pause" size={12} strokeWidth={2.4} /></span>;
  if (state === "cancelled") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-tint-strong text-muted"><Icon name="stop" size={12} strokeWidth={2.4} /></span>;
  return <ScanStatusIcon status={scan.status} />;
}
