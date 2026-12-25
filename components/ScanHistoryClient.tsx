"use client";

import Link from "next/link";
import { useEffect, useId, useState, type ReactNode } from "react";
import { ScanChanges } from "@/components/changes/ScanChanges";
import { canRepeat, useScanActions } from "@/components/changes/useScanActions";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { ModeBadge, scanDuration, scanState, scanStory, stageLabel, StateBadge } from "@/components/ScanBadges";
import { StateIcon } from "@/components/ScanRow";
import { StageBody, stageCount, StageDot, stageStatus, useScanDetails, type LoadedDetails } from "@/components/StageResults";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import { downloadFile, toCsv } from "@/lib/csv";
import { groupStages, STAGE_ABOUT } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import type { Scan } from "@/lib/types";

export type ScanLog = { id?: string | number; level?: string | null; stage?: string | null; message: string; created_at: string };
export type ScanWithTarget = Scan & { targets?: { name: string } | null };
type Stage = Scan["stages"][string];

/** The worker reports every 15 seconds. After this long without a word something is wrong. */
const SILENT_AFTER = 90;

/** One scan, in the order people ask: how did it go, what do I do now, what changed, and only then the details. */
export function ScanHistoryClient({ scan: initial, logs: initialLogs, logError }: { scan: ScanWithTarget; logs: ScanLog[]; logError?: string }) {
  const [scan, setScan] = useState(initial);
  const [logs, setLogs] = useState(initialLogs);
  const [now, setNow] = useState(() => Date.now());
  const hydrated = useHydrated();
  const active = scan.status === "running" || scan.status === "queued";

  // The answer to a click shows at once, without waiting for the live update.
  const reload = async () => {
    const { data } = await createClient().from("scans").select("*").eq("id", initial.id).maybeSingle();
    if (data) setScan((current) => ({ ...current, ...data }));
  };
  const { busy, message, stop, repeat } = useScanActions(scan, () => void reload());

  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);

  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel(`scan-page:${initial.id}:${Date.now()}`)
      .on("postgres_changes", { event: "INSERT", schema: "public", table: "scan_logs", filter: `scan_id=eq.${initial.id}` }, (payload) => setLogs((current) => [payload.new as ScanLog, ...current]))
      .on("postgres_changes", { event: "UPDATE", schema: "public", table: "scans", filter: `id=eq.${initial.id}` }, (payload) => setScan((current) => ({ ...current, ...(payload.new as Scan) })))
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [initial.id]);

  const silent = hydrated && scan.status === "running" && scan.worker_heartbeat_at ? Math.round((now - new Date(scan.worker_heartbeat_at).getTime()) / 1000) : 0;
  const state = silent > SILENT_AFTER ? "stalled" : scanState(scan);
  const { title, text, problems } = scanStory(scan);
  // A running scan's time keeps moving, so it is only shown in the browser.
  const duration = scan.status === "running" && !hydrated ? null : scanDuration(scan);
  const target = `/targets/${scan.target_id}`;
  const created = scan.findings_created ?? 0;
  const open = active || state === "failed";

  const next = active ? <Link href={`${target}?tab=assets`} className="btn btn-accent min-h-10">See results so far</Link>
    : scan.status === "done" ? created > 0
      ? <Link href={`${target}?tab=findings&view=all&scan=${scan.id}`} className="btn btn-accent min-h-10">See the findings</Link>
      : <Link href={target} className="btn btn-accent min-h-10">Open the target</Link>
      : canRepeat(scan) ? <button type="button" disabled={busy} onClick={() => void repeat()} className="btn btn-accent min-h-10"><Icon name="refresh" size={15} /> {busy ? "Starting" : "Try again"}</button>
        : <Link href={`${target}?tab=scan`} className="btn btn-accent min-h-10">Start a new scan</Link>;

  return (
    <div className="flex flex-col gap-4">
      <Card glow className="max-sm:p-4">
        <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
          <div className="min-w-0">
            <h1 className="break-all font-mono text-xl font-medium leading-tight sm:text-2xl">{scan.input}</h1>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2.5 gap-y-2 text-xs text-muted">
              <StateBadge state={state} />
              <ModeBadge mode={scan.mode} />
              {scan.targets?.name && <span>Target: <Link href={target} className="text-foreground underline-offset-2 hover:text-accent hover:underline">{scan.targets.name}</Link></span>}
              <span>{scan.requested_by_email ? `Started by ${scan.requested_by_email.split("@")[0]}, ` : "Started "}<LocalTime value={scan.created_at} /></span>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {next}
            {active && <button type="button" disabled={busy} onClick={() => void stop()} title="It stops at its next step. What it found so far is kept." className="btn min-h-10"><Icon name="stop" size={14} /> {busy ? "Stopping" : "Stop"}</button>}
            {scan.status === "done" && <button type="button" disabled={busy} onClick={() => void repeat()} title="Runs every check again. The new result takes the place of this one; findings and assets stay." className="btn min-h-10"><Icon name="refresh" size={14} /> {busy ? "Starting" : "Scan again"}</button>}
          </div>
        </div>

        <div className="mt-5 flex items-start gap-3 border-t border-border pt-5">
          <StateIcon state={state} scan={scan} />
          <div className="min-w-0 flex-1" aria-live="polite">
            <h2 className="text-[15px] font-medium leading-[22px]">{title}</h2>
            <p className="mt-1 max-w-2xl text-[13px] leading-relaxed text-muted">{text}</p>
          </div>
        </div>
        {state === "stalled" && (
          <p role="alert" className="mt-4 rounded-xl border border-warning/35 bg-warning/10 px-3.5 py-2.5 text-[13px] text-warning">
            The scan server has said nothing for {silent >= 120 ? `${Math.floor(silent / 60)} minutes` : `${silent} seconds`}. It picks the scan up again by itself after a restart. If this stays for 10 minutes, stop the scan and try again.
          </p>
        )}
        {problems.map((problem) => (
          <div key={problem.kind} className="mt-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-xl border border-warning/35 bg-warning/10 px-3.5 py-2.5 text-[13px]">
            <p className="min-w-0 flex-1 basis-60">{problem.text}</p>
            {problem.kind === "refused" && <Link href={`${target}?tab=settings`} className="btn btn-sm min-h-10">Open the allowlist</Link>}
          </div>
        ))}
        {scan.status === "failed" && scan.error && state !== "cancelled" && (
          <details className="mt-4 text-xs">
            <summary className="min-h-10 cursor-pointer py-2.5 text-muted hover:text-foreground">What the scan server reported</summary>
            <p className="tile max-h-60 overflow-y-auto whitespace-pre-wrap break-words p-3 font-mono text-danger">{scan.error}</p>
          </details>
        )}
        {scan.status === "failed" && !canRepeat(scan) && <p className="mt-3 text-xs text-muted">This scan was tried as often as allowed, so it needs a new start.</p>}
        {message && <p role={message.ok ? "status" : "alert"} className={`mt-4 text-[13px] ${message.ok ? "text-success" : "text-danger"}`}>{message.text}</p>}

        {scan.status !== "queued" && (
          <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-5 border-t border-border pt-5 sm:grid-cols-4">
            <Stat label={scan.status === "running" ? "Running for" : "Time taken"} value={duration ?? "Unknown"} />
            <Stat label="Hosts seen" value={scan.hosts_discovered} />
            <Stat label="New findings" value={scan.findings_created} />
            <Stat label="Seen again" value={scan.findings_updated} />
          </dl>
        )}
      </Card>

      {scan.status === "done" && <ScanChanges key={scan.finished_at} scanId={scan.id} targetId={scan.target_id} input={scan.input} />}
      <Checks scan={scan} active={active} startOpen={open} />
      <Log logs={logs} error={logError} active={active} startOpen={open} />

      <div className="flex flex-wrap items-center gap-2 px-1 text-xs text-muted">
        Save this scan
        <button type="button" onClick={() => save(scan, logs, "csv")} className="btn btn-sm min-h-10"><Icon name="download" size={13} /> Summary (CSV)</button>
        <button type="button" onClick={() => save(scan, logs, "json")} className="btn btn-sm min-h-10"><Icon name="download" size={13} /> Everything (JSON)</button>
      </div>
    </div>
  );
}

function save(scan: ScanWithTarget, logs: ScanLog[], format: "json" | "csv") {
  if (format === "json") return downloadFile(`scan-${scan.id}.json`, JSON.stringify({ ...scan, logs }, null, 2), "application/json");
  downloadFile(`scan-${scan.id}.csv`, toCsv(["Field", "Value"], [
    ["Scan ID", scan.id], ["Scanned", scan.input], ["Target", scan.targets?.name], ["Mode", scan.mode], ["Status", scanState(scan)],
    ["Created", scan.created_at], ["Started", scan.started_at], ["Finished", scan.finished_at], ["Time taken", scanDuration(scan)],
    ["Hosts seen", scan.hosts_discovered ?? 0], ["New findings", scan.findings_created ?? 0], ["Findings seen again", scan.findings_updated ?? 0],
    ["Error", scan.error],
  ]), "text/csv");
}

function Stat({ label, value }: { label: string; value: string | number | undefined }) {
  return (
    <div className="flex flex-col-reverse justify-end gap-1.5">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="numeral text-[26px]">{typeof value === "string" ? value : (value ?? 0).toLocaleString()}</dd>
    </div>
  );
}

/** A card that folds away. It starts open while its content matters, until the user decides. */
function Fold({ icon, title, sub, startOpen, children }: { icon: IconName; title: string; sub: ReactNode; startOpen: boolean; children: ReactNode }) {
  const [chosen, setChosen] = useState<boolean | null>(null);
  const id = useId();
  const open = chosen ?? startOpen;
  return (
    <Card>
      <CardHeader
        icon={icon}
        title={title}
        sub={sub}
        action={<button type="button" aria-expanded={open} aria-controls={id} onClick={() => setChosen(!open)} className="btn btn-sm min-h-10">{open ? "Hide" : "Show"} <Icon name="chevron-down" size={13} className={`transition-transform ${open ? "rotate-180" : ""}`} /></button>}
      />
      <div id={id} hidden={!open}>{open && children}</div>
    </Card>
  );
}

function Checks({ scan, active, startOpen }: { scan: Scan; active: boolean; startOpen: boolean }) {
  const [opened, setOpened] = useState<string | null>(null);
  const loaded = useScanDetails(scan, opened !== null);
  const stages = scan.stages ?? {};
  const planned = (Array.isArray(scan.pipeline) ? scan.pipeline : []).filter((step) => step.enabled).map((step) => step.id);
  const groups = groupStages([...planned, ...Object.keys(stages)]);
  const all = groups.flatMap((group) => group.stages);
  const count = (...states: string[]) => all.filter((id) => states.includes(stages[id]?.status)).length;
  const sub = [[count("done"), "done"], [count("running"), active ? "running" : "not finished"], [count("failed"), "failed"], [count("skipped"), "skipped"], [count("refused"), "not allowed"]]
    .filter(([number]) => number).map(([number, word]) => `${number} ${word}`).join(", ");

  return (
    <Fold icon="pipeline" title="Checks" sub={sub || (active ? "None has started yet" : "None ran")} startOpen={startOpen}>
      {all.length === 0 ? <p className="mt-4 text-[13px] text-muted">{active ? "Each check shows up here as soon as it starts." : "The scan ended before the first check."}</p> : (
        <div className="mt-4 space-y-5">
          {groups.map((group) => (
            <section key={group.id}>
              <h3 className="text-[13px] font-medium">{group.label} <span className="font-normal text-muted">{group.about}</span></h3>
              <ul className="mt-1.5 divide-y divide-border border-y border-border">
                {group.stages.map((id) => <Check key={id} id={id} stage={stages[id]} active={active} open={opened === id} onToggle={() => setOpened(opened === id ? null : id)} loaded={loaded} />)}
              </ul>
            </section>
          ))}
        </div>
      )}
    </Fold>
  );
}

function Check({ id, stage, active, open, onToggle, loaded }: { id: string; stage?: Stage; active: boolean; open: boolean; onToggle: () => void; loaded: LoadedDetails }) {
  const panel = useId();
  if (!stage) {
    return (
      <li className="flex min-h-11 items-center gap-2.5 px-1 py-2 text-[13px] text-muted">
        <StageDot status="skipped" /> <span className="min-w-0 flex-1">{stageLabel(id)}</span> <span className="text-xs">{active ? "Waiting" : "Did not run"}</span>
      </li>
    );
  }
  // A check still marked "running" after the scan ended never finished.
  const state = !active && stage.status === "running" ? "stopped" : stage.status;
  const { label, className } = stageStatus(state);
  const count = stageCount(stage);
  const note = [stage.error, stage.warning, stage.detail].find((value) => typeof value === "string" && value) as string | undefined;
  return (
    <li>
      <button type="button" aria-expanded={open} aria-controls={panel} onClick={onToggle} className="flex min-h-11 w-full flex-wrap items-center gap-x-2.5 gap-y-0.5 px-1 py-2 text-left hover:bg-tint">
        <StageDot status={state === "stopped" ? "failed" : state} />
        <span className="min-w-0 flex-1 text-[13px]">{stageLabel(id)}</span>
        <span className="text-xs tabular-nums text-muted"><span className={className}>{label}</span>{count !== undefined && `, ${count.toLocaleString()} found`}</span>
        <Icon name="chevron-down" size={14} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
        {note && !open && <span className={`basis-full truncate pl-4 text-xs ${state === "failed" ? "text-danger" : "text-muted"}`}>{note}</span>}
      </button>
      {open && (
        <div id={panel} className="mb-3 rounded-xl bg-tint p-3.5 text-xs">
          <p className="mb-2.5 text-muted">{STAGE_ABOUT[id] ? `${STAGE_ABOUT[id]} ` : ""}{stage.at && <>Last update <LocalTime value={stage.at} show="time" />.</>}</p>
          <div className="max-h-96 overflow-y-auto"><StageBody name={id} stage={stage} loaded={loaded} /></div>
        </div>
      )}
    </li>
  );
}

const LEVEL_TEXT: Record<string, string> = { info: "text-muted", warning: "text-warning", error: "text-danger" };

function Log({ logs, error, active, startOpen }: { logs: ScanLog[]; error?: string; active: boolean; startOpen: boolean }) {
  return (
    <Fold
      icon="terminal"
      title="Log"
      sub={error ? "Could not be loaded" : `${logs.length.toLocaleString()} ${logs.length === 1 ? "line" : "lines"}, newest first${active ? ", live" : ""}`}
      startOpen={startOpen}
    >
      {error && <p role="alert" className="mt-4 text-[13px] text-danger">Could not load the older lines: {error}. Reload the page to try again.</p>}
      {logs.length ? (
        <ol className="tile mt-4 max-h-96 divide-y divide-border overflow-y-auto font-mono text-xs leading-relaxed" tabIndex={0} aria-label="Log lines">
          {logs.map((log, index) => (
            <li key={log.id ?? `${log.created_at}-${index}`} className="flex flex-wrap items-baseline gap-x-3 px-3 py-2 sm:flex-nowrap">
              <span className="w-[84px] shrink-0 text-[11px] text-muted-dim"><LocalTime value={log.created_at} show="time" /></span>
              {log.level && log.level !== "info" && <span className={`shrink-0 ${LEVEL_TEXT[log.level] ?? "text-muted"}`}>{log.level}</span>}
              {log.stage && <span className="shrink-0 text-muted sm:w-40 sm:truncate" title={log.stage}>{stageLabel(log.stage)}</span>}
              <span className="min-w-0 basis-full break-words [overflow-wrap:anywhere] sm:flex-1 sm:basis-0">{log.message}</span>
            </li>
          ))}
        </ol>
      ) : !error && <p className="mt-4 text-[13px] text-muted">{active ? "The first lines appear when the scan starts." : "The scan server wrote nothing for this scan. Old logs are cleaned up after a while."}</p>}
    </Fold>
  );
}
