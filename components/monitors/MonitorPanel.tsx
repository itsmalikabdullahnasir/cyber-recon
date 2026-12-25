"use client";

import { useCallback, useEffect, useState } from "react";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";
import type { ScanSchedule } from "@/lib/types";

const EVERY = [[24, "Every day"], [72, "Every 3 days"], [168, "Every week"]] as const;

type Failure = { code?: string; message: string };
const explain = (error: Failure) =>
  error.code === "42P01" || error.code === "PGRST205" ? "Watching is not set up in the database yet. Apply the newest files in supabase/migrations first."
    : error.code === "42501" ? "Your role does not allow this. Ask an admin."
      : `That did not work: ${error.message}`;

/** Repeats the Safe check of a target by itself, so changes show up without anyone starting one. */
export function MonitorPanel({ targetId, domain }: { targetId: string; domain: string | null }) {
  const [schedules, setSchedules] = useState<ScanSchedule[] | null>(null);
  const [hours, setHours] = useState<number>(168);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const target = parseTarget(domain ?? "")?.value ?? null;

  const load = useCallback(async () => {
    const { data, error: failure } = await createClient().from("scan_schedules").select("*").eq("target_id", targetId).order("created_at").order("id");
    if (failure) setError(explain(failure));
    else setSchedules((data ?? []) as ScanSchedule[]);
  }, [targetId]);
  useEffect(() => {
    const timer = setTimeout(() => void load(), 0);
    return () => clearTimeout(timer);
  }, [load]);

  /** Runs one write. No changed row means the row belongs to someone else. */
  async function write(request: PromiseLike<{ data: unknown[] | null; error: Failure | null }>) {
    setBusy(true);
    setError(null);
    const { data, error: failure } = await request;
    if (failure) setError(explain(failure));
    else if (!data?.length) setError("Only the person who set this up, or an admin, can change it.");
    else await load();
    setBusy(false);
  }

  const table = () => createClient().from("scan_schedules");
  const watch = () => target && void write(table().insert({ target_id: targetId, inputs: [target], mode: "passive", every_hours: hours }).select("id"));
  const setOn = (item: ScanSchedule, enabled: boolean) => void write(table().update({ enabled }).eq("id", item.id).select("id"));
  const setEvery = (item: ScanSchedule, every: number) => {
    // Counted from the last run, so a shorter interval takes effect now and not after the old one ends.
    const next = item.last_run_at ? Math.max(Date.now(), new Date(item.last_run_at).getTime() + every * 3_600_000) : null;
    void write(table().update({ every_hours: every, ...(next && { next_run_at: new Date(next).toISOString() }) }).eq("id", item.id).select("id"));
  };
  const stop = (item: ScanSchedule) => {
    if (confirm(`Stop watching ${item.inputs.join(", ")}? Earlier scans and results are kept.`)) void write(table().delete().eq("id", item.id).select("id"));
  };

  const watched = !!target && !!schedules?.some((item) => item.inputs.includes(target));

  return (
    <Card>
      <CardHeader icon="eye" title="Watch this target" sub="Repeats the Safe check by itself and shows what changed. It never runs active tests." />
      {error && (
        <div role="alert" className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-danger/35 bg-danger/10 px-3 py-2 text-[13px] text-danger">
          <span className="min-w-0 flex-1 basis-52 [overflow-wrap:anywhere]">{error}</span>
          <button type="button" onClick={() => { setError(null); void load(); }} className="btn btn-sm min-h-10"><Icon name="refresh" size={14} /> Try again</button>
        </div>
      )}
      {!schedules && !error && <p role="status" className="mt-4 text-sm text-muted">Loading…</p>}

      {!!schedules?.length && (
        <ul className="mt-4 flex flex-col gap-2">
          {schedules.map((item) => <ScheduleRow key={item.id} item={item} busy={busy} onSwitch={setOn} onEvery={setEvery} onStop={stop} />)}
        </ul>
      )}

      {schedules && !watched && (target ? (
        <form onSubmit={(event) => { event.preventDefault(); watch(); }} className="mt-4 flex flex-wrap items-end gap-3">
          <label className="flex min-w-0 flex-1 basis-48 flex-col gap-1.5 sm:max-w-64">
            <span className="text-xs text-muted">How often</span>
            <EverySelect value={hours} onChange={setHours} />
          </label>
          <button type="submit" disabled={busy} className="btn btn-accent min-h-11 max-sm:w-full"><Icon name="eye" size={15} /> {busy ? "Saving…" : "Start watching"}</button>
          <p className="basis-full text-xs text-muted">The first scan of <span className="font-mono text-foreground [overflow-wrap:anywhere]">{target}</span> starts within a few minutes.</p>
        </form>
      ) : <p className="mt-4 text-[13px] text-muted">Give this target a domain first. Then you can watch it here.</p>)}
    </Card>
  );
}

function EverySelect({ value, onChange, disabled, label }: { value: number; onChange: (hours: number) => void; disabled?: boolean; label?: string }) {
  return (
    <select value={value} onChange={(event) => onChange(Number(event.target.value))} disabled={disabled} aria-label={label} className="field min-h-10">
      {EVERY.map(([hours, text]) => <option key={hours} value={hours}>{text}</option>)}
      {!EVERY.some(([hours]) => hours === value) && <option value={value}>Every {value} hours</option>}
    </select>
  );
}

function ScheduleRow({ item, busy, onSwitch, onEvery, onStop }: {
  item: ScanSchedule; busy: boolean;
  onSwitch: (item: ScanSchedule, enabled: boolean) => void; onEvery: (item: ScanSchedule, hours: number) => void; onStop: (item: ScanSchedule) => void;
}) {
  const hydrated = useHydrated();
  const [now] = useState(() => Date.now());
  const name = item.inputs.length > 3 ? `${item.inputs.slice(0, 3).join(", ")} and ${item.inputs.length - 3} more` : item.inputs.join(", ");
  return (
    <li className="tile flex flex-wrap items-center gap-x-4 gap-y-3 p-3.5">
      <div className="min-w-0 flex-1 basis-56">
        <p className="font-mono text-[13px] [overflow-wrap:anywhere]">{name}</p>
        <p className="mt-1 text-xs text-muted">
          Last scan: {item.last_run_at ? <LocalTime value={item.last_run_at} /> : "none yet"}.{" "}
          {!item.enabled ? "Paused." : <>Next scan: {hydrated && new Date(item.next_run_at).getTime() <= now ? "within a few minutes" : <LocalTime value={item.next_run_at} />}.</>}
        </p>
        {item.owner_email && <p className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">Set up by {item.owner_email}</p>}
      </div>
      <div className="flex w-full items-center gap-2 sm:w-auto">
        <div className="min-w-0 flex-1 sm:w-40"><EverySelect value={item.every_hours} onChange={(hours) => onEvery(item, hours)} disabled={busy} label={`How often to scan ${name}`} /></div>
        <button type="button" onClick={() => onSwitch(item, !item.enabled)} disabled={busy} aria-label={item.enabled ? `Pause watching ${name}` : `Resume watching ${name}`} className="btn min-h-10">
          <Icon name={item.enabled ? "pause" : "play"} size={14} /> {item.enabled ? "Pause" : "Resume"}
        </button>
        <button type="button" onClick={() => onStop(item)} disabled={busy} aria-label={`Stop watching ${name}`} title="Stop watching" className="btn btn-icon btn-ghost min-h-10 w-10 hover:text-danger"><Icon name="trash" size={15} /></button>
      </div>
    </li>
  );
}
