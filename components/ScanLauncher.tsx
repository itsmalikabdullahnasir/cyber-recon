"use client";

import { useEffect, useState } from "react";
import { ChecksList } from "@/components/console/ChecksList";
import { DepthChoice } from "@/components/console/DepthChoice";
import { DEFAULT_DEPTH, useWorkflows, type ScanPlan } from "@/components/console/useWorkflows";
import { WorkflowSelect } from "@/components/console/WorkflowSelect";
import { ScanRow } from "@/components/ScanRow";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";
import type { Scan } from "@/lib/types";

/** Starts a scan of one target, and shows its latest scans while they run. */
export function ScanLauncher({ targetId, domain, inScope, initialScans }: {
  targetId: string; domain: string | null; inScope: boolean; initialScans: Scan[];
}) {
  const [scans, setScans] = useState<Scan[]>(initialScans);
  const [other, setOther] = useState("");
  const [depth, setDepth] = useState(DEFAULT_DEPTH);
  const [starting, setStarting] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  // The question keeps the plan it was asked about, even if the choice changes meanwhile.
  const [ask, setAsk] = useState<{ target: string; plan: ScanPlan } | null>(null);
  const workflows = useWorkflows();

  const fullBlocked = inScope ? undefined : "This target is marked Out of Scope. Mark it In Scope to run active tests";
  const plan = workflows.planFor(depth);
  const blocked = plan.mode === "full" ? fullBlocked : undefined;
  const home = parseTarget(domain ?? "")?.value ?? null;
  const target = other.trim() ? parseTarget(other)?.value : home;

  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel(`scans:${targetId}`)
      .on("postgres_changes", { event: "*", schema: "public", table: "scans", filter: `target_id=eq.${targetId}` }, (payload) => {
        const row = (payload.eventType === "DELETE" ? payload.old : payload.new) as Scan;
        setScans((now) => {
          const rest = now.filter((scan) => scan.id !== row.id);
          if (payload.eventType === "DELETE") return rest;
          // Large columns can be left out of a live update, so keep what was known.
          const known = now.find((scan) => scan.id === row.id);
          return [{ ...known, ...row }, ...rest].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 10);
        });
      })
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [targetId]);

  async function launch(input: string, chosen: ScanPlan, authorize = false) {
    setMessage(null);
    setAsk(null);
    setStarting(true);
    try {
      const response = await fetch("/api/recon", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_id: targetId, target: input, mode: chosen.mode, pipeline: chosen.pipeline, profile_id: chosen.profileId, authorize }),
      });
      const answer = await response.json().catch(() => ({}));
      if (answer.code === "needs_authorization") setAsk({ target: answer.target, plan: chosen });
      else if (!response.ok) setMessage({ kind: "err", text: answer.error ?? `The scan was not started (HTTP ${response.status}). Try again in a moment.` });
      else {
        setMessage({ kind: "ok", text: answer.worker_online ? `The scan of ${answer.input} has started. You can leave this page.` : `The scan of ${answer.input} is waiting. The scan server is offline, so it starts when the server is back.` });
        setOther("");
      }
    } catch {
      setMessage({ kind: "err", text: "Could not reach the app server. Check your connection and try again." });
    } finally {
      setStarting(false);
    }
  }

  function start(event: React.FormEvent) {
    event.preventDefault();
    if (!target) return setMessage({ kind: "err", text: other.trim() ? `"${other.trim()}" is not a valid domain or public IP address.` : "Enter a domain or a public IP address first." });
    if (blocked) return setMessage({ kind: "err", text: `${blocked}.` });
    if (scans.some((scan) => scan.input === target && scan.status === "done") && !confirm(`${target} was scanned before. Scan it again?`)) return;
    void launch(target, plan);
  }

  const active = scans.find((scan) => scan.status === "running") ?? scans.find((scan) => scan.status === "queued");
  const address = (
    <label className="flex min-w-0 flex-col gap-1.5">
      <span className="text-xs text-muted">Domain or public IP address</span>
      <input value={other} onChange={(event) => setOther(event.target.value)} placeholder={home ?? "example.com"} autoCapitalize="none" autoComplete="off" spellCheck={false} className="field font-mono" />
    </label>
  );

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          icon="scan"
          title="Scan this target"
          sub={home ? <>Scans <span className="font-mono text-foreground [overflow-wrap:anywhere]">{target ?? home}</span></> : "This target has no domain saved, so enter what to scan"}
          action={active && (
            <span role="status" className="badge gap-2.5 border-warning/40 bg-warning/10 px-3 py-1 text-xs text-warning">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-warning text-warning" />
              {active.status === "queued" ? "Waiting" : `Running: ${active.stage ? STAGE_LABELS[active.stage] ?? active.stage : "starting"}`}
            </span>
          )}
        />
        <form onSubmit={start} className="mt-5 flex flex-col gap-4">
          {!home && address}
          <div>
            <DepthChoice value={depth} onChange={setDepth} legend="How deep?" name={`depth-${targetId}`} fullBlocked={fullBlocked} />
            {plan.checks && <div className="mt-1"><ChecksList key={plan.id} checks={plan.checks} /></div>}
          </div>
          <button type="submit" disabled={starting} className="btn btn-accent min-h-11 w-full sm:w-fit sm:min-w-40">
            <Icon name="play" size={14} /> {starting ? "Starting…" : "Start scan"}
          </button>
          <details className="group border-t border-border pt-2">
            <summary className="flex min-h-10 w-fit list-none items-center gap-1.5 rounded-lg text-[13px] text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
              <Icon name="chevron-right" size={15} className="transition-transform group-open:rotate-90" /> Advanced
            </summary>
            <div className="mt-2 grid gap-4 sm:grid-cols-2">
              {home && address}
              <WorkflowSelect workflows={workflows} value={depth} onChange={setDepth} />
            </div>
          </details>
        </form>
        {ask && (
          <div role="alert" className="mt-3 flex flex-wrap items-center gap-3 rounded-xl border border-warning/40 bg-warning/10 px-3.5 py-3 text-[13px]">
            <p className="min-w-0 flex-1 basis-60 [overflow-wrap:anywhere]"><span className="font-mono">{ask.target}</span> is not on the allowlist yet. This scan actively tests it, so confirm you have permission.</p>
            <button type="button" onClick={() => void launch(ask.target, ask.plan, true)} disabled={starting} className="btn btn-accent min-h-10 whitespace-normal">I have permission: allow and start</button>
          </div>
        )}
        {message && (
          <p role={message.kind === "ok" ? "status" : "alert"} className={`mt-3 rounded-xl border px-3 py-2 text-[13px] [overflow-wrap:anywhere] ${message.kind === "ok" ? "border-success/35 bg-success/10 text-success" : "border-danger/35 bg-danger/10 text-danger"}`}>{message.text}</p>
        )}
      </Card>

      {scans.length > 0 && (
        <Card>
          <CardHeader icon="list-checks" title="Scans of this target" sub="The latest 10, updated while they run" />
          <div className="mt-5 grid items-start gap-3 xl:grid-cols-2">
            {scans.map((scan) => <ScanRow key={scan.id} scan={scan} />)}
          </div>
        </Card>
      )}
    </div>
  );
}
