"use client";

import { useEffect, useState } from "react";
import type { Scan } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { ScanRow } from "@/components/ScanRow";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS } from "@/lib/stages";

const MODES = [
  { id: "passive", label: "Passive scan", about: "Read-only: subdomains, DNS, web probe, technologies and known CVEs by version. Safe on any target." },
  { id: "full", label: "Full scan (active)", about: "Everything in passive, plus port scan, directory search and vulnerability templates. It actively tests the target." },
] as const;

export function ScanLauncher({
  targetId,
  domain,
  inScope,
  initialScans,
}: {
  targetId: string;
  domain: string | null;
  inScope: boolean;
  initialScans: Scan[];
}) {
  const [scans, setScans] = useState<Scan[]>(initialScans);
  const [override, setOverride] = useState("");
  const [mode, setMode] = useState<"passive" | "full">("passive");
  const [launching, setLaunching] = useState<null | "passive" | "full">(null);
  const [error, setError] = useState<string | null>(null);
  const [ask, setAsk] = useState<string | null>(null);

  // Live updates: subscribe to this target's scan rows.
  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel(`scans:${targetId}`)
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "scans", filter: `target_id=eq.${targetId}` },
        (payload) => {
          const row = payload.new as Scan;
          setScans((prev) => {
            const rest = prev.filter((s) => s.id !== row.id);
            return [row, ...rest].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 10);
          });
        },
      )
      .subscribe();
    return () => {
      supabase.removeChannel(channel);
    };
  }, [targetId]);

  async function launch(mode: "passive" | "full", authorize = false) {
    // Warn if this exact target already has a scan — but let the user continue.
    const input = override.trim() || domain || "";
    const dup = scans.find((s) => s.input === input);
    if (
      !authorize &&
      dup &&
      !confirm(
        `A ${dup.mode} scan for "${input}" already exists (${dup.status}, ${new Date(dup.created_at).toLocaleString()}).\n\nRun it again anyway?`,
      )
    ) {
      return;
    }
    setError(null);
    setAsk(null);
    setLaunching(mode);
    try {
      const res = await fetch("/api/recon", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_id: targetId, mode, target: override.trim() || undefined, authorize }),
      });
      const data = await res.json();
      if (data.code === "needs_authorization") {
        setAsk(data.target);
      } else if (!res.ok) {
        setError(data.detail ? `${data.error}: ${data.detail}` : data.error || "Failed to start scan");
      }
    } catch {
      setError("Could not reach the app server");
    } finally {
      setLaunching(null);
    }
  }

  const activeScan = scans.find((s) => s.status === "queued" || s.status === "running");
  const canFull = inScope;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          icon="scan"
          title="Run recon on the VM"
          sub="The scan runs on your Oracle recon box and streams results back here."
          action={activeScan && (
            <span role="status" className="badge gap-2.5 border-warning/40 bg-warning/10 px-3 py-1 text-xs text-warning">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-warning text-warning" />
              {activeScan.status === "queued" ? "Queued" : `Running: ${activeScan.stage ? STAGE_LABELS[activeScan.stage] ?? activeScan.stage : "starting"}`}
            </span>
          )}
        />

        <label className="mt-5 block">
          <span className="text-xs text-muted">Domain or public IP to scan</span>
          <input
            value={override}
            onChange={(e) => setOverride(e.target.value)}
            placeholder={domain || "example.com"}
            autoCapitalize="none"
            autoComplete="off"
            spellCheck={false}
            className="field mt-1.5 font-mono"
          />
          <span className="mt-1.5 block text-xs text-muted">
            {domain ? <>Leave empty to scan <span className="font-mono text-foreground">{domain}</span>.</> : "This target has no domain saved, so enter one here."}
          </span>
        </label>

        <fieldset className="mt-5">
          <legend className="text-xs text-muted">Type of scan</legend>
          <div className="mt-1.5 grid gap-3 sm:grid-cols-2">
            {MODES.map((item) => {
              const blocked = item.id === "full" && !canFull;
              return (
                <label
                  key={item.id}
                  className={`tile flex gap-3 p-4 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent ${
                    blocked ? "cursor-not-allowed" : "tile-hover cursor-pointer has-checked:border-accent has-checked:bg-accent/10"
                  }`}
                >
                  <input type="radio" name="scan-mode" value={item.id} checked={mode === item.id} disabled={blocked} onChange={() => setMode(item.id)} className="mt-0.5 h-4 w-4 shrink-0 outline-none" />
                  <span className="min-w-0">
                    <span className={`block text-sm font-medium ${blocked ? "text-muted" : ""}`}>{item.label}</span>
                    <span className="mt-1 block text-xs text-muted">{item.about}</span>
                    {blocked && (
                      <span className="mt-2 flex gap-1.5 text-xs text-warning">
                        <Icon name="lock" size={14} /> This target is marked Out of Scope. Mark it In Scope to run active tests.
                      </span>
                    )}
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <div className="mt-5 flex flex-wrap items-center gap-x-4 gap-y-2">
          <button
            type="button"
            onClick={() => void launch(mode)}
            disabled={launching !== null || !!activeScan || (mode === "full" && !canFull)}
            className="btn btn-accent"
          >
            <Icon name="play" size={14} /> {launching ? "Starting…" : mode === "full" ? "Start full scan" : "Start passive scan"}
          </button>
          {activeScan && <p className="text-xs text-muted">Wait for the current scan to end, or stop it below.</p>}
        </div>
        {ask && (
          <div role="alert" className="mt-3 flex flex-wrap items-center gap-3 rounded-xl border border-warning/40 bg-warning/10 px-3.5 py-3 text-[13px]">
            <p className="min-w-0 flex-1 [overflow-wrap:anywhere]"><span className="font-mono">{ask}</span> is not on the allowlist yet. A full scan actively tests it, so confirm you have permission.</p>
            <button type="button" onClick={() => void launch("full", true)} disabled={launching !== null} className="btn btn-accent btn-sm">I have permission: allow and start</button>
          </div>
        )}
        {error && <p role="alert" className="mt-3 rounded-xl border border-danger/35 bg-danger/10 px-3 py-2 text-[13px] text-danger [overflow-wrap:anywhere]">{error}</p>}
      </Card>

      {scans.length > 0 && (
        <Card>
          <CardHeader icon="queue" title="Scans of this target" sub="The latest 10, updated while they run" />
          <div className="mt-5 grid items-start gap-3 xl:grid-cols-2">
            {scans.map((scan) => (
              <ScanRow key={scan.id} scan={scan} />
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
