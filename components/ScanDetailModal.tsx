"use client";

import { useEffect, useId, useState } from "react";
import type { ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Modal } from "@/components/Modal";
import { ModeBadge, RiskBadge, StateBadge, scanDuration, scanState } from "@/components/ScanBadges";
import { StageBody, StageDot, stageCount, type ScanDetails } from "@/components/StageResults";
import { UserAvatar } from "@/components/UserAvatar";
import { Icon } from "@/components/ui/Icon";
import { scanRiskScore } from "@/lib/risk";
import { STAGE_LABELS, STAGE_ORDER } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import type { Finding, Host, Scan, Subdomain } from "@/lib/types";

/** Everything about one scan. Stays live while the scan runs. */
export function ScanDetailModal({ scan: initial, onClose }: { scan: Scan; onClose: () => void }) {
  const baseId = useId();
  const [scan, setScan] = useState<Scan>(initial);
  const [details, setDetails] = useState<ScanDetails | null>(null);
  // Only one stage is open at a time.
  const [openStage, setOpenStage] = useState<string | null>(null);

  // Running scans push new stages as they complete.
  useEffect(() => {
    const supabase = createClient();
    const channel = supabase
      .channel(`scan-detail-${initial.id}`)
      .on(
        "postgres_changes",
        { event: "UPDATE", schema: "public", table: "scans", filter: `id=eq.${initial.id}` },
        (payload) => setScan((prev) => ({ ...prev, ...(payload.new as Scan) })),
      )
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [initial.id]);

  // Load this scan's results once (and again when it finishes), so the counts
  // and every stage panel read from the same data.
  useEffect(() => {
    let cancelled = false;
    const supabase = createClient();
    Promise.all([
      supabase.from("hosts").select("*").eq("scan_id", initial.id),
      supabase.from("subdomains").select("*").eq("scan_id", initial.id),
      supabase.from("findings").select("*").eq("scan_id", initial.id),
    ]).then(([h, s, f]) => {
      if (cancelled) return;
      setDetails({
        hosts: (h.data as Host[]) ?? [],
        subs: (s.data as Subdomain[]) ?? [],
        finds: (f.data as Finding[]) ?? [],
      });
    });
    return () => {
      cancelled = true;
    };
  }, [initial.id, scan.status]);

  const stages = scan.stages || {};
  const state = scanState(scan);
  const pipeline = Array.isArray(scan.pipeline) ? scan.pipeline : null;
  const stageKeys = [...STAGE_ORDER.filter((key) => stages[key]), ...Object.keys(stages).filter((key) => !STAGE_ORDER.includes(key))];
  const duration = scan.duration_seconds ? `${Math.floor(scan.duration_seconds / 60)}m ${scan.duration_seconds % 60}s` : scanDuration(scan);

  return (
    <Modal onClose={onClose} ariaLabel={`Scan detail for ${scan.input}`}>
      <div className="flex items-start gap-3 border-b border-border p-5">
        <span className="chip"><Icon name="scan" size={16} /></span>
        <div className="min-w-0 flex-1">
          <h2 className="break-all pt-1 font-mono text-sm font-medium leading-snug sm:text-base">{scan.input}</h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
            <StateBadge state={state} />
            <ModeBadge mode={scan.mode} />
            {details && <RiskBadge score={scanRiskScore(details.hosts, details.finds)} />}
            {scan.requested_by_email && (
              <span className="flex items-center gap-1.5">
                <UserAvatar name={scan.requested_by_email} size={16} />
                {scan.requested_by_email.split("@")[0]}
              </span>
            )}
            <LocalTime value={scan.created_at} />
          </div>
        </div>
        <button type="button" onClick={onClose} aria-label="Close" title="Close (Esc)" className="btn btn-icon btn-sm">
          <Icon name="x" size={14} />
        </button>
      </div>

      <div className="flex max-h-[70vh] flex-col gap-5 overflow-y-auto p-5">
        {scan.error && (
          <p className={`rounded-xl border p-3 text-xs ${state === "cancelled" ? "border-border bg-tint text-muted" : "border-danger/35 bg-danger/10 text-danger"}`}>
            {scan.error}
          </p>
        )}

        <div>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Count label="Hosts" value={details ? scan.hosts_discovered ?? details.hosts.length : "…"} />
            <Count label="Subdomains" value={details ? details.subs.length : "…"} />
            <Count label="New findings" value={details ? scan.findings_created ?? details.finds.length : "…"} />
            <Count label="Updated findings" value={details ? scan.findings_updated ?? 0 : "…"} />
          </dl>
          <dl className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs">
            <Fact label="Duration">{duration ?? "—"}</Fact>
            <Fact label="Retries">{scan.retry_count ?? 0} of {scan.max_retries ?? 3}</Fact>
            <Fact label="Priority">{scan.priority ?? 0}</Fact>
          </dl>
        </div>

        {pipeline && (
          <section>
            <SectionTitle title="Pipeline" note={`${pipeline.filter((module) => module.enabled).length} of ${pipeline.length} steps on`} />
            <div className="flex flex-wrap gap-1.5">
              {pipeline.map((module) => (
                <span key={module.id} title={module.enabled ? undefined : "Turned off for this scan"} className={`badge ${module.enabled ? "border-accent/35 bg-accent/10 text-accent" : "text-muted-dim line-through"}`}>
                  {STAGE_LABELS[module.id] ?? module.id}
                </span>
              ))}
            </div>
          </section>
        )}

        <section>
          <SectionTitle title="Steps" note={stageKeys.length ? `${stageKeys.length} reported` : undefined} />
          {stageKeys.length === 0 ? (
            <p className="text-xs text-muted">No step has reported yet.</p>
          ) : (
            <ul className="tile divide-y divide-border overflow-hidden text-xs">
              {stageKeys.map((key) => {
                const stage = stages[key];
                const count = stageCount(stage);
                const expanded = openStage === key;
                const panelId = `${baseId}-stage-${key}`;
                return (
                  <li key={key}>
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-controls={panelId}
                      onClick={() => setOpenStage(expanded ? null : key)}
                      className="flex min-h-[38px] w-full items-center gap-2.5 px-3.5 py-2 text-left transition-colors hover:bg-tint"
                    >
                      <StageDot status={stage.status} />
                      <span className="text-[13px] font-medium">{STAGE_LABELS[key] ?? key}</span>
                      <span className="text-muted">{stage.status}{count !== undefined && ` · ${count.toLocaleString()}`}</span>
                      <span className="ml-auto flex items-center gap-2 text-muted-dim">
                        <LocalTime value={stage.at} show="time" />
                        <Icon name="chevron-down" size={14} className={`transition-transform ${expanded ? "rotate-180" : ""}`} />
                      </span>
                    </button>
                    {expanded && (
                      <div id={panelId} role="region" aria-label={STAGE_LABELS[key] ?? key} className="border-t border-border bg-tint px-3.5 py-3">
                        <StageBody name={key} stage={stage} details={details} loading={!details} />
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </Modal>
  );
}

function SectionTitle({ title, note }: { title: string; note?: string }) {
  return (
    <div className="mb-2 flex items-baseline gap-2">
      <h3 className="text-sm font-medium">{title}</h3>
      {note && <span className="text-xs text-muted">{note}</span>}
    </div>
  );
}

function Count({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="tile flex flex-col-reverse gap-1.5 px-3.5 py-3">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="numeral text-2xl">{typeof value === "number" ? value.toLocaleString() : value}</dd>
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-1.5">
      <dt className="text-muted">{label}</dt>
      <dd className="tabular-nums">{children}</dd>
    </div>
  );
}
