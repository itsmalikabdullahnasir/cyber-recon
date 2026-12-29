"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type ReactNode } from "react";
import { describe, KINDS } from "@/components/changes/events";
import { RiskTrendBadge } from "@/components/changes/RiskTrendBadge";
import { RiskTimeline } from "@/components/changes/RiskTimeline";
import { FindingDetail } from "@/components/findings/FindingDetail";
import { titleOf, TrustBadges, useTeamMembers } from "@/components/findings/parts";
import type { FindingRow } from "@/components/findings/types";
import { TimeAgo } from "@/components/LocalTime";
import { ModeBadge, scanStory, scanState, StateBadge } from "@/components/ScanBadges";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { VisualHistory } from "@/components/VisualHistory";
import { SEVERITY_CHIP, riskWord } from "@/lib/severity";
import type { AssetEvent, Scan, Target, TargetStats, WebScreenshot } from "@/lib/types";
import type { TargetTab } from "./tabs";

export type OverviewData = {
  stats: TargetStats | null; names: number; scans: Scan[]; screenshots: WebScreenshot[]; events: AssetEvent[];
  /** The five worst findings to look at, and how many there are in all. `null` when they could not be loaded. */
  attention: { rows: FindingRow[]; total: number } | null;
};

/** Answers three questions, in this order: what needs me, what changed, and how did the last scan go. */
export function Overview({ target, data, onOpen }: { target: Target; data: OverviewData; onOpen: (tab: TargetTab) => void }) {
  const { stats, names, scans, screenshots, events } = data;
  const open = Math.max(0, (stats?.findings ?? 0) - (stats?.resolved ?? 0));
  const risk = stats?.risk_score ?? 0;
  // The latest finished scan that compared itself with a previous one carries the trend.
  const trend = scans.find((scan) => scan.status === "done" && scan.diff?.trend)?.diff?.trend ?? null;
  return (
    <div className="flex flex-col gap-4">
      <Attention data={data} onOpen={onOpen} />

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader icon="compare" title="What changed" action={events.length > 0 && <button type="button" onClick={() => onOpen("changes")} className="btn btn-sm min-h-10">All changes</button>} />
          {trend && (
            <div className="mt-3 rounded-xl border border-border bg-tint/40 px-3 py-2">
              <RiskTrendBadge trend={trend} />
              <RiskTimeline scans={scans} />
            </div>
          )}
          {events.length ? (
            <ul className="mt-3 divide-y divide-border">
              {events.map((event) => (
                <li key={event.id} className="flex items-start gap-3 py-2.5 text-[13px]">
                  <Icon name={KINDS[event.kind]?.icon ?? "info"} size={15} className="mt-0.5 text-muted" />
                  <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{describe(event)}</span>
                  <span className="shrink-0 text-xs text-muted"><TimeAgo value={event.created_at} /></span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-[13px] text-muted">
              {scans.some((scan) => scan.status === "done") ? "Nothing new since the scans started comparing. Scan again to see what is different now." : "The first scan is the starting point. After the second one, new names, ports and findings show up here."}
            </p>
          )}
        </Card>
        <LastScan scan={scans[0]} onOpen={onOpen} />
      </div>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Number label="Names" value={names} onOpen={() => onOpen("assets")}>found so far</Number>
        <Number label="Hosts" value={stats?.hosts ?? 0} onOpen={() => onOpen("assets")}>{(stats?.live_hosts ?? 0).toLocaleString()} live</Number>
        <Number label="Open findings" value={open} onOpen={() => onOpen("findings")}>{(stats?.resolved ?? 0).toLocaleString()} closed</Number>
        <Number label="Risk score" value={risk}><span className={`badge ${SEVERITY_CHIP[riskWord(risk)]}`}>{riskWord(risk) === "Info" ? "Very low" : riskWord(risk)}</span></Number>
      </div>

      {target.description && (
        <Card>
          <CardHeader icon="info" title="About this target" />
          <p className="mt-3 max-w-3xl whitespace-pre-line text-sm leading-relaxed text-muted [overflow-wrap:anywhere]">{target.description}</p>
        </Card>
      )}
      {screenshots.length > 0 && <VisualHistory rows={screenshots} />}
    </div>
  );
}

function Attention({ data: { attention, scans }, onOpen }: { data: OverviewData; onOpen: (tab: TargetTab) => void }) {
  const router = useRouter();
  const members = useTeamMembers();
  const [opened, setOpened] = useState<FindingRow | null>(null);
  const finished = scans.some((scan) => scan.status === "done");

  if (!attention) return <Card glow><CardHeader icon="findings" title="Look at this first" /><p role="alert" className="mt-4 text-[13px] text-danger">Could not load the findings. Reload the page to try again.</p></Card>;
  if (!attention.total) {
    return (
      <Card glow>
        <CardHeader
          icon={finished ? "shield" : "scan"}
          title={finished ? "Nothing needs your attention" : scans.length ? "No results yet" : "Start with a first scan"}
          sub={finished ? "No open finding is critical, high or confirmed." : scans.length ? "What a scan finds shows up here, worst first." : "It finds the names, servers and known problems of this target. A passive scan only reads public data."}
          action={finished ? <button type="button" onClick={() => onOpen("findings")} className="btn btn-sm min-h-10">All findings</button> : !scans.length && <button type="button" onClick={() => onOpen("scan")} className="btn min-h-10">Choose a scan</button>}
        />
      </Card>
    );
  }
  return (
    <Card glow>
      <CardHeader
        icon="findings"
        title="Look at this first"
        sub={`${attention.total.toLocaleString()} ${attention.total === 1 ? "finding needs" : "findings need"} attention${attention.total > attention.rows.length ? `, here are the worst ${attention.rows.length}` : ""}`}
        action={attention.total > attention.rows.length && <button type="button" onClick={() => onOpen("findings")} className="btn btn-sm min-h-10">See all {attention.total.toLocaleString()}</button>}
      />
      <ul className="mt-3 divide-y divide-border">
        {attention.rows.map((finding) => (
          <li key={finding.id}>
            <button type="button" onClick={() => setOpened(finding)} className="-mx-2 flex min-h-12 w-[calc(100%+1rem)] flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl px-2 py-2.5 text-left transition-colors hover:bg-tint">
              <SeverityBadge value={finding.severity} />
              <span className="min-w-0 flex-1 basis-52 max-sm:basis-full">
                <span className="block break-words text-sm font-medium">{titleOf(finding)}</span>
                <span className="mt-0.5 block truncate font-mono text-xs text-muted">{finding.affected_url ?? finding.hosts?.hostname ?? finding.hosts?.ip}</span>
              </span>
              <TrustBadges finding={finding} />
              <Icon name="chevron-right" size={14} className="text-muted max-sm:hidden" />
            </button>
          </li>
        ))}
      </ul>
      {opened && <FindingDetail key={opened.id} finding={opened} members={members} onClose={() => setOpened(null)} onUpdated={() => router.refresh()} />}
    </Card>
  );
}

function LastScan({ scan, onOpen }: { scan?: Scan; onOpen: (tab: TargetTab) => void }) {
  if (!scan) {
    return (
      <Card>
        <CardHeader icon="scan" title="Last scan" />
        <p className="mt-4 text-[13px] text-muted">This target was never scanned.</p>
      </Card>
    );
  }
  const { title, text, problems } = scanStory(scan);
  const active = scan.status === "running" || scan.status === "queued";
  return (
    <Card>
      <CardHeader
        icon="scan"
        title={active ? "Scan in progress" : "Last scan"}
        sub={<><span className="font-mono [overflow-wrap:anywhere]">{scan.input}</span>, <TimeAgo value={scan.finished_at ?? scan.created_at} /></>}
        action={<><StateBadge state={scanState(scan)} /><ModeBadge mode={scan.mode} /></>}
      />
      <p className="mt-4 text-[13px] leading-relaxed">{title === "Finished" ? "" : `${title}. `}{text}</p>
      {problems.map((problem) => <p key={problem.kind} className="mt-2 text-[13px] text-warning">{problem.text}</p>)}
      <div className="mt-4 flex flex-wrap gap-2">
        <Link href={`/scans/${scan.id}`} className="btn btn-sm min-h-10">{active ? "Watch it" : "Open the scan"}</Link>
        {problems.some((problem) => problem.kind === "refused") && <button type="button" onClick={() => onOpen("settings")} className="btn btn-sm min-h-10">Open the allowlist</button>}
        {!active && <button type="button" onClick={() => onOpen("scan")} className="btn btn-sm btn-ghost min-h-10">Scan again</button>}
      </div>
    </Card>
  );
}

function Number({ label, value, onOpen, children }: { label: string; value: number; onOpen?: () => void; children: ReactNode }) {
  const body = (
    <>
      <span className="block text-xs text-muted">{label}</span>
      <span className="numeral mt-2 block text-[30px] sm:text-[34px]">{value.toLocaleString()}</span>
      <span className="mt-1.5 block text-xs text-muted">{children}</span>
    </>
  );
  return onOpen
    ? <button type="button" onClick={onOpen} className="card tile-hover min-w-0 p-4 text-left">{body}</button>
    : <div className="card min-w-0 p-4">{body}</div>;
}
