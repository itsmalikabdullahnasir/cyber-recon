"use client";

import Link from "next/link";
import { useState } from "react";
import { TimeAgo } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITY_CHIP, riskWord } from "@/lib/severity";
import { STAGE_LABELS } from "@/lib/stages";
import type { Scan } from "@/lib/types";
import type { ScanSummary } from "@/lib/useDashboard";

const TABS = [
  { id: "all", label: "All", match: () => true },
  { id: "active", label: "Active", match: (scan: Scan) => scan.status === "running" || scan.status === "queued" },
  { id: "done", label: "Finished", match: (scan: Scan) => scan.status === "done" },
  { id: "failed", label: "Failed", match: (scan: Scan) => scan.status === "failed" },
];

export function ScanStatusIcon({ status }: { status: Scan["status"] }) {
  if (status === "done") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-accent text-on-accent"><Icon name="check" size={13} strokeWidth={2.4} /></span>;
  if (status === "failed") return <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-danger/20 text-danger"><Icon name="x" size={12} strokeWidth={2.4} /></span>;
  if (status === "running") return <span className="h-[22px] w-[22px] shrink-0 animate-spin rounded-full border-2 border-tint-strong border-t-warning" />;
  return <span className="h-[22px] w-[22px] shrink-0 rounded-full border-2 border-border-strong" />;
}

export function RecentScans({ scans, summaryById, riskById, nameById, order, className = "" }: {
  scans: Scan[]; summaryById: Map<string, ScanSummary>; riskById: Map<string, number>; nameById: Map<string, string>; order: number; className?: string;
}) {
  const [tab, setTab] = useState("all");
  const match = TABS.find((item) => item.id === tab)!.match;
  const rows = scans.filter(match).slice(0, 6);

  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader
        icon="queue"
        title="Recent scans"
        action={
          <>
            <Link href="/scans" className="btn btn-sm">View all</Link>
            <Link href="/console" className="btn btn-sm btn-accent"><Icon name="plus" size={14} strokeWidth={2.2} /> New scan</Link>
          </>
        }
      />
      <div className="seg mt-4" role="group" aria-label="Filter recent scans">
        {TABS.map((item) => (
          <button key={item.id} type="button" aria-pressed={tab === item.id} data-active={tab === item.id} onClick={() => setTab(item.id)} className="seg-item">{item.label}</button>
        ))}
      </div>
      {rows.length === 0 ? (
        <p className="m-auto py-10 text-sm text-muted">{scans.length ? "No scans like this among the latest 40." : "No scans yet. Start one to see it here."}</p>
      ) : (
        <ul className="mt-2 flex-1 divide-y divide-border">
          {rows.map((scan) => {
            const risk = riskById.get(scan.id) ?? 0;
            const found = summaryById.get(scan.id)?.finding_count;
            return (
              <li key={scan.id}>
                <Link href={`/scans/${scan.id}`} className="-mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5 transition-colors hover:bg-tint">
                  <ScanStatusIcon status={scan.status} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-[13px]">{scan.input}</span>
                    <span className="block truncate text-xs text-muted">
                      {scan.status === "running"
                        ? scan.stage ? STAGE_LABELS[scan.stage] ?? scan.stage : "Starting"
                        : scan.status === "queued" ? "Waiting" : scan.status === "failed" ? (/cancel/i.test(scan.error ?? "") ? "Cancelled" : "Failed") : "Finished"}
                      {nameById.has(scan.target_id) && ` · ${nameById.get(scan.target_id)}`}
                    </span>
                  </span>
                  {scan.status === "done" && found !== undefined && <span className="hidden w-24 text-right text-xs text-muted sm:block">{found.toLocaleString()} findings</span>}
                  {scan.status === "done" && <span className={`badge hidden w-[74px] justify-center tabular-nums sm:inline-flex ${SEVERITY_CHIP[riskWord(risk)]}`}>Risk {risk}</span>}
                  <span className="w-16 shrink-0 text-right text-xs text-muted-dim"><TimeAgo value={scan.created_at} /></span>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
