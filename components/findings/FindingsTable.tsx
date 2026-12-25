"use client";

import type { MouseEvent } from "react";
import { TimeAgo } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Icon } from "@/components/ui/Icon";
import { DueDate, StatusBadge, titleOf, TrustBadges } from "@/components/findings/parts";
import type { FindingRow } from "@/components/findings/types";

const HEAD = "py-2 pr-3 text-left text-xs font-normal text-muted max-lg:hidden";
const CELL = "text-xs text-muted max-lg:order-2 lg:py-3 lg:pr-3 lg:align-top";

/** A table on wide screens; below that each row's cells wrap into a small stack. */
export function FindingsTable({ rows, selected, showTarget, onSelect, onOpen }: {
  rows: FindingRow[]; selected: Set<string>; showTarget: boolean;
  onSelect: (ids: Set<string>) => void; onOpen: (finding: FindingRow) => void;
}) {
  const all = selected.size === rows.length;
  const toggle = (id: string) => {
    const next = new Set(selected);
    if (!next.delete(id)) next.add(id);
    onSelect(next);
  };

  return (
    <table className="-mx-3 w-[calc(100%+1.5rem)] table-fixed max-lg:block">
      <thead className="max-lg:block">
        <tr className="max-lg:block">
          <th className="w-12 py-1 pl-3 text-left font-normal max-lg:block max-lg:w-auto">
            <label className="-ml-2 inline-flex min-h-10 cursor-pointer items-center gap-1 text-xs text-muted">
              <span className="flex h-[30px] w-[30px] items-center justify-center">
                <input
                  type="checkbox"
                  className="h-4 w-4"
                  checked={all}
                  ref={(box) => { if (box) box.indeterminate = selected.size > 0 && !all; }}
                  onChange={() => onSelect(all ? new Set() : new Set(rows.map((row) => row.id)))}
                />
              </span>
              <span className="lg:sr-only">Select all {rows.length} on this page</span>
            </label>
          </th>
          <th className={`${HEAD} w-[92px]`}>Severity</th>
          <th className={HEAD}>Finding</th>
          <th className={`${HEAD} w-[150px]`}>Status</th>
          <th className={`${HEAD} w-[116px]`}>Last seen</th>
          <th className={`${HEAD} w-[46px]`}><span className="sr-only">Open</span></th>
        </tr>
      </thead>
      <tbody className="max-lg:block">
        {rows.map((finding) => (
          <Row
            key={finding.id}
            finding={finding}
            showTarget={showTarget}
            selected={selected.has(finding.id)}
            onToggle={() => toggle(finding.id)}
            onOpen={() => onOpen(finding)}
          />
        ))}
      </tbody>
    </table>
  );
}

function Row({ finding, showTarget, selected, onToggle, onOpen }: {
  finding: FindingRow; showTarget: boolean; selected: boolean; onToggle: () => void; onOpen: () => void;
}) {
  const priority = finding.finding_priority && finding.finding_priority !== "None" ? finding.finding_priority : null;
  const title = titleOf(finding);
  const where = [finding.hosts?.hostname ?? finding.hosts?.ip, showTarget ? finding.targets?.name : null].filter(Boolean).join(" · ");

  // The whole row opens the finding, apart from its own controls. Keyboards use the open button.
  const onRowClick = (event: MouseEvent) => {
    if (!(event.target as HTMLElement).closest("button, label")) onOpen();
  };

  return (
    <tr
      onClick={onRowClick}
      className={`cursor-pointer border-t border-border transition-colors max-lg:flex max-lg:flex-wrap max-lg:items-center max-lg:gap-x-3 max-lg:gap-y-1.5 max-lg:px-3 max-lg:py-3 ${selected ? "bg-accent/[0.07]" : "hover:bg-tint"}`}
    >
      <td className="max-lg:-mr-3 lg:py-1.5 lg:pl-3 lg:align-top">
        <label className="-ml-3 flex h-10 w-10 cursor-pointer items-center justify-center lg:-ml-2 lg:h-[30px] lg:w-[30px]">
          <input type="checkbox" className="h-4 w-4" checked={selected} onChange={onToggle} />
          <span className="sr-only">Select {title}</span>
        </label>
      </td>
      <td className="max-lg:flex-1 lg:py-3 lg:align-top"><SeverityBadge value={finding.severity} /></td>
      <td className="min-w-0 max-lg:order-1 max-lg:basis-full lg:py-3 lg:pr-5 lg:align-top">
        <p className="line-clamp-3 break-words text-sm font-medium leading-snug">{title}</p>
        {where && <p className="mt-1 break-words text-xs text-muted">{where}</p>}
        {finding.affected_url && <p className="mt-0.5 truncate font-mono text-xs text-muted-dim">{finding.affected_url}</p>}
        <p className="mt-1.5 flex flex-wrap gap-1.5 empty:hidden"><TrustBadges finding={finding} /></p>
      </td>
      <td className={CELL}>
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1 lg:flex-col lg:items-start">
          <StatusBadge value={finding.status} />
          {priority && <span>{priority} priority</span>}
          {finding.assigned_to && <span className="max-w-full truncate" title={finding.assigned_to}>{finding.assigned_to.split("@")[0]}</span>}
          {finding.sla_due_at && <DueDate due={finding.sla_due_at} status={finding.status} prefix="Due " />}
        </span>
      </td>
      <td className={CELL}>
        <span className="lg:hidden">Seen </span><TimeAgo value={finding.last_seen_at ?? finding.created_at} />
        {(finding.occurrence_count ?? 1) > 1 && <span className="ml-2 lg:ml-0 lg:mt-1 lg:block">{finding.occurrence_count} times</span>}
      </td>
      <td className="lg:py-1.5 lg:align-top">
        <button type="button" aria-label={`Open ${title}`} onClick={onOpen} className="btn btn-sm btn-icon max-lg:h-10 max-lg:w-10"><Icon name="arrow-up-right" size={14} /></button>
      </td>
    </tr>
  );
}
