"use client";

import { useState, type MouseEvent } from "react";
import { LocalTime, TimeAgo } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Icon } from "@/components/ui/Icon";
import { DueDate, Occurrences, StatusBadge } from "@/components/findings/parts";
import type { FindingGroup } from "@/components/findings/types";

const HEAD = "py-2 pr-3 text-left text-xs font-normal text-muted max-lg:hidden";
const CELL = "text-xs text-muted max-lg:order-2 lg:py-3 lg:pr-3 lg:align-top";

/** A table on wide screens; below that each row's cells wrap into a small stack. */
export function FindingsTable({ rows, selected, onSelect, onOpen }: {
  rows: FindingGroup[]; selected: Set<string>; onSelect: (ids: Set<string>) => void; onOpen: (finding: FindingGroup) => void;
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
            <label className="-ml-2 inline-flex min-h-[30px] cursor-pointer items-center gap-1 text-xs text-muted">
              <span className="flex h-[30px] w-[30px] items-center justify-center">
                <input
                  type="checkbox"
                  className="h-4 w-4"
                  checked={all}
                  ref={(box) => { if (box) box.indeterminate = selected.size > 0 && !all; }}
                  onChange={() => onSelect(all ? new Set() : new Set(rows.map((row) => row.group_id)))}
                />
              </span>
              <span className="lg:sr-only">Select all {rows.length} on this page</span>
            </label>
          </th>
          <th className={`${HEAD} w-[92px]`}>Severity</th>
          <th className={HEAD}>Finding</th>
          <th className={`${HEAD} w-[116px]`}>Status</th>
          <th className={`${HEAD} w-[100px] xl:w-[120px]`}>Assignee</th>
          <th className={`${HEAD} w-[92px] xl:w-[104px]`}>Due</th>
          <th className={`${HEAD} w-[92px] xl:w-[104px]`}>Seen</th>
          <th className={`${HEAD} w-[92px] xl:w-[140px]`}>Last seen</th>
          <th className={`${HEAD} w-[46px]`}><span className="sr-only">Open</span></th>
        </tr>
      </thead>
      <tbody className="max-lg:block">
        {rows.map((finding) => (
          <Row
            key={finding.group_id}
            finding={finding}
            selected={selected.has(finding.group_id)}
            onToggle={() => toggle(finding.group_id)}
            onOpen={() => onOpen(finding)}
          />
        ))}
      </tbody>
    </table>
  );
}

function Row({ finding, selected, onToggle, onOpen }: { finding: FindingGroup; selected: boolean; onToggle: () => void; onOpen: () => void }) {
  const [history, setHistory] = useState(false);
  const priority = finding.finding_priority && finding.finding_priority !== "None" ? finding.finding_priority : null;
  const times = `${finding.occurrence_count} ${finding.occurrence_count === 1 ? "time" : "times"}`;

  // The whole row opens the finding, apart from its own controls. Keyboards use the open button.
  const onRowClick = (event: MouseEvent) => {
    if (!(event.target as HTMLElement).closest("button, label")) onOpen();
  };

  return (
    <>
      <tr
        onClick={onRowClick}
        className={`cursor-pointer border-t border-border transition-colors max-lg:flex max-lg:flex-wrap max-lg:items-center max-lg:gap-x-3 max-lg:gap-y-1.5 max-lg:px-3 max-lg:py-3 ${selected ? "bg-accent/[0.07]" : "hover:bg-tint"}`}
      >
        <td className="max-lg:-mr-3 lg:py-1.5 lg:pl-3 lg:align-top">
          <label className="-ml-2 flex h-[30px] w-[30px] cursor-pointer items-center justify-center">
            <input type="checkbox" className="h-4 w-4" checked={selected} onChange={onToggle} />
            <span className="sr-only">Select {finding.title}</span>
          </label>
        </td>
        <td className="max-lg:flex-1 lg:py-3 lg:align-top"><SeverityBadge value={finding.severity} /></td>
        <td className="min-w-0 max-lg:order-1 max-lg:basis-full lg:py-3 lg:pr-5 lg:align-top">
          <p className="line-clamp-3 text-sm font-medium leading-snug">{finding.title}</p>
          <p className="mt-1 break-words text-xs text-muted">
            {finding.cve_id && <><span className="whitespace-nowrap font-mono text-accent">{finding.cve_id}</span> · </>}
            {finding.cvss !== null && <>CVSS {finding.cvss} · </>}
            <span className="font-mono">{finding.host_ip ?? finding.host_hostname ?? "Unknown host"}</span>
            {" · "}{finding.target_domain ?? finding.target_name ?? "Unknown target"}
          </p>
          {finding.affected_url && <p className="mt-0.5 truncate font-mono text-xs text-muted-dim">{finding.affected_url}</p>}
        </td>
        <td className={CELL}>
          <span className="flex items-center gap-2 lg:flex-col lg:items-start lg:gap-1">
            <StatusBadge value={finding.status} />
            {priority && <span>{priority} priority</span>}
          </span>
        </td>
        <td className={`${CELL} ${finding.assigned_to ? "" : "max-lg:hidden"}`}>
          {finding.assigned_to ? <span className="block truncate text-foreground" title={finding.assigned_to}>{finding.assigned_to.split("@")[0]}</span> : <span className="text-muted-dim">Nobody</span>}
        </td>
        <td className={`${CELL} ${finding.sla_due_at ? "" : "max-lg:hidden"}`}>
          {finding.sla_due_at ? <DueDate due={finding.sla_due_at} status={finding.status} prefix={<span className="lg:hidden">Due </span>} /> : <span className="text-muted-dim">Not set</span>}
        </td>
        <td className={CELL}>
          {finding.occurrences.length > 1 ? (
            <button
              type="button"
              aria-expanded={history}
              aria-label={`${history ? "Hide" : "Show"} history of ${finding.title}, seen ${times}`}
              onClick={() => setHistory(!history)}
              className="-mx-2 -my-1.5 inline-flex min-h-[30px] items-center gap-1 rounded-full px-2 text-foreground hover:bg-tint-strong"
            >
              {times} <Icon name="chevron-down" size={13} className={`text-muted transition-transform ${history ? "rotate-180" : ""}`} />
            </button>
          ) : <span className="text-foreground">{times}</span>}
          {finding.is_recurring && <span className="text-warning max-lg:ml-3 lg:mt-1 lg:block">Recurring</span>}
        </td>
        <td className={CELL}>
          <span className="lg:hidden">Last seen </span><span className="lg:text-foreground"><TimeAgo value={finding.last_seen_at} /></span>
          <span className="mt-1 block max-xl:hidden">since <LocalTime value={finding.first_seen_at} show="date" /></span>
        </td>
        <td className="lg:py-1.5 lg:align-top">
          <button type="button" aria-label={`Open ${finding.title}`} onClick={onOpen} className="btn btn-sm btn-icon"><Icon name="arrow-up-right" size={14} /></button>
        </td>
      </tr>
      {history && (
        <tr className="max-lg:block">
          <td colSpan={9} className="px-3 pb-3 max-lg:block lg:pl-12">
            <div className="tile px-4 py-1"><Occurrences items={finding.occurrences} /></div>
          </td>
        </tr>
      )}
    </>
  );
}
