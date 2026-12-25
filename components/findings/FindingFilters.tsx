import type { ReactNode } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITIES, SEVERITY_DOT } from "@/lib/severity";
import { PRIORITIES, STATUSES, type Filters, type TeamMember } from "@/components/findings/types";

/** What is narrowing the list now, and the change that undoes each part. */
export function activeFilters(filters: Filters, members: TeamMember[]) {
  const active: { text: string; undo: Partial<Filters> }[] = [];
  if (filters.query) active.push({ text: `Search: ${filters.query}`, undo: { query: "" } });
  if (filters.severity !== "All") active.push({ text: `Severity: ${filters.severity}`, undo: { severity: "All" } });
  if (filters.status !== "All") active.push({ text: `Status: ${filters.status}`, undo: { status: "All" } });
  else if (!filters.unresolvedOnly) active.push({ text: "Resolved included", undo: { unresolvedOnly: true } });
  if (filters.priority !== "All") active.push({ text: `Priority: ${filters.priority}`, undo: { priority: "All" } });
  if (filters.recurrence !== "All") active.push({ text: filters.recurrence === "recurring" ? "Recurring" : "Seen once", undo: { recurrence: "All" } });
  if (filters.assignee !== "All") {
    const name = members.find((member) => member.email === filters.assignee)?.display_name ?? filters.assignee;
    active.push({ text: `Assignee: ${name}`, undo: { assignee: "All" } });
  }
  return active;
}

export function FindingFilters({ filters, members, onChange, onClear }: {
  filters: Filters; members: TeamMember[]; onChange: (change: Partial<Filters>) => void; onClear: () => void;
}) {
  const active = activeFilters(filters, members);
  return (
    <Card>
      <CardHeader icon="filter" title="Filters" />
      <div className="mt-4 flex flex-col gap-3 xl:flex-row xl:items-center">
        <label className="relative block flex-1">
          <span className="sr-only">Search findings</span>
          <Icon name="search" size={16} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={filters.query}
            onChange={(event) => onChange({ query: event.target.value })}
            placeholder="Search CVE, title, host, domain or URL"
            className="field pl-10"
          />
        </label>
        <div className="seg" role="group" aria-label="Severity">
          {(["All", ...SEVERITIES] as const).map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={filters.severity === value}
              data-active={filters.severity === value}
              onClick={() => filters.severity !== value && onChange({ severity: value })}
              className="seg-item inline-flex items-center gap-1.5"
            >
              {value !== "All" && <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[value]}`} />}
              {value}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-[repeat(5,minmax(0,1fr))_auto]">
        <Select label="Status" value={filters.status} onChange={(status) => onChange({ status })}>
          <option value="All">All statuses</option>
          {STATUSES.map((value) => <option key={value}>{value}</option>)}
        </Select>
        <Select label="Priority" value={filters.priority} onChange={(priority) => onChange({ priority })}>
          <option value="All">All priorities</option>
          {[...PRIORITIES].reverse().map((value) => <option key={value} value={value}>{value === "None" ? "No priority" : value}</option>)}
        </Select>
        <Select label="Recurrence" value={filters.recurrence} onChange={(value) => onChange({ recurrence: value as Filters["recurrence"] })}>
          <option value="All">Recurring or not</option>
          <option value="recurring">Recurring only</option>
          <option value="new">Seen once only</option>
        </Select>
        <Select label="Assignee" value={filters.assignee} onChange={(assignee) => onChange({ assignee })}>
          <option value="All">Everyone</option>
          <option value="Unassigned">Unassigned only</option>
          {members.map((member) => <option key={member.email} value={member.email}>{member.display_name} ({member.email})</option>)}
        </Select>
        <Select label="Sort by" value={filters.sort} onChange={(value) => onChange({ sort: value as Filters["sort"] })}>
          <option value="severity">Highest severity</option>
          <option value="newest">Newest first</option>
          <option value="cvss">Highest CVSS</option>
        </Select>
        <label
          title={filters.status === "All" ? undefined : "Not used while a status is chosen"}
          className={`flex min-h-[36px] items-center gap-2 self-end whitespace-nowrap text-[13px] ${filters.status === "All" ? "cursor-pointer" : "text-muted-dim"}`}
        >
          <input
            type="checkbox"
            className="h-4 w-4"
            checked={filters.unresolvedOnly && filters.status === "All"}
            disabled={filters.status !== "All"}
            onChange={(event) => onChange({ unresolvedOnly: event.target.checked })}
          />
          Unresolved only
        </label>
      </div>

      {active.length > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-4">
          {active.map(({ text, undo }) => (
            <button
              key={text}
              type="button"
              aria-label={`Remove filter ${text}`}
              onClick={() => onChange(undo)}
              className="badge min-h-[30px] max-w-full bg-tint px-3 text-xs text-foreground transition-colors hover:border-accent/45"
            >
              <span className="truncate">{text}</span>
              <Icon name="x" size={12} strokeWidth={2.2} className="text-muted" />
            </button>
          ))}
          <button type="button" onClick={onClear} className="btn btn-sm btn-ghost text-accent">Clear filters</button>
        </div>
      )}
    </Card>
  );
}

function Select({ label, value, onChange, children }: { label: string; value: string; onChange: (value: string) => void; children: ReactNode }) {
  return (
    <label className="block min-w-0">
      <span className="mb-1.5 block text-xs text-muted">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className="field field-sm">{children}</select>
    </label>
  );
}
