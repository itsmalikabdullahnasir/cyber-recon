import type { ReactNode } from "react";
import { Icon } from "@/components/ui/Icon";
import { SEVERITIES } from "@/lib/severity";
import { PRIORITIES, STATUSES, type Filters, type TeamMember } from "@/components/findings/types";
import { VERIFICATION } from "@/components/findings/parts";

/** What is narrowing the list now, and the change that undoes each part. */
export function activeFilters(filters: Filters, members: TeamMember[]) {
  const active: { text: string; undo: Partial<Filters> }[] = [];
  if (filters.query) active.push({ text: `Search: ${filters.query}`, undo: { query: "" } });
  if (filters.scan) active.push({ text: `Scan ${filters.scan.slice(0, 8)}`, undo: { scan: "" } });
  if (filters.view !== "all") return active;
  if (filters.severity !== "All") active.push({ text: `Severity: ${filters.severity}`, undo: { severity: "All" } });
  if (filters.status !== "All") active.push({ text: `Status: ${filters.status}`, undo: { status: "All" } });
  else if (!filters.unresolvedOnly) active.push({ text: "Closed included", undo: { unresolvedOnly: true } });
  if (filters.verification !== "All") active.push({ text: VERIFICATION[filters.verification as keyof typeof VERIFICATION]?.label ?? filters.verification, undo: { verification: "All" } });
  if (filters.priority !== "All") active.push({ text: `Priority: ${filters.priority}`, undo: { priority: "All" } });
  if (filters.recurrence !== "All") active.push({ text: filters.recurrence === "recurring" ? "Seen more than once" : "Seen once", undo: { recurrence: "All" } });
  if (filters.assignee !== "All") {
    const name = members.find((member) => member.email === filters.assignee)?.display_name ?? filters.assignee;
    active.push({ text: `Assignee: ${name}`, undo: { assignee: "All" } });
  }
  return active;
}

/** Each active filter as a button that removes it. */
export function ActiveFilters({ active, onChange, onClear }: { active: ReturnType<typeof activeFilters>; onChange: (change: Partial<Filters>) => void; onClear: () => void }) {
  if (!active.length) return null;
  return (
    <div className="mt-4 flex flex-wrap items-center gap-2">
      {active.map(({ text, undo }) => (
        <button
          key={text}
          type="button"
          aria-label={`Remove filter ${text}`}
          onClick={() => onChange(undo)}
          className="badge min-h-10 max-w-full bg-tint px-3 text-xs text-foreground transition-colors hover:border-accent/45 md:min-h-[30px]"
        >
          <span className="truncate">{text}</span>
          <Icon name="x" size={12} strokeWidth={2.2} className="text-muted" />
        </button>
      ))}
      <button type="button" onClick={onClear} className="btn btn-sm btn-ghost text-accent max-md:min-h-10">Clear all</button>
    </div>
  );
}

/** The filters most people rarely need. They only show after "Filters" is opened. */
export function MoreFilters({ filters, members, onChange }: { filters: Filters; members: TeamMember[]; onChange: (change: Partial<Filters>) => void }) {
  return (
    <div id="more-filters" className="tile mt-4 grid grid-cols-2 gap-3 p-4 md:grid-cols-4">
      <Select label="Severity" value={filters.severity} onChange={(value) => onChange({ severity: value as Filters["severity"] })}>
        <option value="All">Any severity</option>
        {SEVERITIES.map((value) => <option key={value}>{value}</option>)}
      </Select>
      <Select label="Status" value={filters.status === "All" && !filters.unresolvedOnly ? "with-closed" : filters.status} onChange={(value) => onChange(value === "with-closed" ? { status: "All", unresolvedOnly: false } : { status: value, unresolvedOnly: true })}>
        <option value="All">All open</option>
        <option value="with-closed">Open and closed</option>
        {STATUSES.map((value) => <option key={value}>{value}</option>)}
      </Select>
      <Select label="Re-check" value={filters.verification} onChange={(verification) => onChange({ verification })}>
        <option value="All">Any result</option>
        {Object.entries(VERIFICATION).map(([id, { label }]) => <option key={id} value={id}>{label}</option>)}
      </Select>
      <Select label="Assignee" value={filters.assignee} onChange={(assignee) => onChange({ assignee })}>
        <option value="All">Everyone</option>
        <option value="Unassigned">Unassigned only</option>
        {members.map((member) => <option key={member.email} value={member.email}>{member.display_name} ({member.email})</option>)}
      </Select>
      <Select label="Priority" value={filters.priority} onChange={(priority) => onChange({ priority })}>
        <option value="All">Any priority</option>
        {[...PRIORITIES].reverse().map((value) => <option key={value} value={value}>{value === "None" ? "No priority" : value}</option>)}
      </Select>
      <Select label="Seen" value={filters.recurrence} onChange={(value) => onChange({ recurrence: value as Filters["recurrence"] })}>
        <option value="All">Any number of times</option>
        <option value="recurring">More than once</option>
        <option value="new">Once</option>
      </Select>
      <Select label="Sort by" value={filters.sort} onChange={(value) => onChange({ sort: value as Filters["sort"] })}>
        <option value="severity">Highest severity</option>
        <option value="newest">Newest first</option>
        <option value="cvss">Highest CVSS</option>
      </Select>
    </div>
  );
}

function Select({ label, value, onChange, children }: { label: string; value: string; onChange: (value: string) => void; children: ReactNode }) {
  return (
    <label className="block min-w-0">
      <span className="mb-1.5 block text-xs text-muted">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className="field field-sm min-h-10">{children}</select>
    </label>
  );
}
