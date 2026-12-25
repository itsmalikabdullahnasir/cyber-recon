import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import type { EngagementGroupMember } from "@/lib/types";

export type MemberFilter = "all" | "scanned" | "unscanned";

/** The targets saved in the chosen group: filter them, pick some, scan them again. */
export function GroupMembersCard({
  groupName, members, loadedCount, total, lastScan, error, loading, hasMore, busy,
  search, onSearch, filter, onFilter, skipRecent, onSkipRecent,
  selectedCount, allSelected, isSelected, onToggle, onToggleAll,
  onScanAll, onScanSelected, onLoadMore, onExport, onDeleteGroup,
}: {
  groupName: string; members: EngagementGroupMember[]; loadedCount: number; total: number; lastScan: Map<string, string>;
  error: string | null; loading: boolean; hasMore: boolean; busy: boolean;
  search: string; onSearch: (value: string) => void;
  filter: MemberFilter; onFilter: (value: MemberFilter) => void;
  skipRecent: boolean; onSkipRecent: (value: boolean) => void;
  selectedCount: number; allSelected: boolean; isSelected: (value: string) => boolean; onToggle: (value: string) => void; onToggleAll: () => void;
  onScanAll: () => void; onScanSelected: () => void; onLoadMore: () => void; onExport: () => void;
  /** Left out for the default group, which cannot be deleted. */
  onDeleteGroup?: () => void;
}) {
  const filled = total > 0 || !!error;
  return (
    <Card className="flex flex-col">
      <CardHeader
        icon="users"
        title="Group members"
        sub={`${total.toLocaleString()} target${total === 1 ? "" : "s"} saved in ${groupName}`}
        action={
          <>
            {filled && <button type="button" onClick={onExport} className="btn btn-sm"><Icon name="download" size={14} /> Export</button>}
            {onDeleteGroup && <button type="button" onClick={onDeleteGroup} disabled={busy} className="btn btn-sm btn-danger"><Icon name="trash" size={14} /> Delete group</button>}
          </>
        }
      />

      {!filled ? (
        <Empty icon="users" className="mt-4 flex-1" title="No saved targets yet">
          Enter targets above, open More options, and save them here to scan them again later.
        </Empty>
      ) : (
        <>
          <div className="mt-4 flex flex-wrap gap-2">
            <input type="search" value={search} onChange={(event) => onSearch(event.target.value)} placeholder="Filter members" aria-label="Filter members" className="field field-sm min-w-0 flex-1 basis-40" />
            <select value={filter} onChange={(event) => onFilter(event.target.value as MemberFilter)} aria-label="Show members" className="field field-sm w-auto">
              <option value="all">All</option>
              <option value="unscanned">Not scanned</option>
              <option value="scanned">Scanned</option>
            </select>
          </div>
          {error && <p role="alert" className="mt-3 text-xs text-danger">Could not load members: {error}</p>}

          <label className="mt-3 flex min-h-[34px] cursor-pointer items-center gap-2.5 border-b border-border px-2 pb-1 text-xs text-muted">
            <input
              ref={(box) => { if (box) box.indeterminate = selectedCount > 0 && !allSelected; }}
              type="checkbox"
              checked={allSelected}
              onChange={onToggleAll}
            />
            Select all {total.toLocaleString()}
            {selectedCount > 0 && <span className="ml-auto text-accent">{selectedCount.toLocaleString()} selected</span>}
          </label>
          <div className="mt-1 grid max-h-72 gap-x-4 overflow-y-auto xl:grid-cols-2">
            {members.map((member) => {
              const last = lastScan.get(member.value);
              return (
                <label key={member.id} className="flex min-h-[34px] cursor-pointer items-center gap-2.5 rounded-lg px-2 hover:bg-tint">
                  <input type="checkbox" checked={isSelected(member.value)} onChange={() => onToggle(member.value)} />
                  <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{member.value}</span>
                  <span className={`shrink-0 text-xs ${last ? "text-muted" : "text-muted-dim"}`}>
                    {last ? <>Scanned <LocalTime value={last} show="date" /></> : "Not scanned yet"}
                  </span>
                </label>
              );
            })}
          </div>
          {members.length === 0 && <p className="py-6 text-center text-xs text-muted">No members match this filter.</p>}
          {hasMore && (
            <button type="button" onClick={onLoadMore} disabled={loading} className="btn btn-sm mt-3 self-center">
              {loading ? "Loading members…" : `Load more (${loadedCount.toLocaleString()} of ${total.toLocaleString()})`}
            </button>
          )}

          <div className="mt-auto flex flex-wrap items-center gap-2 pt-4">
            <label className="mr-auto flex min-h-[30px] cursor-pointer items-center gap-2 text-xs text-muted">
              <input type="checkbox" checked={skipRecent} onChange={(event) => onSkipRecent(event.target.checked)} />
              Skip those scanned in the last 24 hours
            </label>
            <button type="button" disabled={busy || total === 0} onClick={onScanAll} className="btn">Scan all {total.toLocaleString()}</button>
            {selectedCount > 0 && (
              <button type="button" disabled={busy} onClick={onScanSelected} className="btn btn-accent">Scan {selectedCount.toLocaleString()} selected</button>
            )}
          </div>
        </>
      )}
    </Card>
  );
}
