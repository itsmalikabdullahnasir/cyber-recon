"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import { selectAll } from "@/lib/supabase/selectAll";
import type { EngagementGroupMember } from "@/lib/types";

type Filter = "all" | "scanned" | "unscanned";
type Member = Pick<EngagementGroupMember, "id" | "value" | "kind">;
const PAGE = 200;

/** When each of these was last scanned to the end. Asked per 100, so the list can be any size. */
async function lastScans(groupId: string, values: string[]) {
  const result = new Map<string, string>();
  const supabase = createClient();
  for (let i = 0; i < values.length; i += 100) {
    const { data, error } = await supabase.from("scans").select("input, finished_at")
      .eq("target_id", groupId).eq("status", "done").in("input", values.slice(i, i + 100)).order("finished_at", { ascending: false }).limit(1000);
    if (error) throw new Error(error.message);
    for (const scan of data ?? []) if (scan.finished_at && !result.has(scan.input)) result.set(scan.input, scan.finished_at);
  }
  return result;
}

/** The targets saved in the group: pick some, or all, and scan them with the depth chosen above. */
export function MembersTab({ groupId, groupName, depthName, busy, refreshKey, onScan, onDeleteGroup }: {
  groupId: string; groupName: string; depthName: string; busy: boolean;
  /** Changes when targets were added elsewhere on the page. */
  refreshKey: number;
  onScan: (targets: string[]) => Promise<void>;
  /** Left out for the default group, which cannot be deleted. */
  onDeleteGroup?: () => void;
}) {
  const [members, setMembers] = useState<EngagementGroupMember[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [scanned, setScanned] = useState<Map<string, string>>(new Map());
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [working, setWorking] = useState(false);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [skipRecent, setSkipRecent] = useState(false);
  // With "select all" on, `picked` holds the ones left out instead.
  const [all, setAll] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());

  const loadPage = useCallback(async (from: number) => {
    const { data, count, error: problem } = await createClient().from("engagement_group_members").select("*", { count: "exact" })
      .eq("group_id", groupId).order("created_at", { ascending: false }).order("id").range(from, from + PAGE - 1);
    if (problem) throw new Error(problem.message);
    const rows = (data ?? []) as EngagementGroupMember[];
    const last = await lastScans(groupId, rows.map((row) => row.value));
    return { rows, last, count: count ?? 0 };
  }, [groupId]);

  const show = useCallback(async (from: number) => {
    try {
      const page = await loadPage(from);
      setMembers((now) => (from ? [...now, ...page.rows.filter((row) => !now.some((known) => known.id === row.id))] : page.rows));
      setScanned((now) => new Map([...(from ? now : []), ...page.last]));
      setTotal(page.count);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "unknown error");
    }
  }, [loadPage]);

  useEffect(() => {
    const timer = setTimeout(() => void show(0), 0);
    return () => clearTimeout(timer);
  }, [show, refreshKey]);

  const shown = useMemo(() => {
    const query = search.trim().toLowerCase();
    return members.filter((member) => member.value.includes(query) && (filter === "all" || scanned.has(member.value) === (filter === "scanned")));
  }, [filter, members, scanned, search]);

  const count = total ?? 0;
  const selectedCount = all ? Math.max(count - picked.size, 0) : picked.size;
  const isSelected = (value: string) => all !== picked.has(value);
  const toggle = (value: string) => setPicked((now) => {
    const next = new Set(now);
    if (!next.delete(value)) next.add(value);
    return next;
  });
  function toggleAll() {
    setAll(selectedCount !== count);
    setPicked(new Set());
  }

  const everyMember = () => selectAll<Member>((from, to) => createClient().from("engagement_group_members").select("id, value, kind")
    .eq("group_id", groupId).order("created_at", { ascending: false }).order("id").range(from, to));

  async function run(work: () => Promise<void>) {
    setWorking(true);
    setNote(null);
    setError(null);
    try {
      await work();
    } catch (e) {
      setError(e instanceof Error ? e.message : "unknown error");
    } finally {
      setWorking(false);
    }
  }

  const scan = (everyone: boolean) => run(async () => {
    let targets = (await everyMember()).map((member) => member.value).filter((value) => everyone || isSelected(value));
    if (skipRecent) {
      const chosen = targets.length;
      const last = await lastScans(groupId, targets);
      const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
      targets = targets.filter((value) => !last.has(value) || Date.parse(last.get(value)!) < dayAgo);
      if (!targets.length) return setNote(`Nothing to scan: ${chosen === 1 ? "this one was" : `all ${chosen.toLocaleString()} were`} scanned in the last 24 hours.`);
    }
    if (targets.length > 100 && !confirm(`Start ${targets.length.toLocaleString()} scans (${depthName})? The server runs two at a time, so this can take days.`)) return;
    await onScan(targets);
  });

  const exportAll = () => run(async () => {
    const everyone = await everyMember();
    const last = await lastScans(groupId, everyone.map((member) => member.value));
    const rows = everyone.map(({ value, kind }) => ({ value, kind, last_scanned: last.get(value) ?? null }));
    const url = URL.createObjectURL(new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `${groupName}-targets.json`;
    link.click();
    URL.revokeObjectURL(url);
  });

  const remove = () => run(async () => {
    const targets = (await everyMember()).filter((member) => isSelected(member.value));
    if (!confirm(`Remove ${targets.length === 1 ? targets[0].value : `${targets.length.toLocaleString()} targets`} from this list? Their scans and results stay.`)) return;
    let removed = 0;
    for (let i = 0; i < targets.length; i += 100) {
      const { data, error: problem } = await createClient().from("engagement_group_members").delete().in("id", targets.slice(i, i + 100).map((member) => member.id)).select("id");
      if (problem) throw new Error(problem.message);
      removed += data.length;
    }
    if (removed < targets.length) setNote(`${removed.toLocaleString()} of ${targets.length.toLocaleString()} were removed. Your role may not allow the rest.`);
    setAll(false);
    setPicked(new Set());
    await show(0);
  });

  const locked = busy || working;
  return (
    <Card>
      <CardHeader
        icon="users"
        title="Saved targets"
        sub={count > 0 ? `${count.toLocaleString()} in ${groupName}` : undefined}
        action={
          <>
            {count > 0 && <button type="button" onClick={() => void exportAll()} disabled={locked} className="btn btn-sm min-h-9"><Icon name="download" size={14} /> Export</button>}
            {onDeleteGroup && <button type="button" onClick={onDeleteGroup} disabled={locked} className="btn btn-sm btn-danger min-h-9"><Icon name="trash" size={14} /> Delete group</button>}
          </>
        }
      />
      {error && (
        <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-xs text-danger">
          <span className="[overflow-wrap:anywhere]">That did not work: {error}</span>
          <button type="button" onClick={() => void show(0)} className="btn btn-sm">Try again</button>
        </p>
      )}
      {note && <p role="status" className="mt-4 text-[13px] text-warning">{note}</p>}

      {total === null ? !error && <p role="status" className="mt-4 text-sm text-muted">Loading…</p> : count === 0 ? (
        <Empty icon="users" className="mt-4" title="No saved targets yet">Enter targets at the top, open Advanced, and choose Save for later. Then you can scan them all from here.</Empty>
      ) : (
        <>
          <div className="mt-4 flex flex-wrap gap-2">
            <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Find a target" aria-label="Find a saved target" className="field field-sm min-h-10 min-w-0 flex-1 basis-40" />
            <select value={filter} onChange={(event) => setFilter(event.target.value as Filter)} aria-label="Which targets to show" className="field field-sm min-h-10 w-auto">
              <option value="all">All</option>
              <option value="unscanned">Not scanned</option>
              <option value="scanned">Scanned</option>
            </select>
          </div>

          <label className="mt-3 flex min-h-10 cursor-pointer items-center gap-2.5 border-b border-border px-2 text-xs text-muted">
            <input
              ref={(box) => { if (box) box.indeterminate = selectedCount > 0 && selectedCount < count; }}
              type="checkbox"
              checked={selectedCount === count}
              onChange={toggleAll}
            />
            Select all {count.toLocaleString()}
            {selectedCount > 0 && <span className="ml-auto text-accent">{selectedCount.toLocaleString()} selected</span>}
          </label>
          <div className="mt-1 grid max-h-80 gap-x-4 overflow-y-auto lg:grid-cols-2">
            {shown.map((member) => {
              const last = scanned.get(member.value);
              return (
                <label key={member.id} className="flex min-h-10 cursor-pointer items-center gap-2.5 rounded-lg px-2 hover:bg-tint">
                  <input type="checkbox" checked={isSelected(member.value)} onChange={() => toggle(member.value)} />
                  <span className="min-w-0 flex-1 truncate font-mono text-[13px]" title={member.value}>{member.value}</span>
                  <span className={`shrink-0 text-xs ${last ? "text-muted" : "text-muted-dim"}`}>{last ? <LocalTime value={last} show="date" /> : "Not scanned"}</span>
                </label>
              );
            })}
          </div>
          {shown.length === 0 && <p className="py-6 text-center text-xs text-muted">No target matches{members.length < count ? " in the part that is loaded" : ""}.</p>}
          {members.length < count && (
            <button type="button" onClick={() => void run(() => show(members.length))} disabled={locked} className="btn btn-sm mx-auto mt-3 flex min-h-9">
              Load more ({members.length.toLocaleString()} of {count.toLocaleString()})
            </button>
          )}

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <label className="mr-auto flex min-h-10 cursor-pointer items-center gap-2 text-xs text-muted">
              <input type="checkbox" checked={skipRecent} onChange={(event) => setSkipRecent(event.target.checked)} />
              Skip those scanned in the last 24 hours
            </label>
            {selectedCount > 0 && <button type="button" disabled={locked} onClick={() => void remove()} className="btn btn-ghost min-h-10">Remove</button>}
            <button type="button" disabled={locked} onClick={() => void scan(selectedCount === 0)} className="btn btn-accent min-h-10">
              {working ? "Working…" : `Scan ${selectedCount ? `${selectedCount.toLocaleString()} selected` : `all ${count.toLocaleString()}`}`}
            </button>
          </div>
          <p className="mt-2 text-right text-xs text-muted">Uses <b className="font-medium text-foreground">{depthName}</b>, as chosen at the top.</p>
        </>
      )}
    </Card>
  );
}
