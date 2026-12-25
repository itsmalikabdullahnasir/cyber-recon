"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import type { Scan } from "@/lib/types";

type Counts = Record<"queued" | "running" | "done" | "failed", number>;

interface GroupScans {
  groupId: string;
  /** Newest first. */
  scans: Scan[];
  /** Running ones, then what the worker takes next. They can be far outside the newest page. */
  active: Scan[];
  counts: Counts | null;
  /** Failed scans that were not stopped by hand. */
  canRerun: number;
  error: string | null;
}

const PAGE = 25;
const NEW_GROUP = "__new__";

/** Fresh rows win; the rest of what was already loaded stays. */
function merge(fresh: Scan[], known: Scan[]) {
  const ids = new Set(fresh.map((scan) => scan.id));
  return [...fresh, ...known.filter((scan) => !ids.has(scan.id))].sort((a, b) => b.created_at.localeCompare(a.created_at) || a.id.localeCompare(b.id));
}

/** The scans of one group, kept up to date while they run. */
export function useGroupScans(groupId: string, initial: { groupId: string; scans: Scan[] }) {
  const [state, setState] = useState<GroupScans>({ ...initial, active: [], counts: null, canRerun: 0, error: null });
  /** Goes up when a scan ends, so results can be read again. */
  const [finished, setFinished] = useState(0);
  const statuses = useRef(new Map<string, string>());

  const load = useCallback(async (id: string, isCurrent: () => boolean = () => true) => {
    if (id === NEW_GROUP) return;
    const supabase = createClient();
    const scans = () => supabase.from("scans").select("*").eq("target_id", id);
    const count = (status: keyof Counts) => supabase.from("scans").select("id", { count: "exact", head: true }).eq("target_id", id).eq("status", status);
    const [newest, active, queued, running, done, failed, stopped] = await Promise.all([
      scans().order("created_at", { ascending: false }).order("id").range(0, PAGE - 1),
      scans().in("status", ["running", "queued"]).order("status", { ascending: false }).order("priority", { ascending: false }).order("created_at").order("id").limit(6),
      count("queued"), count("running"), count("done"), count("failed"),
      count("failed").eq("error", "cancelled by user"),
    ]);
    // A slow answer for a group that is no longer open must not replace the current one.
    if (!isCurrent()) return;
    const error = [newest, active, queued, running, done, failed, stopped].find((answer) => answer.error)?.error?.message ?? null;
    if (error) {
      setState((now) => (now.groupId === id ? { ...now, error } : { groupId: id, scans: [], active: [], counts: null, canRerun: 0, error }));
      return;
    }
    const rows = (newest.data ?? []) as Scan[];
    for (const scan of rows) statuses.current.set(scan.id, scan.status);
    setState((now) => ({
      groupId: id,
      scans: now.groupId === id ? merge(rows, now.scans) : rows,
      active: (active.data ?? []) as Scan[],
      counts: { queued: queued.count ?? 0, running: running.count ?? 0, done: done.count ?? 0, failed: failed.count ?? 0 },
      canRerun: Math.max(0, (failed.count ?? 0) - (stopped.count ?? 0)),
      error: null,
    }));
  }, []);

  const open = useRef(groupId);
  useEffect(() => {
    open.current = groupId;
    if (groupId === NEW_GROUP) return;
    const isCurrent = () => open.current === groupId;
    let timer: ReturnType<typeof setTimeout> | null = setTimeout(refresh, 0);
    function refresh() {
      timer = null;
      void load(groupId, isCurrent);
    }

    const supabase = createClient();
    const channel = supabase
      .channel(`console:${groupId}`)
      .on("postgres_changes", { event: "*", schema: "public", table: "scans", filter: `target_id=eq.${groupId}` }, (payload) => {
        if (payload.eventType === "DELETE") return;
        const row = payload.new as Scan;
        const before = statuses.current.get(row.id);
        statuses.current.set(row.id, row.status);
        setState((now) => {
          if (now.groupId !== groupId) return now;
          const update = (list: Scan[]) => list.map((scan) => (scan.id === row.id ? { ...scan, ...row } : scan));
          return { ...now, scans: payload.eventType === "INSERT" ? merge([row], now.scans) : update(now.scans), active: update(now.active) };
        });
        if (before === row.status) return;
        if (row.status === "done" || row.status === "failed") setFinished((n) => n + 1);
        // Totals and the line-up are read again at most every 1.5 seconds.
        timer ??= setTimeout(refresh, 1500);
      })
      .subscribe();
    return () => {
      if (timer) clearTimeout(timer);
      void supabase.removeChannel(channel);
    };
  }, [groupId, load]);

  const reload = useCallback(() => {
    const id = open.current;
    return load(id, () => open.current === id);
  }, [load]);

  const loadMore = useCallback(async () => {
    const { data, error } = await createClient().from("scans").select("*").eq("target_id", groupId)
      .order("created_at", { ascending: false }).order("id").range(state.scans.length, state.scans.length + PAGE - 1);
    if (error) throw new Error(error.message);
    setState((now) => (now.groupId === groupId ? { ...now, scans: merge(now.scans, (data ?? []) as Scan[]) } : now));
  }, [groupId, state.scans.length]);

  // Until the new group has loaded, show nothing rather than the previous group.
  const current: GroupScans = state.groupId === groupId ? state : { groupId, scans: [], active: [], counts: null, canRerun: 0, error: null };
  return { ...current, finished, reload, loadMore };
}

export type GroupScansState = ReturnType<typeof useGroupScans>;
