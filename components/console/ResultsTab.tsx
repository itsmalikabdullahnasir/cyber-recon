"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { GroupOption } from "@/components/console/NewScanCard";
import { ReconResults } from "@/components/ReconResults";
import { Card } from "@/components/ui/Card";
import { createClient } from "@/lib/supabase/client";
import type { Finding, Host, Subdomain } from "@/lib/types";

type Results = { subs: Subdomain[]; hosts: Host[]; finds: Finding[]; more: boolean };
const PAGE = 200;

function add<T extends { id: string }>(first: T[], then: T[]) {
  const ids = new Set(first.map((row) => row.id));
  return [...first, ...then.filter((row) => !ids.has(row.id))];
}

/** What the group's scans found. Read when the tab opens, and again when a scan ends. */
export function ResultsTab({ groupId, finished, assignTargets }: { groupId: string; finished: number; assignTargets: GroupOption[] }) {
  const [results, setResults] = useState<Results | null>(null);
  const [error, setError] = useState<string | null>(null);

  const read = useCallback(async (from: { subs: number; hosts: number; finds: number }) => {
    const supabase = createClient();
    const page = (start: number) => [start, start + PAGE - 1] as const;
    const [subs, hosts, finds] = await Promise.all([
      supabase.from("subdomains").select("*").eq("target_id", groupId).order("created_at", { ascending: false }).order("id").range(...page(from.subs)),
      supabase.from("hosts").select("*").eq("target_id", groupId).order("risk_score", { ascending: false, nullsFirst: false }).order("id").range(...page(from.hosts)),
      supabase.from("findings").select("*").eq("target_id", groupId).order("created_at", { ascending: false }).order("id").range(...page(from.finds)),
    ]);
    const failed = subs.error ?? hosts.error ?? finds.error;
    if (failed) throw new Error(failed.message);
    return {
      subs: (subs.data ?? []) as Subdomain[], hosts: (hosts.data ?? []) as Host[], finds: (finds.data ?? []) as Finding[],
      more: [subs.data, hosts.data, finds.data].some((rows) => rows?.length === PAGE),
    };
  }, [groupId]);

  const load = useCallback(async (keep: boolean) => {
    try {
      const fresh = await read({ subs: 0, hosts: 0, finds: 0 });
      setResults((now) => (now && keep
        ? { subs: add(fresh.subs, now.subs), hosts: add(fresh.hosts, now.hosts), finds: add(fresh.finds, now.finds), more: now.more }
        : fresh));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "unknown error");
    }
  }, [read]);

  // A bulk run ends a scan every few seconds: read again 2 seconds after the first, not after each.
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const loaded = useRef(false);
  useEffect(() => {
    timer.current ??= setTimeout(() => {
      timer.current = null;
      loaded.current = true;
      void load(true);
    }, loaded.current ? 2000 : 0);
  }, [finished, load]);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  }, []);

  async function loadMore() {
    if (!results) return;
    try {
      const next = await read({ subs: results.subs.length, hosts: results.hosts.length, finds: results.finds.length });
      setResults((now) => now && { subs: add(now.subs, next.subs), hosts: add(now.hosts, next.hosts), finds: add(now.finds, next.finds), more: next.more });
    } catch (e) {
      setError(e instanceof Error ? e.message : "unknown error");
    }
  }

  if (error) return (
    <Card>
      <div role="alert" className="flex flex-wrap items-center justify-between gap-3 text-sm text-danger">
        <span>Could not load the results: {error}</span>
        <button type="button" onClick={() => void load(true)} className="btn btn-sm">Try again</button>
      </div>
    </Card>
  );
  if (!results) return <Card><p role="status" className="py-6 text-center text-sm text-muted">Loading results…</p></Card>;
  return (
    <ReconResults
      subdomains={results.subs}
      hosts={results.hosts}
      findings={results.finds}
      assignTargets={assignTargets}
      onAssigned={() => void load(false)}
      onLoadMore={results.more ? () => void loadMore() : undefined}
    />
  );
}
