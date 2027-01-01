"use client";

import { useEffect, useState } from "react";
import { likePattern } from "@/components/findings/queries";
import { pageFrom, useSearchDraft, useUrlState } from "@/components/findings/urlState";
import { TimeAgo } from "@/components/LocalTime";
import { Pager } from "@/components/SubdomainsTab";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STAGE_LABELS, toolsOf } from "@/lib/stages";
import { createClient } from "@/lib/supabase/client";
import type { Endpoint } from "@/lib/types";

const PAGE_SIZE = 50;
const KINDS: { id: Endpoint["kind"]; label: string; one: string }[] = [
  { id: "api", label: "API routes", one: "API" },
  { id: "page", label: "Pages", one: "Page" },
  { id: "form", label: "Forms", one: "Form" },
  { id: "script", label: "Scripts", one: "Script" },
  { id: "sourcemap", label: "Source maps", one: "Source map" },
  { id: "path", label: "Paths", one: "Path" },
  { id: "url", label: "Other addresses", one: "Address" },
];

/** The tools behind the checks that saw this address. */
function FoundBy({ sources }: { sources: string[] }) {
  const tools = [...new Set(sources.flatMap((id) => (toolsOf(id).builtIn ? [] : toolsOf(id).names.slice(0, 1))))];
  if (!sources.length) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-1" title={`Found by: ${sources.map((id) => STAGE_LABELS[id] ?? id).join(", ")}`}>
      <span className="sr-only">Found by </span>
      {tools.length ? tools.map((tool) => <span key={tool} className="tool-tag">{tool}</span>) : <span className="tool-tag tool-tag-own">built in</span>}
    </span>
  );
}

type Loaded = { key: string; rows: Endpoint[]; total: number; error?: string };

/** What can be opened on the target's websites: pages, forms, API routes and scripts. */
export function EndpointsTab({ targetId }: { targetId: string }) {
  const [params, setParams] = useUrlState();
  const search = params.get("q") ?? "";
  const kind = params.get("kind") ?? "";
  const host = params.get("host") ?? "";
  const page = pageFrom(params.get("page"));
  const [draft, setDraft] = useSearchDraft(search, (q) => setParams({ q, page: null }));
  const [tick, setTick] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);

  const key = JSON.stringify([targetId, search, kind, host, page, tick]);
  useEffect(() => {
    let active = true;
    let query = createClient().from("endpoints").select("*", { count: "exact" }).eq("target_id", targetId);
    if (search.trim()) query = query.ilike("url", likePattern(search));
    if (kind) query = query.eq("kind", kind);
    if (host) query = query.eq("host", host);
    const from = (page - 1) * PAGE_SIZE;
    void query.order("interest", { ascending: false }).order("host").order("path").order("id").range(from, from + PAGE_SIZE - 1).then(({ data, count, error }) => {
      if (!active) return;
      const failed = error && error.code !== "PGRST103" ? error.message : undefined;
      setLoaded((current) => (failed ? { key, rows: current?.rows ?? [], total: current?.total ?? 0, error: failed } : { key, rows: (data ?? []) as Endpoint[], total: count ?? 0 }));
    });
    return () => {
      active = false;
    };
  }, [key, targetId, search, kind, host, page]);

  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const loading = loaded?.key !== key;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const narrowed = Boolean(search || kind || host);
  const clear = () => setParams({ q: null, kind: null, host: null, page: null });

  return (
    <Card>
      <CardHeader icon="window" title="Pages & APIs" sub={loaded ? `${total.toLocaleString()} ${narrowed ? "match" : "found so far"}` : "Loading"} />
      <div className="mt-4 flex flex-wrap gap-2">
        <label className="relative min-w-0 flex-1 basis-56">
          <span className="sr-only">Search addresses</span>
          <Icon name="search" size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
          <input type="search" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Search in the address, like login or .json" className="field min-h-10 w-full !pl-10" />
        </label>
      </div>
      <div role="group" aria-label="Kind" className="seg mt-3">
        {[{ id: "", label: "Everything" }, ...KINDS].map((item) => (
          <button key={item.id} type="button" aria-pressed={kind === item.id} data-active={kind === item.id} onClick={() => setParams({ kind: item.id || null, page: null })} className="seg-item min-h-10">{item.label}</button>
        ))}
      </div>
      {host && (
        <button type="button" aria-label={`Remove the host filter ${host}`} onClick={() => setParams({ host: null, page: null })} className="badge mt-3 min-h-10 max-w-full bg-tint px-3 text-xs text-foreground hover:border-accent/45">
          <span className="truncate">Only {host}</span> <Icon name="x" size={12} strokeWidth={2.2} className="text-muted" />
        </button>
      )}

      {loaded?.error && !loading && (
        <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
          Could not load the pages: {loaded.error}
          <button type="button" onClick={() => setTick((value) => value + 1)} className="btn btn-sm min-h-10">Try again</button>
        </p>
      )}
      {rows.length > 0 ? (
        <ul aria-busy={loading} className={`mt-4 divide-y divide-border border-y border-border transition-opacity ${loading ? "opacity-60" : ""}`}>
          {rows.map((row) => (
            <li key={row.id} className="flex flex-wrap items-center gap-x-4 gap-y-1.5 py-2.5">
              <span className="min-w-0 flex-1 basis-64">
                <a href={row.url} target="_blank" rel="noopener noreferrer" title={row.url} className="block truncate font-mono text-[13px] hover:text-accent hover:underline">
                  {row.method !== "GET" && <span className="text-warning">{row.method} </span>}{row.path || "/"}
                </a>
                <span className="mt-0.5 block text-xs text-muted">
                  <button type="button" onClick={() => setParams({ host: row.host, page: null })} title="Show only this host" className="font-mono hover:text-accent hover:underline [overflow-wrap:anywhere]">{row.host}</button>
                  {!!row.params?.length && <> · asks for <span className="font-mono [overflow-wrap:anywhere]">{row.params.slice(0, 6).join(", ")}{row.params.length > 6 ? ` and ${row.params.length - 6} more` : ""}</span></>}
                </span>
              </span>
              <span className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <span className="badge">{KINDS.find((item) => item.id === row.kind)?.one ?? row.kind}</span>
                {row.status !== null && <span className="tabular-nums" title="Answer of the server">HTTP {row.status}</span>}
                <FoundBy sources={row.sources ?? []} />
                <span className="max-md:hidden">seen <TimeAgo value={row.last_seen} /></span>
              </span>
            </li>
          ))}
        </ul>
      ) : loading ? (
        <p className="py-14 text-center text-sm text-muted">Loading pages</p>
      ) : !loaded?.error && (
        <Empty
          icon="window"
          className="mt-4"
          title={narrowed ? "Nothing matches" : "No pages or APIs yet"}
          action={narrowed ? <button type="button" onClick={clear} className="btn min-h-10">Clear the filters</button> : <button type="button" onClick={() => setParams({ tab: "scan" }, "push")} className="btn min-h-10">Start a scan</button>}
        >
          {narrowed ? "Try a shorter search or another kind." : "A passive scan reads scripts and web archives. A full scan also crawls each site and tries hidden API names."}
        </Empty>
      )}
      {pages > 1 && <Pager page={page} pages={pages} busy={loading} onPage={(next) => setParams({ page: next > 1 ? String(next) : null })} />}
    </Card>
  );
}
