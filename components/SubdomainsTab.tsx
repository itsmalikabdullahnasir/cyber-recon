"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import { deleteAssets, moveAssets } from "@/components/findings/assetActions";
import { contains, messageOf } from "@/components/findings/queries";
import { pageFrom, useSearchDraft, useUrlState } from "@/components/findings/urlState";
import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITY_CHIP, riskWord } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";
import type { Certificate, Subdomain } from "@/lib/types";

const PAGE_SIZE = 50;
const STATUS_DOT: Record<Subdomain["status"], string> = { Active: "bg-success", Inactive: "bg-danger", Unknown: "bg-muted-dim" };
const SORTS = [
  { id: "risk", label: "Riskiest first" },
  { id: "newest", label: "Newest first" },
  { id: "name", label: "Name" },
] as const;

/** A name, or an address without one: then `id` is null and `key` is the id of the host. */
type AssetRow = Omit<Subdomain, "id"> & {
  id: string | null;
  key: string;
  host?: { id: string; ip: string; risk_score: number | null; open_ports: string | null } | null;
  findings?: { critical: number; high: number; medium: number; low: number; info: number } | null;
};
type Query = { search: string; status: string; sort: string; page: number };

const withKeys = (rows: Omit<AssetRow, "key">[] | null | undefined): AssetRow[] => (rows ?? []).map((row) => ({ ...row, key: row.id ?? row.host?.id ?? row.name }));

async function loadNames(targetId: string, { search, status, sort, page }: Query): Promise<{ total: number; rows: AssetRow[] }> {
  const supabase = createClient();
  const { data, error } = await supabase.rpc("get_target_assets", {
    p_target_id: targetId, p_search: search.trim() || null, p_status: status || null, p_min_risk: null, p_sort: sort, p_page: page, p_page_size: PAGE_SIZE,
  });
  if (!error) return { total: Number(data?.total ?? 0), rows: withKeys(data?.rows) };
  if (error.code !== "PGRST202") throw new Error(error.message);

  // The database does not have that function yet: the names alone, without their hosts and findings.
  let query = supabase.from("subdomains").select("*", { count: "exact" }).eq("target_id", targetId);
  if (search.trim()) query = query.or(`name.ilike.${contains(search)},ip.ilike.${contains(search)}`);
  if (status) query = query.eq("status", status);
  if (sort === "name") query = query.order("name");
  const from = (page - 1) * PAGE_SIZE;
  const names = await query.order("created_at", { ascending: false }).order("id").range(from, from + PAGE_SIZE - 1);
  if (names.error && names.error.code !== "PGRST103") throw new Error(names.error.message);
  return { total: names.count ?? 0, rows: withKeys(names.data) };
}

type Loaded = { key: string; rows: AssetRow[]; total: number; error?: string };

/** Every name of the target with the host behind it. Search, sorting and paging happen in the database. */
export function SubdomainsTab({ targetId }: { targetId: string }) {
  const [params, setParams] = useUrlState();
  const query: Query = { search: params.get("q") ?? "", status: params.get("status") ?? "", sort: params.get("sort") ?? "risk", page: pageFrom(params.get("page")) };
  const [draft, setDraft] = useSearchDraft(query.search, (q) => setParams({ q, page: null }));
  const [tick, setTick] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [message, setMessage] = useState<{ text: string; failed?: boolean } | null>(null);

  const queryKey = JSON.stringify(query);
  const key = `${queryKey} ${tick}`;
  useEffect(() => {
    let active = true;
    loadNames(targetId, JSON.parse(queryKey) as Query).then(
      (result) => {
        if (!active) return;
        setLoaded({ key, ...result });
        const ids = new Set(result.rows.map((row) => row.key));
        setSelected((current) => new Set([...current].filter((id) => ids.has(id))));
      },
      (error) => { if (active) setLoaded((current) => ({ key, rows: current?.rows ?? [], total: current?.total ?? 0, error: messageOf(error) })); },
    );
    return () => {
      active = false;
    };
  }, [targetId, queryKey, key]);

  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const loading = loaded?.key !== key;
  const chosen = rows.filter((row) => selected.has(row.key));
  const narrowed = Boolean(query.search || query.status);
  const done = (text: string) => {
    setMessage({ text });
    setSelected(new Set());
    setTick((value) => value + 1);
  };
  const toggle = (id: string) => setSelected((current) => {
    const next = new Set(current);
    if (!next.delete(id)) next.add(id);
    return next;
  });

  return (
    <div className="flex flex-col gap-4">
      {adding && <AddNames targetId={targetId} onClose={() => setAdding(false)} onAdded={(text) => { setAdding(false); done(text); }} />}
      <Card>
        <CardHeader
          icon="globe"
          title="Names"
          sub={loaded ? `${total.toLocaleString()} ${total === 1 ? "name or address" : "names and addresses"}${narrowed ? " match" : ""}` : "Loading"}
          action={!adding && <button type="button" onClick={() => { setAdding(true); setMessage(null); }} className="btn btn-sm min-h-10"><Icon name="plus" size={14} strokeWidth={2.2} /> Add names</button>}
        />
        <div className="mt-4 flex flex-wrap gap-2">
          <label className="relative min-w-0 flex-1 basis-56">
            <span className="sr-only">Search names and addresses</span>
            <Icon name="search" size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
            <input type="search" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Search by name or IP" className="field min-h-10 w-full !pl-10" />
          </label>
          <select aria-label="Status" value={query.status} onChange={(event) => setParams({ status: event.target.value, page: null })} className="field min-h-10 w-auto max-sm:flex-1">
            <option value="">Any status</option>
            <option value="Active">Active</option>
            <option value="Inactive">Inactive</option>
            <option value="Unknown">Unknown</option>
          </select>
          <select aria-label="Sort by" value={query.sort} onChange={(event) => setParams({ sort: event.target.value, page: null })} className="field min-h-10 w-auto max-sm:flex-1">
            {SORTS.map((sort) => <option key={sort.id} value={sort.id}>{sort.label}</option>)}
          </select>
        </div>

        {message && <p role={message.failed ? "alert" : "status"} className={`mt-4 text-[13px] ${message.failed ? "text-danger" : "text-success"}`}>{message.text}</p>}
        {loaded?.error && !loading && (
          <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
            Could not load the names: {loaded.error}
            <button type="button" onClick={() => setTick((value) => value + 1)} className="btn btn-sm min-h-10">Try again</button>
          </p>
        )}
        {chosen.length > 0 && <Selection rows={chosen} targetId={targetId} onDone={done} onError={(text) => setMessage({ text, failed: true })} onClear={() => setSelected(new Set())} />}

        {rows.length > 0 ? (
          <ul aria-busy={loading} className={`mt-4 divide-y divide-border border-y border-border transition-opacity ${loading ? "opacity-60" : ""}`}>
            {rows.map((row) => (
              <NameRow key={row.key} row={row} targetId={targetId} selected={selected.has(row.key)} open={open === row.key} onSelect={() => toggle(row.key)} onOpen={() => setOpen(open === row.key ? null : row.key)} />
            ))}
          </ul>
        ) : loading ? (
          <p className="py-14 text-center text-sm text-muted">Loading names</p>
        ) : !loaded?.error && (
          <Empty
            icon="globe"
            className="mt-4"
            title={narrowed ? "No names match" : "No names yet"}
            action={narrowed ? <button type="button" onClick={() => setParams({ q: null, status: null, page: null })} className="btn min-h-10">Clear the search</button> : undefined}
          >
            {narrowed ? "Try a shorter search or another status." : "A scan finds them. You can also paste a list you already have."}
          </Empty>
        )}
        {pages > 1 && <Pager page={query.page} pages={pages} busy={loading} onPage={(page) => setParams({ page: page > 1 ? String(page) : null })} />}
      </Card>
    </div>
  );
}

export function Pager({ page, pages, busy, onPage }: { page: number; pages: number; busy: boolean; onPage: (page: number) => void }) {
  return (
    <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-xs text-muted">
      <span className="tabular-nums">Page {page.toLocaleString()} of {pages.toLocaleString()}</span>
      <div className="flex gap-2">
        <button type="button" disabled={page <= 1 || busy} onClick={() => onPage(Math.min(page, pages + 1) - 1)} className="btn btn-sm min-h-10"><Icon name="chevron-left" size={13} /> Previous</button>
        <button type="button" disabled={page >= pages || busy} onClick={() => onPage(page + 1)} className="btn btn-sm min-h-10">Next <Icon name="chevron-right" size={13} /></button>
      </div>
    </div>
  );
}

function NameRow({ row, targetId, selected, open, onSelect, onOpen }: {
  row: AssetRow; targetId: string; selected: boolean; open: boolean; onSelect: () => void; onOpen: () => void;
}) {
  const ip = row.ip ?? row.resolved_ips?.[0] ?? row.host?.ip;
  const counts = (["critical", "high", "medium"] as const).filter((level) => row.findings?.[level]);
  return (
    <li className={selected ? "bg-accent/[0.07]" : ""}>
      <div className="flex items-center gap-1 sm:gap-2">
        <label className="flex h-11 w-10 shrink-0 cursor-pointer items-center justify-center">
          <input type="checkbox" className="h-4 w-4" checked={selected} onChange={onSelect} />
          <span className="sr-only">Select {row.name}</span>
        </label>
        <button type="button" aria-expanded={open} onClick={onOpen} className="flex min-h-14 min-w-0 flex-1 flex-wrap items-center gap-x-4 gap-y-1.5 py-2.5 text-left">
          <span className="min-w-0 flex-1 basis-56">
            <span className="flex items-center gap-2">
              <span className={`h-2 w-2 shrink-0 rounded-full ${STATUS_DOT[row.status] ?? "bg-muted-dim"}`} />
              <span className="sr-only">{row.status}</span>
              <span className="font-mono text-[13px] [overflow-wrap:anywhere]">{row.name}</span>
            </span>
            <span className="mt-0.5 block truncate pl-4 text-xs text-muted">{[row.id === null ? "Address without a name" : ip, row.http_status && `HTTP ${row.http_status}`, row.http_title].filter(Boolean).join(" · ") || "No address yet"}</span>
          </span>
          <span className="flex flex-wrap items-center gap-1.5 max-sm:pl-4">
            {counts.map((level) => {
              const word = level[0].toUpperCase() + level.slice(1);
              return <span key={level} className={`badge tabular-nums ${SEVERITY_CHIP[word]}`}>{row.findings![level]} {level}</span>;
            })}
            {row.host?.risk_score != null && row.host.risk_score > 0 && <span className={`badge tabular-nums ${SEVERITY_CHIP[riskWord(row.host.risk_score)]}`} title="Risk of the host, out of 100">Risk {row.host.risk_score}</span>}
          </span>
          <Icon name="chevron-down" size={14} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
        </button>
      </div>
      {open && <NameFacts row={row} targetId={targetId} />}
    </li>
  );
}

function NameFacts({ row, targetId }: { row: AssetRow; targetId: string }) {
  const facts: [string, ReactNode][] = [
    ["Addresses", [...new Set([row.ip, ...(row.resolved_ips ?? []), ...(row.ipv6 ?? [])].filter(Boolean))].join(", ")],
    ["Open ports", row.host?.open_ports ?? row.ports],
    ["Points to", row.cnames?.join(", ")],
    ["Behind", row.cdn_name ?? (row.is_cdn ? "a CDN" : null)],
    ["Web server", row.webserver],
    ["Software", row.tech?.join(", ")],
    ["Certificate", row.cert && <CertificateText cert={row.cert} />],
    ["Found by", row.discovered_by],
    ["Last seen", row.last_seen && <LocalTime value={row.last_seen} />],
  ];
  return (
    <div className="animate-fade-in pb-4 pl-11 pr-2 sm:pl-14">
      <dl className="grid gap-x-6 gap-y-2.5 text-[13px] sm:grid-cols-2">
        {facts.filter(([, value]) => value).map(([label, value]) => (
          <div key={label} className="min-w-0"><dt className="text-xs text-muted">{label}</dt><dd className="mt-0.5 [overflow-wrap:anywhere]">{value}</dd></div>
        ))}
      </dl>
      <div className="mt-3 flex flex-wrap gap-2">
        {row.host && <Link href={`/targets/${targetId}/hosts/${row.host.id}`} className="btn btn-sm min-h-10">Open the host</Link>}
        <Link href={`/targets/${targetId}?tab=findings&view=all&q=${encodeURIComponent(row.name)}`} className="btn btn-sm min-h-10">Its findings</Link>
        <a href={row.url ?? `https://${row.name}`} target="_blank" rel="noopener noreferrer" className="btn btn-sm btn-ghost min-h-10">Visit <Icon name="external" size={12} /></a>
      </div>
    </div>
  );
}

/** "From R3, ends 3 Mar 2026". Shown in red once it has ended. */
export function CertificateText({ cert }: { cert: Certificate }) {
  const [now] = useState(() => Date.now());
  const issuer = /(?:^|,\s*)(?:O|CN)=([^,]+)/.exec(cert.issuer ?? "")?.[1] ?? cert.issuer;
  const ended = Boolean(cert.not_after) && new Date(cert.not_after!).getTime() < now;
  return (
    <>
      {cert.self_signed ? "Self-signed" : issuer ? `From ${issuer}` : "Issuer unknown"}
      {cert.not_after && <span className={ended ? "text-danger" : ""}>, {ended ? "ended" : "ends"} <LocalTime value={cert.not_after} show="date" /></span>}
    </>
  );
}

/** What can be done with the chosen names: move them to another target, or delete them. */
function Selection({ rows, targetId, onDone, onError, onClear }: {
  rows: AssetRow[]; targetId: string; onDone: (text: string) => void; onError: (text: string) => void; onClear: () => void;
}) {
  const [targets, setTargets] = useState<{ id: string; name: string }[] | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let active = true;
    void createClient().from("targets").select("id, name").neq("id", targetId).order("name").limit(1000).then(({ data }) => {
      if (active) setTargets(data ?? []);
    });
    return () => {
      active = false;
    };
  }, [targetId]);

  const run = async (work: Promise<string>) => {
    setBusy(true);
    try {
      onDone(await work);
    } catch (error) {
      onError(messageOf(error));
      setBusy(false);
    }
  };
  const assets = { subdomains: rows.flatMap((row) => row.id ?? []), hosts: rows.flatMap((row) => (row.id === null && row.host ? row.host.id : [])) };
  const names = `${rows.slice(0, 3).map((row) => row.name).join(", ")}${rows.length > 3 ? ` and ${rows.length - 3} more` : ""}`;
  return (
    <div role="group" aria-label="Change the selected names" className="mt-4 flex flex-wrap items-center gap-2 rounded-2xl border border-accent/35 bg-accent/10 px-3 py-2">
      <span className="mr-1 text-[13px] font-medium text-accent">{rows.length} selected</span>
      {!!targets?.length && (
        <select
          aria-label="Move the selected names to another target"
          value=""
          disabled={busy}
          onChange={(event) => {
            const to = targets.find((target) => target.id === event.target.value);
            if (to && confirm(`Move ${names} to ${to.name}? Their findings move too.`)) void run(moveAssets(assets, to.id));
          }}
          className="field field-sm min-h-10 w-auto max-w-full"
        >
          <option value="">Move to another target</option>
          {targets.map((target) => <option key={target.id} value={target.id}>{target.name}</option>)}
        </select>
      )}
      <button type="button" disabled={busy} onClick={() => { if (confirm(`Delete ${names}? Their findings go too, for everyone on the team.`)) void run(deleteAssets(assets)); }} className="btn btn-sm btn-danger min-h-10">
        <Icon name="trash" size={14} /> Delete
      </button>
      <button type="button" onClick={onClear} className="btn btn-sm btn-ghost min-h-10">Clear</button>
    </div>
  );
}

/** One name or a whole list, for example the output of another tool. */
function AddNames({ targetId, onClose, onAdded }: { targetId: string; onClose: () => void; onAdded: (text: string) => void }) {
  const [text, setText] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async () => {
    const found = new Map<string, { target_id: string; name: string; ip: string | null; discovered_by: string }>();
    const wrong: string[] = [];
    for (const line of text.split("\n").map((value) => value.trim()).filter(Boolean)) {
      const [name, ip] = line.split(/[,\s]+/);
      const parsed = parseTarget(name);
      if (parsed?.kind !== "domain") wrong.push(name);
      else found.set(parsed.value, { target_id: targetId, name: parsed.value, ip: ip || null, discovered_by: "manual" });
    }
    if (!found.size) return setError(wrong.length ? `None of these is a domain name: ${wrong.slice(0, 3).join(", ")}. Write them like www.example.com.` : "Write at least one name, like www.example.com.");
    setSaving(true);
    setError(null);
    const rows = [...found.values()];
    let added = 0;
    for (let start = 0; start < rows.length; start += 500) {
      // Names the target already has are skipped, so one known name no longer stops the whole list.
      const { data, error: saveError } = await createClient().from("subdomains")
        .upsert(rows.slice(start, start + 500), { onConflict: "target_id,name", ignoreDuplicates: true }).select("id");
      if (saveError) {
        setSaving(false);
        return setError(`${added ? `${added} were added, then it stopped` : "Could not add them"}: ${saveError.message}`);
      }
      added += data?.length ?? 0;
    }
    onAdded([
      `${added.toLocaleString()} added.`,
      rows.length > added && `${(rows.length - added).toLocaleString()} were already here.`,
      wrong.length > 0 && `Left out, not a domain name: ${wrong.slice(0, 5).join(", ")}${wrong.length > 5 ? ` and ${wrong.length - 5} more` : ""}.`,
    ].filter(Boolean).join(" "));
  };

  return (
    <Card className="animate-fade-in">
      <CardHeader icon="plus" title="Add names" sub="One per line. Add the IP after the name if you know it." />
      <textarea aria-label="Names" value={text} onChange={(event) => setText(event.target.value)} rows={5} autoFocus spellCheck={false} placeholder={"www.example.com\nmail.example.com 203.0.113.10"} className="field mt-4 font-mono" />
      {error && <p role="alert" className="mt-3 text-[13px] text-danger">{error}</p>}
      <div className="mt-4 flex flex-wrap gap-2">
        <button type="button" onClick={() => void save()} disabled={saving} className="btn btn-accent min-h-10">{saving ? "Adding" : "Add names"}</button>
        <button type="button" onClick={onClose} className="btn min-h-10">Cancel</button>
      </div>
    </Card>
  );
}
