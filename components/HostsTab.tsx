"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { contains, messageOf } from "@/components/findings/queries";
import { pageFrom, useSearchDraft, useUrlState } from "@/components/findings/urlState";
import { StatusDot } from "@/components/StatusDot";
import { Pager } from "@/components/SubdomainsTab";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { OPEN_STATUSES } from "@/lib/risk";
import { riskWord, SEVERITIES, SEVERITY_CHIP } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { ipBytes } from "@/lib/target";
import type { Host } from "@/lib/types";

const PAGE_SIZE = 50;
type HostRow = Pick<Host, "id" | "ip" | "hostname" | "status" | "open_ports" | "services" | "risk_score" | "is_cdn" | "cdn_name"> & { findings?: { count: number }[] | null };
type Query = { search: string; sort: string; page: number };
type Loaded = { key: string; rows: HostRow[]; total: number; error?: string };

async function loadHosts(targetId: string, { search, sort, page }: Query): Promise<{ rows: HostRow[]; total: number }> {
  let query = createClient().from("hosts")
    .select("id, ip, hostname, status, open_ports, services, risk_score, is_cdn, cdn_name, findings(count)", { count: "exact" })
    .eq("target_id", targetId).in("findings.status", OPEN_STATUSES);
  if (search.trim()) {
    const like = contains(search);
    query = query.or(`ip.ilike.${like},hostname.ilike.${like},services.ilike.${like},open_ports.ilike.${like}`);
  }
  if (sort === "risk") query = query.order("risk_score", { ascending: false, nullsFirst: false });
  if (sort === "ip") query = query.order("ip");
  if (sort === "newest") query = query.order("created_at", { ascending: false });
  const from = (page - 1) * PAGE_SIZE;
  const { data, count, error } = await query.order("id").range(from, from + PAGE_SIZE - 1);
  if (error && error.code !== "PGRST103") throw new Error(error.message);
  return { rows: (data ?? []) as HostRow[], total: count ?? 0 };
}

/** The servers behind the names. Search, sorting and paging happen in the database. */
export function HostsTab({ targetId }: { targetId: string }) {
  const [params, setParams] = useUrlState();
  const query: Query = { search: params.get("q") ?? "", sort: params.get("sort") ?? "risk", page: pageFrom(params.get("page")) };
  const [draft, setDraft] = useSearchDraft(query.search, (q) => setParams({ q, page: null }));
  const [tick, setTick] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [adding, setAdding] = useState(false);

  const queryKey = JSON.stringify(query);
  const key = `${queryKey} ${tick}`;
  useEffect(() => {
    let active = true;
    loadHosts(targetId, JSON.parse(queryKey) as Query).then(
      (result) => { if (active) setLoaded({ key, ...result }); },
      (error) => { if (active) setLoaded((current) => ({ key, rows: current?.rows ?? [], total: current?.total ?? 0, error: messageOf(error) })); },
    );
    return () => {
      active = false;
    };
  }, [targetId, queryKey, key]);

  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const loading = loaded?.key !== key;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  return (
    <div className="flex flex-col gap-4">
      {adding && <AddHost targetId={targetId} onClose={() => setAdding(false)} onAdded={() => { setAdding(false); setTick((value) => value + 1); }} />}
      <Card>
        <CardHeader
          icon="server"
          title="Hosts"
          sub={loaded ? `${total.toLocaleString()} ${total === 1 ? "host" : "hosts"}${query.search ? " match" : ""}` : "Loading"}
          action={!adding && <button type="button" onClick={() => setAdding(true)} className="btn btn-sm min-h-10"><Icon name="plus" size={14} strokeWidth={2.2} /> Add a host</button>}
        />
        <div className="mt-4 flex flex-wrap gap-2">
          <label className="relative min-w-0 flex-1 basis-56">
            <span className="sr-only">Search hosts</span>
            <Icon name="search" size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
            <input type="search" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Search by IP, name, port or service" className="field min-h-10 w-full !pl-10" />
          </label>
          <select aria-label="Sort by" value={query.sort} onChange={(event) => setParams({ sort: event.target.value, page: null })} className="field min-h-10 w-auto max-sm:flex-1">
            <option value="risk">Riskiest first</option>
            <option value="newest">Newest first</option>
            <option value="ip">IP address</option>
          </select>
        </div>

        {loaded?.error && !loading && (
          <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
            Could not load the hosts: {loaded.error}
            <button type="button" onClick={() => setTick((value) => value + 1)} className="btn btn-sm min-h-10">Try again</button>
          </p>
        )}

        {rows.length > 0 ? (
          <ul aria-busy={loading} className={`mt-4 divide-y divide-border border-y border-border transition-opacity ${loading ? "opacity-60" : ""}`}>
            {rows.map((host) => {
              const open = host.findings?.[0]?.count ?? 0;
              return (
                <li key={host.id}>
                  <Link href={`/targets/${targetId}/hosts/${host.id}`} className="-mx-2 flex min-h-14 flex-wrap items-center gap-x-4 gap-y-1.5 rounded-xl px-2 py-2.5 transition-colors hover:bg-tint">
                    <span className="min-w-0 flex-1 basis-56">
                      <span className="flex items-center gap-2.5"><StatusDot status={host.status} /><span className="font-mono text-[13px] [overflow-wrap:anywhere]">{host.ip}</span></span>
                      <span className="mt-0.5 block truncate pl-5 text-xs text-muted">{host.hostname ?? "No name known"}</span>
                    </span>
                    <span className="min-w-0 basis-60 text-xs text-muted [overflow-wrap:anywhere] max-md:hidden">
                      {host.open_ports ? `Ports ${host.open_ports}` : host.is_cdn ? `Behind ${host.cdn_name ?? "a CDN"}, ports not scanned` : "No open ports known"}
                    </span>
                    <span className="flex items-center gap-1.5 max-sm:pl-5">
                      {open > 0 && <span className="badge tabular-nums">{open.toLocaleString()} open {open === 1 ? "finding" : "findings"}</span>}
                      {!!host.risk_score && <span className={`badge tabular-nums ${SEVERITY_CHIP[riskWord(host.risk_score)]}`} title="Risk out of 100">Risk {host.risk_score}</span>}
                    </span>
                    <Icon name="chevron-right" size={14} className="text-muted max-sm:hidden" />
                  </Link>
                </li>
              );
            })}
          </ul>
        ) : loading ? (
          <p className="py-14 text-center text-sm text-muted">Loading hosts</p>
        ) : !loaded?.error && (
          <Empty
            icon="server"
            className="mt-4"
            title={query.search ? "No hosts match" : "No hosts yet"}
            action={query.search ? <button type="button" onClick={() => setParams({ q: null, page: null })} className="btn min-h-10">Clear the search</button> : undefined}
          >
            {query.search ? "Try a shorter search." : "A scan adds the servers it finds. You can also add one by its IP address."}
          </Empty>
        )}
        {pages > 1 && <Pager page={query.page} pages={pages} busy={loading} onPage={(page) => setParams({ page: page > 1 ? String(page) : null })} />}
      </Card>
    </div>
  );
}

type ShodanAnswer = {
  error?: string; hostname?: string; os?: string | null; ports?: number[]; vulnerabilities?: string[];
  services?: { port: number; product: string }[];
};
const EMPTY = { ip: "", ports: "", services: "", os: "", notes: "", checkedBy: "" };
const LABEL = "flex flex-col gap-1.5 text-xs text-muted";

function AddHost({ targetId, onClose, onAdded }: { targetId: string; onClose: () => void; onAdded: () => void }) {
  const [host, setHost] = useState(EMPTY);
  const [risk, setRisk] = useState("Info");
  const [busy, setBusy] = useState<"lookup" | "save" | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const set = (part: Partial<typeof EMPTY>) => setHost((current) => ({ ...current, ...part }));
  const valid = ipBytes(host.ip.trim()) !== null;

  const lookUp = async () => {
    setBusy("lookup");
    setError(null);
    setNote(null);
    try {
      const response = await fetch("/api/shodan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip: host.ip.trim(), skipCVE: true }) });
      const answer = (await response.json()) as ShodanAnswer;
      if (!response.ok) throw new Error(answer.error ?? "Shodan did not answer. Try again in a moment.");
      const ports = answer.ports ?? [];
      const cves = answer.vulnerabilities ?? [];
      set({
        ports: ports.join(", "),
        services: (answer.services ?? []).map((service) => service.product || service.port).join(", "),
        os: answer.os ?? "",
        checkedBy: "shodan",
        notes: [answer.hostname && `Name: ${answer.hostname}`, cves.length > 0 && `CVEs reported by Shodan, not confirmed: ${cves.join(", ")}`].filter(Boolean).join("\n"),
      });
      setNote(`Shodan knows ${ports.length} open ${ports.length === 1 ? "port" : "ports"} and ${cves.length} possible ${cves.length === 1 ? "CVE" : "CVEs"}. Filled in below.`);
    } catch (caught) {
      setError(messageOf(caught));
    }
    setBusy(null);
  };

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (!valid) return setError("Write an IP address, like 203.0.113.10.");
    setBusy("save");
    setError(null);
    const text = (value: string) => value.trim() || null;
    const { error: saveError } = await createClient().from("hosts").insert({
      target_id: targetId, ip: host.ip.trim(), status: "Live", open_ports: text(host.ports), services: text(host.services),
      os_guess: text(host.os), exploitability: risk, notes: text(host.notes), checked_by: text(host.checkedBy), last_scanned: new Date().toISOString().slice(0, 10),
    });
    if (!saveError) return onAdded();
    setError(saveError.code === "23505" ? "This target already has that host. Search for it below." : `Could not add the host: ${saveError.message}`);
    setBusy(null);
  };

  return (
    <Card className="animate-fade-in">
      <CardHeader icon="plus" title="Add a host" action={<button type="button" onClick={onClose} aria-label="Close the form" className="btn btn-sm btn-icon max-sm:h-10 max-sm:w-10"><Icon name="x" size={14} /></button>} />
      <form onSubmit={(event) => void save(event)} className="mt-5 flex flex-col gap-4">
        <div className="flex flex-wrap items-end gap-2">
          <label className={`${LABEL} min-w-0 flex-1 basis-56`}>IP address<input value={host.ip} onChange={(event) => set({ ip: event.target.value })} autoFocus spellCheck={false} placeholder="203.0.113.10" className="field font-mono" /></label>
          <button type="button" onClick={() => void lookUp()} disabled={!valid || busy !== null} className="btn min-h-[43px]"><Icon name="search" size={15} /> {busy === "lookup" ? "Asking Shodan" : "Fill in from Shodan"}</button>
        </div>
        {note && <p role="status" className="text-[13px] text-success">{note}</p>}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className={LABEL}>Open ports<input value={host.ports} onChange={(event) => set({ ports: event.target.value })} placeholder="22, 80, 443" className="field font-mono" /></label>
          <label className={LABEL}>Services<input value={host.services} onChange={(event) => set({ services: event.target.value })} placeholder="SSH, HTTP" className="field" /></label>
          <label className={LABEL}>Operating system<input value={host.os} onChange={(event) => set({ os: event.target.value })} className="field" /></label>
          <label className={LABEL}>How risky do you think it is?<select value={risk} onChange={(event) => setRisk(event.target.value)} className="field">{[...SEVERITIES].reverse().map((value) => <option key={value}>{value}</option>)}</select></label>
        </div>
        <label className={LABEL}>Notes<textarea value={host.notes} onChange={(event) => set({ notes: event.target.value })} rows={2} className="field" /></label>
        {error && <p role="alert" className="text-[13px] text-danger">{error}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="submit" disabled={busy !== null} className="btn btn-accent min-h-10">{busy === "save" ? "Adding" : "Add host"}</button>
          <button type="button" onClick={onClose} className="btn min-h-10">Cancel</button>
        </div>
      </form>
    </Card>
  );
}
