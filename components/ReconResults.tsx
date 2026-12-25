"use client";

import { useMemo, useState, type ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Modal } from "@/components/Modal";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITIES, SEVERITY_CHIP, riskWord } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { SEVERITY_ORDER, type Finding, type Host, type Severity, type Subdomain, type Target } from "@/lib/types";

type GroupLite = Pick<Target, "id" | "name">;

type RiskFilter = "All" | Exclude<Severity, "Info">;

/** Each step also shows everything worse than it. */
const RISK_TABS: { id: RiskFilter; label: string }[] = [
  { id: "All", label: "All" },
  { id: "Critical", label: "Critical" },
  { id: "High", label: "High and up" },
  { id: "Medium", label: "Medium and up" },
  { id: "Low", label: "Low and up" },
];

const rank = (severity: Severity) => SEVERITY_ORDER[severity] ?? 0;

// The export shape requested, extended with ports/tech/cves.
interface Row {
  subId: string | null;
  hostId: string | null;
  risk: number | null;
  subdomain: string;
  ip: string | null;
  cloudflare: boolean;
  cdn: string | null;
  status: number | null;
  title: string | null;
  tech: string[];
  ports: { port: number; protocol: string; service: string | null; version: string | null }[];
  cves: { id: string; severity: Severity; cvss: number | null }[];
  findings: { title: string; severity: Severity; source: string | null; cve: string | null }[];
  host: Host | null;
}

const toFindings = (list: Finding[]): Row["findings"] =>
  list
    .map((f) => ({ title: f.title, severity: f.severity, source: f.source, cve: f.cve_id }))
    .sort((a, b) => rank(b.severity) - rank(a.severity));

/** True when the row has a finding of this severity or worse. */
function hasRisk(row: Row, filter: RiskFilter) {
  return filter === "All" || row.findings.some((f) => rank(f.severity) >= rank(filter));
}

export function ReconResults({
  subdomains,
  hosts,
  findings,
  assignTargets,
  onAssigned,
  onLoadMore,
}: {
  subdomains: Subdomain[];
  hosts: Host[];
  findings: Finding[];
  assignTargets?: GroupLite[];
  onAssigned?: () => void;
  onLoadMore?: () => void;
}) {
  const [assigning, setAssigning] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);

  const rowKey = (r: Row) => `${r.subId ?? ""}|${r.hostId ?? ""}|${r.subdomain}`;

  function toggle(key: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  // Run a batched mutation, 100 ids at a time, and stop at the first Supabase
  // error instead of pretending every write succeeded. Returns an error message
  // or null.
  async function runChunked(
    ids: string[],
    fn: (c: string[]) => PromiseLike<{ error: { message: string } | null }>,
  ): Promise<string | null> {
    for (let i = 0; i < ids.length; i += 100) {
      const { error } = await fn(ids.slice(i, i + 100));
      if (error) return error.message;
    }
    return null;
  }

  async function assign(row: Row, targetId: string) {
    if (!targetId) return;
    setAssigning(row.subId ?? row.hostId ?? "");
    const supabase = createClient();
    let err: { message: string } | null = null;
    if (row.subId) {
      ({ error: err } = await supabase.from("subdomains").update({ target_id: targetId }).eq("id", row.subId));
      if (!err) ({ error: err } = await supabase.from("findings").update({ target_id: targetId }).eq("subdomain_id", row.subId));
    }
    if (!err && row.hostId) {
      ({ error: err } = await supabase.from("hosts").update({ target_id: targetId }).eq("id", row.hostId));
      if (!err) ({ error: err } = await supabase.from("findings").update({ target_id: targetId }).eq("host_id", row.hostId));
    }
    setAssigning(null);
    if (err) { alert(`Move failed: ${err.message}`); return; }
    onAssigned?.();
  }

  async function bulkAssign(targetId: string, selectedRows: Row[]) {
    if (!targetId || selectedRows.length === 0) return;
    setBulkBusy(true);
    const supabase = createClient();
    const subIds = selectedRows.map((r) => r.subId).filter((x): x is string => !!x);
    const hostIds = selectedRows.map((r) => r.hostId).filter((x): x is string => !!x);
    let err: string | null = null;
    if (subIds.length) {
      err ??= await runChunked(subIds, (c) => supabase.from("subdomains").update({ target_id: targetId }).in("id", c));
      err ??= await runChunked(subIds, (c) => supabase.from("findings").update({ target_id: targetId }).in("subdomain_id", c));
    }
    if (hostIds.length) {
      err ??= await runChunked(hostIds, (c) => supabase.from("hosts").update({ target_id: targetId }).in("id", c));
      err ??= await runChunked(hostIds, (c) => supabase.from("findings").update({ target_id: targetId }).in("host_id", c));
    }
    setBulkBusy(false);
    setSelected(new Set());
    if (err) { alert(`Move failed: ${err}`); return; }
    onAssigned?.();
  }

  async function deleteRows(selectedRows: Row[]) {
    if (selectedRows.length === 0) return;
    // Hosts and subdomains are shared across everyone who can see this target,
    // so be explicit that this is a destructive, shared delete — not a per-view
    // hide.
    if (!confirm(
      `Delete ${selectedRows.length} result(s)? This permanently removes the subdomain, its host and their findings for everyone who can see this target.`,
    )) return;
    setBulkBusy(true);
    const supabase = createClient();
    const subIds = selectedRows.map((r) => r.subId).filter((x): x is string => !!x);
    const hostIds = selectedRows.map((r) => r.hostId).filter((x): x is string => !!x);
    // Findings first (so nothing is orphaned), then the hosts/subdomains.
    // Stop at the first error so a half-finished delete is reported, not hidden.
    let err: string | null = null;
    if (subIds.length) err ??= await runChunked(subIds, (c) => supabase.from("findings").delete().in("subdomain_id", c));
    if (hostIds.length) err ??= await runChunked(hostIds, (c) => supabase.from("findings").delete().in("host_id", c));
    if (subIds.length) err ??= await runChunked(subIds, (c) => supabase.from("subdomains").delete().in("id", c));
    if (hostIds.length) err ??= await runChunked(hostIds, (c) => supabase.from("hosts").delete().in("id", c));
    setBulkBusy(false);
    setSelected(new Set());
    if (err) { alert(`Delete failed: ${err}`); return; }
    onAssigned?.();
  }

  const [onlyLive, setOnlyLive] = useState(true);
  const [copied, setCopied] = useState(false);
  const [query, setQuery] = useState("");
  const [risk, setRisk] = useState<RiskFilter>("All");
  const [limit, setLimit] = useState(50);
  const [modalRow, setModalRow] = useState<Row | null>(null);

  const rows = useMemo<Row[]>(() => {
    const hostByIp = new Map(hosts.map((h) => [h.ip, h]));
    const findingsByIp = new Map<string, Finding[]>();
    const findingsBySub = new Map<string, Finding[]>();
    for (const f of findings) {
      if (f.subdomain_id) {
        findingsBySub.set(f.subdomain_id, [...(findingsBySub.get(f.subdomain_id) ?? []), f]);
      }
    }
    for (const h of hosts) {
      const list = findings.filter((f) => f.host_id === h.id);
      if (list.length) findingsByIp.set(h.ip, list);
    }

    const built: Row[] = subdomains.map((s) => {
      const ip = s.ip ?? s.resolved_ips?.[0] ?? null;
      const host = ip ? hostByIp.get(ip) : undefined;
      const relevant = [
        ...(findingsBySub.get(s.id) ?? []),
        ...(ip ? findingsByIp.get(ip) ?? [] : []),
      ];
      const seen = new Set<string>();
      const dedup = relevant.filter((f) => (seen.has(f.id) ? false : seen.add(f.id)));
      return {
        subId: s.id,
        hostId: host?.id ?? null,
        risk: host?.risk_score ?? null,
        subdomain: s.name,
        ip,
        cloudflare: !!s.is_cdn && (s.cdn_name?.toLowerCase().includes("cloudflare") ?? !s.cdn_name),
        cdn: s.cdn_name ?? (s.is_cdn ? "CDN" : null),
        status: s.http_status,
        title: s.http_title,
        tech: s.tech ?? [],
        ports: (host?.ports ?? []).map((p) => ({
          port: p.port,
          protocol: p.protocol,
          service: p.service,
          version: p.version,
        })),
        cves: dedup
          .filter((f) => f.cve_id)
          .map((f) => ({ id: f.cve_id as string, severity: f.severity, cvss: f.cvss }))
          .sort((a, b) => rank(b.severity) - rank(a.severity)),
        findings: toFindings(dedup),
        host: host ?? null,
      };
    });

    // Hosts discovered from a bare-IP scan have no subdomain row.
    const covered = new Set(built.map((r) => r.ip));
    for (const h of hosts) {
      if (h.scan_id && !covered.has(h.ip)) {
        const list = findingsByIp.get(h.ip) ?? [];
        built.push({
          subId: null,
          hostId: h.id,
          risk: h.risk_score ?? null,
          subdomain: h.hostname ?? h.ip,
          ip: h.ip,
          cloudflare: !!h.is_cdn && (h.cdn_name?.toLowerCase().includes("cloudflare") ?? false),
          cdn: h.cdn_name ?? (h.is_cdn ? "CDN" : null),
          status: null,
          title: h.http_title,
          tech: h.tech ?? [],
          ports: (h.ports ?? []).map((p) => ({ port: p.port, protocol: p.protocol, service: p.service, version: p.version })),
          cves: list
            .filter((f) => f.cve_id)
            .map((f) => ({ id: f.cve_id as string, severity: f.severity, cvss: f.cvss })),
          findings: toFindings(list),
          host: h,
        });
      }
    }

    return built.sort((a, b) => {
      const sev = (r: Row) => Math.max(0, ...r.findings.map((f) => rank(f.severity)));
      return (b.risk ?? -1) - (a.risk ?? -1) || sev(b) - sev(a) || a.subdomain.localeCompare(b.subdomain);
    });
  }, [subdomains, hosts, findings]);

  // Everything the search and "Live only" leave over; the risk tabs count and narrow this.
  const matching = useMemo(() => {
    let r = onlyLive ? rows.filter((x) => x.ip || x.ports.length || x.status) : rows;
    const q = query.trim().toLowerCase();
    if (q) r = r.filter((x) => x.subdomain.toLowerCase().includes(q) || (x.ip ?? "").includes(q));
    return r;
  }, [rows, onlyLive, query]);
  const filtered = useMemo(() => matching.filter((x) => hasRisk(x, risk)), [matching, risk]);

  const shown = filtered.slice(0, limit);
  const hasAssign = !!(assignTargets && assignTargets.length > 0);

  function exportJson() {
    // Matches the requested shape: [{subdomain, ip, cloudflare, ports, tech, cves}]
    const data = shown.map((r) => ({
      subdomain: r.subdomain,
      ip: r.ip,
      cloudflare: r.cloudflare,
      cdn: r.cdn,
      status: r.status,
      ports: r.ports.map((p) => p.port),
      port_detail: r.ports,
      tech: r.tech,
      cves: r.cves.map((c) => c.id),
      cve_detail: r.cves,
    }));
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "recon-results.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copyJson() {
    const data = shown.map((r) => ({
      subdomain: r.subdomain,
      ip: r.ip,
      cloudflare: r.cloudflare,
      ports: r.ports.map((p) => p.port),
      tech: r.tech,
      cves: r.cves.map((c) => c.id),
    }));
    await navigator.clipboard.writeText(JSON.stringify(data, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  if (rows.length === 0) {
    return (
      <Card>
        <CardHeader icon="layers" title="Hosts and subdomains" />
        <Empty icon="layers" className="mt-4" title="No results yet">Run a scan to fill this list.</Empty>
      </Card>
    );
  }

  const allSelected = shown.length > 0 && shown.every((r) => selected.has(rowKey(r)));

  return (
    <Card>
      <CardHeader
        icon="layers"
        title="Hosts and subdomains"
        sub={`Showing ${shown.length.toLocaleString()} of ${filtered.length.toLocaleString()}, riskiest first`}
        action={
          <>
            <button type="button" onClick={copyJson} className="btn btn-sm"><Icon name={copied ? "check" : "copy"} size={14} /> {copied ? "Copied" : "Copy JSON"}</button>
            <button type="button" onClick={exportJson} className="btn btn-sm"><Icon name="download" size={14} /> Export JSON</button>
          </>
        }
      />

      <div className="mt-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="seg" role="group" aria-label="Filter results by worst finding">
          {RISK_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              aria-pressed={risk === tab.id}
              data-active={risk === tab.id}
              onClick={() => { setRisk(tab.id); setLimit(50); }}
              className="seg-item"
            >
              {tab.label} <span className="ml-1 text-xs tabular-nums opacity-75">{matching.filter((r) => hasRisk(r, tab.id)).length.toLocaleString()}</span>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex min-h-[30px] cursor-pointer items-center gap-2 text-[13px] text-muted">
            <input type="checkbox" checked={onlyLive} onChange={(e) => setOnlyLive(e.target.checked)} />
            Live only
          </label>
          <div className="relative w-56">
            <Icon name="search" size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-dim" />
            <input
              type="search"
              aria-label="Search results by IP or subdomain"
              value={query}
              onChange={(e) => { setQuery(e.target.value); setLimit(50); }}
              placeholder="IP or subdomain"
              className="field field-sm pl-8"
            />
          </div>
        </div>
      </div>

      {hasAssign && selected.size > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-2 rounded-2xl border border-accent/35 bg-accent/10 px-3 py-2">
          <span className="mr-1 text-[13px] font-medium text-accent">{selected.size} selected</span>
          <select
            defaultValue=""
            disabled={bulkBusy}
            aria-label="Move the selected results to a group"
            onChange={(e) => {
              const rows = shown.filter((r) => selected.has(rowKey(r)));
              bulkAssign(e.target.value, rows);
              e.target.value = "";
            }}
            className="field field-sm w-auto max-w-full"
          >
            <option value="">{bulkBusy ? "Moving…" : "Move to group…"}</option>
            {assignTargets!.map((g) => (
              <option key={g.id} value={g.id}>{g.name}</option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => deleteRows(shown.filter((r) => selected.has(rowKey(r))))}
            disabled={bulkBusy}
            className="btn btn-sm btn-danger"
          >
            <Icon name="trash" size={14} /> Delete selected
          </button>
          <button type="button" onClick={() => setSelected(new Set())} className="btn btn-sm btn-ghost">Clear</button>
        </div>
      )}

      {shown.length === 0 ? (
        <p className="py-10 text-center text-sm text-muted">Nothing here matches these filters.</p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[980px] text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr>
                {hasAssign && (
                  <th className="w-8 py-2 pr-3">
                    <input
                      type="checkbox"
                      aria-label="Select all shown results"
                      checked={allSelected}
                      onChange={(e) => setSelected(e.target.checked ? new Set(shown.map(rowKey)) : new Set())}
                    />
                  </th>
                )}
                <th className="py-2 pr-4 font-normal">Risk</th>
                <th className="py-2 pr-4 font-normal">Subdomain</th>
                <th className="py-2 pr-4 font-normal">IP</th>
                <th className="py-2 pr-4 font-normal">CDN</th>
                <th className="py-2 pr-4 font-normal">Open ports</th>
                <th className="py-2 pr-4 font-normal">Tech</th>
                <th className="py-2 pr-4 font-normal">Worst findings</th>
                {hasAssign && <th className="py-2 font-normal">Group</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {shown.map((r) => {
                const key = rowKey(r);
                return (
                  <tr key={key} onClick={() => setModalRow(r)} className="cursor-pointer align-top transition-colors hover:bg-tint">
                    {hasAssign && (
                      <td className="py-3 pr-3" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" aria-label={`Select ${r.subdomain}`} checked={selected.has(key)} onChange={() => toggle(key)} />
                      </td>
                    )}
                    <td className="py-3 pr-4">{r.risk === null ? <None /> : <RiskBadge score={r.risk} />}</td>
                    <td className="min-w-[210px] max-w-[300px] py-3 pr-4">
                      {/* The whole row opens the details; this button does the same from the keyboard. */}
                      <button type="button" className="break-all text-left font-mono hover:text-accent">{r.subdomain}</button>
                      {r.title && <p className="mt-0.5 break-words text-xs text-muted">{r.title}</p>}
                    </td>
                    <td className="whitespace-nowrap py-3 pr-4 font-mono text-muted">{r.ip ?? <None />}</td>
                    <td className="py-3 pr-4">{r.cloudflare ? "Cloudflare" : r.cdn ?? <None />}</td>
                    <td className="max-w-[190px] py-3 pr-4">
                      {r.ports.length === 0 ? <None /> : (
                        <Few items={r.ports} max={6} render={(p) => (
                          <span key={`${p.port}-${p.protocol}`} title={[p.service, p.version].filter(Boolean).join(" ")} className="font-mono">
                            {p.port}{p.service && <span className="text-xs text-muted-dim">/{p.service}</span>}
                          </span>
                        )} />
                      )}
                    </td>
                    <td className="max-w-[180px] py-3 pr-4 text-muted">
                      {r.tech.length === 0 ? <None /> : <Few items={r.tech} max={4} render={(t) => <span key={t} className="break-all">{t}</span>} />}
                    </td>
                    <td className="py-3 pr-4">
                      {r.findings.length === 0 ? <None /> : (
                        <ul className="flex flex-col gap-1.5">
                          {r.findings.slice(0, 3).map((f, i) => (
                            <li key={i} className="flex items-start gap-2">
                              <SeverityBadge value={f.severity} />
                              <span className="line-clamp-1 min-w-0 break-all text-xs leading-5">{f.cve ?? f.title}</span>
                            </li>
                          ))}
                          {r.findings.length > 3 && (
                            <li><button type="button" className="text-xs text-accent hover:underline">{r.findings.length - 3} more</button></li>
                          )}
                        </ul>
                      )}
                    </td>
                    {hasAssign && (
                      <td className="py-2.5" onClick={(e) => e.stopPropagation()}>
                        <select
                          defaultValue=""
                          disabled={assigning === (r.subId ?? r.hostId ?? "")}
                          aria-label={`Move ${r.subdomain} to a group`}
                          onChange={(e) => { assign(r, e.target.value); e.target.value = ""; }}
                          className="field field-sm w-28"
                        >
                          <option value="">Move to…</option>
                          {assignTargets!.map((g) => (
                            <option key={g.id} value={g.id}>{g.name}</option>
                          ))}
                        </select>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {(filtered.length > limit || (onLoadMore && filtered.length <= limit)) && (
        <button
          type="button"
          onClick={() => {
            if (filtered.length > limit) setLimit((l) => l + 50);
            else onLoadMore?.();
          }}
          className="btn mx-auto mt-4 flex"
        >
          {filtered.length > limit ? `Load more (${(filtered.length - limit).toLocaleString()} left)` : "Load more"}
        </button>
      )}

      {modalRow && <HostCardModal row={modalRow} onClose={() => setModalRow(null)} />}
    </Card>
  );
}

const None = () => <span className="text-muted-dim">—</span>;

/** The first few items in a table cell; the popup lists them all. */
function Few<T>({ items, max, render }: { items: T[]; max: number; render: (item: T) => ReactNode }) {
  return (
    <span className="flex flex-wrap gap-x-2.5 gap-y-1">
      {items.slice(0, max).map(render)}
      {items.length > max && <span className="text-xs text-muted-dim">+{items.length - max}</span>}
    </span>
  );
}

function RiskBadge({ score }: { score: number }) {
  return (
    <span className={`badge min-w-9 justify-center tabular-nums ${SEVERITY_CHIP[riskWord(score)]}`} title="Risk out of 100, from ports, CVEs and findings">
      {score}
    </span>
  );
}

function Detail({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="mt-1 break-words text-[13px]">{children}</dd>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-border pt-5">
      <h3 className="mb-2.5 text-[13px] font-medium">{title}</h3>
      {children}
    </section>
  );
}

// Popup host card: opens when a result row is clicked. Ports, tech and findings
// (grouped by severity) for one IP/subdomain, with Esc / click-outside to close.
function HostCardModal({ row, onClose }: { row: Row; onClose: () => void }) {
  const grouped = SEVERITIES
    .map((severity) => ({ severity, items: row.findings.filter((f) => f.severity === severity) }))
    .filter((group) => group.items.length);
  const cdn = row.cloudflare ? "Cloudflare" : row.cdn;

  return (
    <Modal onClose={onClose} ariaLabel={`Host detail for ${row.subdomain}`}>
      <div className="flex items-start justify-between gap-4 border-b border-border p-5">
        <div className="min-w-0">
          <h2 className="break-all font-mono text-lg font-medium leading-tight">{row.subdomain}</h2>
          <p className="mt-1 break-words text-xs text-muted">
            <span className="font-mono">{row.ip ?? "No IP"}</span>{row.title ? ` · ${row.title}` : ""}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            {row.host?.status && <span className="badge text-foreground">{row.host.status}</span>}
            {cdn && <span className="badge">CDN: {cdn}</span>}
            {row.host?.waf && <span className="badge">WAF: {row.host.waf}</span>}
            {grouped.map((group) => (
              <span key={group.severity} className={`badge ${SEVERITY_CHIP[group.severity]}`}>{group.items.length} {group.severity}</span>
            ))}
          </div>
        </div>
        <div className="flex shrink-0 items-start gap-4">
          {row.risk !== null && (
            <div className="text-right" title="Risk out of 100">
              <p className="numeral text-[32px]">{row.risk}</p>
              <p className="mt-1 text-xs text-muted">Risk</p>
            </div>
          )}
          <button type="button" onClick={onClose} aria-label="Close" title="Close (Esc)" className="btn btn-icon"><Icon name="x" size={16} /></button>
        </div>
      </div>

      <div className="max-h-[70vh] space-y-5 overflow-y-auto p-5">
        <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <Detail label="Operating system">{row.host?.os_guess ?? "—"}</Detail>
          <Detail label="Hostname"><span className="break-all font-mono">{row.host?.hostname ?? "—"}</span></Detail>
          <Detail label="Network (ASN)">{row.host?.asn ?? "—"}</Detail>
          <Detail label="Last scanned">{row.host?.last_scanned ? <LocalTime value={row.host.last_scanned} show="date" /> : "—"}</Detail>
        </dl>

        <Section title={`Open ports (${row.ports.length})`}>
          {row.ports.length > 0 ? (
            <ul className="grid gap-x-6 text-[13px] sm:grid-cols-2">
              {row.ports.map((p) => (
                <li key={`${p.port}-${p.protocol}`} className="flex items-baseline gap-3 border-b border-border py-2">
                  <span className="w-20 shrink-0 font-mono font-medium">{p.port}<span className="text-muted-dim">/{p.protocol}</span></span>
                  <span>{p.service ?? "Unknown"}</span>
                  <span className="ml-auto min-w-0 truncate text-xs text-muted" title={p.version ?? undefined}>{p.version ?? ""}</span>
                </li>
              ))}
            </ul>
          ) : cdn ? (
            <div className="rounded-2xl border border-warning/35 bg-warning/10 p-3.5 text-[13px] leading-relaxed">
              <p className="font-medium text-warning">
                Ports were not scanned: this host is behind {row.cdn ?? "a CDN"}
                {(row.host?.origin_ips?.length ?? 0) === 0 ? " and its real server was not found" : ""}.
              </p>
              <p className="mt-1.5 text-xs text-muted">
                The scanner only sees the CDN’s address, so a port scan would test {row.cloudflare ? "Cloudflare" : "the CDN"} and
                not the target’s own server. Ports and services are left out on purpose.
              </p>
              <p className="mt-1.5 text-xs text-muted">
                A browser extension such as Wappalyzer may list more technology. It reads the page your browser loaded after
                the CDN check, which the scanner cannot reach.
              </p>
            </div>
          ) : (
            <p className="text-[13px] text-muted">None found.</p>
          )}
        </Section>

        <Section title="Technology">
          {row.tech.length === 0 ? (
            <p className="text-[13px] text-muted">None found.</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {row.tech.map((t) => <span key={t} className="badge text-foreground">{t}</span>)}
            </div>
          )}
        </Section>

        <Section title={`Findings (${row.findings.length})`}>
          {row.findings.length === 0 ? (
            <p className="text-[13px] text-muted">None found.</p>
          ) : (
            <div className="space-y-4">
              {grouped.map((group) => (
                <div key={group.severity}>
                  <p className="flex items-center gap-2 text-xs text-muted"><SeverityBadge value={group.severity} /> {group.items.length}</p>
                  <ul className="mt-1.5 divide-y divide-border">
                    {group.items.map((f, i) => (
                      <li key={i} className="flex flex-wrap items-baseline gap-x-3 py-2 text-[13px]">
                        {f.cve && <span className="shrink-0 font-mono text-xs text-accent">{f.cve}</span>}
                        <span className="min-w-0 flex-1 break-words">{f.title}</span>
                        {f.source && <span className="shrink-0 text-xs text-muted-dim">{f.source}</span>}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </Section>

        {row.host?.notes && (
          <Section title="Notes">
            <p className="break-words text-[13px] text-muted">{row.host.notes}</p>
          </Section>
        )}
      </div>
    </Modal>
  );
}
