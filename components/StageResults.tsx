"use client";

import { useEffect, useState } from "react";
import { titleOf } from "@/components/findings/parts";
import { SeverityBadge } from "@/components/SeverityBadge";
import { CertificateText } from "@/components/SubdomainsTab";
import { Icon, Spinner, type IconName } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import { COMMON_PORTS, SEVERITY_ORDER, type Endpoint, type Finding, type Host, type Scan, type Subdomain } from "@/lib/types";

export type ScanDetails = {
  hosts: Host[]; subs: Subdomain[]; finds: Finding[]; endpoints: Endpoint[];
  // A kind is "capped" when it filled the row limit, so there are more than we read. The
  // count for it is then a floor ("1,000+"), and the full set lives on the target page.
  capped: { hosts: boolean; subs: boolean; finds: boolean; endpoints: boolean };
};

/** The most rows read per kind. The endpoints come worst-first (highest interest), so a cap
 *  keeps the few worth looking at, not a random thousand. */
const LIMIT = 1000;
const SHOWN = 60;

async function loadScanDetails(scanId: string): Promise<ScanDetails> {
  const supabase = createClient();
  const [hosts, subs, finds, endpoints] = await Promise.all([
    supabase.from("hosts").select("*").eq("scan_id", scanId).order("risk_score", { ascending: false, nullsFirst: false }).limit(LIMIT),
    supabase.from("subdomains").select("*").eq("scan_id", scanId).order("name").limit(LIMIT),
    supabase.from("findings").select("*").eq("scan_id", scanId).order("severity", { ascending: false }).limit(LIMIT),
    supabase.from("endpoints").select("*").eq("scan_id", scanId).order("interest", { ascending: false }).order("url").limit(LIMIT),
  ]);
  const failed = hosts.error ?? subs.error ?? finds.error ?? endpoints.error;
  if (failed) throw new Error(failed.message);
  const rows = { hosts: hosts.data ?? [], subs: subs.data ?? [], finds: finds.data ?? [], endpoints: endpoints.data ?? [] };
  return { ...rows, capped: { hosts: rows.hosts.length >= LIMIT, subs: rows.subs.length >= LIMIT, finds: rows.finds.length >= LIMIT, endpoints: rows.endpoints.length >= LIMIT } };
}

export type LoadedDetails = { details: ScanDetails | null; error: string | null; retry: () => void };

/** This scan's results, loaded once wanted and again each time another check finishes. */
export function useScanDetails(scan: Scan, wanted: boolean): LoadedDetails {
  const [details, setDetails] = useState<ScanDetails | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const progress = `${scan.status} ${scan.completed_stages ?? Object.values(scan.stages ?? {}).filter((stage) => stage.status !== "running").length}`;
  useEffect(() => {
    if (!wanted) return;
    let active = true;
    loadScanDetails(scan.id).then(
      (loaded) => { if (active) { setDetails(loaded); setError(null); } },
      (caught) => { if (active) setError(caught instanceof Error ? caught.message : "unknown error"); },
    );
    return () => {
      active = false;
    };
  }, [scan.id, wanted, progress, tick]);
  return { details, error, retry: () => setTick((value) => value + 1) };
}

/** The worker's word for a check's state, as people say it. */
export const STAGE_STATUS: Record<string, { label: string; className: string; icon: IconName | "spinner"; tint: string }> = {
  waiting: { label: "Waiting", className: "text-muted", icon: "clock", tint: "text-muted-dim" },
  unused: { label: "Did not run", className: "text-muted", icon: "minus", tint: "text-muted-dim" },
  done: { label: "Done", className: "text-muted", icon: "circle-check", tint: "text-success" },
  running: { label: "Running", className: "text-warning", icon: "spinner", tint: "text-warning" },
  failed: { label: "Failed", className: "text-danger", icon: "circle-x", tint: "text-danger" },
  stopped: { label: "Did not finish", className: "text-danger", icon: "circle-stop", tint: "text-danger" },
  skipped: { label: "Skipped", className: "text-muted", icon: "skip", tint: "text-muted-dim" },
  refused: { label: "Not allowed", className: "text-warning", icon: "ban", tint: "text-warning" },
};
export const stageStatus = (status: string | undefined) => STAGE_STATUS[status ?? ""] ?? { label: status ?? "Unknown", className: "text-muted", icon: "info" as const, tint: "text-muted-dim" };

/** How a check went, as one small icon. */
export function StageMark({ status }: { status: string }) {
  const { icon, tint } = stageStatus(status);
  return icon === "spinner" ? <Spinner size={15} className={tint} /> : <Icon name={icon} size={15} strokeWidth={2} className={tint} />;
}

/** The most informative count in a stage's payload. Used only as a fallback before
 *  the scan's results have loaded; once they have, stageSummary counts the real rows. */
export function stageCount(stage: Record<string, unknown>): number | undefined {
  for (const key of ["found", "findings", "count", "live", "scanned", "done"]) {
    if (typeof stage[key] === "number") return stage[key] as number;
  }
  return undefined;
}

const plural = (n: number, one: string, atLeast = false) => `${n.toLocaleString()}${atLeast ? "+" : ""} ${n === 1 && !atLeast ? one : one + "s"}`;

/** The one-line count for a check's collapsed row. It counts exactly what the dropdown
 *  lists -- pages for the page-finders, names for the name-finders, ports, certificates
 *  or findings -- so the summary never says "1 found" over a list of hundreds. Until the
 *  scan's results have loaded it falls back to the number the worker reported. */
export function stageSummary(name: string, stage: Record<string, unknown>, data: ScanDetails | null): string | null {
  if (name === "change_monitor") return null;
  if (!data) {
    const n = stageCount(stage);
    return n === undefined ? null : `${n.toLocaleString()} found`;
  }
  if (name === "nmap") {
    return plural(data.hosts.reduce((sum, host) => sum + (host.ports?.length ?? 0), 0), "open port", data.capped.hosts);
  }
  if (name === "validator") {
    const n = data.finds.filter((finding) => finding.verification && finding.verification !== "unverified").length;
    return `${n.toLocaleString()}${data.capped.finds ? "+" : ""} ${n === 1 && !data.capped.finds ? "finding" : "findings"} re-checked`;
  }
  const found = findingsOf(name, data.finds).length;
  if (NAME_STAGES.includes(name)) {
    const subs = name === "ipv6" ? data.subs.filter((sub) => sub.ipv6?.length).length : data.subs.length;
    return plural(subs + found, "name", data.capped.subs || data.capped.finds);
  }
  if (name === "httpx" || name === "fingerprint") {
    return plural(data.subs.filter((sub) => sub.http_status || sub.url).length + found, "site", data.capped.subs || data.capped.finds);
  }
  if (name === "tls_cert") {
    return plural(data.subs.filter((sub) => sub.cert).length + found, "certificate", data.capped.subs || data.capped.finds);
  }
  if (ENDPOINT_STAGES.includes(name)) {
    const pages = data.endpoints.filter((endpoint) => endpoint.sources?.some((source) => source.replaceAll("-", "_") === name || (name === "dirs" && source === "feroxbuster"))).length;
    return plural(pages + found, "page", data.capped.endpoints || data.capped.finds);
  }
  return plural(found, "finding", data.capped.finds);
}

function formatStageValue(value: unknown): string {
  if (Array.isArray(value)) return value.length ? value.map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item))).join(", ") : "none";
  if (value === null || value === undefined) return "none";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** The worker's names for what it reports, where the plain name would not explain itself. */
const META_LABEL: Record<string, string> = {
  detail: "Note", skipped_cap: "Left out by the limit", refused_hosts: "Not allowed", errors: "Errors", duration: "Seconds",
};

/** What one stage reported, then the results this scan has from it. */
export function StageBody({ name, stage, loaded: { details, error, retry } }: { name: string; stage: Record<string, unknown>; loaded: LoadedDetails }) {
  const meta = Object.entries(stage).filter(([key]) => key !== "status" && key !== "at");
  return (
    <>
      {meta.length > 0 && (
        <dl className="mb-2.5 flex flex-wrap gap-x-4 gap-y-1 border-b border-border pb-2.5">
          {meta.map(([key, value]) => (
            <div key={key} className="flex min-w-0 max-w-full gap-1">
              <dt className="shrink-0 text-muted first-letter:uppercase">{META_LABEL[key] ?? key.replace(/_/g, " ")}</dt>
              <dd className="min-w-0 break-words">{formatStageValue(value)}</dd>
            </div>
          ))}
        </dl>
      )}
      {error ? (
        <p role="alert" className="flex flex-wrap items-center gap-2 text-danger">Could not load the results: {error} <button type="button" onClick={retry} className="btn btn-sm min-h-10">Try again</button></p>
      ) : details ? <StageResults name={name} data={details} /> : <Note>Loading results</Note>}
    </>
  );
}

function Note({ children }: { children: string }) {
  return <p className="text-muted">{children}</p>;
}
const More = ({ total, shown = SHOWN }: { total: number; shown?: number }) => (total > shown ? <p className="mt-2 text-muted">{(total - shown).toLocaleString()} more are listed on the target page.</p> : null);

/** Checks that find names, addresses or software. Their results are the names themselves. */
const NAME_STAGES = ["subfinder", "ctlogs", "dnsx", "ipv6"];
/** Checks that find pages, next to any findings they report. */
const ENDPOINT_STAGES = ["crawler", "js_surface", "wayback", "dirs", "api_discovery", "api_fuzz", "well_known"];
/** Findings carry the id of their check as `source`, apart from these older names. */
const OTHER_SOURCES: Record<string, string[]> = {
  cve: ["cve-local"],
  dirs: ["feroxbuster"],
  subdomain_takeover: ["takeover"],
  fingerprint: ["whatweb", "wafw00f"],
  httpx: ["http-probe"],
};

/** The findings one check reported. `_` and `-` mean the same in a source. */
function findingsOf(name: string, finds: Finding[]) {
  const sources = new Set([name, ...(OTHER_SOURCES[name] ?? [])].map((source) => source.replaceAll("_", "-")));
  return finds.filter((finding) => sources.has((finding.source ?? "").replaceAll("_", "-")));
}

function StageResults({ name, data }: { name: string; data: ScanDetails }) {
  if (name === "change_monitor") return <Note>{'What it found is under "What changed" on the scan page.'}</Note>;
  if (name === "nmap") return <PortResults hosts={data.hosts} />;
  if (name === "validator") {
    const checked = data.finds.filter((finding) => finding.verification && finding.verification !== "unverified");
    return checked.length ? <FindingList items={checked} verification /> : <Note>No finding of this scan was re-checked.</Note>;
  }
  const found = findingsOf(name, data.finds);
  const list = <Findings items={found} />;
  if (NAME_STAGES.includes(name)) return <>{found.length > 0 && list}<NameList subs={name === "ipv6" ? data.subs.filter((sub) => sub.ipv6?.length) : data.subs} /></>;
  if (name === "httpx" || name === "fingerprint") return <>{found.length > 0 && list}<SiteList data={data} showWaf={name === "fingerprint"} /></>;
  if (name === "tls_cert") return <>{list}<CertificateList subs={data.subs.filter((sub) => sub.cert)} /></>;
  if (ENDPOINT_STAGES.includes(name)) {
    const pages = data.endpoints.filter((endpoint) => endpoint.sources?.some((source) => source.replaceAll("-", "_") === name || (name === "dirs" && source === "feroxbuster")));
    return <>{(found.length > 0 || !pages.length) && list}{pages.length > 0 && <EndpointList items={pages} />}</>;
  }
  return list;
}

function Findings({ items }: { items: Finding[] }) {
  return items.length ? <FindingList items={items} /> : <Note>No findings from this check.</Note>;
}

function FindingList({ items, verification = false }: { items: Finding[]; verification?: boolean }) {
  const sorted = [...items].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  return (
    <>
      <ul className="flex flex-col divide-y divide-border">
        {sorted.slice(0, SHOWN).map((finding) => (
          <li key={finding.id} className="flex items-start gap-2.5 py-2 first:pt-0 last:pb-0">
            <SeverityBadge value={finding.severity} />
            <div className="min-w-0 flex-1">
              <p className="break-words">{titleOf(finding)}</p>
              {finding.affected_url && <p className="break-all font-mono text-[11px] text-muted">{finding.affected_url}</p>}
              {verification && <p className="text-muted">{finding.verification === "confirmed" ? "Seen again" : finding.verification === "not_confirmed" ? "Not seen again" : "No clear answer"}{finding.verification_note ? `: ${finding.verification_note}` : ""}</p>}
              {typeof finding.cvss === "number" && <p className="text-muted">CVSS {finding.cvss}</p>}
            </div>
          </li>
        ))}
      </ul>
      <More total={items.length} />
    </>
  );
}

function NameList({ subs }: { subs: Subdomain[] }) {
  if (!subs.length) return <Note>No names recorded by this scan.</Note>;
  return (
    <>
      <ul className="flex flex-col gap-1">
        {subs.slice(0, SHOWN).map((sub) => (
          <li key={sub.id} className="flex flex-wrap gap-x-3">
            <span className="min-w-0 flex-1 basis-40 break-all font-mono">{sub.name}</span>
            {sub.is_cdn && <span className="shrink-0 text-muted">{sub.cdn_name ?? "CDN"}</span>}
            <span className="min-w-0 break-all font-mono text-muted">{[sub.ip ?? sub.resolved_ips?.join(", "), ...(sub.ipv6 ?? [])].filter(Boolean).join(", ") || "no address"}</span>
          </li>
        ))}
      </ul>
      <More total={subs.length} />
    </>
  );
}

function SiteList({ data, showWaf }: { data: ScanDetails; showWaf: boolean }) {
  const sites = data.subs.filter((sub) => sub.http_status || sub.url);
  if (!sites.length) return <Note>No website answered.</Note>;
  return (
    <>
      <ul className="flex flex-col gap-1.5">
        {sites.slice(0, SHOWN).map((sub) => {
          const waf = showWaf ? data.hosts.find((host) => host.ip === sub.ip)?.waf : null;
          const line = [sub.webserver && `Server ${sub.webserver}`, sub.tech?.join(", "), waf && `Firewall ${waf}`].filter(Boolean).join(" · ");
          return (
            <li key={sub.id}>
              <div className="flex gap-3">
                <span className="min-w-0 flex-1 truncate font-mono">{sub.url ?? sub.name}</span>
                {sub.http_status ? <span className="shrink-0 text-accent">{sub.http_status}</span> : null}
              </div>
              {line && <p className="break-words text-muted">{line}</p>}
            </li>
          );
        })}
      </ul>
      <More total={sites.length} />
    </>
  );
}

function CertificateList({ subs }: { subs: Subdomain[] }) {
  if (!subs.length) return null;
  return (
    <>
      <ul className="mt-2 flex flex-col gap-1">
        {subs.slice(0, SHOWN).map((sub) => (
          <li key={sub.id} className="flex flex-wrap gap-x-3"><span className="min-w-0 flex-1 basis-40 break-all font-mono">{sub.name}</span><span className="text-muted"><CertificateText cert={sub.cert!} /></span></li>
        ))}
      </ul>
      <More total={subs.length} />
    </>
  );
}

function EndpointList({ items }: { items: Endpoint[] }) {
  return (
    <>
      <ul className="mt-2 flex flex-col gap-1">
        {items.slice(0, SHOWN).map((endpoint) => (
          <li key={endpoint.id} className="flex gap-3">
            <span className="min-w-0 flex-1 break-all font-mono">{endpoint.method !== "GET" && `${endpoint.method} `}{endpoint.url}</span>
            <span className="shrink-0 text-muted">{endpoint.kind}</span>
          </li>
        ))}
      </ul>
      <More total={items.length} />
    </>
  );
}

/** Open ports per host, with what each one is normally for. */
function PortResults({ hosts }: { hosts: Host[] }) {
  const open = hosts.filter((host) => (host.ports?.length ?? 0) > 0 || host.open_ports);
  if (!open.length) {
    const behindCdn = hosts.filter((host) => host.is_cdn);
    if (!behindCdn.length) return <Note>No open ports recorded.</Note>;
    return (
      <p className="leading-relaxed text-warning">
        Port scan skipped. {behindCdn[0].cdn_name ?? "A CDN"} sits in front of {behindCdn.length} host{behindCdn.length > 1 ? "s" : ""} and no
        origin IP was found, so a scan would only test the CDN and not the target’s real server.
      </p>
    );
  }
  return (
    <ul className="flex flex-col gap-3">
      {open.map((host) => (
        <li key={host.id}>
          <p className="break-words font-mono font-medium">
            {host.ip}
            {host.hostname ? ` (${host.hostname})` : ""}
            {host.os_guess ? <span className="font-sans font-normal text-muted"> · {host.os_guess}</span> : ""}
          </p>
          {(host.ports?.length ?? 0) > 0 ? (
            <ul className="mt-1 flex flex-col gap-1">
              {(host.ports ?? []).map((port, i) => (
                <li key={i} className="flex gap-3">
                  <span className="w-16 shrink-0 font-mono text-accent">{port.port}/{port.protocol}</span>
                  <span className="w-24 shrink-0">{COMMON_PORTS[port.port] ?? port.service ?? "Unknown"}</span>
                  <span className="min-w-0 flex-1 text-muted">{[port.product, port.version].filter(Boolean).join(" ") || port.service || ""}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-1 text-muted">{host.open_ports}</p>
          )}
        </li>
      ))}
    </ul>
  );
}
