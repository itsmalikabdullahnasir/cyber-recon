import { SeverityBadge } from "@/components/SeverityBadge";
import { STAGE_LABELS } from "@/lib/stages";
import { COMMON_PORTS, type Finding, type Host, type Subdomain } from "@/lib/types";

export type ScanDetails = { hosts: Host[]; subs: Subdomain[]; finds: Finding[] };

const STAGE_DOT: Record<string, string> = {
  done: "bg-success",
  running: "bg-warning animate-pulse",
  refused: "bg-danger",
  skipped: "bg-muted-dim",
  failed: "bg-danger",
};

export function StageDot({ status }: { status: string }) {
  return <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${STAGE_DOT[status] ?? "bg-muted-dim"}`} />;
}

/** The most informative count in a stage's payload. */
export function stageCount(stage: Record<string, unknown>): number | undefined {
  for (const key of ["found", "findings", "count", "live", "scanned", "done"]) {
    if (typeof stage[key] === "number") return stage[key] as number;
  }
  return undefined;
}

function formatStageValue(v: unknown): string {
  if (Array.isArray(v)) return v.length ? v.map((x) => String(x)).join(", ") : "none";
  if (v === null || v === undefined) return "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** What one stage reported, then the results this scan has from it. */
export function StageBody({ name, stage, details, loading }: { name: string; stage: Record<string, unknown>; details: ScanDetails | null; loading: boolean }) {
  const meta = Object.entries(stage).filter(([key]) => key !== "status" && key !== "at");
  return (
    <>
      {meta.length > 0 && (
        <dl className="mb-2.5 flex flex-wrap gap-x-4 gap-y-1 border-b border-border pb-2.5">
          {meta.map(([key, value]) => (
            <div key={key} className="flex min-w-0 gap-1">
              <dt className="shrink-0 text-muted first-letter:uppercase">{key.replace(/_/g, " ")}</dt>
              <dd className="min-w-0 break-words">{formatStageValue(value)}</dd>
            </div>
          ))}
        </dl>
      )}
      {loading ? <Note>Loading results…</Note> : details ? <StageResults name={name} data={details} /> : <Note>No results loaded.</Note>}
    </>
  );
}

function Note({ children }: { children: string }) {
  return <p className="text-muted">{children}</p>;
}

// Which finding `source` values belong to which module/stage.
const STAGE_FINDING_SOURCES: Record<string, string[]> = {
  cve: ["cve-local"],
  origin: ["origin"],
  testssl: ["testssl"],
  dirs: ["feroxbuster"],
  nuclei: ["nuclei"],
  nikto: ["nikto"],
  web_headers: ["web-headers"],
  email_dns: ["email-dns"],
  wayback: ["wayback"],
  subdomain_takeover: ["takeover"],
  exposure: ["exposure"],
  api_discovery: ["api-discovery"],
};

function StageResults({ name, data }: { name: string; data: ScanDetails }) {
  if (name === "nmap") return <PortResults hosts={data.hosts} />;

  if (name === "subfinder" || name === "dnsx") {
    if (!data.subs.length) return <Note>No subdomains recorded.</Note>;
    return (
      <ul className="flex flex-col gap-1">
        {data.subs.slice(0, 80).map((sub) => (
          <li key={sub.id} className="flex gap-3">
            <span className="min-w-0 flex-1 truncate font-mono">{sub.name}</span>
            {sub.is_cdn && <span className="shrink-0 text-warning">CDN</span>}
            <span className="shrink-0 font-mono text-muted">{sub.ip ?? sub.resolved_ips?.join(", ") ?? "—"}</span>
          </li>
        ))}
      </ul>
    );
  }

  if (name === "httpx" || name === "fingerprint") {
    const withHttp = data.subs.filter((sub) => sub.http_status || sub.url);
    const list = withHttp.length ? withHttp : data.subs;
    if (!list.length) return <Note>No HTTP data recorded.</Note>;
    return (
      <ul className="flex flex-col gap-1.5">
        {list.slice(0, 60).map((sub) => {
          const waf = name === "fingerprint" ? data.hosts.find((host) => host.ip === sub.ip)?.waf : null;
          const line = [sub.webserver && `Server ${sub.webserver}`, sub.tech?.join(", "), waf && `WAF ${waf}`].filter(Boolean).join(" · ");
          return (
            <li key={sub.id}>
              <div className="flex gap-3">
                <span className="min-w-0 flex-1 truncate font-mono">{sub.url ?? sub.name}</span>
                {sub.http_status ? <span className="shrink-0 text-accent">{sub.http_status}</span> : null}
              </div>
              {line && <p className="text-muted">{line}</p>}
            </li>
          );
        })}
      </ul>
    );
  }

  const sources = STAGE_FINDING_SOURCES[name];
  if (!sources) return <Note>{`${STAGE_LABELS[name] ?? "This step"} has no separate result list.`}</Note>;
  const items = data.finds.filter((finding) => sources.includes(finding.source ?? ""));
  if (!items.length) return <Note>No findings from this step.</Note>;
  return (
    <ul className="flex flex-col divide-y divide-border">
      {items.slice(0, 60).map((finding) => (
        <li key={finding.id} className="flex items-start gap-2.5 py-2 first:pt-0 last:pb-0">
          <SeverityBadge value={finding.severity} />
          <div className="min-w-0 flex-1">
            <p>{finding.title}</p>
            {finding.affected_url && <p className="break-all font-mono text-[11px] text-muted">{finding.affected_url}</p>}
            {finding.cve_id && (
              <p className="text-accent">
                {finding.cve_id}
                {typeof finding.cvss === "number" ? ` · CVSS ${finding.cvss}` : ""}
              </p>
            )}
          </div>
        </li>
      ))}
    </ul>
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
                  <span className="w-24 shrink-0">{COMMON_PORTS[port.port] ?? port.service ?? "?"}</span>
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
