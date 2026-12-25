"use client";

import { useState, type KeyboardEvent, type ReactNode } from "react";
import Link from "next/link";
import type { Target, TargetStats, TargetStatus, Host, Finding, Subdomain, ScopeEntry, Scan, WebScreenshot } from "@/lib/types";
import { STATUS_COLORS, TARGET_STATUSES } from "@/lib/types";
import { SEVERITY_CHIP } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import { categoryIcon } from "@/components/ui/category";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { LocalTime } from "@/components/LocalTime";
import { RiskBar, highestLikelihood } from "@/components/RiskBar";
import { VisualHistory } from "@/components/VisualHistory";
import { ScopeManager } from "@/components/ScopeManager";
import { ScanLauncher } from "@/components/ScanLauncher";
import { ReconResults } from "@/components/ReconResults";
import { LikelihoodBadge } from "@/components/LikelihoodBadge";
import { HostsTab } from "@/components/HostsTab";
import { FindingsTab } from "@/components/FindingsTab";
import { NotesTab } from "@/components/NotesTab";
import { SubdomainsTab } from "@/components/SubdomainsTab";
import { ShodanPanel } from "@/components/ShodanPanel";
import { CVSSCalculator } from "@/components/CVSSCalculator";
import { ReportActions } from "@/components/ReportActions";
import {
  WhoisPanel, DnsPanel, GeoPanel, SslPanel, ThreatPanel,
  ReputationPanel, CategorizationPanel, AvailabilityPanel,
  VpnPanel, EmailPanel, ScreenshotPanel,
} from "@/components/ReconPanels";
import {
  SecurityHeadersPanel, CorsPanel, WafPanel,
  MethodsPanel, CookiesPanel, TlsPanel,
} from "@/components/SecurityScanner";
import {
  BgpPanel, CdnPanel, NetblocksPanel, HistoryPanel,
} from "@/components/InfraLookup";

type Tab = "overview" | "hosts" | "findings" | "subdomains" | "scans" | "notes" | "assets" | "shodan" | "security" | "recon" | "infra" | "cvss";
type TabItem = { id: Tab; label: string; icon?: IconName; count?: number };

/** One-off lookups. They sit in their own quieter row after the main tabs. */
const TOOLS: TabItem[] = [
  { id: "assets", label: "Asset view" },
  { id: "shodan", label: "Shodan" },
  { id: "security", label: "Security" },
  { id: "recon", label: "Recon" },
  { id: "infra", label: "Infra" },
  { id: "cvss", label: "CVSS" },
];

export function TargetDetailClient({
  target, stats, hosts, findings, subdomains, subdomainCount, scopeEntries, scans, screenshots,
}: {
  target: Target; stats: TargetStats | null; hosts: Host[]; findings: Finding[]; subdomains: Subdomain[];
  subdomainCount: number;
  scopeEntries: ScopeEntry[]; scans: Scan[]; screenshots: WebScreenshot[];
}) {
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<TargetStatus>(target.status);
  const [statusError, setStatusError] = useState<string | null>(null);

  async function moveTo(next: TargetStatus) {
    if (next === status) return;
    const previous = status;
    setStatus(next);
    setStatusError(null);
    const { error } = await createClient().from("targets").update({ status: next }).eq("id", target.id);
    if (error) {
      setStatus(previous);
      setStatusError(`Could not change the stage: ${error.message}`);
    }
  }

  function openTab(next: Tab) {
    setTab(next);
    document.getElementById(`tab-${next}`)?.focus();
  }

  const targetDomain = target.domain?.trim() ?? "";
  const webTarget = targetDomain
    ? /^https?:\/\//i.test(targetDomain) ? targetDomain : `https://${targetDomain}`
    : "";
  const firstIp = hosts[0]?.ip || "";

  const hostTotal = stats?.hosts ?? hosts.length;
  const findingTotal = stats?.findings ?? findings.length;

  const mainTabs: TabItem[] = [
    { id: "overview", label: "Overview", icon: "bars" },
    { id: "hosts", label: "Hosts", icon: "server", count: hostTotal },
    { id: "findings", label: "Findings", icon: "findings", count: findingTotal },
    { id: "subdomains", label: "Subdomains", icon: "globe", count: subdomainCount },
    { id: "scans", label: "Scans", icon: "scan" },
    { id: "notes", label: "Notes", icon: "note" },
  ];

  return (
    <div className="flex flex-col gap-4">
      <TargetHeader target={target} status={status} statusError={statusError} onMove={(next) => void moveTo(next)} />

      <div className="card flex flex-wrap items-center justify-between gap-x-6 gap-y-2 p-2">
        <TabList label="Target sections" items={mainTabs} current={tab} onOpen={openTab} className="grid w-full grid-cols-3 gap-1 sm:flex sm:w-auto sm:flex-wrap" />
        <div className="flex w-full flex-wrap items-center gap-x-1 border-t border-border pt-2 sm:w-auto sm:border-0 sm:pt-0">
          <span className="px-3 text-xs text-muted-dim max-sm:pb-1">Tools</span>
          <TabList label="Tools" items={TOOLS} current={tab} onOpen={openTab} className="flex flex-wrap gap-1" />
        </div>
      </div>

      <div role="tabpanel" id="target-panel" aria-labelledby={`tab-${tab}`} className="min-w-0">
        {tab === "overview" && (
          <Overview
            description={target.description} stats={stats} hostTotal={hostTotal} findingTotal={findingTotal}
            subdomainCount={subdomainCount} screenshots={screenshots} onOpen={openTab}
          />
        )}
        {tab === "hosts" && <HostsTab targetId={target.id} hosts={hosts} total={hostTotal} />}
        {tab === "findings" && <FindingsTab targetId={target.id} hosts={hosts} findings={findings} total={findingTotal} />}
        {tab === "subdomains" && <SubdomainsTab targetId={target.id} subdomains={subdomains} totalCount={subdomainCount} />}
        {tab === "notes" && <NotesTab target={target} />}

        {tab === "scans" && (
          <div className="flex flex-col gap-4">
            <p className="px-1 text-sm text-muted">
              Scans run on your Oracle VM: subdomains, DNS, HTTP probe, port scan, CVE match and vulnerability templates.
              Active stages only run against authorized scope.
            </p>
            <ScopeManager targetId={target.id} entries={scopeEntries} />
            <ScanLauncher
              targetId={target.id}
              domain={target.domain}
              inScope={target.scope === "In Scope"}
              scopeEntries={scopeEntries}
              initialScans={scans}
            />
            <ReconResults subdomains={subdomains} hosts={hosts} findings={findings} />
          </div>
        )}

        {tab === "assets" && <AssetView target={target} hosts={hosts} hostTotal={hostTotal} findings={findings} scans={scans} />}
        {tab === "shodan" && <ShodanPanel targetId={target.id} targetName={target.name} />}
        {tab === "cvss" && <CVSSCalculator />}

        {tab === "security" && (
          <ToolGrid intro="Checks how the site is set up: security headers, CORS, firewall, TLS, HTTP methods and cookies.">
            <SecurityHeadersPanel defaultTarget={webTarget} />
            <CorsPanel defaultTarget={webTarget} />
            <WafPanel defaultTarget={webTarget} />
            <TlsPanel defaultTarget={webTarget} />
            <MethodsPanel defaultTarget={webTarget} />
            <CookiesPanel defaultTarget={webTarget} />
          </ToolGrid>
        )}

        {tab === "recon" && (
          <ToolGrid intro="Looks up public records about the domain and its first host. Powered by WhoisXML API.">
            <WhoisPanel defaultTarget={targetDomain} />
            <DnsPanel defaultTarget={targetDomain} />
            <SslPanel defaultTarget={targetDomain} />
            <ReputationPanel defaultTarget={targetDomain} />
            <CategorizationPanel defaultTarget={targetDomain} />
            <AvailabilityPanel defaultTarget={targetDomain} />
            <GeoPanel defaultTarget={firstIp} />
            <ThreatPanel defaultTarget={firstIp} />
            <VpnPanel defaultTarget={firstIp} />
            <EmailPanel />
            <ScreenshotPanel defaultTarget={webTarget} />
          </ToolGrid>
        )}

        {tab === "infra" && (
          <ToolGrid intro="Shows the network behind the target: BGP and ASN, CDN, netblocks and domain history.">
            <BgpPanel defaultTarget={firstIp} />
            <CdnPanel defaultTarget={targetDomain} />
            <NetblocksPanel defaultTarget={firstIp} />
            <HistoryPanel defaultTarget={targetDomain} />
          </ToolGrid>
        )}
      </div>
    </div>
  );
}

function TargetHeader({ target, status, statusError, onMove }: {
  target: Target; status: TargetStatus; statusError: string | null; onMove: (next: TargetStatus) => void;
}) {
  const outOfScope = target.scope === "Out of Scope";
  return (
    <Card glow order={0} className="max-sm:p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-5">
        <div className="flex min-w-0 items-start gap-4">
          <span className="chip h-12 w-12" role="img" aria-label={target.category} title={target.category}>
            <Icon name={categoryIcon(target.category)} size={22} />
          </span>
          <div className="min-w-0">
            <h1 className="font-display text-[26px] leading-tight tracking-tight [overflow-wrap:anywhere] sm:text-[32px]">{target.name}</h1>
            {(target.domain || target.ip_range) && (
              <p className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 font-mono text-[13px] text-muted [overflow-wrap:anywhere]">
                {target.domain && <span>{target.domain}</span>}
                {target.ip_range && <span>{target.ip_range}</span>}
              </p>
            )}
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className={`badge ${STATUS_COLORS[status] ?? ""}`}>{status}</span>
              <span className={`badge ${outOfScope ? "border-danger/45 bg-danger/12 text-danger" : "border-success/40 bg-success/10 text-success"}`}>
                {outOfScope ? "Out of scope" : "In scope"}
              </span>
              {target.priority !== "None" && <span className={`badge ${SEVERITY_CHIP[target.priority]}`}>{target.priority} priority</span>}
              {target.methodology && <span className="badge">{target.methodology}</span>}
              {target.owner && <span className="text-xs text-muted">Owner: {target.owner}</span>}
            </div>
          </div>
        </div>
        <ReportActions target={target} />
      </div>

      <div className="mt-6 border-t border-border pt-4">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h2 className="text-[13px] font-medium">Pentest workflow</h2>
          <p className="text-xs text-muted">Click a stage to move this target</p>
        </div>
        <StageSteps status={status} onMove={onMove} />
        {statusError && <p role="alert" className="mt-3 text-xs text-danger">{statusError}</p>}
      </div>
    </Card>
  );
}

function StageSteps({ status, onMove }: { status: TargetStatus; onMove: (next: TargetStatus) => void }) {
  const current = TARGET_STATUSES.indexOf(status);
  return (
    <ol className="mt-3 flex">
      {TARGET_STATUSES.map((stage, i) => {
        const isCurrent = i === current;
        const finished = i < current || (isCurrent && stage === "Done");
        return (
          <li key={stage} className="relative flex-1">
            {i > 0 && (
              <span aria-hidden className={`absolute left-[calc(-50%+22px)] right-[calc(50%+22px)] top-[19px] h-0.5 rounded-full ${i <= current ? "bg-accent" : "bg-tint-strong"}`} />
            )}
            <button
              type="button"
              aria-pressed={isCurrent}
              onClick={() => onMove(stage)}
              className="group flex w-full flex-col items-center gap-2 rounded-xl py-1.5"
            >
              <span
                aria-hidden
                className={`flex h-7 w-7 items-center justify-center rounded-full border text-xs font-medium transition-colors ${
                  finished ? "border-accent bg-accent text-on-accent"
                    : isCurrent ? "border-accent bg-accent/15 text-accent ring-4 ring-accent/15"
                      : "border-border-strong text-muted group-hover:border-accent group-hover:text-accent"
                }`}
              >
                {finished ? <Icon name="check" size={14} strokeWidth={2.4} /> : i + 1}
              </span>
              <span className={`text-center text-xs leading-tight group-hover:text-foreground ${isCurrent ? "font-medium text-foreground" : "text-muted"}`}>{stage}</span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

/** One row of tabs. Arrow keys, Home and End move between them; only one tab per row is in the Tab order. */
function TabList({ label, items, current, onOpen, className }: {
  label: string; items: TabItem[]; current: Tab; onOpen: (id: Tab) => void; className: string;
}) {
  const reachable = items.some((item) => item.id === current) ? current : items[0].id;

  function onKeyDown(event: KeyboardEvent, index: number) {
    const to = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: items.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    onOpen(items[(to + items.length) % items.length].id);
  }

  return (
    <div role="tablist" aria-label={label} className={className}>
      {items.map((item, index) => {
        const selected = item.id === current;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`tab-${item.id}`}
            aria-selected={selected}
            aria-controls="target-panel"
            tabIndex={item.id === reachable ? 0 : -1}
            data-active={selected}
            onClick={() => onOpen(item.id)}
            onKeyDown={(event) => onKeyDown(event, index)}
            className={`seg-item ${item.icon ? "flex items-center justify-center gap-1.5 max-sm:min-h-[54px] max-sm:flex-col max-sm:gap-1 max-sm:rounded-2xl max-sm:px-1 max-sm:text-xs" : ""}`}
          >
            {item.icon && <Icon name={item.icon} size={16} />}
            <span>
              {item.label}
              {item.count ? <span className="ml-1.5 text-xs font-normal tabular-nums text-muted">{item.count.toLocaleString()}</span> : null}
            </span>
          </button>
        );
      })}
    </div>
  );
}

function Overview({ description, stats, hostTotal, findingTotal, subdomainCount, screenshots, onOpen }: {
  description: string | null; stats: TargetStats | null; hostTotal: number; findingTotal: number;
  subdomainCount: number; screenshots: WebScreenshot[]; onOpen: (id: Tab) => void;
}) {
  const topRisk = highestLikelihood(stats?.likelihood ?? {});
  const count = (value: number | undefined) => (value ?? 0).toLocaleString();
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat icon="server" label="Hosts" value={hostTotal} onOpen={() => onOpen("hosts")}>
          <span className="font-medium text-accent">{count(stats?.live_hosts)}</span> live
        </Stat>
        <Stat icon="findings" label="Findings" value={findingTotal} onOpen={() => onOpen("findings")}>
          <span className="font-medium text-accent">{count(stats?.critical)} critical</span> · {count(stats?.high)} high · {count(stats?.resolved)} closed
        </Stat>
        <Stat icon="globe" label="Subdomains" value={subdomainCount} onOpen={() => onOpen("subdomains")}>names found so far</Stat>
        <Stat icon="gauge" label="Risk score" value={stats?.risk_score ?? 0} badge={topRisk && <LikelihoodBadge value={topRisk} />}>
          <span className="block pt-1.5" title="Hosts by risk level"><RiskBar counts={stats?.likelihood ?? {}} /></span>
        </Stat>
      </div>
      {description && (
        <Card>
          <CardHeader icon="flag" title="Scope notes" />
          <p className="mt-3 max-w-3xl whitespace-pre-line text-sm leading-relaxed text-muted [overflow-wrap:anywhere]">{description}</p>
        </Card>
      )}
      <VisualHistory rows={screenshots} />
    </div>
  );
}

/** Like the dashboard's StatTile, but the arrow opens a tab on this page. */
function Stat({ icon, label, value, badge, onOpen, children }: {
  icon: IconName; label: string; value: number; badge?: ReactNode; onOpen?: () => void; children: ReactNode;
}) {
  return (
    <section className="card flex min-w-0 flex-col justify-between gap-5 p-4 sm:p-5">
      <div className="flex items-center gap-2 sm:gap-2.5">
        <span className="chip"><Icon name={icon} size={16} /></span>
        <h2 className="card-title min-w-0 flex-1 truncate max-sm:text-[15px]">{label}</h2>
        {onOpen && (
          <button type="button" onClick={onOpen} aria-label={`Open ${label.toLowerCase()}`} className="btn btn-sm btn-icon max-sm:hidden">
            <Icon name="arrow-up-right" size={14} />
          </button>
        )}
      </div>
      <div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <p className="numeral text-[34px] sm:text-[40px]">{value.toLocaleString()}</p>
          {badge}
        </div>
        <div className="mt-2 min-h-4 text-xs text-muted">{children}</div>
      </div>
    </section>
  );
}

function ToolGrid({ intro, children }: { intro: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-4">
      <p className="px-1 text-sm text-muted">{intro}</p>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">{children}</div>
    </div>
  );
}

function AssetView({ target, hosts, hostTotal, findings, scans }: { target: Target; hosts: Host[]; hostTotal: number; findings: Finding[]; scans: Scan[] }) {
  const byHost = Map.groupBy(findings, (finding) => finding.host_id);
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          icon="layers"
          title={<span className="font-mono text-[15px] [overflow-wrap:anywhere]">{target.domain ?? target.name}</span>}
          sub={hostTotal > hosts.length
            ? `The ${hosts.length.toLocaleString()} riskiest of ${hostTotal.toLocaleString()} hosts. Reports include all of them.`
            : "Everything known about each host"}
        />
        {hosts.length === 0 ? (
          <Empty icon="server" className="mt-4" title="No hosts yet">No hosts discovered for this domain yet.</Empty>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[720px] table-fixed text-left text-[13px]">
              <thead className="text-xs text-muted">
                <tr className="[&>th]:pb-2 [&>th]:font-normal">
                  <th scope="col" className="w-[30%]">Host</th>
                  <th scope="col" className="w-[16%]">Open ports</th>
                  <th scope="col" className="w-[20%]">Technologies</th>
                  <th scope="col">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border border-t border-border">
                {hosts.map((host) => {
                  const hostFindings = byHost.get(host.id) ?? [];
                  return (
                    <tr key={host.id} className="align-top [&>td]:break-words [&>td]:py-3 [&>td]:pr-4">
                      <td>
                        <Link href={`/targets/${target.id}/hosts/${host.id}`} className="block font-mono text-accent hover:underline">
                          {host.ip}
                          {host.hostname && <span className="block text-xs text-muted">{host.hostname}</span>}
                        </Link>
                      </td>
                      <td className="font-mono text-xs leading-5 text-muted">{host.open_ports ?? "None recorded"}</td>
                      <td className="text-muted">{host.tech?.join(", ") || host.services || "None recorded"}</td>
                      <td>
                        {hostFindings.length} finding{hostFindings.length === 1 ? "" : "s"}
                        {hostFindings.length > 0 && (
                          <span className="block text-xs text-muted">{hostFindings.slice(0, 3).map((finding) => finding.cve_id ?? finding.title).join(" · ")}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader icon="clock" title="Scan history" sub="The latest 10 scans" />
        {scans.length === 0 ? (
          <Empty icon="scan" className="mt-4" title="No scans recorded">Start one in the Scans tab.</Empty>
        ) : (
          <ul className="mt-2 divide-y divide-border">
            {scans.map((scan) => (
              <li key={scan.id} className="flex items-center gap-3 py-2.5">
                <ScanStatusIcon status={scan.status} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-mono text-[13px]">{scan.input}</span>
                  <span className="block text-xs capitalize text-muted">{scan.status}</span>
                </span>
                <span className="shrink-0 text-xs text-muted-dim"><LocalTime value={scan.created_at} /></span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
