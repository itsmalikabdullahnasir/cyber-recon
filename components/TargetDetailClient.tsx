"use client";

import { useState } from "react";
import Link from "next/link";
import type { Target, TargetStats, TargetStatus, Host, Finding, Subdomain, ScopeEntry, Scan, WebScreenshot } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { LocalTime } from "@/components/LocalTime";
import { RiskBar, highestLikelihood } from "@/components/RiskBar";
import { VisualHistory } from "@/components/VisualHistory";
import { ScopeManager } from "@/components/ScopeManager";
import { ScanLauncher } from "@/components/ScanLauncher";
import { ReconResults } from "@/components/ReconResults";
import { STATUS_COLORS, CATEGORY_ICONS, TARGET_STATUSES } from "@/lib/types";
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

type Tab = "assets" | "hosts" | "findings" | "notes" | "overview" | "subdomains" | "shodan" | "cvss" | "recon" | "security" | "infra" | "vm";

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
  const targetDomain = target.domain?.trim() ?? "";
  const webTarget = targetDomain
    ? /^https?:\/\//i.test(targetDomain) ? targetDomain : `https://${targetDomain}`
    : "";

  const hostTotal = stats?.hosts ?? hosts.length;
  const findingTotal = stats?.findings ?? findings.length;
  const topRisk = highestLikelihood(stats?.likelihood ?? {});

  const tabs: { id: Tab; label: string; icon: string; count?: number }[] = [
    { id: "overview", label: "Overview", icon: "📊" },
    { id: "assets", label: "Asset view", icon: "🧭" },
    { id: "vm", label: "Recon VM", icon: "🛰️" },
    { id: "subdomains", label: "Subdomains", icon: "🌐", count: subdomainCount },
    { id: "hosts", label: "Hosts", icon: "🖥️", count: hostTotal },
    { id: "findings", label: "Findings", icon: "🐛", count: findingTotal },
    { id: "shodan", label: "Shodan", icon: "🔍" },
    { id: "security", label: "Security", icon: "🛡️" },
    { id: "recon", label: "Recon", icon: "🕵️" },
    { id: "infra", label: "Infra", icon: "📡" },
    { id: "cvss", label: "CVSS", icon: "📐" },
    { id: "notes", label: "Notes", icon: "📝" },
  ];

  const currentStageIdx = TARGET_STATUSES.indexOf(status);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-accent/15 to-fuchsia/15 text-2xl shadow-[0_0_20px_rgba(168,85,247,0.15)]">
            {CATEGORY_ICONS[target.category] ?? "📁"}
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight">{target.name}</h1>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
              {target.domain && <span>{target.domain}</span>}
              {target.ip_range && <span className="font-mono">{target.ip_range}</span>}
              {target.owner && <span>Owner: {target.owner}</span>}
              {target.methodology && (
                <span className="rounded-md border border-white/5 bg-white/[0.03] px-1.5 py-0.5">{target.methodology}</span>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded-md border px-2.5 py-0.5 text-[11px] font-medium ${STATUS_COLORS[status] ?? "bg-white/5 text-muted border-white/10"}`}>
            {status}
          </span>
          {target.scope === "Out of Scope" && (
            <span className="rounded-md border border-rose-500/20 bg-rose-500/8 px-2.5 py-0.5 text-[11px] font-medium text-rose-400">⚠ Out of scope</span>
          )}
          {target.priority !== "None" && (
            <span className={`rounded-md border px-2.5 py-0.5 text-[11px] font-medium ${
              target.priority === "Critical" ? "border-rose-500/20 bg-rose-500/8 text-rose-400" :
              target.priority === "High" ? "border-pink-500/20 bg-pink-500/8 text-pink-400" :
              target.priority === "Medium" ? "border-amber-500/20 bg-amber-500/8 text-amber-400" :
              "border-emerald-500/20 bg-emerald-500/8 text-emerald-400"
            }`}>{target.priority} priority</span>
          )}
        </div>
        <ReportActions target={target} />

        <div className="rounded-xl border border-white/5 bg-surface p-4">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Pentest workflow</span>
            <span className="text-[10px] text-muted-dim/60">Click a stage to move this target</span>
          </div>
          <div className="flex items-center gap-1">
            {TARGET_STATUSES.map((stage, i) => {
              const isPast = i < currentStageIdx;
              const isCurrent = i === currentStageIdx;
              return (
                <button key={stage} type="button" aria-pressed={isCurrent} onClick={() => void moveTo(stage)} className="group flex flex-1 flex-col items-center gap-1.5">
                  <div className={`h-1 w-full rounded-full transition-all duration-500 ${
                    isPast ? "bg-accent" :
                    isCurrent ? "bg-gradient-to-r from-accent to-fuchsia shadow-[0_0_8px_rgba(168,85,247,0.3)]" :
                    "bg-white/5 group-hover:bg-white/15"
                  }`} />
                  <span className={`text-[10px] leading-tight text-center group-hover:text-foreground ${
                    isCurrent ? "font-semibold text-accent" : isPast ? "text-muted" : "text-muted-dim"
                  }`}>{stage}</span>
                </button>
              );
            })}
          </div>
          {statusError && <p className="mt-2 text-xs text-rose-300">{statusError}</p>}
        </div>
      </div>

      <div className="flex gap-1 overflow-x-auto border-b border-white/5">
        {tabs.map((t) => (
          <button key={t.id} onClick={() => setTab(t.id)} className={`flex items-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-medium transition-all whitespace-nowrap ${
            tab === t.id ? "border-accent text-foreground" : "border-transparent text-muted-dim hover:text-foreground"
          }`}>
            <span>{t.icon}</span>
            {t.label}
            {t.count !== undefined && t.count > 0 && (
              <span className={`rounded-full px-1.5 py-0.5 text-[9px] font-medium leading-none ${
                tab === t.id ? "bg-accent/15 text-accent" : "bg-white/5 text-muted-dim"
              }`}>{t.count.toLocaleString()}</span>
            )}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-white/5 bg-surface p-4 transition-all hover:border-white/8">
            <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Subdomains</p>
            <p className="mt-2 text-3xl font-bold">{subdomainCount.toLocaleString()}</p>
          </div>
          <div className="rounded-xl border border-white/5 bg-surface p-4 transition-all hover:border-white/8">
            <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Hosts</p>
            <p className="mt-2 text-3xl font-bold">{hostTotal.toLocaleString()}</p>
            <p className="mt-1 text-[10px] text-muted-dim">{(stats?.live_hosts ?? 0).toLocaleString()} live</p>
          </div>
          <div className="rounded-xl border border-white/5 bg-surface p-4 transition-all hover:border-white/8">
            <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Findings</p>
            <p className="mt-2 text-3xl font-bold">{findingTotal.toLocaleString()}</p>
            <p className="mt-1 text-[10px] text-muted-dim">{(stats?.critical ?? 0).toLocaleString()} critical · {(stats?.high ?? 0).toLocaleString()} high · {(stats?.resolved ?? 0).toLocaleString()} closed</p>
          </div>
          <div className="rounded-xl border border-white/5 bg-surface p-4 transition-all hover:border-white/8">
            <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Risk score</p>
            <div className="mt-2 flex items-center gap-2">
              <span className="text-3xl font-bold">{stats?.risk_score ?? 0}</span>
              {topRisk && <LikelihoodBadge value={topRisk} />}
            </div>
            <div className="mt-2" title="Hosts by risk level"><RiskBar counts={stats?.likelihood ?? {}} compact /></div>
          </div>
          {target.description && (
            <div className="col-span-full rounded-xl border border-white/5 bg-surface p-4">
              <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Scope notes</p>
              <p className="mt-2 text-sm leading-relaxed">{target.description}</p>
            </div>
          )}
        </div>
        <VisualHistory rows={screenshots} />
        </>
      )}

      {tab === "vm" && (
        <div className="flex flex-col gap-4">
          <p className="text-xs text-muted-dim">
            Automated recon on your Oracle VM — subdomains, DNS, HTTP probe, port scan, CVE match and vuln templates.
            Active stages run only against authorized scope.
          </p>
          <ScopeManager targetId={target.id} entries={scopeEntries} />
          <ScanLauncher
            targetId={target.id}
            domain={target.domain}
            inScope={target.scope === "In Scope"}
            scopeEntries={scopeEntries}
            initialScans={scans}
          />
          <div>
            <h3 className="mb-2 text-sm font-semibold">Results</h3>
            <ReconResults subdomains={subdomains} hosts={hosts} findings={findings} />
          </div>
        </div>
      )}

      {((["assets", "hosts"].includes(tab) && hostTotal > hosts.length) || (tab === "findings" && findingTotal > findings.length)) && (
        <p className="rounded-lg border border-white/5 bg-surface px-3 py-2 text-xs text-muted">
          Showing the {(tab === "findings" ? findings : hosts).length.toLocaleString()} riskiest of{" "}
          {(tab === "findings" ? findingTotal : hostTotal).toLocaleString()}. Reports include all of them
          {tab === "findings" ? <>, and the <Link href="/#workbench" className="text-accent hover:underline">findings workbench</Link> can search them.</> : "."}
        </p>
      )}
      {tab === "subdomains" && <SubdomainsTab targetId={target.id} subdomains={subdomains} totalCount={subdomainCount} />}
      {tab === "assets" && <AssetView target={target} hosts={hosts} findings={findings} scans={scans} />}
      {tab === "hosts" && <HostsTab targetId={target.id} hosts={hosts} />}
      {tab === "findings" && <FindingsTab targetId={target.id} hosts={hosts} findings={findings} />}
      {tab === "shodan" && <ShodanPanel targetId={target.id} targetName={target.name} />}
      {tab === "cvss" && <CVSSCalculator />}
      {tab === "notes" && <NotesTab target={target} />}

      {tab === "security" && (
        <div className="flex flex-col gap-4">
          <p className="text-xs text-muted-dim">Web security analysis — checks headers, CORS, WAF, TLS, methods, cookies</p>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SecurityHeadersPanel defaultTarget={webTarget} />
            <CorsPanel defaultTarget={webTarget} />
            <WafPanel defaultTarget={webTarget} />
            <TlsPanel defaultTarget={webTarget} />
            <MethodsPanel defaultTarget={webTarget} />
            <CookiesPanel defaultTarget={webTarget} />
          </div>
        </div>
      )}

      {tab === "recon" && (
        <div className="flex flex-col gap-4">
          <p className="text-xs text-muted-dim">Powered by WhoisXML API</p>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <WhoisPanel defaultTarget={targetDomain} />
            <DnsPanel defaultTarget={targetDomain} />
            <SslPanel defaultTarget={targetDomain} />
            <ReputationPanel defaultTarget={targetDomain} />
            <CategorizationPanel defaultTarget={targetDomain} />
            <AvailabilityPanel defaultTarget={targetDomain} />
            <GeoPanel defaultTarget={hosts[0]?.ip || ""} />
            <ThreatPanel defaultTarget={hosts[0]?.ip || ""} />
            <VpnPanel defaultTarget={hosts[0]?.ip || ""} />
            <EmailPanel />
            <ScreenshotPanel defaultTarget={webTarget} />
          </div>
        </div>
      )}

      {tab === "infra" && (
        <div className="flex flex-col gap-4">
          <p className="text-xs text-muted-dim">Network infrastructure — BGP/ASN, CDN, netblocks, domain history</p>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <BgpPanel defaultTarget={hosts[0]?.ip || ""} />
            <CdnPanel defaultTarget={targetDomain} />
            <NetblocksPanel defaultTarget={hosts[0]?.ip || ""} />
            <HistoryPanel defaultTarget={targetDomain} />
          </div>
        </div>
      )}
    </div>
  );
}

function AssetView({ target, hosts, findings, scans }: { target: Target; hosts: Host[]; findings: Finding[]; scans: Scan[] }) {
  return (
    <div className="rounded-xl border border-white/5 bg-surface p-5">
      <div className="pl-1">
        <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Domain</p>
        <h2 className="mt-1 text-lg font-semibold">{target.domain ?? target.name}</h2>
      </div>
      <div className="mt-5 space-y-3">
        {hosts.map((host) => {
          const hostFindings = findings.filter((finding) => finding.host_id === host.id);
          return (
            <div key={host.id} className="ml-3 border-l border-white/10 pl-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Link href={`/targets/${target.id}/hosts/${host.id}`} className="font-mono text-sm text-accent hover:underline">
                  {host.ip}{host.hostname ? ` · ${host.hostname}` : ""}
                </Link>
                <span className="text-[10px] text-muted-dim">{hostFindings.length} finding{hostFindings.length === 1 ? "" : "s"}</span>
              </div>
              <div className="mt-2 grid gap-2 break-words text-xs text-muted sm:grid-cols-3">
                <div><p className="text-[10px] uppercase text-muted-dim">Open ports</p><p className="mt-1">{host.open_ports ?? "None recorded"}</p></div>
                <div><p className="text-[10px] uppercase text-muted-dim">Technologies</p><p className="mt-1">{host.tech?.join(", ") || host.services || "None recorded"}</p></div>
                <div><p className="text-[10px] uppercase text-muted-dim">Findings</p><p className="mt-1">{hostFindings.slice(0, 3).map((finding) => finding.cve_id ?? finding.title).join(" · ") || "No findings"}</p></div>
              </div>
            </div>
          );
        })}
        {!hosts.length && <p className="py-4 text-sm text-muted-dim">No hosts discovered for this domain yet.</p>}
      </div>
      <div className="mt-6 border-t border-white/5 pt-4">
        <p className="text-[10px] font-semibold uppercase tracking-widest text-muted-dim">Scan history</p>
        <div className="mt-2 space-y-2">
          {scans.map((scan) => <p key={scan.id} className="text-xs text-muted"><LocalTime value={scan.created_at} /> · {scan.input} · {scan.status}</p>)}
          {!scans.length && <p className="text-xs text-muted-dim">No scans recorded.</p>}
        </div>
      </div>
    </div>
  );
}
