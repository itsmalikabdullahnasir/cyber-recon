"use client";

import { useState, type ReactNode } from "react";
import { CVSSCalculator } from "@/components/CVSSCalculator";
import { BgpPanel, CdnPanel, HistoryPanel, NetblocksPanel } from "@/components/InfraLookup";
import {
  AvailabilityPanel, CategorizationPanel, DnsPanel, EmailPanel, GeoPanel, ReputationPanel, ScreenshotPanel, SslPanel, ThreatPanel, VpnPanel, WhoisPanel,
} from "@/components/ReconPanels";
import { CookiesPanel, CorsPanel, MethodsPanel, SecurityHeadersPanel, TlsPanel, WafPanel } from "@/components/SecurityScanner";
import { ShodanPanel } from "@/components/ShodanPanel";
import type { Target } from "@/lib/types";

const KINDS = [
  { id: "security", label: "Website checks", about: "How the site is set up: security headers, cross-origin rules, firewall, TLS, HTTP methods and cookies." },
  { id: "recon", label: "Public records", about: "Who owns the domain and what others know about it and its first host." },
  { id: "infra", label: "Network", about: "The network behind the target: routing, CDN, address blocks and domain history." },
  { id: "shodan", label: "Shodan", about: "What Shodan already knows about an address, without touching it." },
  { id: "cvss", label: "CVSS score", about: "Work out how severe a finding is." },
] as const;
type Kind = (typeof KINDS)[number]["id"];

/** One-off lookups. A scan covers most of them, so they stay out of the main tabs. */
export function Tools({ target, firstIp }: { target: Target; firstIp: string }) {
  const [kind, setKind] = useState<Kind>("security");
  const domain = target.domain?.trim() ?? "";
  const site = domain ? (/^https?:\/\//i.test(domain) ? domain : `https://${domain}`) : "";
  const panels: Record<Kind, ReactNode> = {
    security: (
      <>
        <SecurityHeadersPanel defaultTarget={site} />
        <CorsPanel defaultTarget={site} />
        <WafPanel defaultTarget={site} />
        <TlsPanel defaultTarget={site} />
        <MethodsPanel defaultTarget={site} />
        <CookiesPanel defaultTarget={site} />
      </>
    ),
    recon: (
      <>
        <WhoisPanel defaultTarget={domain} />
        <DnsPanel defaultTarget={domain} />
        <SslPanel defaultTarget={domain} />
        <ReputationPanel defaultTarget={domain} />
        <CategorizationPanel defaultTarget={domain} />
        <AvailabilityPanel defaultTarget={domain} />
        <GeoPanel defaultTarget={firstIp} />
        <ThreatPanel defaultTarget={firstIp} />
        <VpnPanel defaultTarget={firstIp} />
        <EmailPanel />
        <ScreenshotPanel defaultTarget={site} />
      </>
    ),
    infra: (
      <>
        <BgpPanel defaultTarget={firstIp} />
        <CdnPanel defaultTarget={domain} />
        <NetblocksPanel defaultTarget={firstIp} />
        <HistoryPanel defaultTarget={domain} />
      </>
    ),
    shodan: <ShodanPanel targetId={target.id} targetName={target.name} />,
    cvss: <CVSSCalculator />,
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="px-1">
        <div role="group" aria-label="Kind of lookup" className="seg">
          {KINDS.map((item) => (
            <button key={item.id} type="button" aria-pressed={kind === item.id} data-active={kind === item.id} onClick={() => setKind(item.id)} className="seg-item min-h-10">{item.label}</button>
          ))}
        </div>
        <p className="mt-2 text-sm text-muted">{KINDS.find((item) => item.id === kind)?.about}</p>
      </div>
      <div className={kind === "shodan" || kind === "cvss" ? "" : "grid grid-cols-1 gap-4 lg:grid-cols-2"}>{panels[kind]}</div>
    </div>
  );
}
