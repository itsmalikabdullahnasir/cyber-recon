"use client";

import { useState, type ReactNode } from "react";
import { createClient } from "@/lib/supabase/client";
import { SeverityBadge } from "@/components/SeverityBadge";
import { LookupCard, missingAddress, ResultFor } from "@/components/tools/LookupPanel";
import { Facts, Note } from "@/components/tools/results";
import { Icon } from "@/components/ui/Icon";
import { SEVERITIES, SEVERITY_TEXT } from "@/lib/severity";

interface CVE {
  id: string;
  description: string;
  cvss: number | null;
  severity: string | null;
  vector: string | null;
  published: string;
  references: string[];
}

interface ShodanResult {
  ip: string;
  hostname: string;
  os: string | null;
  country: string | null;
  city: string | null;
  isp: string | null;
  organization: string | null;
  ports: number[];
  services: { port: number; protocol: string; product: string; version: string; banner: string }[];
  vulnerabilities: string[];
  /** Software identifiers, not vulnerabilities. */
  cpes?: string[];
  techCVEs: Record<string, CVE[]>;
  lastUpdate: string | null;
}

export function ShodanPanel({
  targetId,
  targetName,
}: {
  targetId: string;
  targetName: string;
}) {
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ShodanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<"new" | "known" | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  async function handleScan() {
    if (!target.trim()) { setError(missingAddress("ip")); return; }
    setError(null); setScanning(true); setResult(null); setSaved(null); setSaveError(null);

    try {
      const res = await fetch("/api/shodan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: target.trim() }),
      });

      const data = await res.json();
      if (!res.ok) { setError(data.error || "Shodan did not answer. Try again in a moment."); setScanning(false); return; }
      setResult(data);
    } catch {
      setError("Could not reach the app server. Check your connection and try again.");
    }
    setScanning(false);
  }

  async function handleSaveAsHost() {
    if (!result) return;
    setSaving(true);
    setSaveError(null);
    const supabase = createClient();

    const portsStr = result.ports.join(", ");
    const servicesStr = result.services
      .map((s) => `${s.product || s.port}/${s.protocol}`)
      .join(", ");

    // Collect all CVE IDs from tech stack
    const allCVEs = Object.values(result.techCVEs).flat().map((c) => c.id);
    const shodanCVEs = result.vulnerabilities.filter((v) => v.startsWith("CVE-"));

    // An address that is already in the list keeps the notes and status it has.
    const { data, error } = await supabase.from("hosts").upsert({
      target_id: targetId,
      ip: result.ip,
      status: "Live",
      open_ports: portsStr || null,
      services: servicesStr || null,
      os_guess: result.os || null,
      exploitability: allCVEs.length > 3 || shodanCVEs.length > 3 ? "High" :
                      allCVEs.length > 0 || shodanCVEs.length > 0 ? "Medium" : "Info",
      notes: [
        result.hostname && `hostname: ${result.hostname}`,
        result.country && `location: ${result.city}, ${result.country}`,
        result.isp && `ISP: ${result.isp}`,
        result.organization && `Org: ${result.organization}`,
        (allCVEs.length > 0 || shodanCVEs.length > 0) && `CVEs: ${[...new Set([...allCVEs, ...shodanCVEs])].join(", ")}`,
      ].filter(Boolean).join("\n") || null,
      checked_by: "shodan",
      last_scanned: new Date().toISOString().split("T")[0],
    }, { onConflict: "target_id,ip", ignoreDuplicates: true }).select("id");

    if (error) setSaveError(`Could not save the host: ${error.message}`);
    else setSaved(data?.length ? "new" : "known");
    setSaving(false);
  }

  return (
    <LookupCard
      icon="search"
      title="Shodan"
      about={`Open ports, services and known CVEs for one IP address of ${targetName}`}
      kind="ip"
      target={target}
      onTarget={setTarget}
      onRun={() => void handleScan()}
      busy={scanning}
      busyText="Asking Shodan, then looking up CVEs in the NVD. This can take half a minute."
      error={error}
    >
      {result && (
        <ResultFor
          target={result.ip}
          aside={
            <button type="button" onClick={() => void handleSaveAsHost()} disabled={saving || !!saved} className="btn btn-sm min-h-10 shrink-0">
              <Icon name={saved ? "check" : "plus"} size={14} /> {saving ? "Saving…" : saved === "new" ? "Saved to hosts" : saved ? "Already in hosts" : "Save as host"}
            </button>
          }
        >
          {saveError && <p role="alert" className="mt-2 text-xs text-danger">{saveError}</p>}
          <ShodanResults result={result} />
        </ResultFor>
      )}
    </LookupCard>
  );
}

function ShodanResults({ result }: { result: ShodanResult }) {
  const unknown = "Not known";
  const totalCVEs = Object.values(result.techCVEs).flat().length;
  return (
    <div className="flex flex-col gap-6">
      <div className="grid gap-x-8 lg:grid-cols-2">
        <Facts
          rows={[
            ["IP address", result.ip],
            ["Hostname", result.hostname || unknown],
            ["Operating system", result.os || unknown],
          ]}
        />
        <Facts
          rows={[
            ["Location", result.city && result.country ? `${result.city}, ${result.country}` : result.country || unknown],
            ["Provider", result.isp || unknown],
            ["Organization", result.organization || unknown],
          ]}
        />
      </div>

      <Block title="Open ports" count={result.ports.length}>
        {result.ports.length ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {result.ports.map((port) => <span key={port} className="badge px-2.5 font-mono text-xs text-foreground">{port}</span>)}
          </div>
        ) : <Note>Shodan has not seen an open port on this address.</Note>}
      </Block>

      {result.services.length > 0 && (
        <Block title="Services" count={result.services.length}>
          <div className="mt-1 overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-[13px]">
              <thead className="text-xs text-muted">
                <tr className="[&>th]:py-2 [&>th]:pr-4 [&>th]:font-normal">
                  <th scope="col">Port</th>
                  <th scope="col">Protocol</th>
                  <th scope="col">Product</th>
                  <th scope="col">Version</th>
                  <th scope="col">Known CVEs</th>
                  <th scope="col">Banner</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border border-t border-border">
                {result.services.map((service, i) => {
                  const cves = service.product ? result.techCVEs[service.version ? `${service.product} ${service.version}` : service.product] : undefined;
                  return (
                    <tr key={i} className="[&>td]:py-2.5 [&>td]:pr-4">
                      <td className="font-mono text-accent">{service.port}</td>
                      <td className="text-muted">{service.protocol}</td>
                      <td>{service.product || <span className="text-muted">Unknown</span>}</td>
                      <td className="text-muted">{service.version}</td>
                      <td>{cves && <span className="badge border-danger/45 bg-danger/12 text-danger">{cves.length} CVE{cves.length === 1 ? "" : "s"}</span>}</td>
                      <td className="max-w-[260px] truncate font-mono text-xs text-muted" title={service.banner || undefined}>{service.banner}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Block>
      )}

      {result.vulnerabilities.length > 0 && (
        <Block title="CVEs reported by Shodan" count={result.vulnerabilities.length}>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {result.vulnerabilities.slice(0, 20).map((id, i) => (
              <a key={i} href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noopener noreferrer" className="badge min-h-[30px] px-3 font-mono text-xs text-foreground hover:border-accent hover:text-accent">
                {id} <Icon name="external" size={12} />
              </a>
            ))}
            {result.vulnerabilities.length > 20 && <span className="px-1 text-xs text-muted">{result.vulnerabilities.length - 20} more</span>}
          </div>
        </Block>
      )}

      {!!result.cpes?.length && (
        <Block title="Software seen by Shodan" count={result.cpes.length}>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {result.cpes.map((cpe) => <span key={cpe} className="badge max-w-full font-mono text-xs [overflow-wrap:anywhere]">{cpe}</span>)}
          </div>
        </Block>
      )}

      {totalCVEs > 0 && (
        <Block title="CVEs that match the services" count={totalCVEs} sub="Found in the NVD by product name and version. Confirm each one before you report it.">
          {Object.entries(result.techCVEs).map(([tech, cves]) => (
            <div key={tech} className="mt-4">
              <h4 className="font-mono text-xs text-accent">{tech}</h4>
              <ul className="mt-1 divide-y divide-border">
                {cves.map((cve) => <CveRow key={cve.id} cve={cve} />)}
              </ul>
            </div>
          ))}
        </Block>
      )}

      {totalCVEs === 0 && result.services.some((service) => service.product) && (
        <Note>No CVEs found for these services. The NVD limits how often it can be asked, so try again later to be sure.</Note>
      )}
    </div>
  );
}

function Block({ title, count, sub, children }: { title: string; count: number; sub?: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="text-[13px] font-medium">{title} <span className="ml-1 font-normal tabular-nums text-muted">{count}</span></h3>
      {sub && <p className="mt-0.5 text-xs text-muted">{sub}</p>}
      {children}
    </section>
  );
}

function CveRow({ cve }: { cve: CVE }) {
  // The NVD writes severities in capitals.
  const severity = SEVERITIES.find((name) => name.toLowerCase() === cve.severity?.toLowerCase());
  return (
    <li className="py-3">
      <div className="flex items-center gap-3">
        <a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" rel="noopener noreferrer" className="mr-auto inline-flex items-center gap-1.5 font-mono text-[13px] hover:text-accent hover:underline">
          {cve.id} <Icon name="external" size={12} />
        </a>
        {cve.cvss && <span className={`numeral text-lg ${severity ? SEVERITY_TEXT[severity] : ""}`} title="CVSS score">{cve.cvss}</span>}
        {severity ? <SeverityBadge value={severity} /> : cve.severity && <span className="badge">{cve.severity}</span>}
      </div>
      <p className="mt-1 line-clamp-2 max-w-4xl text-xs leading-relaxed text-muted">{cve.description}</p>
    </li>
  );
}
