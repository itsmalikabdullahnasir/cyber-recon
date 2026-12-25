"use client";

import { useState } from "react";
import Link from "next/link";
import type { Host, Likelihood, HostStatus } from "@/lib/types";
import { LIKELIHOOD_ORDER } from "@/lib/types";
import { SEVERITY_TEXT } from "@/lib/severity";
import { StatusDot } from "@/components/StatusDot";
import { LikelihoodBadge } from "@/components/LikelihoodBadge";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";

interface CVE {
  id: string;
  description: string;
  cvss: number | null;
  severity: string | null;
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
  techCVEs: Record<string, CVE[]>;
}

const LABEL = "flex flex-col gap-1.5 text-xs text-muted";

function cvssWord(score: number) {
  return score >= 9 ? "Critical" : score >= 7 ? "High" : score >= 4 ? "Medium" : "Low";
}

export function HostsTab({
  targetId,
  hosts,
  total,
}: {
  targetId: string;
  hosts: Host[];
  /** All hosts of the target; `hosts` holds only the riskiest of them. */
  total: number;
}) {
  const [adding, setAdding] = useState(false);
  const [ip, setIp] = useState("");
  const [hostStatus, setHostStatus] = useState<HostStatus>("Live");
  const [ports, setPorts] = useState("");
  const [services, setServices] = useState("");
  const [osGuess, setOsGuess] = useState("");
  const [exploitability, setExploitability] = useState<Likelihood>("Info");
  const [notes, setNotes] = useState("");
  const [checkedBy, setCheckedBy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [shodanScanning, setShodanScanning] = useState(false);
  const [shodanResult, setShodanResult] = useState<ShodanResult | null>(null);

  function resetForm() {
    setIp(""); setHostStatus("Live"); setPorts(""); setServices("");
    setOsGuess(""); setExploitability("Info"); setNotes(""); setCheckedBy("");
    setShodanResult(null);
  }

  async function shodanScan() {
    if (!ip.trim()) { setError("Enter an IP first"); return; }
    setError(null); setShodanScanning(true); setShodanResult(null);
    try {
      const res = await fetch("/api/shodan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: ip.trim() }),
      });
      const data = await res.json();
      if (!res.ok) { setError(data.error || "Shodan scan failed"); setShodanScanning(false); return; }

      setShodanResult(data);
      setPorts(data.ports?.join(", ") || "");
      setServices(data.services?.map((s: { product: string; port: number }) => `${s.product || s.port}`).join(", ") || "");
      setOsGuess(data.os || "");
      setCheckedBy("shodan");

      const allCVEs: CVE[] = Object.values(data.techCVEs || {}).flat() as CVE[];
      const highCVEs = allCVEs.filter((c) => c.cvss && c.cvss >= 7).length;
      const totalCVEs = allCVEs.length + (data.vulnerabilities?.length || 0);
      setExploitability(highCVEs > 3 ? "Critical" : highCVEs > 0 ? "High" : totalCVEs > 0 ? "Medium" : "Info");

      setNotes([
        data.hostname && `hostname: ${data.hostname}`,
        data.isp && `ISP: ${data.isp}`,
        data.vulnerabilities?.length > 0 && `Shodan CVEs: ${data.vulnerabilities.join(", ")}`,
        allCVEs.length > 0 && `Tech CVEs: ${allCVEs.map((c) => `${c.id}(${c.cvss || "?"})`).join(", ")}`,
      ].filter(Boolean).join("\n"));
    } catch {
      setError("Shodan API error");
    }
    setShodanScanning(false);
  }

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!ip.trim()) { setError("IP address is required"); return; }
    setError(null); setLoading(true);
    const supabase = createClient();
    const { error } = await supabase.from("hosts").insert({
      target_id: targetId, ip: ip.trim(), status: hostStatus,
      open_ports: ports.trim() || null, services: services.trim() || null,
      os_guess: osGuess.trim() || null, exploitability,
      notes: notes.trim() || null, checked_by: checkedBy.trim() || null,
      last_scanned: new Date().toISOString().split("T")[0],
    });
    if (error) { setError(error.message); setLoading(false); return; }
    resetForm(); setAdding(false); setLoading(false); window.location.reload();
  }

  async function handleDelete(hostId: string) {
    if (!confirm("Delete this host and all its findings?")) return;
    setDeletingId(hostId);
    const supabase = createClient();
    await supabase.from("hosts").delete().eq("id", hostId);
    window.location.reload();
  }

  const sortedHosts = [...hosts].sort(
    (a, b) => LIKELIHOOD_ORDER[b.exploitability] - LIKELIHOOD_ORDER[a.exploitability]
  );

  function closeForm() {
    setAdding(false);
    resetForm();
  }

  return (
    <div className="flex flex-col gap-4">
      {adding && (
        <Card className="animate-fade-in">
          <CardHeader
            icon="plus"
            title="New host"
            sub="Type it in, or fill it from Shodan"
            action={<button type="button" onClick={closeForm} aria-label="Close the form" className="btn btn-sm btn-icon"><Icon name="x" size={14} /></button>}
          />

          <div className="mt-5 flex flex-col gap-4">
            <div className="flex flex-wrap items-end gap-2">
              <label className={`${LABEL} min-w-0 flex-1 basis-56`}>
                <span>IP address <span className="text-danger">*</span></span>
                <input type="text" value={ip} onChange={(e) => setIp(e.target.value)} onKeyDown={(e) => e.key === "Enter" && shodanScan()} placeholder="203.0.113.10" autoFocus className="field font-mono" />
              </label>
              <button type="button" onClick={shodanScan} disabled={shodanScanning} className="btn min-h-[43px]">
                <Icon name={shodanScanning ? "refresh" : "search"} size={15} className={shodanScanning ? "animate-spin" : ""} />
                {shodanScanning ? "Looking up…" : "Look up on Shodan"}
              </button>
            </div>

            {shodanScanning && (
              <p role="status" className="tile px-4 py-4 text-[13px] text-muted">
                Asking Shodan about <span className="font-mono text-accent">{ip.trim() || "this IP"}</span>…
              </p>
            )}

            {shodanResult && !shodanScanning && <ShodanSummary result={shodanResult} />}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <label className={LABEL}>
                Status
                <select value={hostStatus} onChange={(e) => setHostStatus(e.target.value as HostStatus)} className="field">
                  <option>Live</option><option>Down</option><option>Filtered</option>
                </select>
              </label>
              <label className={LABEL}>
                Likelihood
                <select value={exploitability} onChange={(e) => setExploitability(e.target.value as Likelihood)} className="field">
                  <option>Info</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option>
                </select>
              </label>
              <label className={LABEL}>
                OS guess
                <input type="text" value={osGuess} onChange={(e) => setOsGuess(e.target.value)} placeholder="Ubuntu 22.04" className="field" />
              </label>
              <label className={LABEL}>
                Checked by
                <input type="text" value={checkedBy} onChange={(e) => setCheckedBy(e.target.value)} placeholder="You" className="field" />
              </label>
              <label className={`${LABEL} sm:col-span-1 lg:col-span-2`}>
                Open ports
                <input type="text" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22, 80, 443, 3306" className="field font-mono" />
              </label>
              <label className={`${LABEL} sm:col-span-1 lg:col-span-2`}>
                Services
                <input type="text" value={services} onChange={(e) => setServices(e.target.value)} placeholder="SSH, HTTP, HTTPS" className="field" />
              </label>
            </div>
            <label className={LABEL}>
              Notes
              <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} placeholder="Filled in from Shodan, or write your own" className="field font-mono" />
            </label>
            {error && <p role="alert" className="text-[13px] text-danger">{error}</p>}
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={handleAdd} disabled={loading} className="btn btn-accent">{loading ? "Adding…" : "Add host"}</button>
              <button type="button" onClick={closeForm} className="btn">Cancel</button>
            </div>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader
          icon="server"
          title="Hosts"
          sub={total > hosts.length
            ? `The ${hosts.length.toLocaleString()} riskiest of ${total.toLocaleString()}. Reports include all of them.`
            : `${hosts.length} host${hosts.length !== 1 ? "s" : ""}, riskiest first`}
          action={!adding && <button type="button" onClick={() => setAdding(true)} className="btn btn-sm btn-accent"><Icon name="plus" size={14} strokeWidth={2.2} /> Add host</button>}
        />

        {hosts.length === 0 && !adding && (
          <Empty icon="server" className="mt-4" title="No hosts yet">
            Scans add the hosts they find. You can also add one by its IP and look it up on Shodan.
          </Empty>
        )}

        {sortedHosts.length > 0 && (
          <table className="mt-4 w-full table-fixed text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr className="[&>th]:pb-2 [&>th]:pr-4 [&>th]:font-normal">
                <th scope="col">Host</th>
                <th scope="col" className="hidden w-[18%] md:table-cell">Open ports</th>
                <th scope="col" className="hidden w-[20%] md:table-cell">Services</th>
                <th scope="col" className="hidden w-[14%] xl:table-cell">System</th>
                <th scope="col" className="hidden w-[11%] xl:table-cell">Checked by</th>
                <th scope="col" className="hidden w-[92px] md:table-cell">Risk</th>
                <th scope="col" className="w-[34px] !pr-0"><span className="sr-only">Delete</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {sortedHosts.map((h) => (
                <tr key={h.id} className="relative transition-colors hover:bg-tint [&>td]:break-words [&>td]:py-2.5 [&>td]:pr-4">
                  <td>
                    <span className="flex items-center gap-2.5">
                      <StatusDot status={h.status} />
                      <span className="sr-only">{h.status}</span>
                      <span className="min-w-0">
                        {/* The link's ::after covers the row, so the whole row opens the host. */}
                        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                          <Link href={`/targets/${targetId}/hosts/${h.id}`} className="font-mono after:absolute after:inset-0 hover:text-accent">{h.ip}</Link>
                          <span className="md:hidden"><LikelihoodBadge value={h.exploitability} /></span>
                        </span>
                        {h.hostname && <span className="block truncate font-mono text-xs text-muted">{h.hostname}</span>}
                        <span className="block text-xs text-muted md:hidden">{[h.open_ports, h.services].filter(Boolean).join(" · ")}</span>
                        <span className="block text-xs text-muted-dim xl:hidden">{[h.os_guess, h.checked_by && `by ${h.checked_by}`].filter(Boolean).join(" · ")}</span>
                      </span>
                    </span>
                  </td>
                  <td className="hidden font-mono text-xs text-muted md:table-cell">{h.open_ports}</td>
                  <td className="hidden text-muted md:table-cell">{h.services}</td>
                  <td className="hidden text-muted xl:table-cell">{h.os_guess}</td>
                  <td className="hidden text-muted xl:table-cell">
                    {h.checked_by === "shodan" ? <span className="badge border-accent/35 bg-accent/10 text-accent">Shodan</span> : h.checked_by}
                  </td>
                  <td className="hidden md:table-cell"><LikelihoodBadge value={h.exploitability} /></td>
                  <td className="!pr-0">
                    <button type="button" onClick={() => handleDelete(h.id)} disabled={deletingId === h.id} aria-label={`Delete host ${h.ip}`} title="Delete host" className="btn btn-sm btn-icon btn-ghost relative z-10 hover:text-danger">
                      <Icon name="trash" size={15} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

/** What Shodan knows about the IP. The form below it is already filled in from this. */
function ShodanSummary({ result }: { result: ShodanResult }) {
  const facts = [
    { label: "System", value: result.os },
    { label: "Host", value: result.hostname },
    { label: "Location", value: result.city && result.country ? `${result.city}, ${result.country}` : result.country },
    { label: "Provider", value: result.isp },
    { label: "Open ports", value: String(result.ports.length) },
  ];
  const nvd = (id: string) => `https://nvd.nist.gov/vuln/detail/${id}`;
  return (
    <div className="tile flex animate-fade-in flex-col gap-4 p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-[13px] font-medium">Shodan results</h3>
        <span className="text-xs text-muted">Filled in below</span>
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-5">
        {facts.map((fact) => (
          <div key={fact.label} className="min-w-0">
            <dt className="text-xs text-muted">{fact.label}</dt>
            <dd className="mt-0.5 truncate text-[13px]" title={fact.value ?? undefined}>{fact.value || "Unknown"}</dd>
          </div>
        ))}
      </dl>

      {result.services.length > 0 && (
        <div>
          <p className="text-xs text-muted">Services</p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {result.services.map((s, i) => (
              <span key={i} className="badge">
                <span className="font-mono text-accent">{s.port}</span>
                <span className="text-foreground">{s.product || "unknown"}</span>
                {s.version && <span>{s.version}</span>}
              </span>
            ))}
          </div>
        </div>
      )}

      {result.vulnerabilities.length > 0 && (
        <div>
          <p className="text-xs text-muted">CVEs reported by Shodan</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            {result.vulnerabilities.slice(0, 10).map((v, i) => (
              <a key={i} href={nvd(v)} target="_blank" rel="noopener noreferrer" className="badge border-danger/40 bg-danger/10 font-mono text-danger hover:border-danger/70">
                {v} <Icon name="external" size={11} />
              </a>
            ))}
            {result.vulnerabilities.length > 10 && <span className="text-xs text-muted">+{result.vulnerabilities.length - 10} more</span>}
          </div>
        </div>
      )}

      {result.techCVEs && Object.keys(result.techCVEs).length > 0 && (
        <div>
          <p className="text-xs text-muted">CVEs in the software it runs</p>
          <ul className="mt-1 divide-y divide-border">
            {Object.entries(result.techCVEs).map(([tech, cves]) => (
              <li key={tech} className="flex flex-wrap items-center gap-1.5 py-2">
                <span className="mr-1.5 text-[13px]">{tech}</span>
                {cves.slice(0, 5).map((c) => (
                  <a key={c.id} href={nvd(c.id)} target="_blank" rel="noopener noreferrer" className="badge font-mono hover:border-accent/50">
                    <span className="text-foreground">{c.id}</span>
                    {c.cvss ? <span className={SEVERITY_TEXT[cvssWord(c.cvss)]}>{c.cvss}</span> : null}
                  </a>
                ))}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
