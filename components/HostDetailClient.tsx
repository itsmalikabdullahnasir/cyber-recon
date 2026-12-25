"use client";

import Link from "next/link";
import { useMemo, useState, type ChangeEvent, type ReactNode } from "react";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { LikelihoodBadge } from "@/components/LikelihoodBadge";
import { LocalTime } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusDot } from "@/components/StatusDot";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITIES, riskWord } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import {
  SEVERITY_ORDER,
  type Finding,
  type FindingStatus,
  type Host,
  type HostStatus,
  type Likelihood,
  type Scan,
  type Severity,
  type Target,
} from "@/lib/types";

type HostHistoryItem = {
  id: string;
  ip: string;
  status: string | null;
  open_ports: string | null;
  services: string | null;
  tech?: string[] | null;
  risk_score: number | null;
  captured_at: string;
};

type Subdomain = {
  id: string;
  subdomain: string;
  ips?: string[] | null;
  status?: string | null;
};

/** The fields people can edit, as they were last saved. */
type HostValues = {
  ip: string;
  status: HostStatus;
  ports: string;
  services: string;
  osGuess: string;
  exploitability: Likelihood;
  notes: string;
  checkedBy: string;
};

const HOST_STATUSES: HostStatus[] = ["Live", "Down", "Filtered"];
const FINDING_STATUSES: FindingStatus[] = ["New", "Confirmed", "Reported", "Fixed", "False Positive"];
const LOWEST_FIRST = [...SEVERITIES].reverse();
const MODE_LABELS: Record<Scan["mode"], string> = { full: "Full scan", passive: "Passive scan", enrich: "Enrichment" };
const SCAN_STATUS: Record<Scan["status"], string> = { queued: "waiting", running: "running", done: "finished", failed: "failed" };

export function HostDetailClient({
  host,
  target,
  findings: initialFindings,
  history = [],
  subdomains = [],
  scans = [],
}: {
  host: Host;
  target?: Target;
  findings: Finding[];
  history?: HostHistoryItem[];
  subdomains?: Subdomain[];
  scans?: Scan[];
}) {
  const [values, setValues] = useState<HostValues>({
    ip: host.ip,
    status: host.status,
    ports: host.open_ports ?? "",
    services: host.services ?? "",
    osGuess: host.os_guess ?? "",
    exploitability: host.exploitability,
    notes: host.notes ?? "",
    checkedBy: host.checked_by ?? "",
  });
  const [editing, setEditing] = useState(false);

  // The lazy initializer runs once for this mounted host view, keeping render
  // pure while the asset-age labels remain stable during form edits.
  const [now] = useState(Date.now);

  const createdAtMs = host.created_at ? new Date(host.created_at).getTime() : 0;
  const lastScannedMs = host.last_scanned ? new Date(host.last_scanned).getTime() : 0;
  const isNewAsset = createdAtMs > 0 && now - createdAtMs < 7 * 86400000;
  const isDisappeared =
    host.status === "Filtered" ||
    (lastScannedMs > 0 && now - lastScannedMs > 14 * 86400000);

  // Associated subdomains matching this IP or host
  const associatedDomains = useMemo(() => {
    return subdomains.filter((s) => (s.ips ?? []).includes(host.ip) || s.subdomain === host.hostname);
  }, [subdomains, host.ip, host.hostname]);

  return (
    <div className="flex flex-col gap-4">
      <Card glow>
        <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-4">
          <div className="flex min-w-0 items-start gap-4">
            <span className="hidden h-14 w-14 shrink-0 items-center justify-center rounded-[20px] border border-border-strong bg-tint-strong text-accent sm:flex">
              <Icon name="server" size={28} strokeWidth={1.4} />
            </span>
            <div className="min-w-0">
              <h1 className="break-all font-mono text-xl font-medium leading-tight sm:text-2xl">{values.ip}</h1>
              {host.hostname && <p className="mt-1 break-all font-mono text-[13px] text-muted">{host.hostname}</p>}
              <div className="mt-2.5 flex flex-wrap items-center gap-2">
                <span className="badge"><StatusDot status={values.status} /><span className="ml-0.5 text-foreground">{values.status}</span></span>
                {isNewAsset && <span className="badge border-success/40 bg-success/10 text-success">Found in the last 7 days</span>}
                {isDisappeared && <span className="badge border-warning/40 bg-warning/10 text-warning">May be gone</span>}
              </div>
              <p className="mt-2.5 text-xs text-muted">
                Target {target?.name ?? "not set"} · {host.last_scanned ? <>last scanned <LocalTime value={host.last_scanned} show="date" /></> : "never scanned"}
              </p>
            </div>
          </div>

          <div className="flex items-start gap-6">
            <div>
              <div className="flex items-center gap-2.5">
                <span className="numeral text-[40px]">{host.risk_score ?? "—"}</span>
                {host.risk_score !== null && host.risk_score !== undefined && <SeverityBadge value={riskWord(host.risk_score)} />}
              </div>
              <p className="mt-1.5 text-xs text-muted">{host.risk_score === null || host.risk_score === undefined ? "No risk score yet" : "Risk out of 100"}</p>
            </div>
            <button type="button" aria-expanded={editing} aria-controls="edit-host" onClick={() => setEditing((open) => !open)} className="btn">
              <Icon name={editing ? "x" : "edit"} size={15} /> {editing ? "Close editor" : "Edit host"}
            </button>
          </div>
        </div>

        <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-4 border-t border-border pt-5 sm:grid-cols-3 lg:grid-cols-6">
          <Fact label="Operating system">{values.osGuess || "Unknown"}</Fact>
          <Fact label="Exploitability"><LikelihoodBadge value={values.exploitability} /></Fact>
          <Fact label="CDN">{host.cdn_name ?? (host.is_cdn ? "Yes" : "None")}</Fact>
          <Fact label="Web firewall (WAF)">{host.waf ?? "None found"}</Fact>
          <Fact label="Network (ASN)">{host.asn ?? "Unknown"}</Fact>
          <Fact label="Checked by">{values.checkedBy || "Nobody yet"}</Fact>
          <Fact label="Technology" className="col-span-full">
            {host.tech?.length ? (
              <span className="flex flex-wrap gap-1.5">
                {host.tech.map((name) => <span key={name} className="badge font-mono text-foreground">{name}</span>)}
              </span>
            ) : "None found"}
          </Fact>
          {values.notes && <Fact label="Notes" className="col-span-full">{values.notes}</Fact>}
        </dl>
      </Card>

      {editing && <EditHost hostId={host.id} initial={values} onSaved={setValues} onClose={() => setEditing(false)} />}

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <OpenPorts ports={host.ports ?? []} listed={values.ports} services={values.services} />
          <HostFindings host={host} initial={initialFindings} />
          <ChangeHistory history={history} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Names target={target} ip={values.ip} hostname={host.hostname} domains={associatedDomains} />
          <TargetScans scans={scans} targetName={target?.name} />
        </div>
      </div>
    </div>
  );
}

function Fact({ label, children, className = "" }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={`min-w-0 ${className}`}>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="mt-1.5 break-words text-[13px]">{children}</dd>
    </div>
  );
}

function Labelled({ label, children, className = "" }: { label: string; children: ReactNode; className?: string }) {
  return (
    <label className={`flex flex-col gap-1.5 ${className}`}>
      <span className="text-xs text-muted">{label}</span>
      {children}
    </label>
  );
}

function EditHost({ hostId, initial, onSaved, onClose }: {
  hostId: string; initial: HostValues; onSaved: (values: HostValues) => void; onClose: () => void;
}) {
  const [values, setValues] = useState(initial);
  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const bind = (key: keyof HostValues) => ({
    value: values[key],
    onChange: (e: ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setValues((prev) => ({ ...prev, [key]: e.target.value })),
  });

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setSaveError(null);
    try {
      const supabase = createClient();
      const { error } = await supabase
        .from("hosts")
        .update({
          ip: values.ip,
          status: values.status,
          open_ports: values.ports || null,
          services: values.services || null,
          os_guess: values.osGuess || null,
          exploitability: values.exploitability,
          notes: values.notes || null,
          checked_by: values.checkedBy || null,
        })
        .eq("id", hostId);
      // Don't claim success when the write failed (e.g. an invalid enum value or
      // an RLS denial): surface the error instead of flashing "saved".
      if (error) {
        setSaveError(error.message);
        return;
      }
      onSaved(values);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } finally {
      // Always clear the spinner, even if the request threw — otherwise the Save
      // button stays stuck on "Saving…" and disabled forever.
      setLoading(false);
    }
  }

  return (
    <Card id="edit-host">
      <CardHeader icon="edit" title="Edit host" sub="The next port scan can overwrite ports, services, operating system and status." />
      <form onSubmit={handleSave} className="mt-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Labelled label="IP address"><input type="text" {...bind("ip")} className="field font-mono" /></Labelled>
          <Labelled label="Status">
            <select {...bind("status")} className="field">{HOST_STATUSES.map((option) => <option key={option}>{option}</option>)}</select>
          </Labelled>
          <Labelled label="Exploitability">
            <select {...bind("exploitability")} className="field">{LOWEST_FIRST.map((option) => <option key={option}>{option}</option>)}</select>
          </Labelled>
          <Labelled label="Open ports"><input type="text" {...bind("ports")} placeholder="80/tcp, 443/tcp" className="field font-mono" /></Labelled>
          <Labelled label="Services"><input type="text" {...bind("services")} placeholder="nginx, OpenSSH" className="field" /></Labelled>
          <Labelled label="Operating system"><input type="text" {...bind("osGuess")} placeholder="Linux 5.x" className="field" /></Labelled>
          <Labelled label="Notes" className="sm:col-span-2"><input type="text" {...bind("notes")} placeholder="Exposure, owner or what you tested" className="field" /></Labelled>
          <Labelled label="Checked by"><input type="text" {...bind("checkedBy")} placeholder="Your name" className="field" /></Labelled>
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <button type="submit" disabled={loading} className="btn btn-accent">{loading ? "Saving…" : "Save changes"}</button>
          <button type="button" onClick={onClose} className="btn">Close</button>
          <span role="status" className="text-sm">
            {saved && <span className="text-success">Saved</span>}
            {saveError && <span className="text-danger">Could not save: {saveError}</span>}
          </span>
        </div>
      </form>
    </Card>
  );
}

function OpenPorts({ ports, listed, services }: { ports: NonNullable<Host["ports"]>; listed: string; services: string }) {
  return (
    <Card>
      <CardHeader icon="lock" title="Open ports" sub="What the last port scan found" action={ports.length > 0 ? <span className="text-xs text-muted">{ports.length} open</span> : undefined} />
      {ports.length > 0 ? (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[440px] text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr>
                <th className="py-2 pr-4 font-normal">Port</th>
                <th className="py-2 pr-4 font-normal">Service</th>
                <th className="py-2 pr-4 font-normal">Software</th>
                <th className="py-2 font-normal">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {ports.map((port, index) => (
                <tr key={`${port.port}-${port.protocol}-${index}`}>
                  <td className="py-2.5 pr-4 font-mono font-medium">{port.port}<span className="text-muted-dim">/{port.protocol}</span></td>
                  <td className="py-2.5 pr-4">{port.service ?? <span className="text-muted-dim">Unknown</span>}</td>
                  <td className="py-2.5 pr-4 text-muted">{[port.product, port.version].filter(Boolean).join(" ") || "—"}</td>
                  <td className="py-2.5 text-muted">{port.extrainfo ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : !listed && (
        <Empty icon="lock" className="mt-4" title="No open ports recorded">A full scan checks ports. Hosts behind a CDN are skipped.</Empty>
      )}
      {(listed || services) && (
        <p className="mt-3 line-clamp-3 break-words border-t border-border pt-3 text-xs text-muted">
          Host record: <span className="font-mono text-foreground">{listed || "no ports"}</span> · {services || "no services"}
        </p>
      )}
    </Card>
  );
}

function HostFindings({ host, initial }: { host: Host; initial: Finding[] }) {
  const [findingsList, setFindingsList] = useState<Finding[]>(initial);
  const [fTitle, setFTitle] = useState("");
  const [fType, setFType] = useState("");
  const [fSeverity, setFSeverity] = useState<Severity>("Info");
  const [fStatus, setFStatus] = useState<FindingStatus>("New");
  const [fEvidence, setFEvidence] = useState("");
  const [fRemediation, setFRemediation] = useState("");
  const [fError, setFError] = useState<string | null>(null);
  const [fLoading, setFLoading] = useState(false);
  const [fAdding, setFAdding] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  async function handleAddFinding(e: React.FormEvent) {
    e.preventDefault();
    if (!fTitle.trim()) {
      setFError("Give the finding a title.");
      return;
    }
    setFError(null);
    setFLoading(true);

    const supabase = createClient();
    const { data, error } = await supabase
      .from("findings")
      .insert({
        target_id: host.target_id,
        host_id: host.id,
        title: fTitle.trim(),
        type: fType.trim() || null,
        severity: fSeverity,
        status: fStatus,
        evidence: fEvidence.trim() || null,
        remediation: fRemediation.trim() || null,
      })
      .select()
      .single();

    if (error) {
      setFError(`Could not add the finding: ${error.message}`);
      setFLoading(false);
      return;
    }

    if (data) {
      setFindingsList((prev) => [data as Finding, ...prev]);
    }
    setFTitle("");
    setFType("");
    setFSeverity("Info");
    setFStatus("New");
    setFEvidence("");
    setFRemediation("");
    setFLoading(false);
    setFAdding(false);
  }

  async function handleDeleteFinding(id: string) {
    if (!confirm("Delete this finding? It is removed for everyone who can see this target.")) return;
    setDeletingId(id);
    try {
      const supabase = createClient();
      const { error } = await supabase.from("findings").delete().eq("id", id);
      // Only drop it from the list when the server actually deleted it;
      // otherwise the row reappears on reload and the UI lied.
      if (!error) setFindingsList((prev) => prev.filter((f) => f.id !== id));
    } finally {
      setDeletingId(null);
    }
  }

  // SEVERITY_ORDER is ascending (Info=0 … Critical=4), so subtracting b from a
  // sorts highest-severity first — the order a security view wants.
  const sortedFindings = [...findingsList].sort(
    (a, b) => (SEVERITY_ORDER[b.severity] ?? -1) - (SEVERITY_ORDER[a.severity] ?? -1),
  );

  return (
    <Card>
      <CardHeader
        icon="findings"
        title="Findings"
        sub={findingsList.length ? `${findingsList.length} on this host, worst first` : undefined}
        action={!fAdding && (
          <button type="button" onClick={() => setFAdding(true)} className="btn btn-sm"><Icon name="plus" size={14} strokeWidth={2.2} /> Add finding</button>
        )}
      />

      {fAdding && (
        <form onSubmit={handleAddFinding} className="tile mt-4 flex flex-col gap-3 p-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Labelled label="Title"><input type="text" value={fTitle} onChange={(e) => setFTitle(e.target.value)} autoFocus className="field" /></Labelled>
            <Labelled label="Type"><input type="text" value={fType} onChange={(e) => setFType(e.target.value)} placeholder="XSS, SQL injection, port, header" className="field" /></Labelled>
            <Labelled label="Severity">
              <select value={fSeverity} onChange={(e) => setFSeverity(e.target.value as Severity)} className="field">{LOWEST_FIRST.map((option) => <option key={option}>{option}</option>)}</select>
            </Labelled>
            <Labelled label="Status">
              <select value={fStatus} onChange={(e) => setFStatus(e.target.value as FindingStatus)} className="field">{FINDING_STATUSES.map((option) => <option key={option}>{option}</option>)}</select>
            </Labelled>
          </div>
          <Labelled label="Evidence"><textarea value={fEvidence} onChange={(e) => setFEvidence(e.target.value)} placeholder="Request, response or steps to reproduce" rows={2} className="field font-mono" /></Labelled>
          <Labelled label="How to fix it"><textarea value={fRemediation} onChange={(e) => setFRemediation(e.target.value)} rows={2} className="field" /></Labelled>
          {fError && <p role="alert" className="text-sm text-danger">{fError}</p>}
          <div className="flex gap-2">
            <button type="submit" disabled={fLoading} className="btn btn-accent">{fLoading ? "Adding…" : "Add finding"}</button>
            <button type="button" onClick={() => setFAdding(false)} className="btn">Cancel</button>
          </div>
        </form>
      )}

      {sortedFindings.length > 0 ? (
        <ul className="mt-3 divide-y divide-border">
          {sortedFindings.map((f) => (
            <li key={f.id} className="flex items-start gap-3 py-3">
              <div className="min-w-0 flex-1">
                <p className="break-words text-sm font-medium">{f.title}</p>
                <p className="mt-0.5 text-xs text-muted">
                  {[f.status, f.type, f.found_by && `found by ${f.found_by}`].filter(Boolean).join(" · ")}
                </p>
                {f.evidence && <p className="mt-1.5 line-clamp-2 break-words font-mono text-xs text-muted-dim">{f.evidence}</p>}
              </div>
              <SeverityBadge value={f.severity} className="mt-0.5" />
              <button
                type="button"
                onClick={() => void handleDeleteFinding(f.id)}
                disabled={deletingId === f.id}
                aria-label={`Delete finding: ${f.title}`}
                title="Delete finding"
                className="btn btn-icon btn-sm btn-ghost -mt-0.5 hover:text-danger"
              >
                <Icon name="trash" size={15} />
              </button>
            </li>
          ))}
        </ul>
      ) : !fAdding && (
        <Empty icon="shield" className="mt-4" title="No findings on this host">Scans add what they find. You can also add one by hand.</Empty>
      )}
    </Card>
  );
}

function ChangeHistory({ history }: { history: HostHistoryItem[] }) {
  return (
    <Card>
      <CardHeader
        icon="clock"
        title="Change history"
        sub="A snapshot is saved each time ports, services or risk change"
        action={history.length > 0 ? <span className="text-xs text-muted">{history.length} {history.length === 1 ? "snapshot" : "snapshots"}</span> : undefined}
      />
      {history.length ? (
        <div className="mt-3 max-h-[420px] overflow-auto">
          <table className="w-full min-w-[480px] text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr>
                <th className="py-2 pr-4 font-normal">When</th>
                <th className="py-2 pr-4 font-normal">Status</th>
                <th className="py-2 pr-4 font-normal">Open ports</th>
                <th className="py-2 text-right font-normal">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {history.map((snapshot, index) => {
                const before = history[index + 1]?.risk_score;
                const change = snapshot.risk_score !== null && before !== null && before !== undefined ? snapshot.risk_score - before : 0;
                return (
                  <tr key={snapshot.id}>
                    <td className="whitespace-nowrap py-2.5 pr-4 text-muted"><LocalTime value={snapshot.captured_at} /></td>
                    <td className="py-2.5 pr-4">
                      <span className="flex items-center gap-2">
                        {HOST_STATUSES.includes(snapshot.status as HostStatus) && <StatusDot status={snapshot.status as HostStatus} />}
                        {snapshot.status ?? "Unknown"}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{snapshot.open_ports || <span className="font-sans text-muted-dim">None</span>}</td>
                    <td className="whitespace-nowrap py-2.5 text-right">
                      {change !== 0 && <span className="mr-2 text-xs text-muted-dim" title="Change since the snapshot before">{change > 0 ? `+${change}` : change}</span>}
                      <span className="font-medium">{snapshot.risk_score ?? "—"}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty icon="clock" className="mt-4" title="No snapshots yet">
          If this stays empty after a new scan, apply migration 20261108001700 to turn snapshots on.
        </Empty>
      )}
    </Card>
  );
}

/** Which names lead to this address: target domain, then this host, then subdomains. */
function Names({ target, ip, hostname, domains }: { target?: Target; ip: string; hostname: string | null; domains: Subdomain[] }) {
  const step = "relative flex gap-3 pb-4 last:pb-0";
  const line = <span aria-hidden className="absolute bottom-0 left-[15.5px] top-8 w-px bg-border-strong" />;
  const dot = "flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-border-strong bg-inset text-accent";
  return (
    <Card>
      <CardHeader icon="link" title="Names for this address" />
      <ol className="mt-4">
        <li className={step}>
          {line}
          <span className={dot}><Icon name="target" size={15} /></span>
          <div className="min-w-0">
            <p className="text-xs text-muted">Target</p>
            <p className="break-all font-mono text-[13px]">{target?.domain ?? target?.name ?? "Not set"}</p>
          </div>
        </li>
        <li className={step}>
          {line}
          <span className={dot}><Icon name="server" size={15} /></span>
          <div className="min-w-0">
            <p className="text-xs text-muted">This host</p>
            <p className="break-all font-mono text-[13px]">{ip}</p>
            {hostname && <p className="break-all font-mono text-xs text-muted">{hostname}</p>}
          </div>
        </li>
        <li className={step}>
          <span className={dot}><Icon name="globe" size={15} /></span>
          <div className="min-w-0">
            <p className="text-xs text-muted">Subdomains ({domains.length})</p>
            {domains.length ? (
              <ul className="mt-0.5 space-y-0.5">
                {domains.map((domain) => <li key={domain.id} className="break-all font-mono text-[13px]">{domain.subdomain}</li>)}
              </ul>
            ) : (
              <p className="text-[13px]">No subdomain is linked to this address.</p>
            )}
          </div>
        </li>
      </ol>
    </Card>
  );
}

function TargetScans({ scans, targetName }: { scans: Scan[]; targetName?: string }) {
  return (
    <Card>
      <CardHeader icon="queue" title="Scans of this target" sub={scans.length ? `Latest ${scans.length}${targetName ? ` for ${targetName}` : ""}` : undefined} />
      {scans.length ? (
        <ul className="mt-2 divide-y divide-border">
          {scans.map((scan) => (
            <li key={scan.id}>
              <Link href={`/scans/${scan.id}`} className="-mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5 transition-colors hover:bg-tint">
                <ScanStatusIcon status={scan.status} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-mono text-[13px]">{scan.input}</span>
                  <span className="block truncate text-xs text-muted">{MODE_LABELS[scan.mode] ?? scan.mode} · {SCAN_STATUS[scan.status] ?? scan.status}</span>
                </span>
                <span className="shrink-0 text-xs text-muted-dim"><LocalTime value={scan.created_at} show="date" /></span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-4 text-[13px] text-muted">No scans of this target yet.</p>
      )}
    </Card>
  );
}
