"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { ScanStatusIcon } from "@/components/dashboard/RecentScans";
import { FindingDetail } from "@/components/findings/FindingDetail";
import { StatusBadge, titleOf, TrustBadges, useTeamMembers } from "@/components/findings/parts";
import type { FindingRow } from "@/components/findings/types";
import { AddFinding } from "@/components/FindingsTab";
import { LikelihoodBadge } from "@/components/LikelihoodBadge";
import { LocalTime } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusDot } from "@/components/StatusDot";
import { CertificateText } from "@/components/SubdomainsTab";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { isOpen } from "@/lib/risk";
import { SEVERITIES, riskWord } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { ipBytes } from "@/lib/target";
import { SEVERITY_ORDER, type Host, type HostStatus, type Scan, type Subdomain, type Target } from "@/lib/types";

export type HostHistoryItem = {
  id: string; ip: string; status: string | null; open_ports: string | null; services: string | null;
  tech?: string[] | null; risk_score: number | null; captured_at: string;
};
export type HostName = Pick<Subdomain, "id" | "name" | "status" | "cnames" | "ipv6" | "cert" | "http_title">;

const HOST_STATUSES: HostStatus[] = ["Live", "Down", "Filtered"];
const LOWEST_FIRST = [...SEVERITIES].reverse();
const MODE_LABELS: Record<Scan["mode"], string> = { full: "Full scan", passive: "Passive scan", enrich: "Enrichment" };
const SCAN_STATUS: Record<Scan["status"], string> = { queued: "waiting", running: "running", done: "finished", failed: "failed" };

export function HostDetailClient({ host, target, findings, history, names, scans }: {
  host: Host; target: Pick<Target, "id" | "name" | "domain">; findings: FindingRow[]; history: HostHistoryItem[]; names: HostName[]; scans: Scan[];
}) {
  const [editing, setEditing] = useState(false);
  const [now] = useState(Date.now);
  const days = (value: string | null) => (value ? Math.floor((now - new Date(value).getTime()) / 86_400_000) : null);
  const lastSeen = days(host.last_scanned);
  const ipv6 = [...new Set([...(host.ipv6 ?? []), ...names.flatMap((name) => name.ipv6 ?? [])])];
  const score = host.risk_score ?? null;

  return (
    <div className="flex flex-col gap-4">
      <Card glow>
        <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-4">
          <div className="min-w-0">
            <h1 className="break-all font-mono text-xl font-medium leading-tight sm:text-2xl">{host.ip}</h1>
            {host.hostname && <p className="mt-1 break-all font-mono text-[13px] text-muted">{host.hostname}</p>}
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <span className="badge"><StatusDot status={host.status} /><span className="ml-0.5 text-foreground">{host.status}</span></span>
              {(days(host.created_at) ?? 99) < 7 && <span className="badge border-success/40 bg-success/10 text-success">Found in the last 7 days</span>}
              {lastSeen !== null && lastSeen > 14 && <span className="badge border-warning/40 bg-warning/10 text-warning">Not scanned for {lastSeen} days</span>}
            </div>
            <p className="mt-2.5 text-xs text-muted">
              Part of <Link href={`/targets/${target.id}`} className="text-accent hover:underline">{target.name}</Link>
              {" · "}{host.last_scanned ? <>last scanned <LocalTime value={host.last_scanned} show="date" /></> : "never scanned"}
            </p>
          </div>
          <div className="flex items-start gap-6">
            <div>
              <div className="flex items-center gap-2.5">
                {score === null ? <span className="text-[13px] text-muted">No risk score yet</span> : <><span className="numeral text-[40px]">{score}</span><SeverityBadge value={riskWord(score)} /></>}
              </div>
              {score !== null && <p className="mt-1.5 text-xs text-muted">Risk out of 100</p>}
            </div>
            <button type="button" aria-expanded={editing} aria-controls="edit-host" onClick={() => setEditing(!editing)} className="btn min-h-10">
              <Icon name={editing ? "x" : "edit"} size={15} /> {editing ? "Close" : "Edit"}
            </button>
          </div>
        </div>

        <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-4 border-t border-border pt-5 sm:grid-cols-3 lg:grid-cols-6">
          <Fact label="Operating system">{host.os_guess || "Unknown"}</Fact>
          <Fact label="Rated by a person"><LikelihoodBadge value={host.exploitability} /></Fact>
          <Fact label="CDN">{host.cdn_name ?? (host.is_cdn ? "Yes" : "None")}</Fact>
          <Fact label="Web firewall">{host.waf ?? "None found"}</Fact>
          <Fact label="Network">{host.asn ?? "Unknown"}</Fact>
          <Fact label="Checked by">{host.checked_by || "Nobody yet"}</Fact>
          {ipv6.length > 0 && <Fact label="IPv6 addresses" className="col-span-full"><span className="font-mono">{ipv6.join(", ")}</span></Fact>}
          {!!host.origin_ips?.length && <Fact label="Possible real server" className="col-span-full"><span className="font-mono">{host.origin_ips.join(", ")}</span></Fact>}
          {!!host.tech?.length && (
            <Fact label="Software" className="col-span-full">
              <span className="flex flex-wrap gap-1.5">{host.tech.map((name) => <span key={name} className="badge font-mono text-foreground">{name}</span>)}</span>
            </Fact>
          )}
          {host.notes && <Fact label="Notes" className="col-span-full"><span className="whitespace-pre-line">{host.notes}</span></Fact>}
        </dl>
      </Card>

      {editing && <EditHost host={host} onClose={() => setEditing(false)} />}

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <HostFindings host={host} findings={findings} />
          <OpenPorts host={host} listed={host.open_ports ?? ""} services={host.services ?? ""} />
          <ChangeHistory history={history} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Names names={names} targetId={target.id} />
          <TargetScans scans={scans} targetName={target.name} />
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

/** The fields people can edit, by their column in the database. */
const fieldsOf = (host: Host) => ({
  ip: host.ip, status: host.status as string, open_ports: host.open_ports ?? "", services: host.services ?? "",
  os_guess: host.os_guess ?? "", exploitability: host.exploitability as string, notes: host.notes ?? "", checked_by: host.checked_by ?? "",
});
type Fields = ReturnType<typeof fieldsOf>;

function EditHost({ host, onClose }: { host: Host; onClose: () => void }) {
  const router = useRouter();
  const [start] = useState(() => fieldsOf(host));
  const [values, setValues] = useState(start);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const changed = (Object.keys(start) as (keyof Fields)[]).filter((key) => values[key] !== start[key]);

  const bind = (key: keyof Fields) => ({
    value: values[key],
    onChange: (event: ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setValues((current) => ({ ...current, [key]: event.target.value })),
  });

  // Only what was changed is sent: a scan may have updated the other fields since the page was opened.
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!ipBytes(values.ip.trim())) return setError("Write an IP address, like 203.0.113.10.");
    setBusy(true);
    setError(null);
    const { data, error: saveError } = await createClient().from("hosts")
      .update(Object.fromEntries(changed.map((key) => [key, values[key].trim() || null]))).eq("id", host.id).select("id");
    setBusy(false);
    if (saveError) return setError(saveError.code === "23505" ? "This target already has a host with that address." : `Could not save: ${saveError.message}`);
    if (!data?.length) return setError("Nothing was saved. Your role may not allow it, or somebody deleted this host.");
    router.refresh();
    onClose();
  }

  async function remove() {
    if (!confirm(`Delete the host ${host.ip}? It goes for everyone on the team. A later scan can find it again.`)) return;
    setBusy(true);
    setError(null);
    const { data, error: deleteError } = await createClient().rpc("delete_host", { p_host_id: host.id });
    const answer = data as { deleted?: boolean; reason?: string | null } | null;
    if (!deleteError && answer?.deleted) return router.push(`/targets/${host.target_id}?tab=assets&show=hosts`);
    setBusy(false);
    setError(`The host was not deleted: ${deleteError?.message ?? answer?.reason ?? "your role may not allow it."}`);
  }

  return (
    <Card id="edit-host" className="animate-fade-in">
      <CardHeader icon="edit" title="Edit host" sub="The next port scan can overwrite ports, services, operating system and status." />
      <form onSubmit={(event) => void save(event)} className="mt-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Labelled label="IP address"><input {...bind("ip")} className="field font-mono" /></Labelled>
          <Labelled label="Status"><select {...bind("status")} className="field">{HOST_STATUSES.map((option) => <option key={option}>{option}</option>)}</select></Labelled>
          <Labelled label="How risky do you think it is?"><select {...bind("exploitability")} className="field">{LOWEST_FIRST.map((option) => <option key={option}>{option}</option>)}</select></Labelled>
          <Labelled label="Open ports"><input {...bind("open_ports")} placeholder="80/tcp, 443/tcp" className="field font-mono" /></Labelled>
          <Labelled label="Services"><input {...bind("services")} placeholder="nginx, OpenSSH" className="field" /></Labelled>
          <Labelled label="Operating system"><input {...bind("os_guess")} placeholder="Linux 5.x" className="field" /></Labelled>
          <Labelled label="Notes" className="sm:col-span-2"><textarea {...bind("notes")} rows={2} placeholder="Exposure, owner or what you tested" className="field" /></Labelled>
          <Labelled label="Checked by"><input {...bind("checked_by")} placeholder="Your name" className="field" /></Labelled>
        </div>
        {error && <p role="alert" className="mt-4 text-[13px] text-danger">{error}</p>}
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <button type="submit" disabled={busy || !changed.length} className="btn btn-accent min-h-10">{busy ? "Saving" : "Save changes"}</button>
          <button type="button" onClick={onClose} className="btn min-h-10">Cancel</button>
          <button type="button" onClick={() => void remove()} disabled={busy} className="btn btn-ghost min-h-10 hover:text-danger sm:ml-auto"><Icon name="trash" size={14} /> Delete host</button>
        </div>
      </form>
    </Card>
  );
}

function OpenPorts({ host, listed, services }: { host: Host; listed: string; services: string }) {
  const ports = host.ports ?? [];
  return (
    <Card>
      <CardHeader icon="door" title="Open ports" sub={host.ports_scanned_at ? <>Scanned <LocalTime value={host.ports_scanned_at} /></> : "What the last port scan found"} action={ports.length > 0 ? <span className="text-xs text-muted">{ports.length} open</span> : undefined} />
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
                  <td className="py-2.5 pr-4 text-muted">{[port.product, port.version].filter(Boolean).join(" ")}</td>
                  <td className="py-2.5 text-muted">{port.extrainfo}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : !listed && (
        <Empty icon="door" className="mt-4" title="No open ports recorded">
          {host.is_cdn ? "This address belongs to a CDN, so its ports say nothing about the target and are not scanned." : host.ports_scanned_at ? "The last port scan found nothing open." : "Only a full scan checks ports. Start one from the target page."}
        </Empty>
      )}
      {(listed || services) && (
        <p className="mt-3 line-clamp-3 break-words border-t border-border pt-3 text-xs text-muted">
          Host record: <span className="font-mono text-foreground">{listed || "no ports"}</span> · {services || "no services"}
        </p>
      )}
    </Card>
  );
}

function HostFindings({ host, findings }: { host: Host; findings: FindingRow[] }) {
  const router = useRouter();
  const members = useTeamMembers();
  const [adding, setAdding] = useState(false);
  const [all, setAll] = useState(false);
  const [opened, setOpened] = useState<FindingRow | null>(null);
  const sorted = [...findings].sort((a, b) => Number(isOpen(b)) - Number(isOpen(a)) || SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  const shown = all ? sorted : sorted.slice(0, 10);
  const open = findings.filter(isOpen).length;
  if (adding) return <AddFinding targetId={host.target_id} hostId={host.id} onClose={() => setAdding(false)} onSaved={() => { setAdding(false); router.refresh(); }} />;

  return (
    <Card>
      <CardHeader
        icon="findings"
        title="Findings"
        sub={findings.length ? `${open} open, ${findings.length - open} closed` : undefined}
        action={<button type="button" onClick={() => setAdding(true)} className="btn btn-sm min-h-10"><Icon name="plus" size={14} strokeWidth={2.2} /> Add a finding</button>}
      />
      {shown.length > 0 ? (
        <ul className="mt-3 divide-y divide-border">
          {shown.map((finding) => (
            <li key={finding.id}>
              <button type="button" onClick={() => setOpened(finding)} className={`-mx-2 flex w-[calc(100%+1rem)] flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl px-2 py-3 text-left transition-colors hover:bg-tint ${isOpen(finding) ? "" : "text-muted"}`}>
                <span className="min-w-0 flex-1 basis-60 break-words text-sm font-medium">{titleOf(finding)}</span>
                <TrustBadges finding={finding} />
                {finding.status !== "New" && <StatusBadge value={finding.status} />}
                <SeverityBadge value={finding.severity} />
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <Empty icon="shield" className="mt-4" title="No findings on this host">Scans add what they find. You can also add one by hand.</Empty>
      )}
      {shown.length < sorted.length && <button type="button" onClick={() => setAll(true)} className="btn btn-sm mt-3 min-h-10">Show all {sorted.length}</button>}
      {opened && <FindingDetail key={opened.id} finding={opened} members={members} onClose={() => setOpened(null)} onUpdated={() => router.refresh()} />}
    </Card>
  );
}

function ChangeHistory({ history }: { history: HostHistoryItem[] }) {
  return (
    <Card>
      <CardHeader
        icon="history"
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
                      <span className="font-medium">{snapshot.risk_score ?? "None"}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty icon="history" className="mt-4" title="No snapshots yet">
          The first one is saved when a scan sees a change on this host.
        </Empty>
      )}
    </Card>
  );
}

/** The names of the target that lead to this address, with their certificates. */
function Names({ names, targetId }: { names: HostName[]; targetId: string }) {
  const [all, setAll] = useState(false);
  const shown = all ? names : names.slice(0, 8);
  return (
    <Card>
      <CardHeader icon="globe" title="Names for this address" sub={names.length ? `${names.length} ${names.length === 1 ? "name points" : "names point"} here` : undefined} />
      {names.length ? (
        <ul className="mt-2 divide-y divide-border">
          {shown.map((name) => (
            <li key={name.id} className="py-2.5">
              <Link href={`/targets/${targetId}?tab=assets&q=${encodeURIComponent(name.name)}`} className="break-all font-mono text-[13px] hover:text-accent hover:underline">{name.name}</Link>
              {name.http_title && <p className="mt-0.5 break-words text-xs text-muted">{name.http_title}</p>}
              {!!name.cnames?.length && <p className="mt-0.5 break-all text-xs text-muted">Points to {name.cnames.join(", ")}</p>}
              {name.cert && <p className="mt-0.5 flex items-start gap-1.5 text-xs text-muted"><Icon name="award" size={13} className="mt-0.5" /><span className="min-w-0 break-words"><CertificateText cert={name.cert} /></span></p>}
            </li>
          ))}
        </ul>
      ) : <p className="mt-4 text-[13px] text-muted">No name of this target points to this address.</p>}
      {shown.length < names.length && <button type="button" onClick={() => setAll(true)} className="btn btn-sm mt-3 min-h-10">Show all {names.length}</button>}
    </Card>
  );
}

function TargetScans({ scans, targetName }: { scans: Scan[]; targetName?: string }) {
  return (
    <Card>
      <CardHeader icon="list-checks" title="Scans of this target" sub={scans.length ? `Latest ${scans.length}${targetName ? ` for ${targetName}` : ""}` : undefined} />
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
