"use client";

import { useEffect, useRef, useState } from "react";
import { describe } from "@/components/changes/events";
import { messageOf } from "@/components/findings/queries";
import { titleOf, VERIFICATION } from "@/components/findings/parts";
import type { AssetEvent, Finding, Host, ScopeEntry, Target } from "@/lib/types";
import { isKnownExploited, isOpen, isVersionMatch } from "@/lib/risk";
import { SEVERITIES } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { selectAll } from "@/lib/supabase/selectAll";
import { downloadFile, toCsv } from "@/lib/csv";
import { Icon, type IconName } from "@/components/ui/Icon";

const EVIDENCE_LENGTH = 3000; // characters per finding; the app keeps all of it
const EVENTS = 200;

type ReportData = {
  hosts: Host[]; hostById: Map<string, Host>; findings: Finding[]; scope: ScopeEntry[]; names: number;
  scans: number; finishedScans: number; lastScan: string | null; aiSummary: string | null;
  events: AssetEvent[]; eventCount: number; since: string; sinceReport: boolean;
};

/** When this browser last made a report of the target. Changes are listed from then on. */
const reportKey = (targetId: string) => `last-report:${targetId}`;

/** Everything recorded for the target, worst findings first. */
async function loadReportData(targetId: string): Promise<ReportData> {
  const supabase = createClient();
  const before = localStorage.getItem(reportKey(targetId));
  const since = before ?? new Date(Date.now() - 30 * 86_400_000).toISOString();
  const [hosts, findings, scope, scans, finished, names, events] = await Promise.all([
    selectAll<Host>((from, to) => supabase.from("hosts")
      .select("id, ip, hostname, status, open_ports, tech, services, risk_score").eq("target_id", targetId).order("id").range(from, to) as never),
    selectAll<Finding>((from, to) => supabase.from("findings")
      .select("*").eq("target_id", targetId).order("id").range(from, to) as never),
    selectAll<ScopeEntry>((from, to) => supabase.from("scope_entries").select("*").eq("target_id", targetId).order("id").range(from, to) as never),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("target_id", targetId),
    supabase.from("scans").select("finished_at, ai_summary", { count: "exact" }).eq("target_id", targetId).eq("status", "done").order("finished_at", { ascending: false, nullsFirst: false }).limit(1),
    supabase.from("subdomains").select("id", { count: "exact", head: true }).eq("target_id", targetId),
    supabase.from("asset_events").select("*", { count: "exact" }).eq("target_id", targetId).gte("created_at", since).order("id", { ascending: false }).limit(EVENTS),
  ]);
  const failed = [scans, finished, names, events].find((result) => result.error)?.error;
  if (failed) throw new Error(failed.message);
  const rank = (finding: Finding) => SEVERITIES.indexOf(finding.severity);
  hosts.sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0));
  findings.sort((a, b) => rank(a) - rank(b) || (b.cvss ?? 0) - (a.cvss ?? 0));
  return {
    hosts, hostById: new Map(hosts.map((host) => [host.id, host])), findings, scope, names: names.count ?? 0,
    scans: scans.count ?? 0, finishedScans: finished.count ?? 0, lastScan: finished.data?.[0]?.finished_at ?? null,
    aiSummary: (finished.data?.[0] as { ai_summary?: string | null } | undefined)?.ai_summary ?? null,
    events: (events.data ?? []) as AssetEvent[], eventCount: events.count ?? 0, since, sinceReport: before !== null,
  };
}

/** Open problems, version matches nobody confirmed, and what is closed, in that order. */
function split(findings: Finding[]) {
  const open = findings.filter(isOpen);
  return {
    open: open.filter((finding) => !isVersionMatch(finding) || isKnownExploited(finding)),
    possible: open.filter((finding) => isVersionMatch(finding) && !isKnownExploited(finding)),
    accepted: findings.filter((finding) => finding.status === "Accepted Risk"),
    fixed: findings.filter((finding) => finding.status === "Fixed"),
  };
}

const checkOf = (finding: Finding) => (isVersionMatch(finding) ? "Version match, not confirmed" : VERIFICATION[finding.verification ?? "unverified"].label);
const day = (value: string | null | undefined) => (value ? new Date(value).toLocaleDateString(undefined, { dateStyle: "medium" }) : "");
const plural = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`;

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(
    /[&<>"']/g,
    (character) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      }[character] ?? character)
  );
}


function buildReport(target: Target, data: ReportData): string {
  const { hosts, hostById, scope, events } = data;
  const { open, possible, accepted, fixed } = split(data.findings);
  const count = (severity: string) => open.filter((finding) => finding.severity === severity).length;
  const place = (finding: Finding) => {
    const host = hostById.get(finding.host_id ?? "");
    return finding.affected_url ?? host?.hostname ?? host?.ip ?? "Whole target";
  };
  const badge = (severity: string) => `<span class="badge ${severity.toLowerCase()}">${escapeHtml(severity)}</span>`;
  const table = (head: string[], rows: string[][], empty = "") =>
    rows.length ? `<table><thead><tr>${head.map((cell) => `<th>${cell}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table>` : `<p>${empty}</p>`;

  // Synthesized insights (source "insight"): exploit chains that combine into one path, and
  // "systemic" issues that recur across many hosts. Both lead the report, each under its own
  // heading, so a reader sees the real attack paths and the shared mistakes before the list.
  const insightsOpen = open.filter((finding) => finding.source === "insight");
  const chains = insightsOpen.filter((finding) => !(finding.tags ?? []).includes("systemic"));
  const systemic = insightsOpen.filter((finding) => (finding.tags ?? []).includes("systemic"));
  const insightSection = (title: string, lead: string, items: Finding[]) => items.length
    ? `<h2>${title} (${items.length})</h2><p>${lead}</p>${items.map((finding) => `<section class="finding"><h3>${escapeHtml(titleOf(finding))} ${badge(finding.severity)}</h3>${finding.evidence ? `<p class="pre">${escapeHtml(finding.evidence.slice(0, EVIDENCE_LENGTH))}</p>` : ""}${finding.remediation ? `<p class="meta">${escapeHtml(finding.remediation)}</p>` : ""}</section>`).join("")}`
    : "";
  const nothing = data.finishedScans
    ? "No open findings recorded by your scans. This does not prove that there are none: scans only find what their checks look for."
    : "No scan of this target has finished yet, so nothing was checked.";
  const details = open.map((finding, index) => {
    const host = hostById.get(finding.host_id ?? "");
    const facts = [
      ["Where", place(finding)], ["Host", [host?.hostname, host?.ip].filter(Boolean).join(" / ")], ["CVE", finding.cve_id], ["CVSS", finding.cvss], ["Weakness", finding.cwe],
      ["Status", finding.status], ["Re-check", checkOf(finding) + (finding.verification_note ? `: ${finding.verification_note}` : "")], ["First seen", day(finding.created_at)],
    ].filter(([, value]) => value !== null && value !== undefined && value !== "");
    const evidence = finding.evidence ?? "";
    return `<section class="finding">
      <h3>${index + 1}. ${escapeHtml(titleOf(finding))} ${badge(finding.severity)}${isKnownExploited(finding) ? ' <span class="badge critical">Known exploited</span>' : ""}</h3>
      <dl>${facts.map(([label, value]) => `<div><dt>${label}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>
      ${evidence ? `<h4>Evidence</h4><pre>${escapeHtml(evidence.slice(0, EVIDENCE_LENGTH))}${evidence.length > EVIDENCE_LENGTH ? "\n(shortened, the full text is in the app)" : ""}</pre>` : ""}
      ${finding.remediation ? `<h4>How to fix it</h4><p class="pre">${escapeHtml(finding.remediation)}</p>` : ""}
    </section>`;
  }).join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(target.name)}: security report</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font: 13px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #0f172a; background: #fff; line-height: 1.5; padding: 40px 24px; max-width: 1000px; margin: 0 auto; }
    .header { border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 20px; display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: flex-end; }
    h1 { font-size: 24px; } h2 { font-size: 17px; margin: 32px 0 8px; } h3 { font-size: 14px; } h4 { font-size: 12px; margin: 10px 0 4px; color: #475569; }
    p { margin: 6px 0; } .meta, small { color: #64748b; font-size: 12px; }
    .print-btn { background: #0f172a; color: #fff; border: none; padding: 10px 16px; border-radius: 6px; font-size: 13px; cursor: pointer; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 10px; margin: 16px 0; }
    .stat { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; } .stat span { font-size: 12px; color: #64748b; } .stat b { font-size: 22px; display: block; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    th { text-align: left; background: #f1f5f9; padding: 7px 9px; color: #475569; }
    td { padding: 7px 9px; border-bottom: 1px solid #e2e8f0; vertical-align: top; overflow-wrap: anywhere; }
    pre, .pre { white-space: pre-wrap; overflow-wrap: anywhere; } pre { font: 11px ui-monospace, Menlo, Consolas, monospace; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; }
    .finding { border-top: 1px solid #cbd5e1; padding: 14px 0; } dl { display: flex; flex-wrap: wrap; gap: 4px 20px; margin-top: 6px; } dt { display: inline; color: #64748b; } dt::after { content: ": "; } dd { display: inline; overflow-wrap: anywhere; }
    .badge { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 11px; font-weight: 600; background: #f1f5f9; color: #475569; }
    .critical { background: #fee2e2; color: #991b1b; } .high { background: #ffedd5; color: #9a3412; } .medium { background: #fef3c7; color: #92400e; } .low { background: #e0f2fe; color: #075985; }
    ul { padding-left: 18px; } .footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 11px; }
    .ai { border-left: 3px solid #cbd5e1; background: #f8fafc; border-radius: 0 6px 6px 0; padding: 10px 14px; margin: 10px 0; }
    @media print { body { padding: 0; max-width: none; } .print-btn { display: none; } tr, h3, dl { break-inside: avoid; } h2, h3, h4 { break-after: avoid; } }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>${escapeHtml(target.name)}</h1>
      <p class="meta">Security report, ${escapeHtml(day(new Date().toISOString()))} · ${escapeHtml(target.domain ?? target.ip_range ?? "no domain set")} · ${plural(data.finishedScans, "finished scan")}${data.lastScan ? `, the last one on ${escapeHtml(day(data.lastScan))}` : ""}</p>
    </div>
    <button class="print-btn" onclick="window.print()">Print or save as PDF</button>
  </div>

  <h2>Summary</h2>
  <p>${open.length ? `Your scans recorded ${plural(open.length, "open finding")}. ${count("Critical") + count("High") ? `Start with the ${count("Critical") + count("High")} rated critical or high.` : "None is rated critical or high."}` : nothing}</p>
  ${data.aiSummary ? `<div class="ai"><p class="meta">In plain language — AI-generated from the last scan, verify against the findings below.</p><p class="pre">${escapeHtml(data.aiSummary)}</p></div>` : ""}
  <div class="stats">
    ${SEVERITIES.map((severity) => `<div class="stat"><b>${count(severity)}</b><span>${severity}, open</span></div>`).join("")}
    <div class="stat"><b>${fixed.length}</b><span>Fixed</span></div>
    <div class="stat"><b>${hosts.length}</b><span>Hosts</span></div>
    <div class="stat"><b>${data.names}</b><span>Names</span></div>
  </div>

  ${insightSection("Attack paths", "Separate issues that line up into a single, higher-impact path. Each names the findings it builds on — fixing any one link breaks the chain.", chains)}

  ${insightSection("Systemic issues", "One problem repeated across many hosts — a shared configuration or deployment, best fixed once at the shared layer.", systemic)}

  <h2>Changes since ${escapeHtml(day(data.since))}</h2>
  <p class="meta">${data.sinceReport ? "Since the last report made in this browser." : "The last 30 days, because no earlier report was made in this browser."}</p>
  ${events.length ? `<ul>${events.map((event) => `<li>${escapeHtml(day(event.created_at))}: ${escapeHtml(describe(event))}</li>`).join("")}</ul>${data.eventCount > events.length ? `<p class="meta">The latest ${events.length} of ${data.eventCount}.</p>` : ""}` : "<p>Your scans recorded no changes in this time.</p>"}

  <h2>Open findings (${open.length})</h2>
  ${table(["Severity", "Finding", "Where", "Re-check", "Status"], open.map((finding) => [badge(finding.severity), escapeHtml(titleOf(finding)), escapeHtml(place(finding)), escapeHtml(checkOf(finding)), escapeHtml(finding.status)]), nothing)}

  ${possible.length ? `<h2>Possible, not confirmed (${possible.length})</h2>
  <p>These servers report a software version with known vulnerabilities. Nobody has checked whether they are affected: the fix may already be installed.</p>
  ${table(["Severity", "Version match", "Where", "CVSS"], possible.map((finding) => [badge(finding.severity), escapeHtml(titleOf(finding)), escapeHtml(place(finding)), escapeHtml(finding.cvss ?? "")]))}` : ""}

  ${accepted.length ? `<h2>Accepted risks (${accepted.length})</h2>
  ${table(["Severity", "Finding", "Where", "Reason", "Until"], accepted.map((finding) => [badge(finding.severity), escapeHtml(titleOf(finding)), escapeHtml(place(finding)), escapeHtml(finding.accepted_reason ?? "No reason recorded"), escapeHtml(day(finding.accepted_until))]))}` : ""}

  ${open.length ? `<h2>Details and evidence</h2>${details}` : ""}

  <h2>Appendix: hosts (${hosts.length})</h2>
  ${table(["Address", "Name", "Status", "Open ports"], hosts.map((host) => [host.ip, host.hostname, host.status, host.open_ports].map(escapeHtml)), "No hosts recorded.")}

  <h2>Appendix: scope</h2>
  <p>The target is marked ${escapeHtml(target.scope)}. Active tests were only allowed on the entries below.</p>
  ${table(["Rule", "Entry", "Ends", "Note"], scope.map((entry) => [entry.effect === "deny" ? "Never test" : "Allowed", escapeHtml(entry.value), escapeHtml(entry.expires_at ? day(entry.expires_at) : "No end date"), escapeHtml(entry.note)]), "The allowlist is empty, so only passive checks could run.")}

  <p class="footer">Confidential. &quot;Confirmed by re-check&quot; means a second, harmless request saw the same problem. Everything else needs a person to confirm it.</p>
</body>
</html>`;
}

export function ReportActions({ target }: { target: Target }) {
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileName = target.name.replace(/[^a-z0-9]+/gi, "-").toLowerCase();

  async function withData(run: (data: ReportData) => void | Promise<void>) {
    setBusy(true);
    setDone(null);
    setError(null);
    try {
      await run(await loadReportData(target.id));
    } catch (caught) {
      setError(`Could not build the report: ${messageOf(caught)}`);
    }
    setBusy(false);
  }

  function openReport() {
    // Opened before loading: browsers block windows that open later than the click.
    const report = window.open("", "_blank");
    if (!report) return setError("The browser blocked the report window. Allow pop-ups for this site and try again.");
    report.document.write("<p style='font:14px sans-serif;padding:40px'>Building the report</p>");
    void withData((data) => {
      report.document.open();
      report.document.write(buildReport(target, data));
      report.document.close();
      localStorage.setItem(reportKey(target.id), new Date().toISOString());
    });
  }

  function exportHosts({ hosts, findings }: ReportData) {
    const byHost = Map.groupBy(findings.filter(isOpen), (finding) => finding.host_id);
    const rows = hosts.map((host) => {
      const related = byHost.get(host.id) ?? [];
      const count = (severity: string) => related.filter((finding) => finding.severity === severity).length;
      return [host.ip, host.hostname, host.status, host.open_ports, host.tech?.join("; ") ?? host.services, related.length, count("Critical"), count("High"), host.risk_score ?? 0];
    });
    downloadFile(`${fileName}-hosts.csv`, toCsv(["ip", "hostname", "status", "open_ports", "technologies", "open_findings", "critical", "high", "risk_score"], rows), "text/csv");
  }

  function exportFindings({ hostById, findings }: ReportData) {
    const rows = findings.map((finding) => {
      const host = hostById.get(finding.host_id ?? "");
      return [titleOf(finding), finding.severity, finding.status, checkOf(finding), finding.verification_note, finding.cve_id, finding.cvss, host?.ip, host?.hostname, finding.affected_url,
        finding.remediation, finding.evidence, finding.accepted_reason, finding.accepted_until, finding.created_at];
    });
    downloadFile(`${fileName}-findings.csv`, toCsv(["title", "severity", "status", "recheck", "recheck_note", "cve_id", "cvss", "host_ip", "hostname", "affected_url", "remediation", "evidence", "accepted_reason", "accepted_until", "created_at"], rows), "text/csv");
  }

  function exportProgress({ hostById, findings }: ReportData) {
    const { open, possible, accepted, fixed } = split(findings);
    const line = (finding: Finding) => `${finding.severity}: ${titleOf(finding)} (${finding.affected_url ?? hostById.get(finding.host_id ?? "")?.ip ?? "no host"})`;
    const list = (title: string, items: Finding[]) => [`${title} (${items.length})`, ...items.map((finding) => `  ${line(finding)}`), ""];
    downloadFile(`${fileName}-fixed-and-open.txt`, [
      `${target.name} (${target.domain ?? "no domain"}), ${day(new Date().toISOString())}`, "",
      ...list("Marked as fixed", fixed), ...list("Still open", open), ...list("Accepted risks", accepted), ...list("Version matches nobody confirmed", possible),
    ].join("\n"), "text/plain");
  }

  async function copySummary({ hosts, findings, lastScan }: ReportData) {
    const { open, possible } = split(findings);
    const count = (severity: string) => open.filter((finding) => finding.severity === severity).length;
    await navigator.clipboard.writeText([
      `${target.name} (${target.domain ?? "no domain"})`,
      `Open findings: ${open.length} (${count("Critical")} critical, ${count("High")} high, ${count("Medium")} medium)`,
      possible.length ? `Not confirmed, matched by version only: ${possible.length}` : null,
      `Hosts: ${hosts.length}, ${hosts.filter((host) => host.status === "Live").length} live`,
      `Last finished scan: ${day(lastScan) || "none yet"}`,
    ].filter(Boolean).join("\n")).catch(() => { throw new Error("the browser blocked copying. Allow clipboard access for this site."); });
    setDone("Summary copied");
  }

  const items: { icon: IconName; label: string; about: string; onPick: () => void }[] = [
    { icon: "audit", label: "Full report", about: "Opens in a new tab, to print or save as PDF", onPick: openReport },
    { icon: "copy", label: "Copy a short summary", about: "For a chat or an email", onPick: () => void withData(copySummary) },
    { icon: "findings", label: "All findings", about: "CSV with evidence and how to fix each one", onPick: () => void withData(exportFindings) },
    { icon: "server", label: "All hosts", about: "CSV, one row per host", onPick: () => void withData(exportHosts) },
    { icon: "list-checks", label: "Fixed and still open", about: "Plain text list", onPick: () => void withData(exportProgress) },
  ];

  return (
    <div className="flex flex-col gap-2">
      <ReportMenu busy={busy} items={items} />
      <p role="status" className="text-xs text-muted empty:hidden">{done ?? ""}</p>
      {error && <p role="alert" className="max-w-xs text-xs text-danger">{error}</p>}
    </div>
  );
}

function ReportMenu({ busy, items }: {
  busy: boolean; items: { icon: IconName; label: string; about: string; onPick: () => void }[];
}) {
  const [open, setOpen] = useState(false);
  const [shift, setShift] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    function onDown(event: MouseEvent) {
      if (!ref.current?.contains(event.target as Node)) setOpen(false);
    }
    function onKey(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      setOpen(false);
      trigger.current?.focus();
    }
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div ref={ref} className="relative">
      <button
        ref={trigger}
        type="button"
        disabled={busy}
        aria-expanded={open}
        onClick={(event) => {
          // The menu is 288px wide; open it leftwards when it would leave the screen, but never past the left edge.
          const { left, width } = event.currentTarget.getBoundingClientRect();
          setShift(left + 300 > window.innerWidth ? Math.max(12 - left, width - 288) : 0);
          setOpen(!open);
        }}
        className="btn min-h-10"
      >
        <Icon name="audit" size={16} /> {busy ? "Collecting" : "Report"}
        <Icon name="chevron-down" size={14} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <ul style={{ left: shift }} className="card animate-fade-in absolute top-full z-50 mt-2 w-72 border-border-strong p-1.5">
          {items.map((item) => (
            <li key={item.label}>
              <button
                type="button"
                onClick={() => { setOpen(false); trigger.current?.focus(); item.onPick(); }}
                className="flex w-full items-center gap-3 rounded-2xl px-3 py-2.5 text-left hover:bg-tint"
              >
                <Icon name={item.icon} size={16} className="text-accent" />
                <span className="min-w-0">
                  <span className="block text-[13px] font-medium">{item.label}</span>
                  <span className="block text-xs text-muted">{item.about}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
