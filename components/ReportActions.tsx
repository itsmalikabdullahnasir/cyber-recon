"use client";

import { useEffect, useRef, useState } from "react";
import type { Finding, Host, Target } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { selectAll } from "@/lib/supabase/selectAll";
import { downloadFile, toCsv } from "@/lib/csv";
import { Icon, type IconName } from "@/components/ui/Icon";

const RANK: Record<string, number> = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
const REPORT_ROWS = 500;

type ReportData = { hosts: Host[]; hostById: Map<string, Host>; findings: Finding[]; scanCount: number };

/** Everything recorded for the target, worst findings first. */
async function loadReportData(targetId: string): Promise<ReportData> {
  const supabase = createClient();
  const [hosts, findings, scans] = await Promise.all([
    selectAll<Host>((from, to) => supabase.from("hosts")
      .select("id, ip, hostname, status, open_ports, tech, services, risk_score").eq("target_id", targetId).order("id").range(from, to) as never),
    selectAll<Finding>((from, to) => supabase.from("findings")
      .select("id, host_id, title, severity, status, cve_id, cvss, affected_url, remediation, created_at").eq("target_id", targetId).order("id").range(from, to) as never),
    supabase.from("scans").select("id", { count: "exact", head: true }).eq("target_id", targetId),
  ]);
  if (scans.error) throw new Error(scans.error.message);
  hosts.sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0));
  findings.sort((a, b) => RANK[b.severity] - RANK[a.severity] || (b.cvss ?? 0) - (a.cvss ?? 0));
  return { hosts, hostById: new Map(hosts.map((host) => [host.id, host])), findings, scanCount: scans.count ?? 0 };
}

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

function buildExecutiveHtml(
  target: Target,
  { hosts, hostById, findings, scanCount }: ReportData,
): string {
  const critical = findings.filter((f) => f.severity === "Critical").length;
  const high = findings.filter((f) => f.severity === "High").length;
  const medium = findings.filter((f) => f.severity === "Medium").length;
  const low = findings.filter((f) => f.severity === "Low").length;
  const fixed = findings.filter((f) => f.status === "Fixed").length;
  const total = findings.length;
  const fixRate = total > 0 ? `${Math.round((fixed / total) * 100)}%` : "—";

  const liveHosts = hosts.filter((h) => h.status === "Live").length;
  const listed = findings.filter((f) => f.status !== "False Positive");
  const rows = listed.slice(0, REPORT_ROWS).map((finding) => {
    const host = hostById.get(finding.host_id ?? "");
    return `
    <tr>
      <td><span class="badge ${finding.severity.toLowerCase()}">${escapeHtml(finding.severity)}</span></td>
      <td><strong>${escapeHtml(finding.title)}</strong><br/><small class="text-muted">${escapeHtml(finding.cve_id ?? "No CVE")}</small></td>
      <td><code>${escapeHtml(host?.ip ?? "Unassigned")}</code><br/><small class="text-muted">${escapeHtml(host?.hostname ?? "")}</small></td>
      <td><code class="url">${escapeHtml(finding.affected_url ?? "—")}</code></td>
      <td><span class="status-badge">${escapeHtml(finding.status)}</span></td>
    </tr>`;
  }).join("");

  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(target.name)} — Executive Security Reconnaissance Report</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font: 13px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #0f172a; background: #fff; line-height: 1.5; padding: 40px; max-width: 1100px; margin: 0 auto; }
    .header { border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }
    .brand { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1.5px; color: #475569; }
    h1 { font-size: 24px; font-weight: 800; color: #0f172a; margin-top: 4px; }
    .meta { font-size: 12px; color: #64748b; margin-top: 4px; }
    .print-btn { background: #0f172a; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .stats { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin: 24px 0; }
    .stat { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
    .stat-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: #64748b; }
    .stat-value { font-size: 24px; font-weight: 800; margin-top: 4px; display: block; }
    .critical-val { color: #dc2626; }
    .high-val { color: #ea580c; }
    .fixed-val { color: #16a34a; }
    h2 { font-size: 16px; font-weight: 700; color: #0f172a; margin: 32px 0 12px; border-left: 3px solid #0f172a; padding-left: 8px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    th { text-align: left; background: #f1f5f9; padding: 8px 10px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: #475569; border-bottom: 1px solid #cbd5e1; }
    td { padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    code { font-family: ui-monospace, Menlo, Monaco, Consolas, monospace; font-size: 11px; background: #f1f5f9; padding: 2px 4px; border-radius: 4px; }
    .url { word-break: break-all; max-width: 320px; display: inline-block; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; text-transform: uppercase; }
    .badge.critical { background: #fee2e2; color: #991b1b; }
    .badge.high { background: #ffedd5; color: #9a3412; }
    .badge.medium { background: #fef3c7; color: #92400e; }
    .badge.low { background: #e0f2fe; color: #075985; }
    .badge.info { background: #f1f5f9; color: #475569; }
    .status-badge { font-size: 11px; font-weight: 600; color: #334155; }
    .text-muted { color: #64748b; font-size: 11px; }
    .footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #94a3b8; display: flex; justify-content: space-between; }
    @media print {
      body { padding: 0; }
      .print-btn { display: none; }
      .footer { page-break-after: avoid; }
    }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">Cyber Recon · Attack Surface Assessment</div>
      <h1>${escapeHtml(target.name)}</h1>
      <div class="meta">
        Scope Target: <strong>${escapeHtml(target.domain ?? target.ip_range ?? "Target Scope")}</strong> · 
        Assessment Date: ${escapeHtml(new Date().toLocaleDateString())} · 
        Scans run: ${scanCount}
      </div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>

  <div class="stats">
    <div class="stat"><div class="stat-label">Live hosts</div><span class="stat-value">${liveHosts} / ${hosts.length}</span></div>
    <div class="stat"><div class="stat-label">Total Findings</div><span class="stat-value">${total}</span></div>
    <div class="stat"><div class="stat-label">Critical</div><span class="stat-value critical-val">${critical}</span></div>
    <div class="stat"><div class="stat-label">High / Med / Low</div><span class="stat-value high-val">${high} / ${medium} / ${low}</span></div>
    <div class="stat"><div class="stat-label">Fixed Issues</div><span class="stat-value fixed-val">${fixed}</span></div>
    <div class="stat"><div class="stat-label">Remediation Rate</div><span class="stat-value">${fixRate}</span></div>
  </div>

  <h2>Identified Security Findings</h2>
  ${listed.length > REPORT_ROWS ? `<p class="text-muted">The ${REPORT_ROWS} most serious of ${listed.length} findings. The remediation CSV lists all of them.</p>` : ""}
  <table>
    <thead>
      <tr>
        <th style="width: 80px;">Severity</th>
        <th>Vulnerability / Advisory</th>
        <th>Asset IP / Host</th>
        <th>Affected URL</th>
        <th style="width: 90px;">Lifecycle</th>
      </tr>
    </thead>
    <tbody>
      ${rows || '<tr><td colspan="5">No findings detected during active assessment.</td></tr>'}
    </tbody>
  </table>

  <div class="footer">
    <span>CONFIDENTIAL · Generated by Cyber Recon Platform</span>
    <span>Version-based matches need manual confirmation before they are reported.</span>
  </div>
</body>
</html>`;
}

export function ReportActions({
  target,
}: {
  target: Target;
}) {
  const [copiedLink, setCopiedLink] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileName = target.name.replace(/[^a-z0-9]+/gi, "-").toLowerCase();

  async function withData(run: (data: ReportData) => void | Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await run(await loadReportData(target.id));
    } catch (e) {
      setError(`Could not build the report: ${e instanceof Error ? e.message : "unknown error"}`);
    } finally {
      setBusy(false);
    }
  }

  function exportHostReport({ hosts, findings }: ReportData) {
    const byHost = Map.groupBy(findings, (finding) => finding.host_id);
    const header = [
      "ip",
      "hostname",
      "status",
      "open_ports",
      "technologies",
      "finding_count",
      "critical",
      "high",
      "risk_score",
    ];
    const rows = hosts.map((host) => {
      const related = byHost.get(host.id) ?? [];
      return [
        host.ip,
        host.hostname,
        host.status,
        host.open_ports,
        host.tech?.join("; ") ?? host.services,
        related.length,
        related.filter((f) => f.severity === "Critical").length,
        related.filter((f) => f.severity === "High").length,
        host.risk_score ?? 0,
      ];
    });
    downloadFile(`${fileName}-host-inventory.csv`, toCsv(header, rows), "text/csv");
  }

  function exportRemediationReport({ hostById, findings }: ReportData) {
    const header = [
      "title",
      "severity",
      "status",
      "cve_id",
      "cvss",
      "host_ip",
      "affected_url",
      "remediation",
      "created_at",
    ];
    const rows = findings.map((f) => {
      const host = hostById.get(f.host_id ?? "");
      return [
        f.title,
        f.severity,
        f.status,
        f.cve_id ?? "",
        f.cvss ?? "",
        host?.ip ?? "unassigned",
        f.affected_url ?? "",
        f.remediation ?? "",
        f.created_at,
      ];
    });
    downloadFile(`${fileName}-remediation-actions.csv`, toCsv(header, rows), "text/csv");
  }

  function exportVerificationReport({ hostById, findings }: ReportData) {
    const fixedFindings = findings.filter((f) => f.status === "Fixed");
    const openFindings = findings.filter((f) => f.status !== "Fixed" && f.status !== "False Positive");
    const summary = [
      `Target: ${target.name} (${target.domain ?? "n/a"})`,
      `Verification Date: ${new Date().toISOString()}`,
      `Verified Fixed: ${fixedFindings.length}`,
      `Remaining Open: ${openFindings.length}`,
      `Remediation Ratio: ${findings.length ? `${Math.round((fixedFindings.length / findings.length) * 100)}%` : "no findings"}`,
      "",
      "--- VERIFIED FIXED VULNERABILITIES ---",
      ...fixedFindings.map(
        (f) => `[FIXED] ${f.severity} - ${f.title} (${hostById.get(f.host_id ?? "")?.ip ?? "host"})`
      ),
      "",
      "--- OUTSTANDING EXPOSURES ---",
      ...openFindings.map(
        (f) => `[OPEN] ${f.severity} - ${f.title} (${hostById.get(f.host_id ?? "")?.ip ?? "host"})`
      ),
    ].join("\n");

    downloadFile(`${fileName}-verification-report.txt`, summary, "text/plain");
  }

  function openExecutiveReport() {
    // Opened before loading: browsers block windows that open later than the click.
    const report = window.open("", "_blank");
    if (!report) {
      setError("The browser blocked the report window. Allow pop-ups for this site.");
      return;
    }
    report.document.write("<p style='font:14px sans-serif;padding:40px'>Building the report…</p>");
    void withData((data) => {
      report.document.open();
      report.document.write(buildExecutiveHtml(target, data));
      report.document.close();
    });
  }

  async function copyReportSummary({ hosts, findings }: ReportData) {
    const critical = findings.filter((f) => f.severity === "Critical").length;
    const high = findings.filter((f) => f.severity === "High").length;
    const summary = `🛡️ **Cyber Recon Executive Summary: ${target.name}**\n- Domain: ${target.domain ?? "N/A"}\n- Live hosts: ${hosts.filter((h) => h.status === "Live").length} of ${hosts.length}\n- Findings Total: ${findings.length}\n- Critical: ${critical} | High: ${high}\n- Assessment Generated: ${new Date().toLocaleString()}`;
    await navigator.clipboard.writeText(summary);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2000);
  }

  const exports: { icon: IconName; label: string; about: string; run: (data: ReportData) => void | Promise<void> }[] = [
    { icon: "server", label: "Host inventory", about: "CSV, one row per host", run: exportHostReport },
    { icon: "findings", label: "Remediation plan", about: "CSV, one row per finding", run: exportRemediationReport },
    { icon: "check", label: "Verification report", about: "Text file, what is fixed and what is open", run: exportVerificationReport },
    { icon: "copy", label: "Copy summary", about: "Short text for a chat or an email", run: copyReportSummary },
  ];

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <ExportMenu busy={busy} items={exports.map(({ run, ...item }) => ({ ...item, onPick: () => void withData(run) }))} />
        <button type="button" disabled={busy} onClick={openExecutiveReport} className="btn btn-accent">
          <Icon name="audit" size={16} /> Executive report (PDF)
        </button>
      </div>
      <p role="status" className="text-xs text-muted empty:hidden">{busy ? "Collecting data…" : copiedLink ? "Summary copied" : ""}</p>
      {error && <p role="alert" className="max-w-sm text-xs text-danger">{error}</p>}
    </div>
  );
}

function ExportMenu({ busy, items }: {
  busy: boolean; items: { icon: IconName; label: string; about: string; onPick: () => void }[];
}) {
  const [open, setOpen] = useState(false);
  const [alignRight, setAlignRight] = useState(false);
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
          // The menu is 288px wide; open it leftwards when it would leave the screen.
          setAlignRight(event.currentTarget.getBoundingClientRect().left + 300 > window.innerWidth);
          setOpen(!open);
        }}
        className="btn"
      >
        <Icon name="download" size={16} /> Export
        <Icon name="chevron-down" size={14} className={`text-muted transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <ul className={`card animate-fade-in absolute top-full z-50 mt-2 w-72 border-border-strong p-1.5 ${alignRight ? "right-0" : "left-0"}`}>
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
