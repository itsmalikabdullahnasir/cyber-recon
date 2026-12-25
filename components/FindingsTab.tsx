"use client";

import { useState } from "react";
import Link from "next/link";
import type { Finding, Host, Severity, FindingStatus } from "@/lib/types";
import { SEVERITY_ORDER } from "@/lib/types";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";

const LABEL = "flex flex-col gap-1.5 text-xs text-muted";

export function FindingsTab({
  targetId, hosts, findings, total,
}: {
  targetId: string; hosts: Host[]; findings: Finding[];
  /** All findings of the target; `findings` holds only the worst of them. */
  total: number;
}) {
  const [adding, setAdding] = useState(false);
  const [title, setTitle] = useState("");
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState<Severity>("Info");
  const [status, setStatus] = useState<FindingStatus>("New");
  const [hostId, setHostId] = useState<string>("");
  const [evidence, setEvidence] = useState("");
  const [remediation, setRemediation] = useState("");
  const [foundBy, setFoundBy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  function resetForm() {
    setTitle(""); setType(""); setSeverity("Info"); setStatus("New");
    setHostId(""); setEvidence(""); setRemediation(""); setFoundBy("");
  }

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim()) { setError("Title is required"); return; }
    setError(null); setLoading(true);
    const supabase = createClient();
    const { error } = await supabase.from("findings").insert({
      target_id: targetId, host_id: hostId || null, title: title.trim(),
      type: type.trim() || null, severity, status,
      evidence: evidence.trim() || null, remediation: remediation.trim() || null,
      found_by: foundBy.trim() || null,
    });
    if (error) { setError(error.message); setLoading(false); return; }
    resetForm(); setAdding(false); setLoading(false); window.location.reload();
  }

  async function handleDelete(findingId: string) {
    if (!confirm("Delete this finding?")) return;
    setDeletingId(findingId);
    const supabase = createClient();
    await supabase.from("findings").delete().eq("id", findingId);
    window.location.reload();
  }

  const sortedFindings = [...findings].sort(
    (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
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
            title="New finding"
            action={<button type="button" onClick={closeForm} aria-label="Close the form" className="btn btn-sm btn-icon"><Icon name="x" size={14} /></button>}
          />
          <form onSubmit={handleAdd} className="mt-5 flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <label className={LABEL}>
                <span>Title <span className="text-danger">*</span></span>
                <input type="text" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Reflected XSS on login form" autoFocus className="field" />
              </label>
              <label className={LABEL}>
                Type
                <input type="text" value={type} onChange={(e) => setType(e.target.value)} placeholder="XSS, SQLi, IDOR" className="field" />
              </label>
              <label className={LABEL}>
                Severity
                <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} className="field">
                  <option>Info</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option>
                </select>
              </label>
              <label className={LABEL}>
                Status
                <select value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)} className="field">
                  <option>New</option><option>Confirmed</option><option>Reported</option><option>Fixed</option><option>False Positive</option>
                </select>
              </label>
              <label className={LABEL}>
                Host
                <select value={hostId} onChange={(e) => setHostId(e.target.value)} className="field">
                  <option value="">Not tied to a host</option>
                  {hosts.map((h) => (<option key={h.id} value={h.id}>{h.ip}{h.services ? ` (${h.services})` : ""}</option>))}
                </select>
              </label>
              <label className={LABEL}>
                Found by
                <input type="text" value={foundBy} onChange={(e) => setFoundBy(e.target.value)} placeholder="You" className="field" />
              </label>
            </div>
            <label className={LABEL}>
              Evidence
              <textarea value={evidence} onChange={(e) => setEvidence(e.target.value)} placeholder="Proof of concept, request and response, URLs" rows={3} className="field font-mono" />
            </label>
            <label className={LABEL}>
              Remediation
              <textarea value={remediation} onChange={(e) => setRemediation(e.target.value)} placeholder="How to fix this" rows={2} className="field" />
            </label>
            {error && <p role="alert" className="text-[13px] text-danger">{error}</p>}
            <div className="flex flex-wrap gap-2">
              <button type="submit" disabled={loading} className="btn btn-accent">{loading ? "Adding…" : "Add finding"}</button>
              <button type="button" onClick={closeForm} className="btn">Cancel</button>
            </div>
          </form>
        </Card>
      )}

      <Card>
        <CardHeader
          icon="findings"
          title="Findings"
          sub={total > findings.length ? (
            <>
              The {findings.length.toLocaleString()} riskiest of {total.toLocaleString()}. Reports include all of them, and
              the <Link href="/findings" className="text-accent hover:underline">findings workbench</Link> can search them.
            </>
          ) : `${findings.length} finding${findings.length !== 1 ? "s" : ""}, worst first`}
          action={!adding && <button type="button" onClick={() => setAdding(true)} className="btn btn-sm btn-accent"><Icon name="plus" size={14} strokeWidth={2.2} /> Add finding</button>}
        />

        {findings.length === 0 && !adding && (
          <Empty icon="shield" className="mt-4" title="No findings yet">
            Scans list the vulnerabilities and misconfigurations they find here. You can also add your own.
          </Empty>
        )}

        {sortedFindings.length > 0 && (
          <table className="mt-4 w-full table-fixed text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr className="[&>th]:pb-2 [&>th]:pr-4 [&>th]:font-normal">
                <th scope="col">Finding</th>
                <th scope="col" className="hidden w-[16%] md:table-cell">Host</th>
                <th scope="col" className="hidden w-[13%] md:table-cell">Status</th>
                <th scope="col" className="hidden w-[12%] xl:table-cell">Found by</th>
                <th scope="col" className="hidden w-[92px] md:table-cell">Severity</th>
                <th scope="col" className="w-[34px] !pr-0"><span className="sr-only">Delete</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {sortedFindings.map((f) => {
                const host = hosts.find((h) => h.id === f.host_id);
                return (
                  <tr key={f.id} className="transition-colors hover:bg-tint [&>td]:break-words [&>td]:py-2.5 [&>td]:pr-4">
                    <td>
                      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="min-w-0 text-sm font-medium max-md:w-full">{f.title}</span>
                        <SeverityBadge value={f.severity} className="md:hidden" />
                        {f.type && <span className="badge">{f.type}</span>}
                      </span>
                      <span className="mt-1 block text-xs text-muted md:hidden">{[host?.ip, f.status].filter(Boolean).join(" · ")}</span>
                      {f.found_by && <span className="mt-0.5 block text-xs text-muted xl:hidden">by {f.found_by}</span>}
                      {f.evidence && <span className="mt-1 line-clamp-2 font-mono text-xs text-muted-dim">{f.evidence}</span>}
                    </td>
                    <td className="hidden font-mono text-xs text-muted md:table-cell">{host?.ip}</td>
                    <td className="hidden text-muted md:table-cell">{f.status}</td>
                    <td className="hidden text-muted xl:table-cell">{f.found_by}</td>
                    <td className="hidden md:table-cell"><SeverityBadge value={f.severity} /></td>
                    <td className="!pr-0">
                      <button type="button" onClick={() => handleDelete(f.id)} disabled={deletingId === f.id} aria-label={`Delete finding ${f.title}`} title="Delete finding" className="btn btn-sm btn-icon btn-ghost hover:text-danger">
                        <Icon name="trash" size={15} />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
