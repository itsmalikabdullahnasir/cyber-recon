"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Modal } from "@/components/Modal";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Icon } from "@/components/ui/Icon";
import { isOpen, isVersionMatch } from "@/lib/risk";
import { createClient } from "@/lib/supabase/client";
import { AcceptFields, acceptanceReady, dayFromNow, DueDate, endOfDay, StatusBadge, titleOf, TrustBadges, VERIFICATION } from "@/components/findings/parts";
import { groupIds, messageOf, saveTriage, type Triage } from "@/components/findings/queries";
import { SuppressForm } from "@/components/findings/SuppressForm";
import { PRIORITIES, STATUSES, type FindingRow, type TeamMember } from "@/components/findings/types";

type Comment = { id: string; author_email?: string; body: string; created_at: string };

/** "2026-12-25T14:30" in the viewer's own time, which is what the date field expects. */
function toLocalInput(value: string | null | undefined) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function asMarkdown(finding: FindingRow) {
  const asset = [finding.hosts?.hostname, finding.hosts?.ip].filter(Boolean).join(" / ") || finding.targets?.domain || "Unknown";
  const day = (value: string | null | undefined) => (value ?? finding.created_at).slice(0, 10);
  return [
    `## ${titleOf(finding)}`,
    "",
    `- **Severity:** ${finding.severity}${finding.cvss !== null ? ` (CVSS ${finding.cvss})` : ""}`,
    finding.cve_id ? `- **CVE:** ${finding.cve_id}` : null,
    finding.cwe ? `- **Weakness:** ${finding.cwe}` : null,
    `- **Asset:** ${asset}`,
    finding.affected_url ? `- **URL:** ${finding.affected_url}` : null,
    `- **Status:** ${finding.status}`,
    `- **Re-check:** ${isVersionMatch(finding) ? "Version match only, not confirmed" : VERIFICATION[finding.verification ?? "unverified"].label}`,
    `- **First seen:** ${day(finding.first_seen_at)}, **last seen:** ${day(finding.last_seen_at)}`,
    finding.evidence ? `\n### Evidence\n\n${finding.evidence}` : null,
    finding.remediation ? `\n### How to fix\n\n${finding.remediation}` : null,
  ].filter((line) => line !== null).join("\n");
}

export function FindingDetail({ finding, members, onClose, onUpdated }: {
  finding: FindingRow; members: TeamMember[]; onClose: () => void; onUpdated: () => void;
}) {
  const [status, setStatus] = useState<string>(finding.status);
  const [priority, setPriority] = useState(finding.finding_priority ?? "None");
  const [notes, setNotes] = useState(finding.finding_notes ?? "");
  const [assignee, setAssignee] = useState(finding.assigned_to ?? "");
  const [slaDueAt, setSlaDueAt] = useState(toLocalInput(finding.sla_due_at));
  const [acceptance, setAcceptance] = useState(() => ({ reason: finding.accepted_reason ?? "", until: finding.accepted_until?.slice(0, 10) ?? dayFromNow(90) }));
  const [firstAcceptance] = useState(acceptance);
  const [hiding, setHiding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const content = useRef<HTMLDivElement>(null);

  // Move the keyboard into the window once Modal has noted where it came from.
  useEffect(() => {
    const frame = requestAnimationFrame(() => content.current?.focus({ preventScroll: true }));
    return () => cancelAnimationFrame(frame);
  }, []);

  const accepting = status === "Accepted Risk";
  const acceptanceChanged = accepting && (status !== finding.status || acceptance.reason !== firstAcceptance.reason || acceptance.until !== firstAcceptance.until);
  // Only what was changed here is sent, so a teammate's edit isn't overwritten.
  const change: Triage = {
    status: status !== finding.status || acceptanceChanged ? status : undefined,
    priority: priority !== (finding.finding_priority ?? "None") ? priority : undefined,
    notes: notes !== (finding.finding_notes ?? "") ? notes : undefined,
    assignee: assignee !== (finding.assigned_to ?? "") ? assignee : undefined,
  };
  const fieldsChanged = Object.values(change).some((value) => value !== undefined);
  const slaChanged = slaDueAt !== toLocalInput(finding.sla_due_at);
  const ready = (fieldsChanged || slaChanged) && (!acceptanceChanged || acceptanceReady(acceptance));

  const run = async (work: () => Promise<void>) => {
    setSaving(true);
    setError(null);
    try {
      await work();
      onUpdated();
      onClose();
    } catch (caught) {
      setError(messageOf(caught));
      setSaving(false);
    }
  };

  const save = () => run(async () => {
    const supabase = createClient();
    if (fieldsChanged) {
      await saveTriage(supabase, [finding], { ...change, acceptedReason: acceptance.reason.trim(), acceptedUntil: accepting ? endOfDay(acceptance.until) : undefined });
    }
    if (slaChanged) {
      const [group] = await groupIds(supabase, [finding]);
      const { error: slaError } = await supabase.rpc("set_finding_sla", { p_group_id: group, p_target_id: finding.target_id, p_due_at: slaDueAt ? new Date(slaDueAt).toISOString() : null });
      if (slaError) throw new Error(`Could not save the due date: ${slaError.message}`);
    }
  });

  const remove = () => {
    if (!confirm(`Delete "${titleOf(finding)}"? Its comments go too. If it is still there, the next scan reports it again. To keep it away, mark it as a false positive instead.`)) return;
    void run(async () => {
      const { data, error: deleteError } = await createClient().from("findings").delete().eq("id", finding.id).select("id");
      if (deleteError) throw new Error(`Could not delete the finding: ${deleteError.message}`);
      if (!data?.length) throw new Error("The finding was not deleted. Only the person who first reported it, or an admin, can do that.");
    });
  };

  const copy = () => {
    void navigator.clipboard.writeText(asMarkdown(finding)).then(
      () => { setCopied(true); setTimeout(() => setCopied(false), 2000); },
      () => setError("The browser blocked copying. Allow clipboard access for this site and try again."),
    );
  };

  const verification = VERIFICATION[finding.verification ?? "unverified"];
  const seen = finding.occurrence_count ?? 1;
  return (
    <Modal onClose={onClose} ariaLabel="Finding details">
      <div ref={content} tabIndex={-1} className="flex max-h-[calc(100dvh-2rem)] flex-col outline-none sm:max-h-[calc(100dvh-4rem)]">
        <header className="shrink-0 border-b border-border p-5">
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-h-[30px] flex-wrap items-center gap-2">
              <SeverityBadge value={finding.severity} />
              <StatusBadge value={finding.status} />
              <TrustBadges finding={finding} always />
              {finding.sla_due_at && <span className="text-xs text-muted"><DueDate due={finding.sla_due_at} status={finding.status} prefix="Due " /></span>}
            </div>
            <div className="flex shrink-0 gap-2">
              <button type="button" onClick={copy} aria-label="Copy this finding as text for a report or ticket" className="btn btn-sm max-sm:min-h-10">
                <Icon name={copied ? "check" : "copy"} size={13} /> {copied ? "Copied" : "Copy"}
              </button>
              <button type="button" onClick={onClose} aria-label="Close" className="btn btn-sm btn-icon max-sm:h-10 max-sm:w-10"><Icon name="x" size={14} /></button>
            </div>
          </div>
          <h2 className="mt-3 break-words font-display text-xl leading-snug">{titleOf(finding)}</h2>
          {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
        </header>

        <div className="grid min-h-0 gap-6 overflow-y-auto p-5 md:grid-cols-[minmax(0,1fr)_272px]">
          <div className="min-w-0 space-y-6">
            <p className="tile px-3.5 py-3 text-[13px] leading-relaxed">
              {isVersionMatch(finding)
                ? "The server reports a version with this vulnerability. That is all we know: the fix may already be installed. Check the installed version before you report it."
                : verification.about}
              {finding.verification_note && <span className="mt-1 block text-muted">Re-check said: {finding.verification_note}</span>}
              {finding.verified_at && <span className="mt-1 block text-xs text-muted">Checked <LocalTime value={finding.verified_at} /></span>}
            </p>
            {finding.status === "Accepted Risk" && (
              <p className="tile px-3.5 py-3 text-[13px] leading-relaxed">
                Risk accepted{finding.accepted_until && <> until <LocalTime value={finding.accepted_until} show="date" /></>}.
                {finding.accepted_reason && <span className="mt-1 block text-muted">Reason: {finding.accepted_reason}</span>}
              </p>
            )}
            {finding.evidence && (
              <Section title="Evidence">
                <pre className="tile max-h-80 overflow-y-auto whitespace-pre-wrap break-words p-3 font-mono text-xs text-muted">{finding.evidence}</pre>
              </Section>
            )}
            {finding.remediation && (
              <Section title="How to fix">
                <p className="whitespace-pre-wrap break-words text-[13px] leading-relaxed">{finding.remediation}</p>
              </Section>
            )}
            <Section title="Details">
              <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
                <Detail label="Target" value={finding.targets && <Link href={`/targets/${finding.target_id}`} className="text-accent hover:underline">{finding.targets.name}</Link>} />
                <Detail label="Host" mono value={finding.host_id && finding.hosts && <Link href={`/targets/${finding.target_id}/hosts/${finding.host_id}`} className="text-accent hover:underline">{finding.hosts.hostname ?? finding.hosts.ip}</Link>} />
                <Detail label="CVE" value={finding.cve_id} mono />
                <Detail label="CVSS score" value={finding.cvss?.toString()} />
                <Detail label="Weakness" value={finding.cwe} />
                <Detail label="Found by" value={finding.source ?? finding.found_by} />
                <Detail label="First seen" value={<LocalTime value={finding.first_seen_at ?? finding.created_at} />} />
                <Detail label="Last seen" value={<><LocalTime value={finding.last_seen_at ?? finding.created_at} />{seen > 1 && `, ${seen} times in all`}</>} />
                {finding.affected_url && <div className="col-span-2"><Detail label="Affected URL" value={finding.affected_url} mono /></div>}
                {finding.scan_id && <div className="col-span-2"><Detail label="Scan" value={<Link href={`/scans/${finding.scan_id}`} className="text-accent hover:underline">Open the scan that saw it</Link>} /></div>}
              </dl>
            </Section>
          </div>

          <div className="min-w-0 space-y-6">
            <section className="tile space-y-3 p-4">
              <h3 className="card-title">What to do with it</h3>
              <Field label="Status">
                <select value={status} onChange={(event) => setStatus(event.target.value)} className="field field-sm min-h-10">
                  {STATUSES.map((value) => <option key={value}>{value}</option>)}
                </select>
              </Field>
              {accepting && <AcceptFields value={acceptance} onChange={setAcceptance} />}
              <Field label="Assignee">
                <select value={assignee} onChange={(event) => setAssignee(event.target.value)} className="field field-sm min-h-10">
                  <option value="">Unassigned</option>
                  {assignee && !members.some((member) => member.email === assignee) && <option value={assignee}>{assignee}</option>}
                  {members.map((member) => <option key={member.email} value={member.email}>{member.display_name} ({member.email})</option>)}
                </select>
              </Field>
              <Field label="Priority">
                <select value={priority} onChange={(event) => setPriority(event.target.value)} className="field field-sm min-h-10">
                  {PRIORITIES.map((value) => <option key={value}>{value}</option>)}
                </select>
              </Field>
              <Field label="Fix due by">
                <input type="datetime-local" value={slaDueAt} onChange={(event) => setSlaDueAt(event.target.value)} className="field field-sm min-h-10" />
              </Field>
              <Field label="Notes">
                <textarea value={notes} onChange={(event) => setNotes(event.target.value)} placeholder="Root cause, or steps to fix it" rows={3} className="field field-sm" />
              </Field>
              <button type="button" disabled={saving || !ready} onClick={() => void save()} className="btn btn-accent min-h-10 w-full">
                {saving ? "Saving" : "Save changes"}
              </button>
            </section>
            {hiding ? (
              <SuppressForm finding={finding} onDone={() => { onUpdated(); onClose(); }} onCancel={() => setHiding(false)} />
            ) : (
              <div className="flex flex-wrap gap-2">
                {isOpen(finding) && <button type="button" onClick={() => setHiding(true)} className="btn btn-sm min-h-10"><Icon name="eye-off" size={14} /> Hide findings like this</button>}
                <button type="button" disabled={saving} onClick={remove} className="btn btn-sm btn-ghost min-h-10 hover:text-danger"><Icon name="trash" size={13} /> Delete</button>
              </div>
            )}
            <Comments finding={finding} onError={setError} />
          </div>
        </div>
      </div>
    </Modal>
  );
}

function Comments({ finding, onError }: { finding: FindingRow; onError: (message: string) => void }) {
  const [comments, setComments] = useState<Comment[] | null>(null);
  const [tick, setTick] = useState(0);
  const [text, setText] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      const supabase = createClient();
      const [group] = await groupIds(supabase, [finding]);
      const { data, error } = await supabase.rpc("get_finding_comments", { p_group_id: group });
      if (error) throw new Error(error.message);
      if (active) setComments((data as Comment[]) ?? []);
    };
    load().catch((error) => {
      if (!active) return;
      onError(`Could not load the comments: ${messageOf(error)}`);
      setComments((current) => current ?? []);
    });
    return () => {
      active = false;
    };
  }, [finding, onError, tick]);

  const add = async () => {
    setSaving(true);
    const { error } = await createClient().rpc("add_finding_comment", { p_finding_id: finding.id, p_body: text.trim() });
    if (error) onError(`Could not post the comment: ${error.message}`);
    else {
      setText("");
      setTick((value) => value + 1);
    }
    setSaving(false);
  };

  return (
    <Section title="Comments">
      {comments === null ? (
        <p className="text-xs text-muted">Loading comments</p>
      ) : comments.length ? (
        <ul className="divide-y divide-border">
          {comments.map((item) => (
            <li key={item.id} className="py-2.5 first:pt-0">
              <p className="whitespace-pre-wrap break-words text-[13px] leading-relaxed">{item.body}</p>
              <p className="mt-1 break-words text-xs text-muted">{item.author_email ?? "Team member"} · <LocalTime value={item.created_at} /></p>
            </li>
          ))}
        </ul>
      ) : <p className="text-xs text-muted">No comments yet.</p>}
      <textarea
        aria-label="New comment"
        value={text}
        onChange={(event) => setText(event.target.value)}
        rows={2}
        placeholder="Write a comment for the team"
        className="field field-sm mt-2"
      />
      <button type="button" disabled={saving || !text.trim()} onClick={() => void add()} className="btn btn-sm mt-2 min-h-10">
        {saving ? "Posting" : "Post comment"}
      </button>
    </Section>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="card-title mb-2">{title}</h3>
      {children}
    </section>
  );
}

function Detail({ label, value, mono = false }: { label: string; value?: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`mt-0.5 break-words text-[13px] ${mono && value ? "break-all font-mono" : ""}`}>{value || <span className="text-muted-dim">Not recorded</span>}</dd>
    </div>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-xs text-muted">{label}</span>
      {children}
    </label>
  );
}
