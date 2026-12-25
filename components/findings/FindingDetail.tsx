"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Modal } from "@/components/Modal";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import { DueDate, Occurrences, StatusBadge } from "@/components/findings/parts";
import { NOT_YOURS, PRIORITIES, STATUSES, type FindingGroup, type TeamMember } from "@/components/findings/types";

type Comment = { id: string; author_email?: string; body: string; created_at: string };

/** "2026-12-25T14:30" in the viewer's own time, which is what the date field expects. */
function toLocalInput(value: string | null | undefined) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function asMarkdown(finding: FindingGroup) {
  const asset = [finding.host_hostname, finding.host_ip].filter(Boolean).join(" / ") || "Unknown";
  return [
    `## ${finding.title}`,
    "",
    `- **Severity:** ${finding.severity}${finding.cvss !== null ? ` (CVSS ${finding.cvss})` : ""}`,
    finding.cve_id ? `- **CVE:** ${finding.cve_id}` : null,
    finding.cwe ? `- **Weakness:** ${finding.cwe}` : null,
    `- **Asset:** ${asset}`,
    finding.affected_url ? `- **URL:** ${finding.affected_url}` : null,
    `- **Status:** ${finding.status}`,
    `- **First seen:** ${finding.first_seen_at.slice(0, 10)}, **last seen:** ${finding.last_seen_at.slice(0, 10)}`,
    finding.evidence ? `\n### Evidence\n\n${finding.evidence}` : null,
    finding.remediation ? `\n### How to fix\n\n${finding.remediation}` : null,
  ].filter((line) => line !== null).join("\n");
}

/** `onClose` must keep the same identity between renders, or the window takes the focus back. */
export function FindingDetail({ finding, members, onClose, onUpdated }: {
  finding: FindingGroup; members: TeamMember[]; onClose: () => void; onUpdated: () => void;
}) {
  const [status, setStatus] = useState(finding.status);
  const [priority, setPriority] = useState(finding.finding_priority ?? "None");
  const [notes, setNotes] = useState(finding.finding_notes ?? "");
  const [assignee, setAssignee] = useState(finding.assigned_to ?? "");
  const [slaDueAt, setSlaDueAt] = useState(toLocalInput(finding.sla_due_at));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const content = useRef<HTMLDivElement>(null);

  // Move the keyboard into the window once Modal has noted where it came from.
  useEffect(() => {
    const frame = requestAnimationFrame(() => content.current?.focus({ preventScroll: true }));
    return () => cancelAnimationFrame(frame);
  }, []);

  const changes = {
    p_status: status !== finding.status ? status : null,
    p_priority: priority !== (finding.finding_priority ?? "None") ? priority : null,
    p_notes: notes !== (finding.finding_notes ?? "") ? notes : null,
    p_assigned_to: assignee !== (finding.assigned_to ?? "") ? assignee : null,
  };
  const fieldsChanged = Object.values(changes).some((value) => value !== null);
  const slaChanged = slaDueAt !== toLocalInput(finding.sla_due_at);

  // Only what was changed here is sent, so a teammate's edit isn't overwritten.
  const save = async () => {
    setSaving(true);
    setError(null);
    const supabase = createClient();
    let message: string | null = null;
    if (fieldsChanged) {
      const { data, error: saveError } = await supabase.rpc("update_findings_group", { p_group_id: finding.group_id, ...changes });
      message = saveError ? `Could not save: ${saveError.message}` : data ? null : NOT_YOURS;
    }
    if (!message && slaChanged) {
      const { error: slaError } = await supabase.rpc("set_finding_sla", {
        p_group_id: finding.group_id,
        p_due_at: slaDueAt ? new Date(slaDueAt).toISOString() : null,
      });
      if (slaError) message = `Could not save the due date: ${slaError.message}`;
    }

    setError(message);
    setSaving(false);
    if (!message) {
      onUpdated();
      onClose();
    }
  };

  const copy = () => {
    void navigator.clipboard.writeText(asMarkdown(finding)).then(
      () => { setCopied(true); setTimeout(() => setCopied(false), 2000); },
      () => setError("The browser blocked copying. Allow clipboard access for this site and try again."),
    );
  };

  return (
    <Modal onClose={onClose} ariaLabel="Finding details">
      <div ref={content} tabIndex={-1} className="flex max-h-[calc(100dvh-2rem)] flex-col outline-none sm:max-h-[calc(100dvh-4rem)]">
        <header className="shrink-0 border-b border-border p-5">
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-h-[30px] flex-wrap items-center gap-2">
              <SeverityBadge value={finding.severity} />
              <StatusBadge value={finding.status} />
              <span className="font-mono text-xs text-muted">{finding.cve_id ?? "No CVE"}</span>
              {finding.sla_due_at && <span className="text-xs text-muted"><DueDate due={finding.sla_due_at} status={finding.status} prefix="Due " /></span>}
            </div>
            <div className="flex shrink-0 gap-2">
              <button type="button" onClick={copy} title="Copy this finding as Markdown for a report or ticket" className="btn btn-sm">
                <Icon name={copied ? "check" : "copy"} size={13} /> {copied ? "Copied" : "Copy report"}
              </button>
              <button type="button" onClick={onClose} aria-label="Close" className="btn btn-sm btn-icon"><Icon name="x" size={14} /></button>
            </div>
          </div>
          <h2 className="mt-3 break-words font-display text-xl leading-snug">{finding.title}</h2>
          {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
        </header>

        <div className="grid min-h-0 gap-6 overflow-y-auto p-5 md:grid-cols-[minmax(0,1fr)_272px]">
          <div className="min-w-0 space-y-6">
            <Section title="Summary">
              <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
                <Detail label="Host IP" value={finding.host_ip} mono />
                <Detail label="Hostname" value={finding.host_hostname} mono />
                <Detail label="Target" value={finding.target_domain ?? finding.target_name} />
                <Detail label="CVSS score" value={finding.cvss?.toString()} />
                <Detail label="Weakness" value={finding.cwe} />
                <Detail label="Seen" value={`${finding.occurrence_count} ${finding.occurrence_count === 1 ? "time" : "times"}`} />
                <Detail label="First seen" value={<LocalTime value={finding.first_seen_at} />} />
                <Detail label="Last seen" value={<LocalTime value={finding.last_seen_at} />} />
                <div className="col-span-2"><Detail label="Affected URL" value={finding.affected_url} mono /></div>
              </dl>
            </Section>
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
            <Section title="History">
              {finding.occurrences.length ? <Occurrences items={finding.occurrences} /> : <p className="text-xs text-muted">No scans are recorded for this finding.</p>}
            </Section>
            <Section title="Open ports on this host">
              {finding.host_ports?.length ? (
                <ul className="divide-y divide-border">
                  {finding.host_ports.map((port) => (
                    <li key={`${port.port}-${port.protocol}`} className="grid grid-cols-[80px_1fr_1.3fr] gap-3 py-2 text-xs">
                      <span className="font-mono">{port.port}/{port.protocol}</span>
                      <span className="truncate text-muted">{port.service ?? "Unknown service"}</span>
                      <span className="truncate text-right text-muted">{port.product} {port.version}</span>
                    </li>
                  ))}
                </ul>
              ) : <p className="text-xs text-muted">No open ports are recorded for this host.</p>}
            </Section>
          </div>

          <div className="min-w-0 space-y-6">
            <section className="tile space-y-3 p-4">
              <h3 className="card-title">Triage</h3>
              <Field label="Status">
                <select value={status} onChange={(event) => setStatus(event.target.value)} className="field field-sm">
                  {STATUSES.map((value) => <option key={value}>{value}</option>)}
                </select>
              </Field>
              <Field label="Priority">
                <select value={priority} onChange={(event) => setPriority(event.target.value)} className="field field-sm">
                  {PRIORITIES.map((value) => <option key={value}>{value}</option>)}
                </select>
              </Field>
              <Field label="Assignee">
                <select value={assignee} onChange={(event) => setAssignee(event.target.value)} className="field field-sm">
                  <option value="">Unassigned</option>
                  {members.map((member) => <option key={member.email} value={member.email}>{member.display_name} ({member.email})</option>)}
                </select>
              </Field>
              <Field label="Fix due by">
                <input type="datetime-local" value={slaDueAt} onChange={(event) => setSlaDueAt(event.target.value)} className="field field-sm" />
              </Field>
              <Field label="Notes">
                <textarea
                  value={notes}
                  onChange={(event) => setNotes(event.target.value)}
                  placeholder="Root cause, or steps to fix it"
                  rows={3}
                  className="field field-sm"
                />
              </Field>
              <button type="button" disabled={saving || (!fieldsChanged && !slaChanged)} onClick={() => void save()} className="btn btn-accent w-full">
                {saving ? "Saving changes" : "Save changes"}
              </button>
            </section>
            <Comments finding={finding} onError={setError} />
          </div>
        </div>
      </div>
    </Modal>
  );
}

function Comments({ finding, onError }: { finding: FindingGroup; onError: (message: string) => void }) {
  const [comments, setComments] = useState<Comment[]>([]);
  const [loading, setLoading] = useState(Boolean(finding.group_id));
  const [text, setText] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!finding.group_id) return;
    let active = true;
    void createClient()
      .rpc("get_finding_comments", { p_group_id: finding.group_id })
      .then(({ data, error }) => {
        if (!active) return;
        if (error) onError(`Could not load the comments: ${error.message}`);
        setComments((data as Comment[]) ?? []);
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [finding.group_id, onError]);

  const add = async () => {
    const findingId = finding.occurrences[0]?.id;
    if (!findingId || !text.trim()) return;
    setSaving(true);
    const { error } = await createClient().rpc("add_finding_comment", { p_finding_id: findingId, p_body: text.trim() });
    if (error) onError(`Could not post the comment: ${error.message}`);
    else {
      setText("");
      const { data } = await createClient().rpc("get_finding_comments", { p_group_id: finding.group_id });
      setComments((data as Comment[]) ?? []);
    }
    setSaving(false);
  };

  return (
    <Section title="Comments">
      {loading ? (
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
      <button type="button" disabled={saving || !text.trim()} onClick={() => void add()} className="btn btn-sm mt-2">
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
