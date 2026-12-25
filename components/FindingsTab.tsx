"use client";

import { useState, type FormEvent } from "react";
import { FindingsWorkbench } from "@/components/FindingsWorkbench";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { STATUSES } from "@/components/findings/types";
import { SEVERITIES } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";

const LABEL = "flex flex-col gap-1.5 text-xs text-muted";
/** Accepting a risk needs a reason and an end date, which the finding itself asks for. */
const START_STATUSES = STATUSES.filter((status) => status !== "Accepted Risk");

export function FindingsTab({ targetId }: { targetId: string }) {
  const [adding, setAdding] = useState(false);
  const [saved, setSaved] = useState(0);

  return (
    <div className="flex flex-col gap-4">
      {adding && <AddFinding targetId={targetId} onClose={() => setAdding(false)} onSaved={() => { setAdding(false); setSaved((value) => value + 1); }} />}
      {/* The key loads the list again once a finding was added. */}
      <FindingsWorkbench key={saved} targetId={targetId} />
      {!adding && (
        <p className="flex flex-wrap items-center gap-3 px-1 text-xs text-muted">
          Found something yourself?
          <button type="button" onClick={() => setAdding(true)} className="btn btn-sm min-h-10"><Icon name="plus" size={14} strokeWidth={2.2} /> Add a finding</button>
        </p>
      )}
    </div>
  );
}

/** `hostId` ties the finding to one host; without it the form asks for the host. */
export function AddFinding({ targetId, hostId: knownHost, onClose, onSaved }: { targetId: string; hostId?: string; onClose: () => void; onSaved: () => void }) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name) ?? "").trim() || null;
    setSaving(true);
    setError(null);
    const supabase = createClient();
    let hostId: string | null = knownHost ?? null;
    const typed = text("host")?.replace(/["\\]/g, "");
    if (typed) {
      const { data } = await supabase.from("hosts").select("id").eq("target_id", targetId).or(`ip.eq."${typed}",hostname.eq."${typed}"`).limit(1);
      hostId = data?.[0]?.id ?? null;
      if (!hostId) {
        setError(`This target has no host ${typed}. Leave the field empty, or use an address from the Assets tab.`);
        setSaving(false);
        return;
      }
    }
    const { error: insertError } = await supabase.from("findings").insert({
      target_id: targetId, host_id: hostId, title: text("title"), type: text("type"), severity: text("severity"), status: text("status"),
      last_seen_at: new Date().toISOString(), affected_url: text("url"), evidence: text("evidence"), remediation: text("remediation"), found_by: text("found_by"),
    });
    if (insertError) {
      setError(`Could not add the finding: ${insertError.message}`);
      setSaving(false);
    } else onSaved();
  };

  return (
    <Card className="animate-fade-in">
      <CardHeader icon="plus" title="Add a finding" action={<button type="button" onClick={onClose} aria-label="Close the form" className="btn btn-sm btn-icon max-sm:h-10 max-sm:w-10"><Icon name="x" size={14} /></button>} />
      <form onSubmit={(event) => void save(event)} className="mt-5 flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className={LABEL}><span>Title <span className="text-danger">*</span></span><input name="title" required autoFocus placeholder="Reflected XSS on login form" className="field" /></label>
          <label className={LABEL}>Type<input name="type" placeholder="XSS, SQLi, IDOR" className="field" /></label>
          <label className={LABEL}>Severity<select name="severity" defaultValue="Medium" className="field">{SEVERITIES.map((value) => <option key={value}>{value}</option>)}</select></label>
          <label className={LABEL}>Status<select name="status" className="field">{START_STATUSES.map((value) => <option key={value}>{value}</option>)}</select></label>
          {!knownHost && <label className={LABEL}>Host (IP or name, optional)<input name="host" autoCapitalize="none" spellCheck={false} placeholder="203.0.113.10" className="field font-mono" /></label>}
          <label className={LABEL}>Affected URL<input name="url" type="url" placeholder="https://www.example.com/login" className="field font-mono" /></label>
          <label className={LABEL}>Found by<input name="found_by" placeholder="Your name" className="field" /></label>
        </div>
        <label className={LABEL}>Evidence<textarea name="evidence" placeholder="Proof of concept, request and response" rows={3} className="field font-mono" /></label>
        <label className={LABEL}>How to fix it<textarea name="remediation" rows={2} className="field" /></label>
        {error && <p role="alert" className="text-[13px] text-danger">{error}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="submit" disabled={saving} className="btn btn-accent min-h-10">{saving ? "Adding" : "Add finding"}</button>
          <button type="button" onClick={onClose} className="btn min-h-10">Cancel</button>
        </div>
      </form>
    </Card>
  );
}
