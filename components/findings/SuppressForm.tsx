"use client";

import { useEffect, useState } from "react";
import { messageOf } from "@/components/findings/queries";
import { dayFromNow, endOfDay, titleOf } from "@/components/findings/parts";
import type { FindingRow } from "@/components/findings/types";
import { SEVERITIES } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import type { Severity, SuppressionMatch } from "@/lib/types";

/**
 * Creates a rule that hides findings like this one. The number of findings it
 * matches today is always shown first: a rule that is too broad hides real problems.
 */
export function SuppressForm({ finding, title: startTitle, anyHost = false, onDone, onCancel }: {
  finding: FindingRow; title?: string; anyHost?: boolean; onDone: () => void; onCancel: () => void;
}) {
  const [useSource, setUseSource] = useState(Boolean(finding.source));
  const [title, setTitle] = useState(startTitle ?? (finding.cve_id && finding.title.includes(finding.cve_id) ? finding.cve_id : titleOf(finding)));
  const [host, setHost] = useState(anyHost ? "" : finding.hosts?.hostname ?? finding.hosts?.ip ?? "");
  const [severity, setSeverity] = useState<Severity>(finding.severity);
  const [action, setAction] = useState<"false_positive" | "accepted_risk">("false_positive");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(() => dayFromNow(90));
  const [limits] = useState(() => ({ min: dayFromNow(1), max: dayFromNow(364) }));
  const [preview, setPreview] = useState<{ key: string; count: number | null; error?: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const match: SuppressionMatch = { severity_max: severity };
  if (useSource && finding.source) match.source = finding.source;
  if (title.trim()) match.title_contains = title.trim();
  if (host.trim()) match.host_pattern = host.trim().toLowerCase();
  const key = JSON.stringify(match);
  // The database refuses these too: severity alone would hide whole classes of findings.
  const tooBroad = !match.source && (match.title_contains ?? "").length < 3 && (match.host_pattern ?? "").replace(/[*.\s]/g, "").length < 3;
  const count = preview?.key === key ? preview.count : null;

  useEffect(() => {
    if (tooBroad) return;
    let current = true;
    const timer = setTimeout(async () => {
      const { data, error: previewError } = await createClient().rpc("preview_suppression", { p_target_id: finding.target_id, p_match: JSON.parse(key) });
      if (current) setPreview({ key, count: previewError ? null : Number(data ?? 0), error: previewError?.message });
    }, 400);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [key, tooBroad, finding.target_id]);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const { data, error: saveError } = await createClient().rpc("create_suppression_rule", {
        p_target_id: finding.target_id, p_match: match, p_action: action, p_reason: reason.trim(), p_expires_at: endOfDay(until),
      });
      if (saveError || !data) throw new Error(saveError?.message ?? "The database did not save the rule.");
      onDone();
    } catch (caught) {
      setError(`Could not create the rule: ${messageOf(caught)}`);
      setSaving(false);
    }
  };

  const label = "mb-1.5 block text-xs text-muted";
  return (
    <section aria-label="Hide findings like this" className="tile space-y-3 p-4">
      <div>
        <h3 className="card-title">Hide findings like this</h3>
        <p className="mt-1 text-xs text-muted">New findings of this target that match leave the open list, today and in later scans. To undo it, remove the rule in the target&apos;s settings.</p>
      </div>
      <label className="block"><span className={label}>Title contains</span><input value={title} onChange={(event) => setTitle(event.target.value)} className="field field-sm min-h-10" /></label>
      <label className="block">
        <span className={label}>On this host (use * for any part, empty for all hosts)</span>
        <input value={host} onChange={(event) => setHost(event.target.value)} placeholder="*.example.com" autoCapitalize="none" spellCheck={false} className="field field-sm min-h-10 font-mono" />
      </label>
      <label className="block">
        <span className={label}>Up to this severity</span>
        <select value={severity} onChange={(event) => setSeverity(event.target.value as Severity)} className="field field-sm min-h-10">{SEVERITIES.map((value) => <option key={value}>{value}</option>)}</select>
      </label>
      {finding.source && (
        <label className="flex min-h-10 cursor-pointer items-center gap-2 text-[13px]">
          <input type="checkbox" className="h-4 w-4" checked={useSource} onChange={(event) => setUseSource(event.target.checked)} /> Only from the same check ({finding.source})
        </label>
      )}
      <label className="block">
        <span className={label}>Mark them as</span>
        <select value={action} onChange={(event) => setAction(event.target.value as typeof action)} className="field field-sm min-h-10">
          <option value="false_positive">False positive: it is not a real problem</option>
          <option value="accepted_risk">Accepted risk: it is real, and we live with it</option>
        </select>
      </label>
      <label className="block"><span className={label}>Reason</span><input value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Why nobody needs to see these" className="field field-sm min-h-10" /></label>
      <label className="block"><span className={label}>The rule ends on (12 months at most)</span><input type="date" min={limits.min} max={limits.max} value={until} onChange={(event) => setUntil(event.target.value)} className="field field-sm min-h-10" /></label>

      <p role="status" className="rounded-xl border border-border-strong px-3 py-2.5 text-[13px]">
        {tooBroad ? "Fill in a title, a host or the check, or the rule would hide everything."
          : preview?.key === key && preview.error ? <span className="text-danger">Could not count the matches: {preview.error}</span>
            : count === null ? "Counting what this matches"
              : <><b className="tabular-nums">{count.toLocaleString()}</b> new {count === 1 ? "finding matches" : "findings match"} today.{count > 50 && " That is a lot. Make the rule narrower if you did not expect it."}</>}
      </p>
      {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <button type="button" disabled={saving || tooBroad || count === null || reason.trim().length < 3 || !until} onClick={() => void save()} className="btn min-h-10">
          {saving ? "Saving" : count === null ? "Hide findings" : `Hide ${count.toLocaleString()} ${count === 1 ? "finding" : "findings"}`}
        </button>
        <button type="button" onClick={onCancel} className="btn btn-ghost min-h-10">Cancel</button>
      </div>
    </section>
  );
}
