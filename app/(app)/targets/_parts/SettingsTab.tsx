"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { LocalTime } from "@/components/LocalTime";
import { MonitorPanel } from "@/components/monitors/MonitorPanel";
import { NotesTab, type SavedNotes } from "@/components/NotesTab";
import { ScopeManager } from "@/components/ScopeManager";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import type { SuppressionMatch, SuppressionRule, Target, TargetStats } from "@/lib/types";

export function SettingsTab({ target, stats, notes, onNotes, draft, onDraft }: {
  target: Target; stats: TargetStats | null; notes: SavedNotes; onNotes: (next: SavedNotes) => void;
  draft: string | null; onDraft: (text: string) => void;
}) {
  return (
    <div className="flex flex-col gap-4">
      <NotesTab targetId={target.id} saved={notes} onSaved={onNotes} draft={draft} onDraft={onDraft} />
      <ScopeManager targetId={target.id} />
      <MonitorPanel targetId={target.id} domain={target.domain} />
      <HidingRules targetId={target.id} />
      {!target.is_console && <DeleteTarget target={target} stats={stats} />}
    </div>
  );
}

/** A rule in words: "Info and Low findings with "expires soon" in the title, on *.example.com". */
function ruleText(match: SuppressionMatch) {
  return [
    match.severity_max === "Critical" || !match.severity_max ? "Findings" : `Findings up to ${match.severity_max}`,
    match.title_contains && `with "${match.title_contains}" in the title`,
    match.source && `from the check ${match.source}`,
    match.host_pattern ? `on ${match.host_pattern}` : "on every host",
  ].filter(Boolean).join(" ");
}

function HidingRules({ targetId }: { targetId: string }) {
  const [rules, setRules] = useState<SuppressionRule[] | null>(null);
  const [message, setMessage] = useState<{ text: string; failed?: boolean } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [now] = useState(() => Date.now());

  useEffect(() => {
    let active = true;
    void createClient().from("suppression_rules").select("*").eq("target_id", targetId).order("created_at", { ascending: false }).limit(200).then(({ data, error }) => {
      if (!active) return;
      if (error) setMessage({ text: `Could not load the rules: ${error.message}. Reload the page to try again.`, failed: true });
      else setRules((data ?? []) as SuppressionRule[]);
    });
    return () => {
      active = false;
    };
  }, [targetId]);

  const remove = async (rule: SuppressionRule) => {
    if (!confirm(`Remove this rule? The findings it hid are open again, unless somebody changed them since.`)) return;
    setBusy(rule.id);
    const { data, error } = await createClient().from("suppression_rules").delete().eq("id", rule.id).select("id");
    setBusy(null);
    if (error || !data?.length) {
      setMessage({ text: error ? `Could not remove the rule: ${error.message}` : "The rule was not removed. Only the person who made it, or an admin, can do that.", failed: true });
      return;
    }
    setRules((current) => current?.filter((item) => item.id !== rule.id) ?? null);
    setMessage({ text: "Rule removed. What it hid is open again." });
  };

  return (
    <Card>
      <CardHeader icon="eye-off" title="Hidden findings" sub="Rules that keep known, harmless findings out of the open list" />
      {message && <p role={message.failed ? "alert" : "status"} className={`mt-4 text-[13px] ${message.failed ? "text-danger" : "text-success"}`}>{message.text}</p>}
      {rules && rules.length === 0 && <p className="mt-4 text-[13px] text-muted">No rules yet. To make one, open a finding and choose &quot;Hide findings like this&quot;.</p>}
      {!!rules?.length && (
        <ul className="mt-3 divide-y divide-border">
          {rules.map((rule) => {
            const ended = new Date(rule.expires_at).getTime() < now;
            return (
              <li key={rule.id} className="flex items-start gap-3 py-3">
                <div className="min-w-0 flex-1">
                  <p className="break-words text-[13px] font-medium">{ruleText(rule.match)}</p>
                  <p className="mt-0.5 break-words text-xs text-muted">
                    {rule.action === "accepted_risk" ? "Accepted risk" : "False positive"}: {rule.reason}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">
                    Hid {rule.hits.toLocaleString()} {rule.hits === 1 ? "finding" : "findings"} · <span className={ended ? "text-warning" : ""}>{ended ? "ended" : "ends"} <LocalTime value={rule.expires_at} show="date" /></span>
                  </p>
                </div>
                <button type="button" disabled={busy === rule.id} onClick={() => void remove(rule)} className="btn btn-sm min-h-10">Remove</button>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

type Answer = { deleted?: boolean; reason?: string | null; others_scans?: number; others_findings?: number } | null;

function DeleteTarget({ target, stats }: { target: Target; stats: TargetStats | null }) {
  const router = useRouter();
  const [asking, setAsking] = useState(false);
  const [others, setOthers] = useState<{ scans: number; findings: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const remove = async () => {
    setBusy(true);
    setError(null);
    const { data, error: deleteError } = await createClient().rpc("delete_target", { p_target_id: target.id, p_confirm_others: others !== null });
    const answer = data as Answer;
    if (!deleteError && answer?.deleted) {
      router.push("/targets");
      router.refresh();
      return;
    }
    setBusy(false);
    const theirs = { scans: answer?.others_scans ?? 0, findings: answer?.others_findings ?? 0 };
    // Work of other people is involved. An admin is told how much and asked once more; everybody else is refused.
    if (!deleteError && !others && theirs.scans + theirs.findings > 0 && !/only an admin/i.test(answer?.reason ?? "")) return setOthers(theirs);
    setError(deleteError?.message ?? answer?.reason ?? "The target was not deleted. Your role may not allow it.");
  };

  return (
    <Card>
      <CardHeader
        icon="trash"
        title="Delete this target"
        sub={`Removes ${(stats?.hosts ?? 0).toLocaleString()} hosts, ${(stats?.findings ?? 0).toLocaleString()} findings, every scan, note and rule. This cannot be undone.`}
        action={!asking && <button type="button" onClick={() => setAsking(true)} className="btn btn-sm btn-danger min-h-10">Delete target</button>}
      />
      {asking && (
        <div className="mt-4">
          <p className="text-[13px]">
            {others
              ? <>Other people did part of this work: <b>{others.scans.toLocaleString()} scans</b> and <b>{others.findings.toLocaleString()} findings</b> are theirs. Delete those too?</>
              : <>Delete <b>{target.name}</b> and everything in it? Export a report first if you may need it later.</>}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <button type="button" disabled={busy} onClick={() => void remove()} className="btn btn-danger min-h-10"><Icon name="trash" size={14} /> {busy ? "Deleting" : others ? "Yes, delete theirs too" : "Yes, delete it"}</button>
            <button type="button" disabled={busy} onClick={() => { setAsking(false); setOthers(null); setError(null); }} className="btn min-h-10">Keep it</button>
          </div>
        </div>
      )}
      {error && <p role="alert" className="mt-3 text-[13px] text-danger">{error}</p>}
    </Card>
  );
}
