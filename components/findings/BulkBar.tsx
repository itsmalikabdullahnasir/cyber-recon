"use client";

import { useState } from "react";
import { AcceptFields, acceptanceReady, dayFromNow, endOfDay } from "@/components/findings/parts";
import { messageOf, saveTriage } from "@/components/findings/queries";
import { PRIORITIES, STATUSES, type FindingRow, type TeamMember } from "@/components/findings/types";
import { createClient } from "@/lib/supabase/client";

const UNASSIGN = "__unassign";
const KEEP = { status: "", priority: "", assignee: "", notes: "" };

/** Changes every selected finding at once. */
export function BulkBar({ rows, members, onChanged, onClear }: {
  rows: FindingRow[]; members: TeamMember[]; onChanged: () => Promise<void>; onClear: () => void;
}) {
  const [change, setChange] = useState(KEEP);
  const [acceptance, setAcceptance] = useState(() => ({ reason: "", until: dayFromNow(90) }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const accepting = change.status === "Accepted Risk";
  const ready = Boolean(change.status || change.priority || change.assignee || change.notes.trim()) && (!accepting || acceptanceReady(acceptance));
  const set = (part: Partial<typeof KEEP>) => setChange((current) => ({ ...current, ...part }));

  // Only the fields that were set are sent; the rest stay as they are.
  const apply = async () => {
    setSaving(true);
    setError(null);
    try {
      await saveTriage(createClient(), rows, {
        status: change.status || undefined,
        priority: change.priority || undefined,
        notes: change.notes.trim() || undefined,
        assignee: change.assignee === UNASSIGN ? "" : change.assignee || undefined,
        acceptedReason: acceptance.reason.trim(),
        acceptedUntil: acceptance.until ? endOfDay(acceptance.until) : undefined,
      });
      setChange(KEEP);
      await onChanged();
    } catch (caught) {
      setError(messageOf(caught));
    }
    setSaving(false);
  };

  return (
    // On a phone it stops above the bottom navigation.
    <div role="group" aria-label="Change the selected findings" className="animate-fade-in sticky bottom-[88px] z-10 -mx-3 mt-4 rounded-2xl border border-border-strong bg-surface-raised p-3 shadow-xl md:bottom-4">
      <div className="grid grid-cols-2 items-center gap-2 lg:flex">
        <div className="flex items-center gap-1 lg:mr-1">
          <span className="whitespace-nowrap pl-1 text-[13px] font-medium tabular-nums">{rows.length} selected</span>
          <button type="button" onClick={onClear} className="btn btn-sm btn-ghost max-lg:min-h-10">Clear</button>
        </div>
        <button type="button" disabled={saving || !ready} onClick={() => void apply()} className="btn btn-sm btn-accent min-h-10 lg:order-last">
          {saving ? "Applying" : "Apply changes"}
        </button>
        <select aria-label="New status" value={change.status} onChange={(event) => set({ status: event.target.value })} className="field field-sm min-h-10 lg:w-auto">
          <option value="">Keep status</option>
          {STATUSES.map((value) => <option key={value}>{value}</option>)}
        </select>
        <select aria-label="New assignee" value={change.assignee} onChange={(event) => set({ assignee: event.target.value })} className="field field-sm min-h-10 lg:w-auto">
          <option value="">Keep assignee</option>
          <option value={UNASSIGN}>Unassign</option>
          {members.map((member) => <option key={member.email} value={member.email}>{member.display_name}</option>)}
        </select>
        <select aria-label="New priority" value={change.priority} onChange={(event) => set({ priority: event.target.value })} className="field field-sm min-h-10 max-sm:hidden lg:w-auto">
          <option value="">Keep priority</option>
          {PRIORITIES.map((value) => <option key={value} value={value}>Priority: {value}</option>)}
        </select>
        <input
          aria-label="Replace note"
          value={change.notes}
          onChange={(event) => set({ notes: event.target.value })}
          placeholder="Replace note (optional)"
          className="field field-sm min-h-10 min-w-0 max-sm:hidden lg:flex-1"
        />
      </div>
      {accepting && <div className="mt-3 grid gap-3 sm:grid-cols-2"><AcceptFields value={acceptance} onChange={setAcceptance} /></div>}
      {error && <p role="alert" className="mt-2 px-1 text-xs text-danger">{error}</p>}
    </div>
  );
}
