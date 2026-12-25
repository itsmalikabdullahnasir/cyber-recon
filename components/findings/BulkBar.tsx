"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { NOT_YOURS, PRIORITIES, STATUSES, type TeamMember } from "@/components/findings/types";

const UNASSIGN = "__unassign";
const KEEP = { status: "", priority: "", assignee: "", notes: "" };

/** Changes every selected finding at once. */
export function BulkBar({ groupIds, members, onChanged, onClear }: {
  groupIds: string[]; members: TeamMember[]; onChanged: () => Promise<void>; onClear: () => void;
}) {
  const [change, setChange] = useState(KEEP);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const hasChange = Boolean(change.status || change.priority || change.assignee || change.notes.trim());
  const set = (part: Partial<typeof KEEP>) => setChange((current) => ({ ...current, ...part }));

  // Only the fields that were set are sent; null leaves a field as it is.
  const apply = async () => {
    setSaving(true);
    setError(null);
    const { data: changed, error: actionError } = await createClient().rpc("update_findings_groups", {
      p_group_ids: groupIds,
      p_status: change.status || null,
      p_priority: change.priority || null,
      p_notes: change.notes.trim() || null,
      p_assigned_to: change.assignee === UNASSIGN ? "" : change.assignee || null,
    });
    if (actionError) setError(`Could not update the findings: ${actionError.message}`);
    else if (!changed) setError(NOT_YOURS);
    else {
      setChange(KEEP);
      await onChanged();
    }
    setSaving(false);
  };

  return (
    // On a phone it stops above the bottom navigation.
    <div role="group" aria-label="Change the selected findings" className="animate-fade-in sticky bottom-[88px] z-10 -mx-3 mt-4 rounded-2xl border border-border-strong bg-surface-raised p-3 shadow-xl md:bottom-4">
      <div className="grid grid-cols-2 items-center gap-2 lg:flex">
        <div className="flex items-center gap-1 lg:mr-1">
          <span className="whitespace-nowrap pl-1 text-[13px] font-medium tabular-nums">{groupIds.length} selected</span>
          <button type="button" onClick={onClear} className="btn btn-sm btn-ghost">Clear</button>
        </div>
        <button type="button" disabled={saving || !hasChange} onClick={() => void apply()} className="btn btn-sm btn-accent min-h-[34px] lg:order-last">
          {saving ? "Applying" : "Apply changes"}
        </button>
        <select aria-label="New status" value={change.status} onChange={(event) => set({ status: event.target.value })} className="field field-sm lg:w-auto">
          <option value="">Keep status</option>
          {STATUSES.map((value) => <option key={value}>{value}</option>)}
        </select>
        <select aria-label="New priority" value={change.priority} onChange={(event) => set({ priority: event.target.value })} className="field field-sm lg:w-auto">
          <option value="">Keep priority</option>
          {PRIORITIES.map((value) => <option key={value} value={value}>Priority: {value}</option>)}
        </select>
        <select aria-label="New assignee" value={change.assignee} onChange={(event) => set({ assignee: event.target.value })} className="field field-sm lg:w-auto">
          <option value="">Keep assignee</option>
          <option value={UNASSIGN}>Unassign</option>
          {members.map((member) => <option key={member.email} value={member.email}>{member.display_name}</option>)}
        </select>
        <input
          aria-label="Replace note"
          value={change.notes}
          onChange={(event) => set({ notes: event.target.value })}
          placeholder="Replace note (optional)"
          className="field field-sm min-w-0 lg:flex-1"
        />
      </div>
      {error && <p role="alert" className="mt-2 px-1 text-xs text-danger">{error}</p>}
    </div>
  );
}
