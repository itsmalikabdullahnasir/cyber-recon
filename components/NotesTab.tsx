"use client";

import { useState } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import type { Target } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";

export function NotesTab({ target }: { target: Target }) {
  // Notes live in the dedicated `targets.notes` column. The old code wrote the
  // whole blob into `targets.domain`, which destroyed the domain every scan
  // depends on. (`methodology` is a short categorical dropdown value, not this.)
  const [notes, setNotes] = useState(target.notes ?? "");
  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSave() {
    setLoading(true);
    setError(null);
    const supabase = createClient();
    const { error: updateError } = await supabase
      .from("targets")
      .update({ notes })
      .eq("id", target.id);
    setLoading(false);
    if (updateError) {
      setError(updateError.message);
      return;
    }
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  return (
    <Card>
      <CardHeader
        icon="note"
        title="Notes"
        sub="Methods, tools and what you saw. Everyone on the team can read them."
        action={
          <>
            <span role="status" className="text-xs text-success">{saved ? "Saved" : ""}</span>
            <button type="button" onClick={handleSave} disabled={loading} className="btn btn-sm btn-accent">{loading ? "Saving…" : "Save notes"}</button>
          </>
        }
      />
      {error && <p role="alert" className="mt-3 text-[13px] text-danger">Could not save the notes: {error}</p>}
      <textarea
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        aria-label="Notes"
        placeholder="Add notes, methodology, observations"
        rows={18}
        className="field mt-4 block font-mono text-[13px] leading-relaxed"
      />
    </Card>
  );
}
