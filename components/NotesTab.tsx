"use client";

import { useState } from "react";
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
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between">
        <p className="text-[11px] font-medium text-muted-dim">Notes and documentation</p>
        <div className="flex items-center gap-2">
          {saved && <span className="text-[11px] text-emerald-400">Saved</span>}
          {error && <span className="text-[11px] text-rose-400">{error}</span>}
          <button onClick={handleSave} disabled={loading} className="rounded-md bg-accent hover:bg-accent-dim px-4 py-1.5 text-xs font-semibold text-white transition-all disabled:opacity-50">
            {loading ? "Saving..." : "Save"}
          </button>
        </div>
      </div>
      <textarea
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        placeholder="Add notes, methodology, observations..."
        rows={18}
        className="rounded-xl border border-white/5 bg-surface px-4 py-3 font-mono text-xs leading-relaxed outline-none transition-all focus:border-accent/20"
      />
      <p className="text-[10px] text-muted-dim/50">
        Document your methodology, tools used, and key observations. Shared between all team members.
      </p>
    </div>
  );
}
