"use client";

import { useEffect, useState } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import type { Target } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";

export type SavedNotes = Pick<Target, "notes" | "updated_at">;

/** The page above keeps `saved` and `draft`, so nothing is lost by switching tabs. */
export function NotesTab({ targetId, saved, onSaved, draft, onDraft: setNotes }: {
  targetId: string; saved: SavedNotes; onSaved: (next: SavedNotes) => void; draft: string | null; onDraft: (text: string) => void;
}) {
  const notes = draft ?? saved.notes ?? "";
  const [state, setState] = useState<"idle" | "saving" | "saved">("idle");
  const [error, setError] = useState<string | null>(null);
  const [theirs, setTheirs] = useState<SavedNotes | null>(null);

  async function save() {
    setState("saving");
    setError(null);
    const supabase = createClient();
    let base = saved;
    // Saved only if the notes are still the ones this page loaded, so nobody's text is overwritten.
    // A second try is for a change to something else about the target, such as its status.
    for (let attempt = 0; attempt < 2; attempt++) {
      const { data, error: saveError } = await supabase.from("targets")
        .update({ notes, updated_at: new Date().toISOString() }).eq("id", targetId).eq("updated_at", base.updated_at).select("notes, updated_at");
      if (data?.length) {
        onSaved(data[0]);
        setTheirs(null);
        setState("saved");
        return;
      }
      setState("idle");
      if (saveError) return setError(`Could not save the notes: ${saveError.message}`);
      const { data: current } = await supabase.from("targets").select("notes, updated_at").eq("id", targetId).maybeSingle();
      if (!current) return setError("Could not save the notes. This target was deleted, so copy your text before you leave.");
      if ((current.notes ?? "") !== (saved.notes ?? "")) {
        onSaved(current);
        return setTheirs(current);
      }
      if (current.updated_at === base.updated_at) break;
      base = current;
    }
    setError("The notes were not saved. Your role may not allow it. If it does, press save once more.");
  }

  const changed = notes !== (saved.notes ?? "");

  // Closing or reloading the page would lose the text, so the browser asks first.
  useEffect(() => {
    if (!changed) return;
    const ask = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [changed]);

  return (
    <Card>
      <CardHeader
        icon="note"
        title="Notes"
        sub="Methods, tools and what you saw. Everyone on the team can read them."
        action={
          <>
            <span role="status" className="text-xs text-muted">{state === "saved" && !changed ? <span className="text-success">Saved</span> : changed ? "Not saved yet" : ""}</span>
            <button type="button" onClick={() => void save()} disabled={state === "saving" || !changed} className="btn btn-sm btn-accent min-h-10">{state === "saving" ? "Saving" : "Save notes"}</button>
          </>
        }
      />
      {error && <p role="alert" className="mt-3 text-[13px] text-danger">{error}</p>}
      {theirs && (
        <div role="alert" className="tile mt-4 p-4 text-[13px]">
          <p className="font-medium text-warning">Somebody saved other notes while you were writing. Yours are not saved yet.</p>
          <pre className="mt-2 max-h-48 overflow-y-auto whitespace-pre-wrap break-words font-mono text-xs text-muted">{theirs.notes || "(empty)"}</pre>
          <div className="mt-3 flex flex-wrap gap-2">
            <button type="button" onClick={() => { setNotes(`${theirs.notes ?? ""}\n\n${notes}`.trim()); setTheirs(null); }} className="btn btn-sm min-h-10">Keep both</button>
            <button type="button" onClick={() => { setNotes(theirs.notes ?? ""); setTheirs(null); }} className="btn btn-sm min-h-10">Use theirs</button>
            <button type="button" onClick={() => setTheirs(null)} className="btn btn-sm btn-ghost min-h-10">Keep mine</button>
          </div>
        </div>
      )}
      <textarea
        value={notes}
        onChange={(event) => setNotes(event.target.value)}
        aria-label="Notes"
        placeholder="What you tried, what you saw, what to check next"
        rows={10}
        className="field mt-4 block font-mono text-[13px] leading-relaxed"
      />
    </Card>
  );
}
