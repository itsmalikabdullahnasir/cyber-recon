"use client";

import { useEffect, useState } from "react";
import { diffText } from "@/components/changes/events";
import { EventList } from "@/components/changes/EventList";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import type { AssetEvent, AssetEventKind } from "@/lib/types";

export type Diff = { baseline?: boolean; counts?: Partial<Record<AssetEventKind, number>> | null; events?: AssetEvent[] | null };

/** What one finished scan found that the previous scan of the same name did not. */
export function ScanChanges({ scanId, targetId, input }: { scanId: string; targetId: string; input: string }) {
  const [diff, setDiff] = useState<Diff | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void createClient().rpc("get_scan_diff", { p_scan_id: scanId }).then(({ data, error: loadError }) => {
      if (!active) return;
      if (loadError) setError(loadError.message);
      else setDiff((data as Diff | null) ?? {});
    });
    return () => {
      active = false;
    };
  }, [scanId]);

  const events = diff?.events ?? [];
  const total = Object.values(diff?.counts ?? {}).reduce((sum, count) => sum + (count ?? 0), 0);
  return (
    <Card>
      <CardHeader
        icon="compare"
        title="What changed"
        sub={diff && !diff.baseline ? diffText(diff.counts) || "Nothing, compared with the scan before" : "Compared with the scan before"}
      />
      {error ? <p role="alert" className="mt-4 text-[13px] text-danger">Could not load the changes: {error}. Reload the page to try again.</p>
        : !diff ? <p className="mt-4 text-[13px] text-muted">Comparing</p>
          : diff.baseline ? <p className="mt-4 max-w-2xl text-[13px] text-muted">This was the first finished scan of {input}, so it is the starting point. The next scan shows what changed since then.</p>
            : <EventList events={events} />}
      {total > events.length && events.length > 0 && <p className="mt-3 text-xs text-muted">The {events.length} most important of {total.toLocaleString()} changes.</p>}
      <CompareScans scanId={scanId} targetId={targetId} input={input} />
    </Card>
  );
}

type Other = { id: string; finished_at: string | null; created_at: string };
type Compared = { id: string; diff: Diff & { comparable?: boolean }; error?: string };

/** Only scans of the same name can be compared: changes are recorded per name. */
function CompareScans({ scanId, targetId, input }: { scanId: string; targetId: string; input: string }) {
  const [others, setOthers] = useState<Other[] | null>(null);
  const [chosen, setChosen] = useState("");
  const [result, setResult] = useState<Compared | null>(null);
  const [error, setError] = useState<string | null>(null);
  const shown = chosen && result?.id === chosen ? result : null;

  const open = async () => {
    const { data, error: loadError } = await createClient().from("scans").select("id, finished_at, created_at")
      .eq("target_id", targetId).eq("input", input).eq("status", "done").neq("id", scanId).order("created_at", { ascending: false }).limit(100);
    setError(loadError ? `Could not load the other scans: ${loadError.message}` : null);
    if (!loadError) setOthers(data ?? []);
  };

  const compare = async (id: string) => {
    setChosen(id);
    if (!id) return;
    // The database puts the older scan first by itself.
    const { data, error: compareError } = await createClient().rpc("compare_scans", { p_a: id, p_b: scanId });
    setResult({ id, diff: (data as Compared["diff"] | null) ?? { comparable: false }, error: compareError?.message });
  };

  const day = (scan: Other) => new Date(scan.finished_at ?? scan.created_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  return (
    <div className="mt-4 border-t border-border pt-4">
      {others === null ? (
        <button type="button" onClick={() => void open()} className="btn btn-sm min-h-10"><Icon name="compare" size={14} /> Compare with another scan</button>
      ) : others.length === 0 ? (
        <p className="text-[13px] text-muted">There is no other finished scan of {input} to compare with yet.</p>
      ) : (
        <label className="block max-w-md text-xs text-muted">
          Compare with
          <select value={chosen} onChange={(event) => void compare(event.target.value)} className="field field-sm mt-1.5 min-h-10">
            <option value="">Choose a scan</option>
            {others.map((scan) => <option key={scan.id} value={scan.id}>{day(scan)}</option>)}
          </select>
        </label>
      )}
      {error && <p role="alert" className="mt-3 text-[13px] text-danger">{error}</p>}
      {chosen && !shown && <p role="status" className="mt-3 text-[13px] text-muted">Comparing the two scans</p>}
      {shown && (
        shown.error ? <p role="alert" className="mt-3 text-[13px] text-danger">Could not compare: {shown.error}</p>
          : shown.diff.comparable === false ? <p className="mt-3 text-[13px] text-muted">These two scans cannot be compared. Choose another one.</p>
            : shown.diff.events?.length ? <><p className="mt-4 text-xs text-muted">Changed between the two scans: {diffText(shown.diff.counts)}</p><EventList events={shown.diff.events} /></>
              : <p className="mt-3 text-[13px] text-muted">No changes were recorded between these two scans.</p>
      )}
    </div>
  );
}
