"use client";

import { useEffect, useState } from "react";
import { KIND_ORDER, KINDS } from "@/components/changes/events";
import { EventsByDay } from "@/components/changes/EventList";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { createClient } from "@/lib/supabase/client";
import type { AssetEvent } from "@/lib/types";

const PAGE = 100;

/** Everything that changed on a target, newest first, grouped by day. */
export function TargetChanges({ targetId }: { targetId: string }) {
  const [kind, setKind] = useState("");
  const [events, setEvents] = useState<AssetEvent[] | null>(null);
  const [before, setBefore] = useState<number | null>(null); // load what is older than this event
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let active = true;
    let query = createClient().from("asset_events").select("*").eq("target_id", targetId).order("id", { ascending: false }).limit(PAGE);
    if (kind) query = query.eq("kind", kind);
    if (before !== null) query = query.lt("id", before);
    void query.then(({ data, error: loadError }) => {
      if (!active) return;
      setError(loadError?.message ?? null);
      if (loadError) return;
      setEvents((current) => [...(before === null ? [] : current ?? []), ...((data ?? []) as AssetEvent[])]);
      setMore(data?.length === PAGE);
    });
    return () => {
      active = false;
    };
  }, [targetId, kind, before, tick]);

  return (
    <Card>
      <CardHeader
        icon="activity"
        title="What changed"
        sub="Every scan is compared with the one before it"
        action={(kind || !!events?.length) && (
          <select
            aria-label="Kind of change"
            value={kind}
            onChange={(event) => { setKind(event.target.value); setBefore(null); setEvents(null); }}
            className="field field-sm min-h-10 w-auto"
          >
            <option value="">All changes</option>
            {KIND_ORDER.map((id) => <option key={id} value={id}>{KINDS[id].many[0].toUpperCase() + KINDS[id].many.slice(1)}</option>)}
          </select>
        )}
      />
      {error && (
        <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
          Could not load the changes: {error}
          <button type="button" onClick={() => setTick((value) => value + 1)} className="btn btn-sm min-h-10">Try again</button>
        </p>
      )}
      <div className="mt-4">
        {events === null ? !error && <p className="py-10 text-center text-sm text-muted">Loading changes</p>
          : events.length ? <EventsByDay events={events} />
            : (
              <Empty icon="activity" title={kind ? "No changes of this kind" : "No changes recorded yet"}>
                {kind ? "Choose another kind to see the rest." : "The first scan is the starting point. From the second one on, new names, ports, certificates and findings show up here."}
              </Empty>
            )}
      </div>
      {more && events && (
        <div className="mt-4 border-t border-border pt-4 text-center">
          <button type="button" disabled={before === events.at(-1)?.id} onClick={() => setBefore(events.at(-1)!.id)} className="btn btn-sm min-h-10">Show older changes</button>
        </div>
      )}
    </Card>
  );
}
