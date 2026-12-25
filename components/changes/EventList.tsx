"use client";

import Link from "next/link";
import { useState } from "react";
import { countText, describe, groupByKind, KINDS, type EventGroup } from "@/components/changes/events";
import { LocalTime } from "@/components/LocalTime";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Icon } from "@/components/ui/Icon";
import type { AssetEvent } from "@/lib/types";

const FOLD = 5; // more of one kind than this and the rest waits behind a button

/** A day in the viewer's own time zone, as a key to group by. */
const dayOf = (event: AssetEvent) => new Date(event.created_at).toDateString();

/** Changes by day, newest first. Only rendered after a load in the browser, so days are the viewer's own. */
export function EventsByDay({ events }: { events: AssetEvent[] }) {
  return (
    <div className="space-y-6">
      {[...Map.groupBy(events, dayOf)].map(([day, group]) => (
        <section key={day}>
          <h3 className="text-xs font-medium text-muted"><LocalTime value={group[0].created_at} show="date" /></h3>
          <EventList events={group} />
        </section>
      ))}
    </div>
  );
}

export function EventList({ events }: { events: AssetEvent[] }) {
  return <ul className="mt-1.5 divide-y divide-border">{groupByKind(events).map((group) => <Group key={group.kind} {...group} />)}</ul>;
}

function Group({ kind, events }: EventGroup) {
  const [all, setAll] = useState(false);
  const shown = all || events.length <= FOLD ? events : events.slice(0, 3);
  return (
    <>
      {shown.map((event) => <EventRow key={event.id} event={event} />)}
      {shown.length < events.length && (
        <li>
          <button type="button" onClick={() => setAll(true)} className="flex min-h-10 w-full items-center gap-3 py-2 pl-7 text-left text-[13px] text-accent hover:underline">
            Show all {countText(kind, events.length)}
          </button>
        </li>
      )}
    </>
  );
}

function EventRow({ event }: { event: AssetEvent }) {
  const serious = event.severity !== "Info" && event.kind !== "finding_not_seen" && event.kind !== "port_closed";
  const href = event.kind.startsWith("finding_") ? `/targets/${event.target_id}?tab=findings&view=all&closed=1&q=${encodeURIComponent(event.asset_key.slice(0, 120))}` : null;
  const sentence = describe(event);
  return (
    <li className="flex items-start gap-3 py-2.5">
      <Icon name={KINDS[event.kind]?.icon ?? "info"} size={15} className="mt-0.5 text-muted" />
      <span className="min-w-0 flex-1 text-[13px] leading-snug [overflow-wrap:anywhere]">
        {href ? <Link href={href} className="hover:text-accent hover:underline">{sentence}</Link> : sentence}
      </span>
      {serious && <SeverityBadge value={event.severity} />}
    </li>
  );
}
