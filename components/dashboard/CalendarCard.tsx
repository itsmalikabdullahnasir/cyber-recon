"use client";

import { useState } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import type { ActivityPoint } from "@/lib/dashboardShape";

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const UTC = { timeZone: "UTC" } as const;

/** Heat step for a count, relative to the busiest day. */
export function heatStep(value: number, max: number) {
  if (value <= 0) return 0;
  return Math.min(4, Math.max(1, Math.ceil((value / max) * 4)));
}
export const HEAT = [
  "bg-heat-0 text-muted",
  "bg-heat-1 text-on-heat-low",
  "bg-heat-2 text-on-heat-low",
  "bg-heat-3 text-on-heat-high",
  "bg-heat-4 text-on-heat-high",
];

const key = (date: Date) => date.toISOString().slice(0, 10);
const sum = (day: ActivityPoint) => day.done + day.failed + day.running + day.queued;

/** A month of scans, shaded by how many ran. The database counts days in UTC, so this does too. */
export function CalendarCard({ activity, order }: { activity: ActivityPoint[]; order: number }) {
  const today = activity.at(-1)?.date.slice(0, 10) ?? null;
  const first = activity[0]?.date.slice(0, 10) ?? today;
  const [back, setBack] = useState(0);
  const [picked, setPicked] = useState<string | null>(null);

  if (!today || !first) {
    return (
      <Card order={order} className="flex flex-col">
        <CardHeader icon="calendar" title="Scan calendar" />
        <p className="m-auto py-10 text-sm text-muted">No scan history yet.</p>
      </Card>
    );
  }

  const byDay = new Map(activity.map((day) => [day.date.slice(0, 10), day]));
  const max = Math.max(1, ...activity.map(sum));
  const [year, month] = today.split("-").map(Number);
  const start = new Date(Date.UTC(year, month - 1 - back, 1));
  const lead = (start.getUTCDay() + 6) % 7;
  const days = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + 1, 0)).getUTCDate();
  const cells = Array.from({ length: Math.ceil((lead + days) / 7) * 7 }, (_, index) =>
    new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), index - lead + 1)));
  const earlier = key(start) > first;
  const selected = picked ?? today;
  const detail = byDay.get(selected);

  return (
    <Card order={order} className="flex flex-col">
      <CardHeader
        icon="calendar"
        title="Scan calendar"
        action={
          <div className="flex items-center gap-1">
            <button type="button" aria-label="Previous month" disabled={!earlier} onClick={() => setBack(back + 1)} className="btn btn-sm btn-icon btn-ghost"><Icon name="chevron-left" size={15} /></button>
            <span className="min-w-[4.5rem] text-center text-xs text-muted">{start.toLocaleDateString("en-US", { month: "short", year: "numeric", ...UTC })}</span>
            <button type="button" aria-label="Next month" disabled={back === 0} onClick={() => setBack(back - 1)} className="btn btn-sm btn-icon btn-ghost"><Icon name="chevron-right" size={15} /></button>
          </div>
        }
      />
      <div className="mt-4 grid grid-cols-7 gap-1 text-center">
        {WEEKDAYS.map((day) => <span key={day} className="pb-1 text-[11px] text-muted-dim"><span aria-hidden>{day[0]}</span><span className="sr-only">{day}</span></span>)}
        {cells.map((date) => {
          const id = key(date);
          const inMonth = date.getUTCMonth() === start.getUTCMonth();
          const day = byDay.get(id);
          const total = day ? sum(day) : 0;
          if (!inMonth || !day) {
            return <span key={id} className={`flex h-9 items-center justify-center text-xs ${inMonth ? "text-muted-dim" : "invisible"}`}>{date.getUTCDate()}</span>;
          }
          return (
            <button
              key={id}
              type="button"
              aria-pressed={selected === id}
              aria-label={`${date.toLocaleDateString("en-US", { month: "long", day: "numeric", ...UTC })}: ${total} scans`}
              onClick={() => setPicked(id)}
              className={`flex h-9 items-center justify-center rounded-[10px] text-xs font-medium tabular-nums transition-shadow ${HEAT[heatStep(total, max)]} ${
                id === today ? "ring-2 ring-accent" : selected === id ? "ring-1 ring-foreground/60" : "hover:ring-1 hover:ring-border-strong"
              }`}
            >
              {date.getUTCDate()}
            </button>
          );
        })}
      </div>
      <p className="mt-auto pt-4 text-xs text-muted">
        <span className="font-medium text-foreground">
          {selected === today ? "Today" : new Date(`${selected}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", ...UTC })}
        </span>
        {detail && sum(detail) > 0
          ? ` · ${detail.done} finished, ${detail.failed} failed${detail.running + detail.queued ? `, ${detail.running + detail.queued} open` : ""}`
          : " · no scans"}
      </p>
    </Card>
  );
}
