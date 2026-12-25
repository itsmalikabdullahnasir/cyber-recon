"use client";

import { useState } from "react";
import { useHydrated } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import type { ActivityPoint } from "@/lib/dashboardShape";
import { fmt } from "@/components/dashboard/StatTile";

const RANGES = ["24h", "7d", "30d"] as const;

/** Scans over time: finished and open in orchid, failed in red on top. */
export function ScanBars({ activity, activity24h, allTime, order, className = "" }: {
  activity: ActivityPoint[]; activity24h: ActivityPoint[]; allTime: number | null; order: number; className?: string;
}) {
  const hydrated = useHydrated();
  const [range, setRange] = useState<(typeof RANGES)[number]>("7d");
  const [hovered, setHovered] = useState<number | null>(null);
  const points = range === "24h" ? activity24h : activity.slice(range === "7d" ? -7 : -30);
  const ok = (point: ActivityPoint) => point.done + point.running + point.queued;
  const total = points.reduce((sum, point) => sum + ok(point) + point.failed, 0);
  const failed = points.reduce((sum, point) => sum + point.failed, 0);
  const max = Math.max(1, ...points.map((point) => ok(point) + point.failed));
  const label = (point: ActivityPoint) => range === "24h"
    ? new Date(point.date).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: hydrated ? undefined : "UTC" })
    : new Date(`${point.date.slice(0, 10)}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
  const shown = hovered === null ? null : points[hovered];

  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader
        icon="bars"
        title="Scans over time"
        action={
          <div className="seg" role="group" aria-label="Period">
            {RANGES.map((item) => <button key={item} type="button" aria-pressed={range === item} data-active={range === item} onClick={() => { setRange(item); setHovered(null); }} className="seg-item">{item}</button>)}
          </div>
        }
      />
      <div className="mt-4 flex items-end justify-between gap-4">
        <div>
          <p className="numeral text-[34px]">{fmt(shown ? ok(shown) + shown.failed : total)}</p>
          <p className="mt-2 text-xs text-muted">
            {shown ? `${label(shown)} · ${shown.done} finished, ${shown.failed} failed` : `${failed.toLocaleString()} failed · ${fmt(allTime)} all time`}
          </p>
        </div>
        <p className="flex gap-3 text-xs text-muted">
          <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-heat-4" />Scans</span>
          <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-danger" />Failed</span>
        </p>
      </div>
      {total === 0 ? (
        <p className="m-auto py-10 text-sm text-muted">No scans in this period.</p>
      ) : (
        <>
          <div className="mt-5 flex min-h-[118px] flex-1 items-stretch gap-[3px]" onMouseLeave={() => setHovered(null)}>
            {points.map((point, index) => {
              const sum = ok(point) + point.failed;
              return (
                <button
                  key={point.date}
                  type="button"
                  aria-label={`${label(point)}: ${sum} scans, ${point.failed} failed`}
                  onMouseEnter={() => setHovered(index)}
                  onFocus={() => setHovered(index)}
                  onBlur={() => setHovered(null)}
                  className="group flex h-full min-w-0 flex-1 flex-col items-center justify-end gap-[2px] rounded-lg hover:bg-tint"
                >
                  {point.failed > 0 && <span className="w-full max-w-9 rounded-[4px] bg-danger" style={{ height: `${(point.failed / max) * 100}%`, minHeight: 3 }} />}
                  <span
                    className={`w-full max-w-9 rounded-[6px] ${sum === 0 ? "bg-tint-strong" : "bg-gradient-to-t from-heat-2 to-heat-4"}`}
                    style={{ height: `${(ok(point) / max) * 100}%`, minHeight: 3 }}
                  />
                </button>
              );
            })}
          </div>
          <div className="mt-2 flex justify-between text-[11px] text-muted-dim">
            <span>{label(points[0])}</span><span>{label(points[points.length - 1])}</span>
          </div>
        </>
      )}
    </Card>
  );
}
