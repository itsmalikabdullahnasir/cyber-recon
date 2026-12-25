"use client";

import Link from "next/link";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import type { ActivityPoint } from "@/lib/dashboardShape";
import { useWorkerHealth } from "@/lib/useWorkerHealth";

/** How the scanning server is doing, with the last three days underneath. */
export function WorkerCard({ activity, activity24h, order }: { activity: ActivityPoint[]; activity24h: ActivityPoint[]; order: number }) {
  const worker = useWorkerHealth();
  const finished = activity24h.reduce((total, hour) => total + hour.done, 0);
  const failed = activity24h.reduce((total, hour) => total + hour.failed, 0);
  const state = worker === null ? "checking" : worker.ok ? "online" : "offline";

  return (
    <Card order={order} glow className="flex flex-col items-center text-center">
      <span className={`mt-1 flex h-[76px] w-[76px] items-center justify-center rounded-[26px] border border-border-strong ${state === "offline" ? "bg-danger/15 text-danger" : "bg-tint-strong text-accent"}`}>
        <Icon name="server" size={38} strokeWidth={1.3} />
      </span>
      <h2 className="numeral mt-4 text-[34px]">
        {state === "checking" ? "Checking" : state === "online" ? "Online" : "Offline"}
      </h2>
      <p className="mt-2 flex items-center gap-2 text-sm text-muted">
        <span className={`h-2 w-2 rounded-full ${state === "online" ? "bg-success" : state === "offline" ? "bg-danger" : "bg-muted"}`} />
        {state === "online"
          ? `${(worker?.pending ?? 0).toLocaleString()} scans in line · ${worker?.latencyMs ?? "—"} ms`
          : state === "offline" ? worker?.error ?? "The worker did not answer" : "Asking the worker"}
      </p>
      {state === "offline" ? (
        <Link href="/operations" className="btn btn-sm mt-3">Open server page</Link>
      ) : (
        <p className="mt-3 flex gap-5 text-sm" title="Last 24 hours">
          <span className="flex items-center gap-1.5"><Icon name="arrow-up" size={14} className="text-success" />{finished} done</span>
          <span className="flex items-center gap-1.5"><Icon name="arrow-down" size={14} className="text-danger" />{failed} failed</span>
        </p>
      )}
      <ul className="mt-auto grid w-full grid-cols-3 gap-2 pt-5" aria-label="Scans per day">
        {activity.slice(-3).map((day) => (
          <li key={day.date} className="rounded-2xl border border-border bg-tint py-2.5">
            <p className="text-xs text-muted">{new Date(`${day.date.slice(0, 10)}T00:00:00Z`).toLocaleDateString("en-US", { weekday: "short", timeZone: "UTC" })}</p>
            <p className="numeral mt-1.5 text-xl">{day.done + day.failed + day.running + day.queued}</p>
            <p className="mt-1 text-[11px] text-muted">scans</p>
          </li>
        ))}
      </ul>
    </Card>
  );
}
