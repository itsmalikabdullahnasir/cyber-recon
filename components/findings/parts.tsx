"use client";

import { useState, type ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import type { Occurrence } from "@/components/findings/types";

const STATUS_CHIP: Record<string, string> = {
  New: "text-foreground",
  Confirmed: "border-accent/45 bg-accent/12 text-accent",
  Reported: "border-info/40 bg-info/10 text-info",
  Fixed: "border-success/40 bg-success/10 text-success",
  "False Positive": "bg-tint text-muted",
};

export function StatusBadge({ value }: { value: string }) {
  return <span className={`badge ${STATUS_CHIP[value] ?? ""}`}>{value}</span>;
}

/** The date a fix is due. It turns red once that date has passed and the finding is still open. */
export function DueDate({ due, status, prefix }: { due: string; status: string; prefix?: ReactNode }) {
  const [now] = useState(() => Date.now());
  const late = !["Fixed", "False Positive"].includes(status) && new Date(due).getTime() < now;
  return (
    <span className={late ? "font-medium text-danger" : ""}>
      {late ? "Overdue: " : prefix}
      <span className="whitespace-nowrap"><LocalTime value={due} show="date" /></span>
    </span>
  );
}

/** Every scan that reported this finding, newest first. */
export function Occurrences({ items }: { items: Occurrence[] }) {
  return (
    <ul className="divide-y divide-border">
      {items.map((item) => (
        <li key={item.id} className="py-2 text-xs text-muted">
          <span className="flex flex-wrap items-baseline justify-between gap-x-4">
            <span className="min-w-0 break-all font-mono text-foreground">{item.scan_input ?? "Target scan"}</span>
            <LocalTime value={item.created_at} />
          </span>
          <span className="mt-0.5 block">
            {item.status} · Source: {item.source ?? "worker"}
            {item.scan_id && <> · Scan <span className="font-mono">{item.scan_id.slice(0, 8)}</span></>}
          </span>
        </li>
      ))}
    </ul>
  );
}
