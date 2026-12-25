"use client";

import { useSyncExternalStore } from "react";

// Changes once a minute; checked every second so it turns over on time.
function subscribe(listener: () => void) {
  const timer = setInterval(listener, 1000);
  return () => clearInterval(timer);
}

/** The current minute in the viewer's time zone, or null while the server's HTML is taken over. */
export function useMinute(): Date | null {
  const minute = useSyncExternalStore(subscribe, () => Math.floor(Date.now() / 60000), () => null);
  return minute === null ? null : new Date(minute * 60000);
}

export function greeting(now: Date | null) {
  if (!now) return "Welcome back";
  const hour = now.getHours();
  return hour < 5 ? "Good night" : hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
}

export function Clock({ now }: { now: Date | null }) {
  const parts = now ? new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).formatToParts(now) : [];
  const time = parts.filter((part) => part.type !== "dayPeriod").map((part) => part.value).join("").trim();
  const period = parts.find((part) => part.type === "dayPeriod")?.value;
  return (
    <div className="text-right">
      <p className="flex items-baseline justify-end gap-2">
        <span className="numeral min-w-[4.2ch] text-[56px] font-extralight">{time || "\u00a0"}</span>
        {period && <span className="font-display text-sm text-accent">{period}</span>}
      </p>
      <p className="mt-1.5 text-xs text-muted">
        {now ? now.toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric", year: "numeric" }) : "\u00a0"}
      </p>
    </div>
  );
}
