"use client";

import { useSyncExternalStore } from "react";

const never = () => () => {};

/** False while the server's HTML is being taken over, true afterwards. */
export function useHydrated() {
  return useSyncExternalStore(never, () => true, () => false);
}

const FORMATS = {
  datetime: { dateStyle: "medium", timeStyle: "short" },
  date: { dateStyle: "medium" },
  time: { timeStyle: "medium" },
} as const;

/**
 * A date in the viewer's own time zone. The server doesn't know that zone, so
 * the first paint is UTC and the browser corrects it straight after; formatting
 * directly would make React throw the server's HTML away.
 */
export function LocalTime({ value, show = "datetime" }: { value: string | number | null | undefined; show?: keyof typeof FORMATS }) {
  const hydrated = useHydrated();
  if (value === null || value === undefined) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const text = hydrated
    ? date.toLocaleString(undefined, FORMATS[show])
    : date.toLocaleString("en-GB", { ...FORMATS[show], timeZone: "UTC" });
  return <time dateTime={date.toISOString()}>{text}</time>;
}

function ago(value: string) {
  const seconds = Math.floor((Date.now() - new Date(value).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 604800) return `${Math.floor(seconds / 86400)}d ago`;
  return new Date(value).toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function TimeAgo({ value }: { value: string }) {
  const hydrated = useHydrated();
  return hydrated ? <time dateTime={value}>{ago(value)}</time> : <LocalTime value={value} show="date" />;
}
