"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

type Change = Record<string, string | null | undefined>;

/**
 * State that lives in the address bar, so a reload or a shared link shows the
 * same view. Next keeps useSearchParams in step with these two history calls.
 */
export function useUrlState() {
  const params = useSearchParams();
  const set = (change: Change, how: "replace" | "push" = "replace") => {
    const next = new URLSearchParams(window.location.search);
    for (const [key, value] of Object.entries(change)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    const query = next.toString();
    const url = `${window.location.pathname}${query ? `?${query}` : ""}`;
    if (how === "push") window.history.pushState(null, "", url);
    else window.history.replaceState(null, "", url);
  };
  return [params, set] as const;
}

/** The text in a search box. It is passed on once typing pauses, not on every key. */
export function useSearchDraft(value: string, commit: (value: string) => void) {
  const [draft, setDraft] = useState(value);
  const [seen, setSeen] = useState(value);
  const [sent, setSent] = useState(value);
  // A change from elsewhere ("Clear filters", the Back button) replaces the text.
  if (value !== seen) {
    setSeen(value);
    if (value !== sent) {
      setSent(value);
      setDraft(value);
    }
  }
  useEffect(() => {
    if (draft === sent) return;
    const timer = setTimeout(() => {
      setSent(draft);
      commit(draft);
    }, 300);
    return () => clearTimeout(timer);
  }, [draft, sent, commit]);
  return [draft, setDraft] as const;
}

/** A page number from the address bar. */
export const pageFrom = (value: string | null) => Math.max(1, Math.floor(Number(value)) || 1);
