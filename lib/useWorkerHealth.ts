"use client";

import { useSyncExternalStore } from "react";

export type WorkerHealth = { ok: boolean; pending?: number | null; latencyMs?: number; error?: string };

// One check for the whole page, however many components show the worker.
let state: WorkerHealth | null = null;
let checkedAt = 0;
let timer: ReturnType<typeof setInterval> | null = null;
const listeners = new Set<() => void>();

async function check() {
  checkedAt = Date.now();
  try {
    const response = await fetch("/api/worker-health", { cache: "no-store" });
    state = (await response.json()) as WorkerHealth;
  } catch {
    state = { ok: false, error: "Health check failed" };
  }
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (Date.now() - checkedAt > 30000) void check();
  timer ??= setInterval(() => {
    if (document.visibilityState === "visible") void check();
  }, 60000);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer) {
      clearInterval(timer);
      timer = null;
    }
  };
}

/** null until the first answer. Checked again every minute while the tab is visible. */
export function useWorkerHealth() {
  return useSyncExternalStore(subscribe, () => state, () => null);
}
