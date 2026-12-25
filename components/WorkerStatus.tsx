"use client";

import Link from "next/link";
import { useWorkerHealth } from "@/lib/useWorkerHealth";

export function WorkerStatus() {
  const state = useWorkerHealth();
  const label = state === null ? "Worker…" : state.ok ? "Worker online" : "Worker offline";
  return (
    <Link
      href="/operations"
      title={state?.error ?? (state?.ok ? `Answered in ${state.latencyMs ?? "—"} ms · ${state.pending ?? 0} scans waiting or running` : label)}
      className="btn hidden md:inline-flex"
    >
      <span className={`h-2 w-2 rounded-full ${state?.ok ? "bg-success" : state === null ? "bg-muted-dim" : "bg-danger"}`} />
      {label}
    </Link>
  );
}
