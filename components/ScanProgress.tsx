"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import type { Scan } from "@/lib/types";

type Counts = { queued: number; running: number };

async function countActive(): Promise<Counts> {
  const supabase = createClient();
  const count = (status: string) => supabase.from("scans").select("id", { count: "exact", head: true }).eq("status", status);
  const [queued, running] = await Promise.all([count("queued"), count("running")]);
  const error = queued.error ?? running.error;
  if (error) throw new Error(error.message || "The database did not answer.");
  return { queued: queued.count ?? 0, running: running.count ?? 0 };
}

/** How many scans are going on, in the top bar of every page. */
export function ScanProgress() {
  const [counts, setCounts] = useState<Counts | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const statuses = useRef(new Map<string, string>());

  useEffect(() => {
    let active = true;
    countActive().then(
      (loaded) => { if (active) { setCounts(loaded); setError(null); } },
      (caught) => { if (active) setError(caught instanceof Error ? caught.message : "unknown error"); },
    );
    return () => {
      active = false;
    };
  }, [tick]);

  useEffect(() => {
    const supabase = createClient();
    let timer: ReturnType<typeof setTimeout> | null = null;
    const channel = supabase
      .channel("scan-progress")
      .on("postgres_changes", { event: "*", schema: "public", table: "scans" }, (payload) => {
        // The worker touches a running scan every few seconds. Only a new state changes the counts.
        const scan = payload.new as Partial<Scan>;
        if (scan.id && scan.status) {
          if (statuses.current.get(scan.id) === scan.status) return;
          statuses.current.set(scan.id, scan.status);
        }
        timer ??= setTimeout(() => { timer = null; setTick((value) => value + 1); }, 1500);
      })
      .subscribe();
    return () => {
      if (timer) clearTimeout(timer);
      void supabase.removeChannel(channel);
    };
  }, []);

  if (error) {
    return <button type="button" title={error} onClick={() => { setError(null); setTick((value) => value + 1); }} className="btn btn-danger">Scans not loaded, try again</button>;
  }
  if (!counts) return <span className="h-[38px] w-24 animate-pulse rounded-full bg-tint-strong" title="Loading the scans" />;
  const active = counts.queued + counts.running;
  return (
    <Link href="/scans" title={`${counts.running.toLocaleString()} running, ${counts.queued.toLocaleString()} waiting`} className="btn">
      <span className={`h-2 w-2 rounded-full ${active > 0 ? "pulse-dot bg-warning text-warning" : "bg-success"}`} />
      {active > 0 ? `${active.toLocaleString()} active` : "Idle"}
    </Link>
  );
}
