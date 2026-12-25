"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import type { Scan } from "@/lib/types";

type Message = { ok: boolean; text: string };
type Moved = { moved?: boolean; reason?: string | null; conflicts?: string[] | null } | null;

/** Stop, repeat or move one scan. Each answers in words, also when the database refused. */
export function useScanActions(scan: Pick<Scan, "id" | "status">, onDone?: () => void) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message | null>(null);

  const run = async (work: () => Promise<Message>) => {
    setBusy(true);
    setMessage(null);
    const result = await work();
    setMessage(result);
    setBusy(false);
    if (result.ok) onDone?.();
  };

  /** A running scan stops at its next step. Its record and what it found stay. */
  const stop = () => run(async () => {
    const { data, error } = await createClient().rpc("cancel_scan", { p_scan_id: scan.id });
    if (error) return { ok: false, text: `Could not stop the scan: ${error.message}` };
    return data === false
      ? { ok: false, text: "The scan was not stopped. It has ended already, or somebody else started it. Then only they or an admin can stop it." }
      : { ok: true, text: "The scan was stopped. What it found so far is kept." };
  });

  const repeat = () => run(async () => {
    const { data, error } = await createClient().rpc("retry_scan", { p_scan_id: scan.id });
    if (error) return { ok: false, text: `Could not start the scan again: ${error.message}` };
    return data === false
      ? { ok: false, text: "The scan was not started again. Only the person who started it or an admin can do that, and a failed scan can be repeated a few times only. Start a new scan instead." }
      : { ok: true, text: "The scan is back in the queue." };
  });

  const move = (to: { id: string; name: string }) => run(async () => {
    const { data, error } = await createClient().rpc("move_scan_to_group", { p_scan_id: scan.id, p_to: to.id });
    if (error) return { ok: false, text: `Could not move the scan: ${error.message}` };
    const answer = data as Moved;
    if (answer?.moved) return { ok: true, text: `Moved to ${to.name}, with its results.` };
    const names = answer?.conflicts ?? [];
    return {
      ok: false,
      text: names.length
        ? `Not moved, because ${to.name} already has ${names.slice(0, 5).join(", ")}${names.length > 5 ? ` and ${names.length - 5} more` : ""}. Move them on the Assets tab of the target, where they are merged.`
        : answer?.reason ?? "The scan was not moved. Your role may not allow it.",
    };
  });

  return { busy, message, stop, repeat, move };
}

/** A failed scan can be repeated until its tries are used up. A finished one always can. */
export const canRepeat = (scan: Pick<Scan, "status" | "retry_count" | "max_retries">) =>
  scan.status === "done" || (scan.status === "failed" && (scan.retry_count ?? 0) < (scan.max_retries ?? 3));
