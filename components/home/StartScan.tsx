"use client";

import Link from "next/link";
import { useState } from "react";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { parseTarget } from "@/lib/target";

const DEPTHS = [
  { id: "passive", label: "Safe check", about: "Reads public records and visits the site like a normal visitor. Fine for any target." },
  { id: "full", label: "Full test", about: "Also tests ports, folders and known flaws. Only for systems you have permission to test." },
] as const;

type Outcome =
  | { kind: "started"; target: string; id: string; workerOnline: boolean }
  | { kind: "ask"; target: string }
  | { kind: "error"; text: string };

/** The one thing most people come here to do: type a target, press Start. */
export function StartScan({ order }: { order: number }) {
  const [value, setValue] = useState("");
  const [depth, setDepth] = useState<"passive" | "full">("passive");
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  async function start(authorize = false) {
    const target = parseTarget(value);
    if (!target) {
      setOutcome({ kind: "error", text: value.trim() ? "That is not a public domain or IP address. Try something like example.com." : "Type a domain or IP address first, for example example.com." });
      return;
    }
    setBusy(true);
    setOutcome(null);
    try {
      const response = await fetch("/api/console", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets: [target.value], mode: depth, authorize }),
      });
      const data = await response.json();
      const result = (data.results ?? [])[0] as { status: string; scan_id?: string; error?: string } | undefined;
      if (result?.status === "accepted" && result.scan_id) {
        setOutcome({ kind: "started", target: target.value, id: result.scan_id, workerOnline: data.worker_online !== false });
        setValue("");
      } else if (result?.status === "duplicate" && result.scan_id) {
        setOutcome({ kind: "started", target: target.value, id: result.scan_id, workerOnline: true });
      } else if (result?.status === "refused") {
        setOutcome({ kind: "ask", target: target.value });
      } else {
        setOutcome({ kind: "error", text: result?.error ?? data.error ?? "The scan could not be started. Try again." });
      }
    } catch {
      setOutcome({ kind: "error", text: "Could not reach the app. Check your connection and try again." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card order={order} glow className="sm:p-7">
      <h2 className="font-display text-[22px] font-normal tracking-tight sm:text-[26px]">What do you want to check?</h2>
      <form onSubmit={(event) => { event.preventDefault(); void start(); }} className="mt-4 flex flex-col gap-3 sm:flex-row">
        <label className="sr-only" htmlFor="home-target">Domain or IP address</label>
        <input
          id="home-target"
          value={value}
          onChange={(event) => { setValue(event.target.value); setOutcome(null); }}
          placeholder="example.com"
          inputMode="url"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          className="field min-h-12 min-w-0 flex-1 font-mono text-base"
        />
        <button type="submit" disabled={busy} className="btn btn-accent min-h-12 px-7"><Icon name="play" size={15} /> {busy ? "Starting…" : "Start"}</button>
      </form>

      <fieldset className="mt-4">
        <legend className="sr-only">How deep to look</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {DEPTHS.map((item) => (
            <label key={item.id} className="tile tile-hover flex cursor-pointer gap-3 p-3.5 has-checked:border-accent has-checked:bg-accent/10 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent">
              <input type="radio" name="home-depth" checked={depth === item.id} onChange={() => { setDepth(item.id); setOutcome(null); }} className="mt-0.5 h-4 w-4 shrink-0 outline-none" />
              <span>
                <span className="block text-sm font-medium">{item.label}</span>
                <span className="mt-0.5 block text-xs text-muted">{item.about}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <div aria-live="polite" className="empty:hidden">
        {outcome?.kind === "started" && (
          <div className="mt-4 flex flex-wrap items-center gap-3 rounded-2xl border border-success/35 bg-success/10 px-4 py-3 text-sm">
            <Icon name="check" size={17} className="text-success" />
            <p className="min-w-0 flex-1 [overflow-wrap:anywhere]">
              <span className="font-mono">{outcome.target}</span> {outcome.workerOnline ? "is in line. Results appear as they are found." : "is saved, but the scan server is offline. It starts when the server is back."}
            </p>
            <Link href={`/scans/${outcome.id}`} className="btn btn-sm">Watch it</Link>
          </div>
        )}
        {outcome?.kind === "ask" && (
          <div className="mt-4 flex flex-wrap items-center gap-3 rounded-2xl border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
            <p className="min-w-0 flex-1 basis-64 [overflow-wrap:anywhere]">A full test actively probes <span className="font-mono">{outcome.target}</span>. Do you have permission to test it?</p>
            <button type="button" onClick={() => void start(true)} disabled={busy} className="btn btn-accent btn-sm">Yes, start the test</button>
            <button type="button" onClick={() => { setDepth("passive"); setOutcome(null); }} className="btn btn-sm">Use Safe check</button>
          </div>
        )}
        {outcome?.kind === "error" && <p role="alert" className="mt-4 rounded-2xl border border-danger/35 bg-danger/10 px-4 py-3 text-sm text-danger">{outcome.text}</p>}
      </div>

      <p className="mt-4 text-xs text-muted">Many targets, a group, or your own set of checks? <Link href="/console" className="text-accent underline-offset-4 hover:underline">Open the full scan page</Link></p>
    </Card>
  );
}
