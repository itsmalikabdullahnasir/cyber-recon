"use client";

import { useCallback, useEffect, useState } from "react";
import { LocalTime, useHydrated } from "@/components/LocalTime";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { detectScope, isExpired } from "@/lib/scope";
import { createClient } from "@/lib/supabase/client";
import { parseTarget } from "@/lib/target";
import type { ScopeEntry, ScopeKind } from "@/lib/types";

const KINDS: Record<ScopeKind, { label: string; means: string }> = {
  domain: { label: "Domain", means: "this exact name" },
  wildcard: { label: "Subdomains", means: "every subdomain, but not the main name itself" },
  ip: { label: "IP address", means: "this one address" },
  cidr: { label: "Network", means: "every address in this network" },
};

const PAGE = 50;

/** The targets that active tests may touch. Used on the console and on each target page. */
export function ScopeManager({ targetId, entries: initial }: { targetId: string; entries?: ScopeEntry[] }) {
  const [entries, setEntries] = useState<ScopeEntry[] | null>(initial ?? null);
  const [total, setTotal] = useState(initial?.length ?? 0);
  const [query, setQuery] = useState("");
  const [message, setMessage] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const hydrated = useHydrated();

  // Lists can hold thousands of entries, so show the newest and search the rest.
  const load = useCallback(async (search: string, isCurrent: () => boolean = () => true) => {
    let request = createClient().from("scope_entries").select("*", { count: "exact" }).eq("target_id", targetId);
    const text = search.trim().toLowerCase();
    if (text) request = request.ilike("value", `%${text.replace(/[\\%_]/g, (c) => `\\${c}`)}%`);
    const { data, count, error } = await request.order("created_at", { ascending: false }).order("id").range(0, PAGE - 1);
    if (!isCurrent()) return;
    if (error) return setMessage({ kind: "err", text: `Could not load the allowlist: ${error.message}` });
    setEntries((data ?? []) as ScopeEntry[]);
    setTotal(count ?? 0);
  }, [targetId]);

  useEffect(() => {
    let current = true;
    const timer = setTimeout(() => void load(query, () => current), query ? 250 : 0);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [load, query]);

  async function remove(entry: ScopeEntry) {
    const effect = entry.effect === "deny" ? "Active tests may reach it again if another entry allows it." : "Full tests of it will be refused.";
    if (!confirm(`Remove ${entry.value} from the allowlist? ${effect}`)) return;
    setRemoving(entry.id);
    setMessage(null);
    const { data, error } = await createClient().from("scope_entries").delete().eq("id", entry.id).select("id");
    setRemoving(null);
    if (error || !data?.length) {
      setMessage({ kind: "err", text: error ? `Could not remove ${entry.value}: ${error.message}` : `${entry.value} was not removed. It may be gone already, or your role does not allow it.` });
      return;
    }
    setEntries((now) => now && now.filter((item) => item.id !== entry.id));
    setTotal((now) => Math.max(0, now - 1));
    setMessage({ kind: "ok", text: `${entry.value} was removed.` });
  }

  return (
    <Card className="flex flex-col">
      <CardHeader icon="shield" title="Allowlist" sub="What you have permission to test. Full tests only touch what is listed here." />

      <AddEntry
        targetId={targetId}
        onAdded={(text) => {
          setMessage({ kind: "ok", text });
          setQuery("");
          void load("");
        }}
      />
      {message && (
        <p role={message.kind === "ok" ? "status" : "alert"} className={`mt-3 text-[13px] [overflow-wrap:anywhere] ${message.kind === "ok" ? "text-success" : "text-danger"}`}>{message.text}</p>
      )}

      {(total > 10 || query) && (
        <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search the allowlist" aria-label="Search the allowlist" className="field field-sm min-h-10 min-w-0 flex-1 basis-44 font-mono" />
          {entries && <span className="text-xs text-muted">Showing {entries.length.toLocaleString()} of {total.toLocaleString()}</span>}
        </div>
      )}

      {!entries ? <p role="status" className="mt-4 text-sm text-muted">Loading…</p>
        : query && entries.length === 0 ? <p className="mt-4 text-[13px] text-muted">Nothing on the allowlist matches “{query}”.</p>
          : entries.length === 0 ? (
            <Empty icon="shield" className="mt-4 flex-1" title="Nothing is listed yet">Quick look and Safe check work without it. For a Full test, add what you may test, or confirm it when you start the scan.</Empty>
          ) : (
            <ul className="mt-3 max-h-96 flex-1 divide-y divide-border overflow-y-auto">
              {entries.map((entry) => (
                <li key={entry.id} className="flex items-center gap-3 py-1">
                  <div className="min-w-0 flex-1 py-1">
                    <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="break-all font-mono text-[13px]">{entry.value}</span>
                      {entry.effect === "deny" && <span className="badge border-danger/45 bg-danger/12 text-danger">Never test</span>}
                      {/* The clock differs between the server's render and the browser's. */}
                      {entry.expires_at && (hydrated && isExpired(entry)
                        ? <span className="badge border-warning/40 text-warning">Ended</span>
                        : <span className="badge">Until <LocalTime value={entry.expires_at} show="date" /></span>)}
                    </p>
                    <p className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">{KINDS[entry.kind].label}{entry.note && `, ${entry.note}`}</p>
                  </div>
                  <button type="button" onClick={() => void remove(entry)} disabled={removing === entry.id} aria-label={`Remove ${entry.value}`} title="Remove" className="btn btn-icon btn-ghost min-h-10 w-10 hover:text-danger">
                    <Icon name="trash" size={15} />
                  </button>
                </li>
              ))}
            </ul>
          )}
    </Card>
  );
}

/** One box: it works out whether this is a name, its subdomains, an address or a network. */
function AddEntry({ targetId, onAdded }: { targetId: string; onAdded: (text: string) => void }) {
  const [text, setText] = useState("");
  const [both, setBoth] = useState(false);
  const [effect, setEffect] = useState<"allow" | "deny">("allow");
  const [until, setUntil] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const found = detectScope(text);
  const entry = found && "kind" in found ? found : null;
  // A name and its subdomains are two entries, so offer the other half.
  const bare = entry?.kind === "wildcard" ? entry.value.slice(2) : entry?.value ?? "";
  const other = entry?.kind === "wildcard" ? { kind: "domain" as const, value: bare }
    : entry?.kind === "domain" ? { kind: "wildcard" as const, value: `*.${bare}` } : null;

  async function add(event: React.FormEvent) {
    event.preventDefault();
    if (!entry) return setError(found && "error" in found ? found.error : "Enter a domain, IP address or network first.");
    // The last moment of that day, in the user's own time zone.
    const ends = until ? new Date(`${until}T23:59:59`) : null;
    if (ends && ends <= new Date()) return setError("Pick an end date in the future.");
    setBusy(true);
    setError(null);
    const rows = [entry, ...(both && other ? [other] : [])].map((item) => ({
      target_id: targetId, ...item, note: note.trim() || null,
      ...(effect === "deny" && { effect }), ...(ends && { expires_at: ends.toISOString() }),
    }));
    // Every row of one request needs the same columns, which holds here.
    const { data, error: problem } = await createClient().from("scope_entries").upsert(rows, { onConflict: "target_id,kind,value", ignoreDuplicates: true }).select("id");
    setBusy(false);
    if (problem) return setError(`Could not save this: ${problem.message}`);
    if (!data?.length) return setError(`${entry.value} is already on the list. To change it, remove it first and add it again.`);
    setText("");
    setBoth(false);
    setEffect("allow");
    setUntil("");
    setNote("");
    onAdded(`${rows.map((row) => row.value).join(" and ")} ${effect === "deny" ? "will never be tested" : rows.length > 1 ? "were added" : "was added"}.`);
  }

  return (
    <form onSubmit={(event) => void add(event)} className="mt-4">
      <label htmlFor={`scope-${targetId}`} className="text-xs text-muted">Domain, *.domain, IP address or network</label>
      <div className="mt-1.5 flex gap-2">
        <input
          id={`scope-${targetId}`}
          value={text}
          onChange={(event) => { setText(event.target.value); setError(null); }}
          placeholder="example.com"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          className="field min-h-11 min-w-0 flex-1 font-mono"
        />
        <button type="submit" disabled={busy} className="btn min-h-11"><Icon name="plus" size={14} /> {busy ? "Adding…" : "Add"}</button>
      </div>
      <div aria-live="polite" className="text-xs">
        {error ? <p className="mt-2 text-danger">{error}</p>
          : entry ? <p className="mt-2 text-muted"><b className="font-medium text-foreground">{KINDS[entry.kind].label}:</b> {KINDS[entry.kind].means}</p>
            : found && "error" in found && text.length > 3 ? <p className="mt-2 text-muted">{found.error}</p> : null}
      </div>
      {other && parseTarget(bare) && (
        <label className="mt-1 flex min-h-10 cursor-pointer items-center gap-2 text-xs">
          <input type="checkbox" checked={both} onChange={(event) => setBoth(event.target.checked)} />
          <span className="min-w-0 [overflow-wrap:anywhere]">Also add <span className="font-mono">{other.value}</span>{other.kind === "wildcard" && " (all its subdomains)"}</span>
        </label>
      )}
      <details className="group">
        <summary className="flex min-h-10 w-fit list-none items-center gap-1.5 rounded-lg text-xs text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
          <Icon name="chevron-right" size={14} className="transition-transform group-open:rotate-90" /> Never test, end date, note
        </summary>
        <div className="@container">
          <div className="grid gap-3 @lg:grid-cols-3">
            <label className="flex min-w-0 flex-col gap-1.5">
              <span className="text-xs text-muted">What to do</span>
              <select value={effect} onChange={(event) => setEffect(event.target.value as "allow" | "deny")} className="field field-sm min-h-10">
                <option value="allow">Allow active tests</option>
                <option value="deny">Never test this</option>
              </select>
            </label>
            <label className="flex min-w-0 flex-col gap-1.5">
              <span className="text-xs text-muted">Until (optional)</span>
              <input type="date" value={until} onChange={(event) => setUntil(event.target.value)} className="field field-sm min-h-10" />
            </label>
            <label className="flex min-w-0 flex-col gap-1.5">
              <span className="text-xs text-muted">Note (optional)</span>
              <input value={note} onChange={(event) => setNote(event.target.value)} placeholder="Who gave permission" className="field field-sm min-h-10" />
            </label>
          </div>
          {effect === "deny" && <p className="mt-2 text-xs text-muted">This wins over every entry that allows it, also over a whole network or *.domain.</p>}
        </div>
      </details>
    </form>
  );
}
