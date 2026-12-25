"use client";

import { useEffect, useState } from "react";
import type { ScopeEntry, ScopeKind } from "@/lib/types";
import { createClient } from "@/lib/supabase/client";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

const KINDS: Record<ScopeKind, { label: string; help: string; example: string }> = {
  domain: { label: "Domain", help: "One exact hostname", example: "app.example.com" },
  wildcard: { label: "Wildcard", help: "All subdomains of a domain", example: "*.example.com" },
  ip: { label: "IP", help: "One IP address", example: "203.0.113.10" },
  cidr: { label: "Network", help: "A network in CIDR form", example: "203.0.113.0/24" },
};

/** The targets that active tests may touch. Used on the console and on each target page. */
export function ScopeManager({
  targetId,
  entries,
}: {
  targetId: string;
  entries: ScopeEntry[];
}) {
  const [kind, setKind] = useState<ScopeKind>("wildcard");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [query, setQuery] = useState("");
  const [total, setTotal] = useState<number | null>(null);
  const [matches, setMatches] = useState<ScopeEntry[] | null>(null);

  // Scope lists can hold thousands of entries, so show the newest and search the rest.
  useEffect(() => {
    let active = true;
    const q = query.trim().toLowerCase();
    const timer = setTimeout(async () => {
      const pattern = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      let request = createClient().from("scope_entries").select("*", { count: "exact" }).eq("target_id", targetId);
      if (q) request = request.ilike("value", pattern);
      const { data, count, error } = await request.order("created_at", { ascending: false }).range(0, q ? 49 : 0);
      if (!active || error) return;
      setTotal(count ?? 0);
      setMatches(q ? (data ?? []) : null);
    }, q ? 250 : 0);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [query, targetId]);

  const shown = matches ?? entries;

  async function add(e: React.FormEvent) {
    e.preventDefault();
    const v = value.trim().toLowerCase();
    if (!v) {
      setError("Enter a domain, IP or network first.");
      return;
    }
    setError(null);
    setBusy(true);
    const supabase = createClient();
    const { error } = await supabase
      .from("scope_entries")
      .insert({ target_id: targetId, kind, value: v, note: note.trim() || null });
    setBusy(false);
    if (error) {
      setError(error.message);
      return;
    }
    setValue("");
    setNote("");
    window.location.reload();
  }

  async function remove(id: string) {
    const supabase = createClient();
    await supabase.from("scope_entries").delete().eq("id", id);
    window.location.reload();
  }

  const count = total ?? entries.length;

  return (
    <Card className="flex flex-col">
      <CardHeader
        icon="shield"
        title="Allowlist"
        sub="Your authorized scope. Active tests (nmap, nuclei and similar) only run against these targets; passive scans can run on anything."
      />

      {count > 10 || query ? (
        <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search the allowlist"
            aria-label="Search the allowlist"
            className="field field-sm min-w-0 flex-1 basis-44 font-mono"
          />
          <span className="text-xs text-muted">
            Showing {shown.length.toLocaleString()} of {(total ?? shown.length).toLocaleString()}
          </span>
        </div>
      ) : null}

      {query && shown.length === 0 ? (
        <p className="mt-4 flex-1 text-[13px] text-muted">Nothing on the allowlist matches “{query}”.</p>
      ) : entries.length === 0 ? (
        <div className="mt-4 flex-1">
          <p className="rounded-2xl border border-warning/35 bg-warning/10 px-3.5 py-3 text-xs text-warning">
            The allowlist is empty, so active scans are refused. Add the domains, IPs or networks you are authorized to test.
          </p>
        </div>
      ) : (
        <ul className="mt-3 max-h-80 flex-1 divide-y divide-border overflow-y-auto">
          {shown.map((e) => (
            <li key={e.id} className="flex items-center gap-3 py-1.5">
              <span className="w-[68px] shrink-0 text-xs text-muted">{KINDS[e.kind].label}</span>
              <span className="min-w-0 flex-1">
                <span className="block break-all font-mono text-[13px]">{e.value}</span>
                {e.note && <span className="block text-xs text-muted">{e.note}</span>}
              </span>
              <button type="button" onClick={() => remove(e.id)} aria-label={`Remove ${e.value}`} title="Remove" className="btn btn-icon btn-sm btn-ghost">
                <Icon name="x" size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}

      <form onSubmit={add} className="@container mt-4 border-t border-border pt-4">
        <div className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-2.5 @2xl:grid-cols-[8rem_minmax(0,1fr)_minmax(0,1fr)]">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs text-muted">Type</span>
            <select value={kind} onChange={(e) => setKind(e.target.value as ScopeKind)} className="field field-sm min-h-[38px]">
              {(Object.keys(KINDS) as ScopeKind[]).map((id) => <option key={id} value={id}>{KINDS[id].label}</option>)}
            </select>
          </label>
          <label className="flex min-w-0 flex-col gap-1.5">
            <span className="truncate text-xs text-muted">{KINDS[kind].help}</span>
            <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={KINDS[kind].example} className="field field-sm min-h-[38px] font-mono" />
          </label>
          <div className="col-span-2 flex items-end gap-2.5 @2xl:col-span-1">
            <label className="flex min-w-0 flex-1 flex-col gap-1.5">
              <span className="text-xs text-muted">Note (optional)</span>
              <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Authorization reference" className="field field-sm min-h-[38px]" />
            </label>
            <button type="submit" disabled={busy} className="btn"><Icon name="plus" size={14} /> {busy ? "Adding…" : "Add"}</button>
          </div>
        </div>
        {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
      </form>
    </Card>
  );
}
