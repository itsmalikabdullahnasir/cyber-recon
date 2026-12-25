"use client";

import { useMemo, useState } from "react";
import type { Subdomain } from "@/lib/types";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";

const LABEL = "flex flex-col gap-1.5 text-xs text-muted";
const STATUS_DOT: Record<Subdomain["status"], string> = { Active: "bg-success", Inactive: "bg-danger", Unknown: "bg-muted-dim" };

export function SubdomainsTab({
  targetId,
  subdomains,
  totalCount,
}: {
  targetId: string;
  subdomains: Subdomain[];
  totalCount: number;
}) {
  const [rows, setRows] = useState(subdomains);
  const [loadingMore, setLoadingMore] = useState(false);
  const [adding, setAdding] = useState(false);
  const [bulkMode, setBulkMode] = useState(false);
  const [name, setName] = useState("");
  const [ip, setIp] = useState("");
  const [discoveredBy, setDiscoveredBy] = useState("");
  const [bulkInput, setBulkInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [filter, setFilter] = useState<"All" | "Active" | "Inactive" | "Unknown">("All");

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) { setError("Subdomain name is required"); return; }
    setError(null); setLoading(true);
    const supabase = createClient();
    const { error } = await supabase.from("subdomains").insert({
      target_id: targetId,
      name: name.trim(),
      ip: ip.trim() || null,
      discovered_by: discoveredBy.trim() || null,
    });
    if (error) { setError(error.message); setLoading(false); return; }
    setName(""); setIp(""); setDiscoveredBy(""); setAdding(false); setLoading(false);
    window.location.reload();
  }

  async function handleBulkAdd() {
    const lines = bulkInput.split("\n").map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) { setError("Enter at least one subdomain"); return; }
    setError(null); setLoading(true);
    const supabase = createClient();
    const rows = lines.map((line) => {
      const parts = line.split(/[,\s]+/);
      return {
        target_id: targetId,
        name: parts[0],
        ip: parts[1] || null,
        discovered_by: discoveredBy.trim() || null,
      };
    });
    const { error } = await supabase.from("subdomains").insert(rows);
    if (error) { setError(error.message); setLoading(false); return; }
    setBulkInput(""); setBulkMode(false); setAdding(false); setLoading(false);
    window.location.reload();
  }

  async function handleDelete(id: string) {
    setDeletingId(id);
    const supabase = createClient();
    await supabase.from("subdomains").delete().eq("id", id);
    window.location.reload();
  }

  const filtered = useMemo(() => filter === "All" ? rows : rows.filter((s) => s.status === filter), [filter, rows]);
  async function loadMore() {
    if (loadingMore || rows.length >= totalCount) return;
    setLoadingMore(true);
    const supabase = createClient();
    const { data, error: loadError } = await supabase
      .from("subdomains")
      .select("*")
      .eq("target_id", targetId)
      .order("created_at", { ascending: false })
      .range(rows.length, rows.length + 199);
    if (loadError) setError(loadError.message);
    else setRows((current) => [...current, ...(data ?? [])]);
    setLoadingMore(false);
  }

  function closeForm() {
    setAdding(false);
    setBulkMode(false);
    setError(null);
  }

  const discoveredByField = (
    <label className={LABEL}>
      Discovered by
      <input type="text" value={discoveredBy} onChange={(e) => setDiscoveredBy(e.target.value)} placeholder="subfinder" className="field" />
    </label>
  );
  const formError = error && <p role="alert" className="text-[13px] text-danger">{error}</p>;

  return (
    <div className="flex flex-col gap-4">
      {adding && (
        <Card className="animate-fade-in">
          <CardHeader
            icon="plus"
            title={bulkMode ? "Add many subdomains" : "New subdomain"}
            sub={bulkMode ? "One per line" : undefined}
            action={<button type="button" onClick={closeForm} aria-label="Close the form" className="btn btn-sm btn-icon"><Icon name="x" size={14} /></button>}
          />
          {bulkMode ? (
            <div className="mt-5 flex flex-col gap-4">
              <label className={LABEL}>
                <span>The name, then its IP if you know it. Example: <code className="font-mono text-accent">dev.example.com 10.0.0.5</code></span>
                <textarea value={bulkInput} onChange={(e) => setBulkInput(e.target.value)} rows={8} placeholder={"www.example.com 192.168.1.1\nmail.example.com\ndev.example.com 10.0.0.5"} className="field font-mono" />
              </label>
              <div className="sm:max-w-xs">{discoveredByField}</div>
              {formError}
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={handleBulkAdd} disabled={loading} className="btn btn-accent">{loading ? "Adding…" : "Add all"}</button>
                <button type="button" onClick={closeForm} className="btn">Cancel</button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleAdd} className="mt-5 flex flex-col gap-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <label className={LABEL}>
                  <span>Name <span className="text-danger">*</span></span>
                  <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="subdomain.example.com" autoFocus className="field font-mono" />
                </label>
                <label className={LABEL}>
                  IP address
                  <input type="text" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="Optional" className="field font-mono" />
                </label>
                {discoveredByField}
              </div>
              {formError}
              <div className="flex flex-wrap gap-2">
                <button type="submit" disabled={loading} className="btn btn-accent">{loading ? "Adding…" : "Add subdomain"}</button>
                <button type="button" onClick={closeForm} className="btn">Cancel</button>
              </div>
            </form>
          )}
        </Card>
      )}

      <Card>
        <CardHeader
          icon="globe"
          title="Subdomains"
          sub={`${totalCount.toLocaleString()} subdomain${totalCount !== 1 ? "s" : ""}, newest first`}
          action={!adding && (
            <>
              <button type="button" onClick={() => { setAdding(true); setBulkMode(true); }} className="btn btn-sm">Add many</button>
              <button type="button" onClick={() => { setAdding(true); setBulkMode(false); }} className="btn btn-sm btn-accent"><Icon name="plus" size={14} strokeWidth={2.2} /> Add subdomain</button>
            </>
          )}
        />
        <div className="seg mt-4" role="group" aria-label="Filter subdomains by status">
          {(["All", "Active", "Inactive", "Unknown"] as const).map((f) => (
            <button key={f} type="button" aria-pressed={filter === f} data-active={filter === f} onClick={() => setFilter(f)} className="seg-item">{f}</button>
          ))}
        </div>

        {filtered.length === 0 && !adding && (
          <Empty icon="globe" className="mt-4" title={rows.length ? `No ${filter.toLowerCase()} subdomains among the ${rows.length.toLocaleString()} loaded` : "No subdomains yet"}>
            {rows.length ? "Choose another status to see the rest." : "Scans add the names they find. You can also paste a list from subfinder or amass."}
          </Empty>
        )}

        {filtered.length > 0 && (
          <table className="mt-3 w-full table-fixed text-left text-[13px]">
            <thead className="text-xs text-muted">
              <tr className="[&>th]:pb-2 [&>th]:pr-4 [&>th]:font-normal">
                <th scope="col">Name</th>
                <th scope="col" className="hidden w-[104px] md:table-cell">Status</th>
                <th scope="col" className="hidden w-[16%] md:table-cell">IP address</th>
                <th scope="col" className="hidden w-[20%] md:table-cell">Services</th>
                <th scope="col" className="hidden w-[14%] xl:table-cell">Discovered by</th>
                <th scope="col" className="w-[34px] !pr-0"><span className="sr-only">Delete</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border border-t border-border">
              {filtered.map((s) => (
                <tr key={s.id} className="transition-colors hover:bg-tint [&>td]:break-words [&>td]:py-2 [&>td]:pr-4">
                  <td>
                    <span className="font-mono">{s.name}</span>
                    <span className="mt-0.5 block text-xs text-muted md:hidden">
                      <span className={`mr-1.5 inline-block h-2 w-2 rounded-full ${STATUS_DOT[s.status]}`} />
                      {[s.status, s.ip, s.services].filter(Boolean).join(" · ")}
                    </span>
                    {s.discovered_by && <span className="block text-xs text-muted-dim xl:hidden">by {s.discovered_by}</span>}
                  </td>
                  <td className="hidden text-muted md:table-cell">
                    <span className="inline-flex items-center gap-2"><span className={`h-2 w-2 rounded-full ${STATUS_DOT[s.status]}`} />{s.status}</span>
                  </td>
                  <td className="hidden font-mono text-xs text-muted md:table-cell">{s.ip}</td>
                  <td className="hidden text-muted md:table-cell">{s.services}</td>
                  <td className="hidden text-muted xl:table-cell">{s.discovered_by}</td>
                  <td className="!pr-0">
                    <button type="button" onClick={() => handleDelete(s.id)} disabled={deletingId === s.id} aria-label={`Delete subdomain ${s.name}`} title="Delete subdomain" className="btn btn-sm btn-icon btn-ghost hover:text-danger">
                      <Icon name="trash" size={15} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {rows.length < totalCount && (
          <div className="mt-4 flex flex-wrap items-center justify-center gap-3 border-t border-border pt-4">
            <button type="button" onClick={() => void loadMore()} disabled={loadingMore} className="btn btn-sm">
              {loadingMore ? "Loading…" : `Load more (${rows.length.toLocaleString()} of ${totalCount.toLocaleString()})`}
            </button>
            {error && !adding && <p role="alert" className="text-xs text-danger">Could not load more: {error}</p>}
          </div>
        )}
      </Card>
    </div>
  );
}
