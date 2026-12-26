"use client";

import { useEffect, useState } from "react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SuppressForm } from "@/components/findings/SuppressForm";
import { titleOf, TrustBadges } from "@/components/findings/parts";
import { loadVersionMatches, messageOf } from "@/components/findings/queries";
import type { FindingRow } from "@/components/findings/types";
import { isKnownExploited } from "@/lib/risk";
import { createClient } from "@/lib/supabase/client";

/** "CVE-2024-0001: nginx 1.18.0" is about "nginx 1.18.0". */
const productOf = (finding: FindingRow) => titleOf(finding).replace(/^CVE-[\d-]+:\s*/i, "").trim() || "Unknown software";

type Loaded = { key: string; rows: FindingRow[]; total: number; error?: string };

/** One old version can match hundreds of CVEs, and one update fixes them all, so they are listed by product. */
export function VersionMatches({ query, targetId, refresh, onOpen, onChanged }: {
  query: string; targetId?: string; refresh: number; onOpen: (finding: FindingRow) => void; onChanged: () => void;
}) {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const key = JSON.stringify([query, targetId, refresh]);

  useEffect(() => {
    let current = true;
    loadVersionMatches(createClient(), query, targetId).then(
      (result) => { if (current) setLoaded({ key, ...result }); },
      (error) => { if (current) setLoaded({ key, rows: [], total: 0, error: messageOf(error) }); },
    );
    return () => {
      current = false;
    };
  }, [key, query, targetId]);

  if (!loaded) return <p className="py-14 text-center text-sm text-muted">Loading version matches</p>;
  if (loaded.error) {
    return (
      <p role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-danger">
        Could not load the version matches: {loaded.error}
        <button type="button" onClick={onChanged} className="btn btn-sm min-h-10">Try again</button>
      </p>
    );
  }
  if (!loaded.rows.length) {
    return <Empty icon="shield" className="mt-4" title="No unconfirmed version matches">{query ? "Try another search." : "No server reports a version with known vulnerabilities."}</Empty>;
  }

  // The rows arrive worst first, so the groups do too. Known exploited ones go on top.
  const groups = [...Map.groupBy(loaded.rows, productOf)].sort(([, a], [, b]) => Number(b.some(isKnownExploited)) - Number(a.some(isKnownExploited)));
  return (
    <div aria-busy={loaded.key !== key} className={`mt-4 transition-opacity ${loaded.key !== key ? "opacity-60" : ""}`}>
      <p className="max-w-3xl text-[13px] text-muted">
        These servers report a version with known vulnerabilities. Nobody has confirmed that they are affected: the fix may already be installed.
        Check the version on the server, then update it or hide the matches.
        {loaded.total > loaded.rows.length && ` Showing the worst ${loaded.rows.length.toLocaleString()} of ${loaded.total.toLocaleString()}.`}
      </p>
      <ul className="mt-3 divide-y divide-border border-t border-border">
        {groups.map(([product, rows]) => <Product key={product} name={product} rows={rows} onOpen={onOpen} onChanged={onChanged} />)}
      </ul>
    </div>
  );
}

function Product({ name, rows, onOpen, onChanged }: { name: string; rows: FindingRow[]; onOpen: (finding: FindingRow) => void; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [hiding, setHiding] = useState(false);
  const [all, setAll] = useState(false);
  const hosts = [...new Set(rows.map((row) => row.hosts?.hostname ?? row.hosts?.ip).filter(Boolean))];
  const cves = new Set(rows.map((row) => row.cve_id ?? row.id)).size;
  const topScore = Math.max(...rows.map((row) => row.cvss ?? 0));
  // A rule belongs to one target, so it is only offered when they all share one.
  const oneTarget = rows.every((row) => row.target_id === rows[0].target_id);
  const exploited = rows.find(isKnownExploited);

  return (
    <li>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex min-h-14 w-full items-center gap-3 py-3 text-left">
        <Icon name="chevron-right" size={14} className={`text-muted transition-transform ${open ? "rotate-90" : ""}`} />
        <span className="min-w-0 flex-1">
          <span className="block break-words text-sm font-medium">{name}</span>
          <span className="mt-0.5 block break-words text-xs text-muted">
            {cves.toLocaleString()} {cves === 1 ? "known vulnerability" : "known vulnerabilities"}
            {hosts.length > 0 && ` on ${hosts.length === 1 ? hosts[0] : `${hosts.length} hosts`}`}
            {topScore > 0 && ` · highest CVSS ${topScore}`}
          </span>
        </span>
        {exploited ? <TrustBadges finding={{ ...exploited, source: null }} /> : <span className="badge text-muted max-sm:hidden">Unconfirmed</span>}
      </button>
      {open && (
        <div className="animate-fade-in space-y-3 pb-4 sm:pl-7">
          <ul className="divide-y divide-border">
            {(all ? rows : rows.slice(0, 10)).map((row) => (
              <li key={row.id}>
                <button type="button" onClick={() => onOpen(row)} className="flex min-h-10 w-full flex-wrap items-center gap-x-3 gap-y-1 py-1.5 text-left text-[13px] hover:text-accent">
                  <span className="font-mono">{row.cve_id ?? titleOf(row)}</span>
                  <SeverityBadge value={row.severity} />
                  <span className="text-xs text-muted">{row.cvss ? `CVSS ${row.cvss} · ` : ""}{row.hosts?.hostname ?? row.hosts?.ip ?? row.targets?.name}</span>
                </button>
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2">
            {!all && rows.length > 10 && <button type="button" onClick={() => setAll(true)} className="btn btn-sm min-h-10">Show all {rows.length}</button>}
            {oneTarget && !hiding && <button type="button" onClick={() => setHiding(true)} className="btn btn-sm min-h-10"><Icon name="eye-off" size={14} /> Already patched, hide these</button>}
          </div>
          {hiding && <SuppressForm finding={rows[0]} title={name} anyHost onDone={onChanged} onCancel={() => setHiding(false)} />}
        </div>
      )}
    </li>
  );
}
