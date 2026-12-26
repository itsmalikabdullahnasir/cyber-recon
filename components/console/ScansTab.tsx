"use client";

import { useState } from "react";
import type { GroupScansState } from "@/components/console/useGroupScans";
import { ScanRow } from "@/components/ScanRow";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

const PAGE = 8;

/** Every scan of the group, newest first. */
export function ScansTab({ group, busy, onRunFailed }: { group: GroupScansState; busy: boolean; onRunFailed: () => void }) {
  const { scans, counts, canRerun, error } = group;
  const [visible, setVisible] = useState(PAGE);
  const [loading, setLoading] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);
  const total = counts ? counts.queued + counts.running + counts.done + counts.failed : scans.length;

  async function showMore() {
    setMoreError(null);
    if (visible >= scans.length) {
      setLoading(true);
      try {
        await group.loadMore();
      } catch (e) {
        setMoreError(e instanceof Error ? e.message : "unknown error");
      } finally {
        setLoading(false);
      }
    }
    setVisible((now) => now + PAGE);
  }

  return (
    <Card>
      <CardHeader
        icon="list-checks"
        title="Scans"
        sub={counts && total > 0 ? [
          counts.running && `${counts.running.toLocaleString()} running`, counts.queued && `${counts.queued.toLocaleString()} waiting`,
          counts.done && `${counts.done.toLocaleString()} done`, counts.failed && `${counts.failed.toLocaleString()} failed or stopped`,
        ].filter(Boolean).join(", ") : undefined}
        action={canRerun > 0 && (
          <button type="button" onClick={onRunFailed} disabled={busy} className="btn btn-sm min-h-9" title="Scans you stopped yourself are left out">
            <Icon name="refresh" size={14} /> Run {canRerun.toLocaleString()} failed again
          </button>
        )}
      />
      {error ? (
        <div role="alert" className="mt-4 flex items-center justify-between gap-3 rounded-2xl border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
          <span title={error}>Could not load the scans.</span>
          <button type="button" onClick={() => void group.reload()} className="btn btn-sm btn-danger">Try again</button>
        </div>
      ) : scans.length === 0 ? (
        counts ? <Empty icon="scan" className="mt-4" title="No scans in this group yet">Enter a target at the top of the page and press Start.</Empty>
          : <p role="status" className="mt-4 text-sm text-muted">Loading…</p>
      ) : (
        <div className="mt-5 grid items-start gap-3 xl:grid-cols-2">
          {scans.slice(0, visible).map((scan) => <ScanRow key={scan.id} scan={scan} />)}
        </div>
      )}
      {moreError && <p role="alert" className="mt-3 text-xs text-danger">Could not load more scans: {moreError}</p>}
      {visible < total && scans.length > 0 && (
        <button type="button" onClick={() => void showMore()} disabled={loading} className="btn mx-auto mt-5 flex min-h-10">
          {loading ? "Loading…" : `Show more (${(total - Math.min(visible, scans.length)).toLocaleString()} left)`}
        </button>
      )}
    </Card>
  );
}
