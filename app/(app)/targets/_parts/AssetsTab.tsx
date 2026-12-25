"use client";

import { useUrlState } from "@/components/findings/urlState";
import { HostsTab } from "@/components/HostsTab";
import { SubdomainsTab } from "@/components/SubdomainsTab";

/** Names and hosts are two views of the same thing, so they share one tab. */
export function AssetsTab({ targetId, names, hosts }: { targetId: string; names: number; hosts: number }) {
  const [params, setParams] = useUrlState();
  const show = params.get("show") === "hosts" ? "hosts" : "names";
  const views = [{ id: "names", label: "Names", count: names }, { id: "hosts", label: "Hosts", count: hosts }];
  return (
    <div className="flex flex-col gap-3">
      <div role="group" aria-label="Show" className="seg px-1">
        {views.map((view) => (
          <button
            key={view.id}
            type="button"
            aria-pressed={show === view.id}
            data-active={show === view.id}
            onClick={() => setParams({ show: view.id === "hosts" ? "hosts" : null, q: null, status: null, sort: null, page: null }, "push")}
            className="seg-item min-h-10"
          >
            {view.label} <span className="ml-1 text-xs font-normal tabular-nums text-muted">{view.count.toLocaleString()}</span>
          </button>
        ))}
      </div>
      {show === "hosts" ? <HostsTab targetId={targetId} /> : <SubdomainsTab targetId={targetId} />}
    </div>
  );
}
