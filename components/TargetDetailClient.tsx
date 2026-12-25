"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type KeyboardEvent } from "react";
import { AssetsTab } from "@/app/(app)/targets/_parts/AssetsTab";
import { EndpointsTab } from "@/app/(app)/targets/_parts/EndpointsTab";
import { Overview, type OverviewData } from "@/app/(app)/targets/_parts/Overview";
import { SettingsTab } from "@/app/(app)/targets/_parts/SettingsTab";
import { tabFrom, TABS, type TargetTab } from "@/app/(app)/targets/_parts/tabs";
import { Tools } from "@/app/(app)/targets/_parts/Tools";
import { TargetChanges } from "@/components/changes/TargetChanges";
import { FindingsTab } from "@/components/FindingsTab";
import type { SavedNotes } from "@/components/NotesTab";
import { ReportActions } from "@/components/ReportActions";
import { ScanLauncher } from "@/components/ScanLauncher";
import { Card } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { useUrlState } from "@/components/findings/urlState";
import { SEVERITY_CHIP } from "@/lib/severity";
import { createClient } from "@/lib/supabase/client";
import { TARGET_STATUSES, type Scan, type Target, type TargetStatus } from "@/lib/types";

/** Everything the tabs keep in the address bar. Another tab starts without it. */
const TAB_STATE = ["q", "status", "severity", "priority", "seen", "who", "check", "sort", "scan", "closed", "view", "page", "show", "kind", "host"];

export function TargetDetailClient({ target, data, firstIp }: { target: Target; data: OverviewData; firstIp: string }) {
  const [params, setParams] = useUrlState();
  const router = useRouter();
  const tab = tabFrom(params.get("tab"));
  // Kept here so a tab that is opened again shows what was saved, not what the page was loaded with.
  const [notes, setNotes] = useState<SavedNotes>({ notes: target.notes, updated_at: target.updated_at });
  const [draft, setDraft] = useState<string | null>(null);

  const openTab = (next: TargetTab) => setParams({ ...Object.fromEntries(TAB_STATE.map((name) => [name, null])), tab: next === "overview" ? null : next }, "push");

  // A scan that starts or ends changes the numbers on this page.
  useEffect(() => {
    const supabase = createClient();
    const statuses = new Map<string, string>();
    const channel = supabase
      .channel(`target-page:${target.id}:${Date.now()}`)
      .on("postgres_changes", { event: "*", schema: "public", table: "scans", filter: `target_id=eq.${target.id}` }, (payload) => {
        const scan = payload.new as Partial<Scan>;
        if (!scan.id || !scan.status || statuses.get(scan.id) === scan.status) return;
        statuses.set(scan.id, scan.status);
        router.refresh();
      })
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [target.id, router]);

  return (
    <div className="flex flex-col gap-4">
      <TargetHeader target={target} scanning={tab === "scan"} tools={tab === "tools"} onScan={() => openTab("scan")} onTools={() => openTab("tools")} />
      <Tabs current={tab} onOpen={openTab} />
      <div role="tabpanel" id="target-panel" aria-label={TABS.find((item) => item.id === tab)?.label ?? (tab === "scan" ? "Scan" : "Lookup tools")} className="min-w-0">
        {tab === "overview" && <Overview target={target} data={data} onOpen={openTab} />}
        {tab === "assets" && <AssetsTab targetId={target.id} names={data.names} hosts={data.stats?.hosts ?? 0} />}
        {tab === "findings" && <FindingsTab targetId={target.id} />}
        {tab === "pages" && <EndpointsTab targetId={target.id} />}
        {tab === "changes" && <TargetChanges targetId={target.id} />}
        {tab === "settings" && <SettingsTab target={target} stats={data.stats} notes={notes} onNotes={setNotes} draft={draft} onDraft={setDraft} />}
        {tab === "scan" && <ScanLauncher targetId={target.id} domain={target.domain} inScope={target.scope === "In Scope"} initialScans={data.scans} />}
        {tab === "tools" && <Tools target={target} firstIp={firstIp} />}
      </div>
    </div>
  );
}

function TargetHeader({ target, scanning, tools, onScan, onTools }: {
  target: Target; scanning: boolean; tools: boolean; onScan: () => void; onTools: () => void;
}) {
  const [status, setStatus] = useState<TargetStatus>(target.status);
  const [error, setError] = useState<string | null>(null);

  async function moveTo(next: TargetStatus) {
    const previous = status;
    setStatus(next);
    setError(null);
    const { data, error: saveError } = await createClient().from("targets").update({ status: next }).eq("id", target.id).select("id");
    if (saveError || !data?.length) {
      setStatus(previous);
      setError(saveError ? `Could not change the stage: ${saveError.message}` : "The stage was not changed. Your role may not allow it.");
    }
  }

  return (
    <Card className="max-sm:p-4">
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div className="min-w-0">
          <h1 className="font-display text-[26px] leading-tight tracking-tight [overflow-wrap:anywhere] sm:text-[32px]">{target.name}</h1>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-muted">
            {(target.domain || target.ip_range) && <span className="font-mono text-[13px] [overflow-wrap:anywhere]">{[target.domain, target.ip_range].filter(Boolean).join(", ")}</span>}
            {target.priority !== "None" && <span className={`badge ${SEVERITY_CHIP[target.priority]}`}>{target.priority} priority</span>}
            {target.owner && <span>Owner: {target.owner}</span>}
            <label className="flex items-center gap-2">
              Stage
              <select value={status} onChange={(event) => void moveTo(event.target.value as TargetStatus)} className="field field-sm min-h-10 w-auto">
                {TARGET_STATUSES.map((stage) => <option key={stage}>{stage}</option>)}
              </select>
            </label>
          </div>
          {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
        </div>
        <div className="flex flex-wrap items-start gap-2">
          <button type="button" aria-pressed={scanning} onClick={onScan} className="btn btn-accent min-h-10"><Icon name="scan" size={16} /> Scan</button>
          <ReportActions target={target} />
          <button type="button" aria-pressed={tools} onClick={onTools} title="Single lookups: headers, DNS, Shodan and more" className="btn btn-ghost min-h-10"><Icon name="tool" size={15} /> Tools</button>
        </div>
      </div>
    </Card>
  );
}

/** Arrow keys, Home and End move between the tabs; only one of them is in the Tab order. */
function Tabs({ current, onOpen }: { current: TargetTab; onOpen: (tab: TargetTab) => void }) {
  const reachable = TABS.some((tab) => tab.id === current) ? current : TABS[0].id;

  function onKeyDown(event: KeyboardEvent, index: number) {
    const to = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: TABS.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    const next = TABS[(to + TABS.length) % TABS.length].id;
    onOpen(next);
    document.getElementById(`tab-${next}`)?.focus();
  }

  return (
    <div role="tablist" aria-label="Target sections" className="card grid grid-cols-3 gap-1 p-2 sm:flex sm:flex-wrap">
      {TABS.map((tab, index) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          id={`tab-${tab.id}`}
          aria-selected={tab.id === current}
          aria-controls="target-panel"
          tabIndex={tab.id === reachable ? 0 : -1}
          data-active={tab.id === current}
          onClick={() => onOpen(tab.id)}
          onKeyDown={(event) => onKeyDown(event, index)}
          className="seg-item flex min-h-10 items-center justify-center gap-1.5 max-sm:min-h-[54px] max-sm:flex-col max-sm:gap-1 max-sm:rounded-2xl max-sm:px-1 max-sm:text-xs"
        >
          <Icon name={tab.icon} size={16} /> {tab.label}
        </button>
      ))}
    </div>
  );
}
