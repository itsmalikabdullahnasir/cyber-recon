"use client";

import { useEffect, useState } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import { toolIcon, toolUse } from "@/lib/stages";
import { useWorkerHealth } from "@/lib/useWorkerHealth";

type Diagnostics = {
  cpu: { cores: number | null; load_1m: number | null };
  memory: { total_bytes: number | null; available_bytes: number | null };
  disk: { total_bytes: number; free_bytes: number };
  /** Null when the worker cannot reach the database. */
  queue_depth: number | null;
  cve_database: { ready: boolean; last_sync: string | null; age_hours: number | null };
  last_successful_scheduled_job: string | null;
  /** `enabled` and `problem` only for the browser: it can be installed and still not start. */
  tools: { name: string; installed: boolean; version: string | null; enabled?: boolean; problem?: string | null }[];
};

const size = (bytes: number | null) => (bytes == null ? "—" : `${(bytes / 1024 ** 3).toFixed(1)} GB`);

/** How full something is, 0 to 100, or null when the worker could not tell. */
const percent = (part: number | null, whole: number | null) =>
  part == null || !whole ? null : Math.min(100, Math.max(0, Math.round((part / whole) * 100)));

async function fetchDiagnostics(): Promise<Diagnostics> {
  const response = await fetch("/api/worker-diagnostics", { cache: "no-store" });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || `The worker returned ${response.status}`);
  return body;
}

const reason = (error: unknown) => (error instanceof Error ? error.message : "Could not load server diagnostics");

export function OperationsClient() {
  const [data, setData] = useState<Diagnostics | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(true);

  useEffect(() => {
    fetchDiagnostics().then(setData, (e) => setError(reason(e))).finally(() => setBusy(false));
  }, []);

  async function refresh() {
    setError(null);
    setBusy(true);
    try {
      setData(await fetchDiagnostics());
    } catch (e) {
      setError(reason(e));
    } finally {
      setBusy(false);
    }
  }

  const problem = error && (
    <Card className="max-sm:col-span-2">
      <CardHeader icon="findings" title="Could not read the server" />
      <p role="alert" className="mt-4 break-words text-sm text-danger">{error}</p>
      <p className="mt-1 text-xs text-muted">Check that the worker is running, then refresh.</p>
    </Card>
  );

  return (
    <div className="flex flex-col gap-4">
      {data && problem}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <WorkerState busy={busy} onRefresh={refresh} />
        {!data && problem}
        {!data && !error && (
          <>
            <p role="status" className="sr-only">Loading server diagnostics…</p>
            {[0, 1, 2].map((i) => <div key={i} className="card shimmer min-h-[176px]" />)}
          </>
        )}
        {data && (
          <>
            <Gauge icon="cpu" title="CPU" value={data.cpu.load_1m?.toFixed(2) ?? "—"} rest={`load on ${data.cpu.cores ?? "—"} cores`} used={percent(data.cpu.load_1m, data.cpu.cores)} />
            <Gauge
              icon="memory" title="Memory" value={size(data.memory.available_bytes)} rest={`free of ${size(data.memory.total_bytes)}`}
              used={data.memory.total_bytes == null || data.memory.available_bytes == null ? null : percent(data.memory.total_bytes - data.memory.available_bytes, data.memory.total_bytes)}
            />
            <Gauge icon="disk" title="Disk" value={size(data.disk.free_bytes)} rest={`free of ${size(data.disk.total_bytes)}`} used={percent(data.disk.total_bytes - data.disk.free_bytes, data.disk.total_bytes)} />
            <Card className="flex flex-col">
              <CardHeader icon="queue" title="Queue" />
              <p className="numeral mt-auto pt-5 text-[30px] sm:text-[40px]">{data.queue_depth?.toLocaleString() ?? "?"}</p>
              <p className="mt-2 text-xs text-muted">{data.queue_depth == null ? "The worker could not count the scans" : `${data.queue_depth === 1 ? "scan" : "scans"} waiting or running`}</p>
            </Card>
            <CveDatabase cve={data.cve_database} lastJob={data.last_successful_scheduled_job} />
          </>
        )}
        <Card className="col-span-2 flex flex-col">
          <CardHeader icon="download" title="Support bundle" sub="A zip file with the numbers on this page" />
          <div className="mt-auto flex flex-wrap items-end justify-between gap-4 pt-5">
            <p className="max-w-sm text-[13px] text-muted">It leaves out secrets, environment variables, scan results and screenshots, so it is safe to share.</p>
            <a href="/api/worker-diagnostics?bundle=1" className="btn btn-accent"><Icon name="download" size={16} /> Download bundle</a>
          </div>
        </Card>
      </div>
      {data && <Tools tools={data.tools} />}
    </div>
  );
}

function WorkerState({ busy, onRefresh }: { busy: boolean; onRefresh: () => void }) {
  const worker = useWorkerHealth();
  return (
    <Card glow className="flex flex-col max-sm:col-span-2">
      <CardHeader
        icon="server"
        title="Worker"
        action={<button type="button" onClick={onRefresh} disabled={busy} className="btn btn-sm"><Icon name="refresh" size={14} className={busy ? "animate-spin" : ""} /> Refresh</button>}
      />
      <p className="numeral mt-auto pt-5 text-[40px]">{worker === null ? "Checking" : worker.ok ? "Online" : "Offline"}</p>
      <p className="mt-2 flex items-center gap-2 text-xs text-muted">
        <span className={`h-2 w-2 shrink-0 rounded-full ${worker === null ? "bg-muted" : worker.ok ? "bg-success" : "bg-danger"}`} />
        {worker === null ? "Asking the worker" : worker.ok ? `Answered in ${worker.latencyMs ?? "—"} ms` : worker.error ?? "The worker did not answer"}
      </p>
    </Card>
  );
}

function Gauge({ icon, title, value, rest, used }: { icon: IconName; title: string; value: string; rest: string; used: number | null }) {
  return (
    <Card className="flex flex-col">
      <CardHeader icon={icon} title={title} />
      <p className="numeral mt-auto pt-5 text-[30px] sm:text-[40px]">{value}</p>
      <p className="mt-2 flex flex-wrap justify-between gap-x-3 text-xs text-muted">
        <span>{rest}</span>
        {used !== null && <span className="tabular-nums">{used}% used</span>}
      </p>
      {used !== null && <Meter value={used} label={`${title} used`} tone={used >= 90 ? "bg-danger" : used >= 75 ? "bg-warning" : "bg-accent"} className="mt-3" />}
    </Card>
  );
}

export function Meter({ value, label, tone, className = "" }: { value: number; label: string; tone: string; className?: string }) {
  return (
    <div role="meter" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} className={`h-1.5 overflow-hidden rounded-full bg-tint-strong ${className}`}>
      <div className={`h-full rounded-full ${tone}`} style={{ width: `${value}%` }} />
    </div>
  );
}

function CveDatabase({ cve, lastJob }: { cve: Diagnostics["cve_database"]; lastJob: string | null }) {
  const age = cve.age_hours;
  return (
    <Card className="flex flex-col max-sm:col-span-2">
      <CardHeader
        icon="database"
        title="CVE database"
        action={<span className={`badge ${cve.ready ? "border-success/35 text-success" : "border-danger/35 text-danger"}`}>{cve.ready ? "Ready" : "Not ready"}</span>}
      />
      <p className="numeral mt-auto pt-5 text-[40px]">
        {age == null ? "—" : <>{age < 48 ? `${age} h` : `${Math.round(age / 24)} days`} <span className="text-lg text-muted">old</span></>}
      </p>
      <dl className="mt-2 flex flex-col gap-1 text-xs text-muted">
        <div className="flex justify-between gap-3">
          <dt>Last sync</dt>
          <dd className="text-right">{cve.last_sync ? <LocalTime value={cve.last_sync} /> : "never"}</dd>
        </div>
        <div className="flex justify-between gap-3">
          <dt className="shrink-0">Last good job</dt>
          {/* systemd writes its own date format, so only an ISO date is converted. */}
          <dd className="text-right">{!lastJob ? "not available" : /^\d{4}-\d\d-\d\dT/.test(lastJob) ? <LocalTime value={lastJob} /> : lastJob}</dd>
        </div>
      </dl>
    </Card>
  );
}

/** Two tables next to each other on wide screens, one long list on small ones. */
function Tools({ tools }: { tools: Diagnostics["tools"] }) {
  const half = Math.ceil(tools.length / 2);
  return (
    <Card>
      <CardHeader icon="tool" title="Scanning tools" sub={`${tools.filter((tool) => tool.installed).length} of ${tools.length} installed`} />
      <div className="mt-3 grid gap-x-10 lg:grid-cols-2">
        <ToolTable tools={tools.slice(0, half)} />
        <ToolTable tools={tools.slice(half)} continued />
      </div>
    </Card>
  );
}

function ToolTable({ tools, continued = false }: { tools: Diagnostics["tools"]; continued?: boolean }) {
  return (
    <table className="w-full table-fixed self-start text-left text-sm">
      {/* Not on the headings: the second table hides those on small screens. */}
      <colgroup><col className="w-[46%]" /><col /><col className="w-[92px]" /></colgroup>
      <thead className={`text-xs text-muted ${continued ? "max-lg:sr-only" : ""}`}>
        <tr>
          <th scope="col" className="py-2 font-normal">Tool</th>
          <th scope="col" className="py-2 font-normal">Version</th>
          <th scope="col" className="py-2 text-right font-normal">State</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-border border-t border-border">
        {tools.map((tool) => {
          const [state, tint] = !tool.installed ? ["Missing", "border-danger/35 text-danger"]
            : tool.problem ? ["Not working", "border-danger/35 text-danger"]
              : tool.enabled === false ? ["Turned off", ""] : ["Installed", "border-success/35 text-success"];
          return (
          <tr key={tool.name}>
            <td className="py-2.5 pr-3 font-mono text-[13px]"><span className="flex items-center gap-2.5"><Icon name={toolIcon(tool.name)} size={16} className="text-accent" /><span className="min-w-0"><span className="block truncate">{tool.name}</span><span className="block font-sans text-xs text-muted">{toolUse(tool.name)}</span></span></span></td>
            <td className="truncate py-2.5 pr-3 text-xs text-muted" title={tool.problem ?? tool.version ?? undefined}>{(tool.installed && tool.problem) || tool.version || (tool.installed ? "Version not reported" : "—")}</td>
            <td className="py-2.5 text-right">
              <span className={`badge ${tint}`}>{state}</span>
            </td>
          </tr>
          );
        })}
      </tbody>
    </table>
  );
}
