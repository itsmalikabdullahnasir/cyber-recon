"use client";

import Link from "next/link";
import { useState } from "react";
import { Meter } from "@/components/OperationsClient";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

type Check = { name: string; ready: boolean };
type Health = {
  schema_version?: string;
  checked_at?: string;
  ready?: boolean;
  checks?: Check[];
  migration_checklist?: string[];
};
type Quality = {
  score?: number;
  total?: number;
  complete?: number;
  incomplete?: number;
  missing_fingerprint?: number;
  duplicates?: number;
  stale?: number;
  unassigned?: number;
};

const RPC_MIGRATION_MAP: Record<string, string> = {
  get_dashboard_data: "20261106000500_dashboard_data.sql",
  get_findings_groups: "20261108001500_repair_findings_groups_rpc.sql",
  get_findings_export: "20261108001400_findings_filtered_export.sql",
  get_scan_history: "20261108001300_scan_observability_permissions.sql",
  get_finding_comments: "20261108001700_finding_comments_host_history.sql",
  set_finding_sla: "20261108001700_finding_comments_host_history.sql",
  get_team_members: "20261108001700_finding_comments_host_history.sql",
  scan_logs: "20261108001300_scan_observability_permissions.sql",
  finding_comments: "20261108001700_finding_comments_host_history.sql",
  host_history: "20261108001700_finding_comments_host_history.sql",
  finding_fingerprint: "20261108001100_stable_finding_identity.sql",
  finding_sla: "20261108001700_finding_comments_host_history.sql",
  worker_heartbeat: "20261108001300_scan_observability_permissions.sql",
};

const PUSH_COMMAND = "npx supabase db push";

export function DeploymentHealth({ health, quality }: { health: Health | null; quality: Quality | null }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <DatabaseCard health={health} />
      <QualityCard quality={quality} />
    </div>
  );
}

function DatabaseCard({ health }: { health: Health | null }) {
  const [showChecklist, setShowChecklist] = useState(false);
  const [copied, setCopied] = useState(false);

  const ready = health?.ready === true;
  const checks = health?.checks ?? [];
  const failedChecks = checks.filter((c) => !c.ready);
  const checklist = health?.migration_checklist ?? [
    "20261108001300_scan_observability_permissions.sql",
    "20261108001400_findings_filtered_export.sql",
    "20261108001500_repair_findings_groups_rpc.sql",
    "20261108001600_health_quality_scan_history.sql",
    "20261108001700_finding_comments_host_history.sql",
  ];

  const copyMigrationCommand = () => {
    void navigator.clipboard.writeText(PUSH_COMMAND);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Card className="flex flex-col">
      <CardHeader
        icon="database"
        title="Database"
        sub={health?.schema_version ? `Schema ${health.schema_version}` : "Schema version unknown"}
        action={<span className={`badge ${ready ? "border-success/35 text-success" : "border-warning/35 text-warning"}`}>{ready ? "Healthy" : "Needs attention"}</span>}
      />

      {health ? (
        <p className="mt-4 text-sm">{ready ? "Every function and table the app needs is there." : "The app needs database changes that are not applied yet."}</p>
      ) : (
        <p className="mt-4 text-sm text-warning">
          The health check is not available. Apply migrations <code className="font-mono">20261108001600</code> and <code className="font-mono">20261108001700</code> to turn it on.
        </p>
      )}

      {checks.length > 0 && (
        <ul className="mt-3 grid gap-x-6 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
          {checks.map((check) => (
            <li key={check.name} className="flex min-h-9 items-center gap-2.5 border-b border-border py-1.5">
              <Icon name={check.ready ? "check" : "x"} size={15} strokeWidth={2.2} className={check.ready ? "text-success" : "text-danger"} />
              <span className="min-w-0 flex-1 truncate font-mono text-xs" title={check.name}>{check.name}</span>
              {!check.ready && <span className="badge border-danger/35 text-danger">Missing</span>}
            </li>
          ))}
        </ul>
      )}

      {failedChecks.length > 0 && (
        <div className="mt-4 rounded-xl border border-danger/30 bg-danger/10 px-3.5 py-3 text-xs">
          <p className="font-medium text-danger">Apply these migrations to add what is missing</p>
          <ul className="mt-2 flex flex-col gap-1.5">
            {failedChecks.map((f) => (
              <li key={f.name} className="break-words">
                <code className="font-mono">{f.name}</code>
                <span className="text-muted"> needs </span>
                <code className="break-all font-mono">{RPC_MIGRATION_MAP[f.name] ?? "the latest migration"}</code>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="mt-auto pt-4">
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={copyMigrationCommand} title={PUSH_COMMAND} className="btn btn-sm">
            <Icon name={copied ? "check" : "copy"} size={14} /> {copied ? "Copied" : "Copy push command"}
          </button>
          <button type="button" aria-expanded={showChecklist} onClick={() => setShowChecklist(!showChecklist)} className="btn btn-sm btn-ghost">
            {showChecklist ? "Hide migration checklist" : "Show migration checklist"}
            <Icon name="chevron-down" size={14} className={showChecklist ? "rotate-180" : ""} />
          </button>
        </div>
        {showChecklist && (
          <div className="tile mt-3 max-h-56 overflow-y-auto p-3.5">
            <p className="text-xs text-muted">Apply these {checklist.length} in order</p>
            <ol className="mt-2 list-decimal space-y-1 pl-5 font-mono text-xs">
              {checklist.map((mig) => <li key={mig} className="break-all">{mig}</li>)}
            </ol>
          </div>
        )}
      </div>
    </Card>
  );
}

function QualityCard({ quality }: { quality: Quality | null }) {
  const score = quality?.score ?? 0;
  const tone = score >= 90 ? "bg-success" : score >= 70 ? "bg-warning" : "bg-danger";

  return (
    <Card>
      <CardHeader icon="gauge" title="Finding data quality" sub="How many findings name their target, host and URL" />

      {quality ? (
        <>
          <p className="mt-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <span className="numeral text-[40px]">{score}%</span>
            <span className="text-sm text-muted">
              {score >= 90 ? "Nearly all findings are complete" : score >= 70 ? "Some findings miss details" : "Many findings miss their target, host or URL"}
            </span>
          </p>
          <Meter value={score} label="Finding data quality" tone={tone} className="mt-3" />
        </>
      ) : (
        <p className="mt-4 text-sm text-warning">Not available until the health migration is applied.</p>
      )}

      <dl className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3">
        <Metric label="Total" value={quality?.total} />
        <Metric label="Complete" value={quality?.complete} />
        <Metric label="Incomplete" value={quality?.incomplete} alert />
        <Metric label="Duplicates" value={quality?.duplicates} />
        <Metric label="Older than 30 days" value={quality?.stale} />
        <Metric label="Unassigned" value={quality?.unassigned} alert />
      </dl>

      {(quality?.unassigned ?? 0) > 0 && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-muted"><span className="font-medium text-foreground">{quality?.unassigned?.toLocaleString()} findings</span> have nobody assigned to them.</p>
          <Link href="/findings" className="btn btn-sm">Assign findings</Link>
        </div>
      )}
      {(quality?.missing_fingerprint ?? 0) > 0 && (
        <p className="mt-3 text-xs text-danger">{quality?.missing_fingerprint?.toLocaleString()} findings have no stable fingerprint.</p>
      )}
    </Card>
  );
}

/** `alert` marks a number that should be zero. */
function Metric({ label, value, alert = false }: { label: string; value?: number; alert?: boolean }) {
  return (
    <div className="tile flex flex-col-reverse justify-end gap-1.5 p-3">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`numeral text-xl ${alert && value ? "text-warning" : ""}`}>{value === undefined ? "—" : value.toLocaleString()}</dd>
    </div>
  );
}
