import Link from "next/link";
import { Meter } from "@/components/OperationsClient";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

export type Health = { ready?: boolean; checks?: { name: string; ready: boolean }[] };
export type Quality = {
  score?: number; total?: number; incomplete?: number; duplicates?: number; stale?: number; unassigned?: number;
};

export function DeploymentHealth({ health, quality }: { health: Health | null; quality: Quality | null }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <DatabaseCard health={health} />
      <QualityCard quality={quality} />
    </div>
  );
}

function DatabaseCard({ health }: { health: Health | null }) {
  const checks = health?.checks ?? [];
  const missing = checks.filter((check) => !check.ready);
  const ready = health?.ready === true;
  return (
    <Card>
      <CardHeader
        icon="database"
        title="Database"
        action={<span className={`badge ${ready ? "border-success/35 text-success" : "border-warning/35 text-warning"}`}>{ready ? "Healthy" : health ? "Needs attention" : "Unknown"}</span>}
      />
      <p className="mt-4 text-sm">
        {ready
          ? "Everything the app needs is there."
          : health
            ? "Parts of the app are missing in the database, so some screens will not work. Ask whoever deploys the app to apply the newest migration."
            : "The database did not answer the health check. Reload the page to try again."}
      </p>
      {missing.length > 0 && (
        <ul className="mt-3 flex flex-col gap-1.5">
          {missing.map((check) => (
            <li key={check.name} className="flex items-center gap-2.5 text-xs"><Icon name="x" size={14} className="shrink-0 text-danger" /><code className="break-all font-mono">{check.name}</code></li>
          ))}
        </ul>
      )}
      {ready && checks.length > 0 && <p className="mt-2 text-xs text-muted">{checks.length} parts checked.</p>}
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
            <span className="text-sm text-muted">of {(quality.total ?? 0).toLocaleString()} findings are complete</span>
          </p>
          <Meter value={score} label="Finding data quality" tone={tone} className="mt-3" />
          <dl className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Metric label="Incomplete" value={quality.incomplete} />
            <Metric label="Duplicates" value={quality.duplicates} />
            <Metric label="Over 30 days old" value={quality.stale} />
            <Metric label="Unassigned" value={quality.unassigned} />
          </dl>
          {(quality.unassigned ?? 0) > 0 && <Link href="/findings" className="btn btn-sm mt-4">Assign findings</Link>}
        </>
      ) : (
        <p className="mt-4 text-sm text-warning">The database did not answer. Reload the page to try again.</p>
      )}
    </Card>
  );
}

function Metric({ label, value }: { label: string; value?: number }) {
  return (
    <div className="tile flex flex-col-reverse justify-end gap-1.5 p-3">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="numeral text-xl">{value === undefined ? "—" : value.toLocaleString()}</dd>
    </div>
  );
}
