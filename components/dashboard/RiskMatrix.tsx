import Link from "next/link";
import { HEAT, heatStep } from "@/components/dashboard/CalendarCard";
import { Card, CardHeader, Empty, ViewAll } from "@/components/ui/Card";
import { SEVERITY_DOT } from "@/lib/severity";
import type { Target, TargetStats } from "@/lib/types";

const COLUMNS = [
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
  { key: "low", label: "Low" },
  { key: "info", label: "Info" },
] as const;

/** Which target has the most to fix. Shades compare targets within one severity. */
export function RiskMatrix({ targets, statsById, order, className = "" }: {
  targets: Target[]; statsById: Map<string, TargetStats>; order: number; className?: string;
}) {
  const rows = targets
    .flatMap((target) => {
      const stats = statsById.get(target.id);
      return stats ? [{ target, stats }] : [];
    })
    .sort((a, b) => b.stats.risk_score - a.stats.risk_score || b.stats.findings - a.stats.findings)
    .slice(0, 5);
  const max = Object.fromEntries(COLUMNS.map(({ key }) => [key, Math.max(1, ...rows.map(({ stats }) => stats[key]))]));

  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader icon="grid" title="Where the risk is" sub="Open findings per target" action={<ViewAll href="/targets" />} />
      {rows.length === 0 ? (
        <Empty icon="target" className="mt-4 flex-1" title="No targets yet" action={<Link href="/targets/new" className="btn btn-sm btn-accent">Add a target</Link>}>
          Add one to group its hosts, scans and findings.
        </Empty>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full border-separate border-spacing-1 text-center text-xs">
            <thead>
              <tr>
                <th scope="col" className="text-left font-normal text-muted-dim">Target</th>
                {COLUMNS.map((column) => (
                  <th key={column.key} scope="col" aria-label={column.label} className="w-[14%] pb-1 font-normal text-muted">
                    <span className="inline-flex items-center gap-1.5"><span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[column.label]}`} /><span className="max-sm:hidden">{column.label}</span><span className="sm:hidden" aria-hidden>{column.label.slice(0, 4)}</span></span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(({ target, stats }) => (
                <tr key={target.id}>
                  <th scope="row" className="max-w-0 pr-2 text-left font-normal">
                    <Link href={`/targets/${target.id}`} className="block truncate text-[13px] hover:text-accent">{target.name}</Link>
                  </th>
                  {COLUMNS.map(({ key }) => (
                    <td key={key} className={`h-9 rounded-[10px] font-medium tabular-nums ${HEAT[heatStep(stats[key], max[key])]}`}>{stats[key].toLocaleString()}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > 0 && (
        <p className="mt-auto flex items-center gap-1.5 pt-4 text-[11px] text-muted">
          Fewer {HEAT.map((shade, index) => <span key={index} className={`h-3 w-5 rounded-[4px] ${shade}`} />)} More
        </p>
      )}
    </Card>
  );
}
