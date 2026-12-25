import Link from "next/link";
import { LikelihoodBadge } from "@/components/LikelihoodBadge";
import { RiskBar, highestLikelihood } from "@/components/RiskBar";
import { categoryIcon } from "@/components/ui/category";
import { Icon } from "@/components/ui/Icon";
import { STATUS_COLORS, type Target, type TargetStats } from "@/lib/types";

export function TargetCard({ target, stats }: { target: Target; stats?: TargetStats }) {
  const topRisk = highestLikelihood(stats?.likelihood ?? {});
  const urgent = (stats?.critical ?? 0) + (stats?.high ?? 0);
  const numbers = [
    { label: "Live hosts", value: stats?.live_hosts ?? 0, of: stats?.hosts ?? 0 },
    // `findings` also counts the closed ones.
    { label: "Open findings", value: Math.max(0, (stats?.findings ?? 0) - (stats?.resolved ?? 0)) },
    { label: "Critical or high", value: urgent, urgent: urgent > 0 },
  ];

  return (
    <Link href={`/targets/${target.id}`} className="card card-hover flex h-full min-w-0 flex-col p-5">
      <div className="flex items-start gap-3">
        <span className="chip h-10 w-10"><Icon name={categoryIcon(target.category)} size={19} /></span>
        <div className="min-w-0 flex-1">
          <h2 className="card-title truncate">{target.name}</h2>
          <p className="truncate text-xs text-muted">{[target.domain, target.ip_range].filter(Boolean).join(", ") || target.category}</p>
        </div>
        {topRisk && <LikelihoodBadge value={topRisk} />}
      </div>

      <dl className="mt-5 grid grid-cols-3 gap-2">
        {numbers.map((item) => (
          <div key={item.label} className="flex min-w-0 flex-col-reverse justify-end">
            <dt className="mt-1.5 text-xs text-muted">{item.label}</dt>
            <dd className={`numeral truncate text-2xl ${item.urgent ? "text-sev-high" : ""}`}>
              {item.value.toLocaleString()}
              {item.of !== undefined && <span className="ml-1 text-sm text-muted">/ {item.of.toLocaleString()}</span>}
            </dd>
          </div>
        ))}
      </dl>

      <div className="mt-auto pt-5">
        <RiskBar counts={stats?.likelihood ?? {}} />
        <div className="mt-4 flex items-center justify-between gap-2">
          <span className={`badge ${STATUS_COLORS[target.status] ?? ""}`}>{target.status}</span>
          {target.scope === "Out of Scope"
            ? <span className="badge border-danger/45 bg-danger/12 text-danger">Out of scope</span>
            : <span className="text-xs text-muted">{target.category}</span>}
        </div>
      </div>
    </Link>
  );
}
