import type { RiskTrend } from "@/lib/types";

const LOOK = {
  up: { cls: "text-danger", arrow: "\u2191", word: "up" },
  down: { cls: "text-success", arrow: "\u2193", word: "down" },
  steady: { cls: "text-muted", arrow: "\u2192", word: "steady" },
} as const;

/** One line on which way risk moved since the last scan and why -- the worker works this
 *  out from the scan's change events and stores it on scans.diff.trend. */
export function RiskTrendBadge({ trend }: { trend: RiskTrend }) {
  const look = LOOK[trend.direction];
  const drivers: string[] = [];
  if (trend.new_critical) drivers.push(`${trend.new_critical} new critical`);
  if (trend.new_high) drivers.push(`${trend.new_high} new high`);
  const lower = trend.new_total - trend.new_critical - trend.new_high;
  if (lower > 0) drivers.push(`${lower} new lower`);
  if (trend.fixed) drivers.push(`${trend.fixed} fixed`);
  if (trend.new_discovered) drivers.push(`${trend.new_discovered} newly covered`);
  return (
    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-[13px]">
      <span className={`font-medium ${look.cls}`}>
        <span aria-hidden className="mr-1">{look.arrow}</span>
        Risk {look.word}{trend.direction !== "steady" ? ` ${Math.abs(trend.delta)}` : ""} since the last scan
      </span>
      {drivers.length > 0 && <span className="text-muted">({drivers.join(", ")})</span>}
      {trend.headline && (
        <span className="text-muted [overflow-wrap:anywhere]">
          &mdash; led by {trend.headline_severity}: {trend.headline}
        </span>
      )}
    </div>
  );
}
