import { useId } from "react";
import { Card, CardHeader, ViewAll } from "@/components/ui/Card";
import { SEVERITIES, SEVERITY_COLOR } from "@/lib/severity";
import { fmt } from "@/components/dashboard/StatTile";

const R = 84;
const LENGTH = 2 * Math.PI * R;
const GAP = 0.16; // the ring is open at the bottom

/** Average severity as a ring, with the counts behind it. */
export function SeverityRing({ score, counts, total, order, className = "" }: {
  score: number; counts: Record<string, number | null>; total: number | null; order: number; className?: string;
}) {
  const id = useId();
  const track = LENGTH * (1 - GAP);
  const value = Math.max(0, Math.min(100, score));
  const listed = SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);

  return (
    <Card order={order} className={`flex flex-col ${className}`}>
      <CardHeader icon="gauge" title="Average severity" action={<ViewAll href="/findings" />} />
      <div className="relative mx-auto mt-3 h-[212px] w-[212px]">
        <svg viewBox="0 0 200 200" className="h-full w-full" role="img" aria-label={`Average severity ${value} out of 100`} style={{ transform: `rotate(${90 + GAP * 180}deg)` }}>
          <defs>
            <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="var(--color-heat-3)" />
              <stop offset="100%" stopColor="var(--color-heat-4)" />
            </linearGradient>
          </defs>
          <circle cx="100" cy="100" r={R} fill="none" stroke="var(--color-heat-0)" strokeWidth="12" strokeLinecap="round" strokeDasharray={`${track} ${LENGTH}`} />
          {value > 0 && <circle cx="100" cy="100" r={R} fill="none" stroke={`url(#${id})`} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(track * value) / 100} ${LENGTH}`} />}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="numeral text-[58px] font-extralight">{value}</span>
          <span className="mt-1 text-xs text-muted">out of 100</span>
        </div>
      </div>
      <p className="mx-auto -mt-3 max-w-[260px] text-center text-xs text-muted">0 means every finding is informational, 100 means most are high or critical.</p>
      {listed > 0 && (
        <div className="mt-auto pt-5"><div className="flex h-1.5 gap-0.5 overflow-hidden rounded-full" aria-hidden>
          {SEVERITIES.map((severity) => (counts[severity] ?? 0) > 0 && (
            <span key={severity} style={{ flexGrow: counts[severity] ?? 0, background: SEVERITY_COLOR[severity] }} />
          ))}
        </div></div>
      )}
      <dl className="mt-3 grid grid-cols-5 gap-1 text-center" title={`${fmt(total)} findings`}>
        {SEVERITIES.map((severity) => (
          <div key={severity} className="flex min-w-0 flex-col-reverse">
            <dt className="mt-1 flex items-center justify-center gap-1 text-[11px] text-muted">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: SEVERITY_COLOR[severity] }} />{severity}
            </dt>
            <dd className="numeral text-[15px]">{fmt(counts[severity])}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}
