import type { Scan } from "@/lib/types";

/** The target's risk trajectory across its scans. Each finished scan that compared itself
 *  with the one before carries a signed risk movement (worker: scans.diff.trend); the running
 *  sum of those movements is the trajectory, starting from a 0 baseline. Pure SVG so it needs
 *  no chart library, and it colours itself by the net direction using the app's theme tokens. */

type Point = { at: string; level: number };

function trajectory(scans: Scan[]): Point[] {
  const measured = scans
    .filter((s) => s.status === "done" && s.diff?.trend)
    .sort((a, b) => (a.finished_at ?? a.created_at).localeCompare(b.finished_at ?? b.created_at));
  if (measured.length === 0) return [];
  // Start at the baseline (0) one step before the first measured change.
  const pts: Point[] = [{ at: measured[0].started_at ?? measured[0].created_at, level: 0 }];
  let level = 0;
  for (const s of measured) {
    const t = s.diff!.trend!;
    level += t.direction === "up" ? t.delta : t.direction === "down" ? -t.delta : 0;
    pts.push({ at: s.finished_at ?? s.created_at, level });
  }
  return pts;
}

export function RiskTimeline({ scans }: { scans: Scan[] }) {
  const pts = trajectory(scans);
  if (pts.length < 2) return null; // one baseline point is not a trajectory

  const W = 320;
  const H = 72;
  const PAD = 6;
  const levels = pts.map((p) => p.level);
  const lo = Math.min(...levels, 0);
  const hi = Math.max(...levels, 0);
  const span = hi - lo || 1;
  const x = (i: number) => PAD + (i * (W - 2 * PAD)) / (pts.length - 1);
  const y = (lvl: number) => PAD + (H - 2 * PAD) * (1 - (lvl - lo) / span);

  const net = pts[pts.length - 1].level - pts[0].level;
  const color = net > 0 ? "var(--color-danger)" : net < 0 ? "var(--color-success)" : "var(--color-muted)";
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p.level).toFixed(1)}`).join(" ");
  const area = `${line} L${x(pts.length - 1).toFixed(1)},${H - PAD} L${x(0).toFixed(1)},${H - PAD} Z`;
  const last = pts[pts.length - 1];
  const scanCount = pts.length - 1;
  const caption =
    net > 0 ? `Risk up ${net} across ${scanCount} compared scan${scanCount > 1 ? "s" : ""}`
      : net < 0 ? `Risk down ${Math.abs(net)} across ${scanCount} compared scan${scanCount > 1 ? "s" : ""}`
        : `Risk steady across ${scanCount} compared scan${scanCount > 1 ? "s" : ""}`;

  return (
    <figure className="m-0">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        className="h-[72px] w-full"
        role="img"
        aria-label={caption}
      >
        {/* the baseline the trajectory started from */}
        <line x1={PAD} y1={y(0)} x2={W - PAD} y2={y(0)} stroke="var(--color-border-strong)" strokeWidth={1} strokeDasharray="3 3" />
        <path d={area} fill={color} opacity={0.12} />
        <path d={line} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
        <circle cx={x(pts.length - 1)} cy={y(last.level)} r={3.5} fill={color} />
      </svg>
      <figcaption className="mt-1 text-xs text-muted">{caption}</figcaption>
    </figure>
  );
}
