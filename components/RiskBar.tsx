import type { Likelihood } from "@/lib/types";
import { LIKELIHOOD_ORDER } from "@/lib/types";
import { SEVERITY_DOT } from "@/lib/severity";

export function RiskBar({ counts, compact }: { counts: Partial<Record<Likelihood, number>>; compact?: boolean }) {
  const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
  if (total === 0) {
    return (
      <div className={`w-full rounded-full bg-tint ${compact ? "h-1" : "h-1.5"}`} />
    );
  }

  const ordered: Likelihood[] = ["Critical", "High", "Medium", "Low", "Info"];

  return (
    <div
      className={`flex w-full gap-0.5 overflow-hidden rounded-full ${compact ? "h-1" : "h-1.5"}`}
      title={ordered.filter((l) => counts[l]).map((l) => `${l}: ${counts[l]}`).join(" · ")}
    >
      {ordered.map((level) => {
        const count = counts[level] ?? 0;
        if (count === 0) return null;
        return (
          <div
            key={level}
            className={`h-full transition-all duration-500 ${SEVERITY_DOT[level]}`}
            style={{ width: `${(count / total) * 100}%` }}
          />
        );
      })}
    </div>
  );
}

export function highestLikelihood(counts: Partial<Record<Likelihood, number>>): Likelihood | null {
  const present = (Object.keys(counts) as Likelihood[]).filter((level) => counts[level]);
  return present.sort((a, b) => LIKELIHOOD_ORDER[b] - LIKELIHOOD_ORDER[a])[0] ?? null;
}
