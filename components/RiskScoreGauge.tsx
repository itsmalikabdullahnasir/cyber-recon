"use client";

/** Severity/risk dial. Colour tracks the value (calm green → red), no glow. */
export function RiskScoreGauge({ score, label }: { score: number; label?: string }) {
  const radius = 45;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  const stroke =
    clamped >= 75 ? "#ef4444" : clamped >= 50 ? "#f97316" : clamped >= 25 ? "#eab308" : "#22c55e";

  return (
    <div className="flex flex-col items-center">
      <div className="relative h-[120px] w-[120px]">
        <svg className="h-full w-full -rotate-90" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r={radius} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="7" />
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke={stroke}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ animation: "gauge-fill 1s ease-out forwards" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tabular-nums text-foreground">{clamped}</span>
          {label && <span className="text-[9px] uppercase tracking-widest text-muted-dim">{label}</span>}
        </div>
      </div>
    </div>
  );
}
