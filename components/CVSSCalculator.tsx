"use client";

import { useState, useMemo } from "react";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { SEVERITY_TEXT } from "@/lib/severity";
import type { Severity } from "@/lib/types";

interface CVSSValues {
  av: string;
  ac: string;
  pr: string;
  ui: string;
  s: string;
  c: string;
  i: string;
  a: string;
}

const CVSS_OPTIONS = {
  av: [
    { value: "N", label: "Network", score: 0.85 },
    { value: "A", label: "Adjacent", score: 0.62 },
    { value: "L", label: "Local", score: 0.55 },
    { value: "P", label: "Physical", score: 0.20 },
  ],
  ac: [
    { value: "L", label: "Low", score: 0.77 },
    { value: "H", label: "High", score: 0.44 },
  ],
  // Privilege Required is scored against Scope: the sub-keys MUST be the scope
  // values ("U" unchanged / "C" changed), not "S"/"U" — otherwise selecting
  // Scope: Changed indexes pr["C"] === undefined and crashes calc + render.
  pr: {
    U: [
      { value: "N", label: "None", score: 0.85 },
      { value: "L", label: "Low", score: 0.62 },
      { value: "H", label: "High", score: 0.27 },
    ],
    C: [
      { value: "N", label: "None", score: 0.85 },
      { value: "L", label: "Low", score: 0.68 },
      { value: "H", label: "High", score: 0.50 },
    ],
  },
  ui: [
    { value: "N", label: "None", score: 0.85 },
    { value: "R", label: "Required", score: 0.62 },
  ],
  s: [
    { value: "U", label: "Unchanged" },
    { value: "C", label: "Changed" },
  ],
  c: [
    { value: "N", label: "None", score: 0.00 },
    { value: "L", label: "Low", score: 0.22 },
    { value: "H", label: "High", score: 0.56 },
  ],
  i: [
    { value: "N", label: "None", score: 0.00 },
    { value: "L", label: "Low", score: 0.22 },
    { value: "H", label: "High", score: 0.56 },
  ],
  a: [
    { value: "N", label: "None", score: 0.00 },
    { value: "L", label: "Low", score: 0.22 },
    { value: "H", label: "High", score: 0.56 },
  ],
};

function calcCVSS(v: CVSSValues): number {
  const getScore = (metric: string, values: { value: string; score: number }[]) =>
    values.find((o) => o.value === metric)?.score ?? 0;

  const avScore = getScore(v.av, CVSS_OPTIONS.av);
  const acScore = getScore(v.ac, CVSS_OPTIONS.ac);
  const prValues = CVSS_OPTIONS.pr[v.s as keyof typeof CVSS_OPTIONS.pr];
  const prScore = getScore(v.pr, prValues);
  const uiScore = getScore(v.ui, CVSS_OPTIONS.ui);
  const cScore = getScore(v.c, CVSS_OPTIONS.c);
  const iScore = getScore(v.i, CVSS_OPTIONS.i);
  const aScore = getScore(v.a, CVSS_OPTIONS.a);

  const impactSub = 1 - (1 - cScore) * (1 - iScore) * (1 - aScore);
  const impact = v.s === "C" ? 7.52 * (impactSub - 0.029) - 3.25 * Math.pow(impactSub - 0.02, 15) : 6.42 * impactSub;

  const exploitability = 8.22 * avScore * acScore * prScore * uiScore;

  if (impact <= 0) return 0;

  const base = v.s === "C"
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  return roundup(base);
}

// Official CVSS 3.1 round-up: avoids the floating-point drift a naive
// Math.ceil(x * 10) / 10 can introduce (e.g. 2.4 stored as 2.40000001).
function roundup(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

function getScoreLabel(score: number): Severity | "None" {
  if (score >= 9.0) return "Critical";
  if (score >= 7.0) return "High";
  if (score >= 4.0) return "Medium";
  if (score > 0) return "Low";
  return "None";
}

const GROUPS: { title: string; about: string; metrics: { id: keyof CVSSValues; label: string }[] }[] = [
  {
    title: "How it is attacked",
    about: "What an attacker needs before it works",
    metrics: [
      { id: "av", label: "Attack vector" },
      { id: "ac", label: "Attack complexity" },
      { id: "pr", label: "Privileges required" },
      { id: "ui", label: "User interaction" },
      { id: "s", label: "Scope" },
    ],
  },
  {
    title: "What it harms",
    about: "How much is lost when it works",
    metrics: [
      { id: "c", label: "Confidentiality" },
      { id: "i", label: "Integrity" },
      { id: "a", label: "Availability" },
    ],
  },
];

export function CVSSCalculator({
  onSelect,
}: {
  onSelect?: (score: number, vector: string) => void;
}) {
  const [values, setValues] = useState<CVSSValues>({
    av: "N", ac: "L", pr: "N", ui: "N", s: "U", c: "N", i: "N", a: "N",
  });

  const [copied, setCopied] = useState(false);

  const score = useMemo(() => calcCVSS(values), [values]);
  const label = getScoreLabel(score);

  const vector = `CVSS:3.1/AV:${values.av}/AC:${values.ac}/PR:${values.pr}/UI:${values.ui}/S:${values.s}/C:${values.c}/I:${values.i}/A:${values.a}`;

  function update(key: keyof CVSSValues, value: string) {
    setValues((prev) => {
      const next = { ...prev, [key]: value };
      if (key === "s") next.pr = "N";
      return next;
    });
  }

  async function copyVector() {
    await navigator.clipboard.writeText(vector);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <Card>
      <CardHeader icon="gauge" title="CVSS 3.1 calculator" sub="Pick one value per row. The score updates as you go." />
      <div className="mt-5 grid gap-6 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="flex flex-col gap-6">
          {GROUPS.map((group) => (
            <section key={group.title}>
              <h3 className="text-[13px] font-medium">{group.title}</h3>
              <p className="text-xs text-muted">{group.about}</p>
              <div className="mt-2 divide-y divide-border border-t border-border">
                {group.metrics.map(({ id, label: name }) => {
                  const options: { value: string; label: string }[] = id === "pr" ? CVSS_OPTIONS.pr[values.s as keyof typeof CVSS_OPTIONS.pr] : CVSS_OPTIONS[id];
                  return (
                    <div key={id} className="flex flex-col gap-1.5 py-2.5 sm:flex-row sm:items-center">
                      <span className="shrink-0 text-[13px] sm:w-48">{name} <span className="ml-1 font-mono text-xs text-muted-dim">{id.toUpperCase()}</span></span>
                      <div role="group" aria-label={name} className="seg">
                        {options.map((option) => (
                          <button
                            key={option.value}
                            type="button"
                            aria-pressed={values[id] === option.value}
                            data-active={values[id] === option.value}
                            onClick={() => update(id, option.value)}
                            className="seg-item"
                          >
                            {option.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          ))}
        </div>

        <div className="tile flex flex-col items-center gap-4 self-start p-6 text-center lg:sticky lg:top-6">
          <p className="text-xs text-muted">Base score</p>
          <p aria-live="polite" className={`numeral text-[72px] ${label === "None" ? "text-muted" : SEVERITY_TEXT[label]}`}>{score.toFixed(1)}</p>
          {label === "None" ? <span className="badge">None</span> : <SeverityBadge value={label} />}
          <code className="w-full border-t border-border pt-4 font-mono text-xs leading-relaxed text-muted">
            {vector.split("/").map((part, i) => <span key={i}>{i > 0 && <>/<wbr /></>}{part}</span>)}
          </code>
          <div className="flex flex-wrap justify-center gap-2">
            <button type="button" onClick={() => void copyVector()} className="btn">
              <Icon name={copied ? "check" : "copy"} size={15} /> {copied ? "Copied" : "Copy vector"}
            </button>
            {onSelect && <button type="button" onClick={() => onSelect(score, vector)} className="btn btn-accent">Use score</button>}
          </div>
        </div>
      </div>
    </Card>
  );
}
