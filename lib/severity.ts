import type { Severity } from "@/lib/types";

/** Worst first. */
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Info"];

/** CSS colours for charts. The values live in app/globals.css. */
export const SEVERITY_COLOR: Record<string, string> = {
  Critical: "var(--color-sev-critical)",
  High: "var(--color-sev-high)",
  Medium: "var(--color-sev-medium)",
  Low: "var(--color-sev-low)",
  Info: "var(--color-sev-info)",
};

export const SEVERITY_TEXT: Record<string, string> = {
  Critical: "text-sev-critical",
  High: "text-sev-high",
  Medium: "text-sev-medium",
  Low: "text-sev-low",
  Info: "text-sev-info",
};

/** Outline chip: border, light fill and text. */
export const SEVERITY_CHIP: Record<string, string> = {
  Critical: "border-sev-critical/45 bg-sev-critical/12 text-sev-critical",
  High: "border-sev-high/45 bg-sev-high/12 text-sev-high",
  Medium: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  Low: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  Info: "border-sev-info/35 bg-sev-info/10 text-sev-info",
};

export const SEVERITY_DOT: Record<string, string> = {
  Critical: "bg-sev-critical",
  High: "bg-sev-high",
  Medium: "bg-sev-medium",
  Low: "bg-sev-low",
  Info: "bg-sev-info",
};

/** 0–100 risk score to a severity word, using the same steps as the targets filter. */
export function riskWord(score: number): Severity {
  return score >= 80 ? "Critical" : score >= 60 ? "High" : score >= 40 ? "Medium" : score >= 20 ? "Low" : "Info";
}
