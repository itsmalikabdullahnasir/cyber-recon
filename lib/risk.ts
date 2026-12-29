import type { Host, Finding } from "@/lib/types";

/** Nobody has to act on a finding in one of these states. Everything else is open. */
export const CLOSED_STATUSES = ["Fixed", "False Positive", "Accepted Risk"];
export const OPEN_STATUSES = ["New", "Confirmed", "Reported"];
export const isOpen = (finding: { status: string }) => !CLOSED_STATUSES.includes(finding.status);

/**
 * A CVE matched only by the version a server prints about itself. It may be
 * patched or not reachable, so it is a hint until somebody confirms it.
 */
export function isVersionMatch(finding: { source?: string | null; status?: string; verification?: string | null }) {
  return finding.source === "cve-local" && finding.verification !== "confirmed" && finding.status !== "Confirmed";
}

/** On CISA's list of vulnerabilities that attackers are known to use. */
export const isKnownExploited = (finding: { tags?: string[] | null }) => Boolean(finding.tags?.includes("kev"));

/** Matches a shape the team marked a false positive before, so the worker ranked it low. */
export const wasDismissedBefore = (finding: { tags?: string[] | null }) => Boolean(finding.tags?.includes("recurring-fp"));

// Severity weights: higher severities dominate (Critical >> High > Medium > Low).
export const SEV_WEIGHT: Record<string, number> = {
  Critical: 40,
  High: 20,
  Medium: 8,
  Low: 2,
  Info: 0,
};

/** What one finding adds: closed ones nothing, unconfirmed version matches as Low. */
function weight(finding: Finding) {
  if (!isOpen(finding)) return 0;
  const full = SEV_WEIGHT[finding.severity] ?? 0;
  return isVersionMatch(finding) && !isKnownExploited(finding) ? Math.min(full, SEV_WEIGHT.Low) : full;
}

// Single 0-100 risk score for a scan (or a whole group):
//   findingScore = min(100, sum of weights of the open findings)
//   hostScore    = the worst host's own risk score, already 0-100
//   score        = the higher of the two
// Either part can reach the top alone: a dangling subdomain has no host, and
// three critical findings on it must not read as "Medium".
export function scanRiskScore(hosts: Host[], findings: Finding[]): number {
  const findingScore = Math.min(100, findings.reduce((sum, finding) => sum + weight(finding), 0));
  const hostScore = hosts.reduce((max, host) => Math.max(max, host.risk_score ?? 0), 0);
  return Math.max(findingScore, Math.min(100, hostScore));
}

export type RiskTier = { label: string; dot: string; tile: string };

/** Colours for a 0–100 risk score, from the severity set. */
export function riskTier(score: number): RiskTier {
  if (score >= 70) return { label: "High", dot: "bg-sev-critical", tile: "bg-sev-critical/15 text-sev-critical" };
  if (score >= 40) return { label: "Medium", dot: "bg-sev-medium", tile: "bg-sev-medium/15 text-sev-medium" };
  return { label: "Low", dot: "bg-sev-low", tile: "bg-sev-low/15 text-sev-low" };
}
