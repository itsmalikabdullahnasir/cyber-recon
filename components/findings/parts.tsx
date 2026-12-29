"use client";

import { useEffect, useState, type ReactNode } from "react";
import { LocalTime } from "@/components/LocalTime";
import { Icon } from "@/components/ui/Icon";
import { isKnownExploited, isOpen, isVersionMatch, wasDismissedBefore } from "@/lib/risk";
import type { Verification } from "@/lib/types";
import type { FindingRow, TeamMember } from "@/components/findings/types";
import { createClient } from "@/lib/supabase/client";

const STATUS_CHIP: Record<string, string> = {
  New: "text-foreground",
  Confirmed: "border-accent/45 bg-accent/12 text-accent",
  Reported: "border-info/40 bg-info/10 text-info",
  Fixed: "border-success/40 bg-success/10 text-success",
  "False Positive": "bg-tint text-muted",
  "Accepted Risk": "border-warning/40 bg-warning/10 text-warning",
};

export function StatusBadge({ value }: { value: string }) {
  return <span className={`badge ${STATUS_CHIP[value] ?? ""}`}>{value}</span>;
}

/** Whether a harmless second request saw the problem again. */
export const VERIFICATION: Record<Verification, { label: string; about: string; chip: string }> = {
  confirmed: { label: "Confirmed by re-check", about: "A second, harmless request saw the same problem.", chip: "border-accent/45 bg-accent/12 text-accent" },
  not_confirmed: { label: "Not confirmed", about: "A second request did not see the problem. It may be fixed, or never have been there.", chip: "bg-tint text-muted" },
  inconclusive: { label: "Re-check unclear", about: "The second request gave no clear answer. Look at the evidence yourself.", chip: "border-warning/40 text-warning" },
  unverified: { label: "Unverified", about: "Nothing has checked this a second time yet.", chip: "text-muted" },
};

export function VerificationBadge({ value }: { value?: Verification | null }) {
  const { label, about, chip } = VERIFICATION[value ?? "unverified"] ?? VERIFICATION.unverified;
  return <span className={`badge ${chip}`} title={about}>{value === "confirmed" && <Icon name="check" size={11} strokeWidth={2.4} />}{label}</span>;
}

/** How much to trust a finding: known exploited, only a version match, or the result of the re-check. */
export function TrustBadges({ finding, always = false }: { finding: FindingRow; always?: boolean }) {
  const versionMatch = isVersionMatch(finding);
  const verification = finding.verification ?? "unverified";
  return (
    <>
      {isKnownExploited(finding) && <span className="badge border-danger/45 bg-danger/12 text-danger" title="On the CISA list of vulnerabilities that attackers are known to use">Known exploited</span>}
      {versionMatch && <span className="badge text-muted" title="Matched only by the version number the server reports. It may already be patched.">Version match, unconfirmed</span>}
      {wasDismissedBefore(finding) && <span className="badge text-muted" title="Matches a finding your team marked a false positive before, so it is ranked low. Review to confirm it is noise here too.">Dismissed before</span>}
      {(always || verification !== "unverified") && !(versionMatch && verification === "unverified") && <VerificationBadge value={verification} />}
    </>
  );
}

/** The worker writes a marker in front of some titles; the badge says it better. */
export const titleOf = (finding: { title: string }) => finding.title.replace(/^[^\p{L}\p{N}]*KEV\s+/u, "");

/** The date a fix is due. It turns red once that date has passed and the finding is still open. */
export function DueDate({ due, status, prefix }: { due: string; status: string; prefix?: ReactNode }) {
  const [now] = useState(() => Date.now());
  const late = isOpen({ status }) && new Date(due).getTime() < now;
  return (
    <span className={late ? "font-medium text-danger" : ""}>
      {late ? "Overdue: " : prefix}
      <span className="whitespace-nowrap"><LocalTime value={due} show="date" /></span>
    </span>
  );
}

/** "2027-03-25", which is what a date field expects. */
export const dayFromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
/** A date field's value as the end of that day. */
export const endOfDay = (day: string) => new Date(`${day}T23:59:59`).toISOString();

export type Acceptance = { reason: string; until: string };

/** Accepting a risk always needs a reason and an end date. */
export function AcceptFields({ value, onChange }: { value: Acceptance; onChange: (value: Acceptance) => void }) {
  const [limits] = useState(() => ({ min: dayFromNow(1), max: dayFromNow(364) }));
  return (
    <>
      <label className="block">
        <span className="mb-1.5 block text-xs text-muted">Why is this risk acceptable?</span>
        <input value={value.reason} onChange={(event) => onChange({ ...value, reason: event.target.value })} placeholder="Internal test server, shut down in March" className="field field-sm min-h-10" />
      </label>
      <label className="block">
        <span className="mb-1.5 block text-xs text-muted">Look at it again on</span>
        <input type="date" min={limits.min} max={limits.max} value={value.until} onChange={(event) => onChange({ ...value, until: event.target.value })} className="field field-sm min-h-10" />
      </label>
    </>
  );
}
export const acceptanceReady = (value: Acceptance) => value.reason.trim().length > 2 && Boolean(value.until);

/** The people a finding can be given to. */
export function useTeamMembers() {
  const [members, setMembers] = useState<TeamMember[]>([]);
  useEffect(() => {
    let active = true;
    void createClient().rpc("get_team_members").then(({ data }) => {
      if (active && Array.isArray(data)) setMembers(data as TeamMember[]);
    });
    return () => {
      active = false;
    };
  }, []);
  return members;
}
