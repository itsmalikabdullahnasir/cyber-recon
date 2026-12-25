"use client";

import { useState } from "react";
import { TimeAgo } from "@/components/LocalTime";
import { Card, CardHeader } from "@/components/ui/Card";
import { createClient } from "@/lib/supabase/client";
import type { UserRole } from "@/lib/types";

export type Member = { user_id: string; email: string; role: UserRole | "none"; is_me: boolean; last_sign_in_at: string | null };

const ROLES: { id: UserRole; name: string; can: string }[] = [
  { id: "admin", name: "Admin", can: "Everything, including deleting other people's work and choosing roles" },
  { id: "analyst", name: "Analyst", can: "Runs scans, handles findings and manages targets. Everyone starts here" },
  { id: "operator", name: "Operator", can: "Runs scans and handles findings" },
  { id: "viewer", name: "Viewer", can: "Looks at results, changes nothing" },
];

/** "none" is an account that exists but was not let in yet. */
const roleName = (role: Member["role"]) => ROLES.find((item) => item.id === role)?.name ?? "No access";

/** Who is on the team and what they may do. Only an admin can change it; the database checks that too. */
export function TeamCard({ members, error }: { members: Member[]; error: string | null }) {
  const [people, setPeople] = useState(members);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ bad: boolean; text: string } | null>(null);
  const me = people.find((person) => person.is_me);
  const hasAdmin = people.some((person) => person.role === "admin");
  const canEdit = me?.role === "admin";

  async function change(person: Member, role: UserRole) {
    setBusy(person.user_id);
    setNotice(null);
    const { data, error: problem } = await createClient().rpc("set_user_role", { p_user: person.user_id, p_role: role });
    setBusy(null);
    if (problem || data !== true) {
      setNotice({ bad: true, text: problem?.message ?? "The role was not changed. Reload the page and try again." });
      return;
    }
    setPeople((current) => current.map((item) => (item.user_id === person.user_id ? { ...item, role } : item)));
    setNotice({ bad: false, text: `${person.email} is now ${role}.` });
  }

  return (
    <Card>
      <CardHeader
        icon="users"
        title="Team"
        sub={canEdit ? "Choose what each person may do" : hasAdmin ? "Only an admin can change roles" : undefined}
        action={me && <span className="text-xs text-muted">You are <span className="font-medium text-accent">{roleName(me.role).toLowerCase()}</span></span>}
      />
      {error ? (
        <p role="alert" className="mt-4 text-sm text-danger">Could not load the team: {error}. Reload the page to try again.</p>
      ) : (
        <>
          {!hasAdmin && (
            <p className="mt-4 rounded-2xl border border-warning/35 bg-warning/10 px-4 py-3 text-sm">
              Nobody is admin yet, so nobody can delete other people&apos;s work or change roles. The person who runs the database picks the first admin.
            </p>
          )}
          {notice && <p role="status" className={`mt-4 text-sm ${notice.bad ? "text-danger" : "text-success"}`}>{notice.text}</p>}
          <ul className="mt-3 divide-y divide-border">
            {people.map((person) => (
              <li key={person.user_id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-2.5">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{person.email}{person.is_me && <span className="ml-2 text-xs font-normal text-muted">you</span>}</p>
                  <p className="text-xs text-muted">{person.last_sign_in_at ? <>Last signed in <TimeAgo value={person.last_sign_in_at} /></> : "Never signed in"}</p>
                </div>
                {canEdit ? (
                  <select
                    aria-label={`Role of ${person.email}`}
                    value={person.role}
                    disabled={busy !== null}
                    onChange={(event) => void change(person, event.target.value as UserRole)}
                    className="field field-sm min-h-10 w-auto"
                  >
                    {person.role === "none" && <option value="none" disabled>No access</option>}
                    {ROLES.map((role) => <option key={role.id} value={role.id}>{role.name}</option>)}
                  </select>
                ) : (
                  <span className="badge">{roleName(person.role)}</span>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      <details className="mt-3">
        <summary className="btn btn-sm btn-ghost -ml-2 list-none [&::-webkit-details-marker]:hidden">What can each role do?</summary>
        <dl className="mt-2 grid gap-2 sm:grid-cols-2">
          {ROLES.map((role) => (
            <div key={role.id} className="tile p-3.5"><dt className="text-sm font-medium">{role.name}</dt><dd className="mt-1 text-xs text-muted">{role.can}</dd></div>
          ))}
        </dl>
      </details>
    </Card>
  );
}
