"use client";

import { useRef, useState } from "react";
import { ChecksList } from "@/components/console/ChecksList";
import { DepthChoice } from "@/components/console/DepthChoice";
import { WorkflowSelect } from "@/components/console/WorkflowSelect";
import { describeInput, type Parsed } from "@/components/console/parse";
import { DEPTHS, type ScanPlan, type Workflows } from "@/components/console/useWorkflows";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";

export const NEW_GROUP = "__new__";
export interface GroupOption { id: string; name: string }

/** What to scan, how deep, start. Everything else is under "Advanced". */
export function NewScanCard({
  input, onInput, parsed, depth, onDepth, plan, workflows, fullBlocked,
  groupId, groupName, groups, onGroup, newGroup, onNewGroup, busy, onStart, onSaveOnly,
}: {
  input: string; onInput: (value: string) => void; parsed: Parsed;
  depth: string; onDepth: (id: string) => void; plan: ScanPlan; workflows: Workflows; fullBlocked?: string;
  groupId: string; groupName: string; groups: GroupOption[]; onGroup: (id: string) => void; newGroup: string; onNewGroup: (name: string) => void;
  busy: boolean; onStart: () => void;
  /** Keep the targets (and their addresses, if the list has them) without scanning. */
  onSaveOnly: () => void;
}) {
  const box = useRef<HTMLTextAreaElement>(null);
  const nameField = useRef<HTMLInputElement>(null);
  const advanced = useRef<HTMLDetailsElement>(null);
  const [missing, setMissing] = useState<"target" | "group" | null>(null);
  const isNew = groupId === NEW_GROUP;
  const custom = !DEPTHS.some((item) => item.id === depth);
  const total = parsed.targets.length;

  function check(action: () => void) {
    if (!total) {
      setMissing("target");
      box.current?.focus();
    } else if (isNew && !newGroup.trim()) {
      setMissing("group");
      if (advanced.current) advanced.current.open = true;
      nameField.current?.focus();
    } else {
      setMissing(null);
      action();
    }
  }

  return (
    <Card glow className="flex flex-col">
      <CardHeader icon="scan" title="Start a scan" />

      <form onSubmit={(event) => { event.preventDefault(); check(onStart); }} className="mt-5 flex flex-1 flex-col gap-6">
        <div>
          <label htmlFor="scan-targets" className="text-sm font-medium">1. What do you want to scan?</label>
          <textarea
            id="scan-targets"
            ref={box}
            value={input}
            onChange={(event) => { onInput(event.target.value); setMissing(null); }}
            onKeyDown={(event) => { if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) event.currentTarget.form?.requestSubmit(); }}
            rows={2}
            placeholder="example.com"
            autoCapitalize="none"
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            aria-describedby="scan-targets-help"
            className="field mt-2 max-h-64 min-h-[68px] resize-y font-mono text-base [field-sizing:content] sm:text-sm"
          />
          <div id="scan-targets-help" aria-live="polite" className="mt-1.5 text-xs">
            {parsed.problem ? <p className="text-danger">{parsed.problem}</p>
              : missing === "target" ? <p className="text-danger">{parsed.invalid.length ? "None of this can be scanned. Enter a public domain or IP address, like example.com." : "Enter a domain or IP address first, like example.com."}</p>
                : input.trim() ? (
                  <p className="text-muted [overflow-wrap:anywhere]">
                    <span className={total ? "font-medium text-success" : "text-warning"}>{describeInput(parsed)}</span>
                    {parsed.invalid.length > 0 && (
                      <>: <span className="font-mono">{parsed.invalid.slice(0, 3).map((item) => item.slice(0, 60)).join(", ")}</span>{parsed.invalid.length > 3 && ` and ${(parsed.invalid.length - 3).toLocaleString()} more`}</>
                    )}
                  </p>
                ) : <p className="text-muted">A domain, IP address or link. For many, paste a list or JSON.</p>}
          </div>
          {parsed.hosts.length > 0 && (
            <p className="tile mt-2 px-3.5 py-2.5 text-xs text-muted">
              This list comes with IP addresses, so its {parsed.hosts.length.toLocaleString()} hosts are also saved in {isNew ? "the new group" : groupName}.
            </p>
          )}
        </div>

        <div>
          <DepthChoice name="console-depth" legend="2. How deep?" value={depth} onChange={onDepth} fullBlocked={fullBlocked} />
          {custom && (
            <p className="mt-2 flex flex-wrap items-center gap-x-2 text-xs text-muted">
              <span>Using your workflow <b className="font-medium text-foreground">{plan.name}</b>.</span>
              <button type="button" onClick={() => onDepth(DEPTHS[1].id)} className="min-h-8 text-accent underline underline-offset-4">Use Safe check instead</button>
            </p>
          )}
          {plan.checks && <div className="mt-1"><ChecksList key={plan.id} checks={plan.checks} /></div>}
        </div>

        <div className="mt-auto flex flex-col gap-2">
          <button type="submit" disabled={busy} className="btn btn-accent min-h-12 w-full text-sm sm:w-fit sm:min-w-44 sm:px-8">
            <Icon name="play" size={15} /> {busy ? "Starting…" : total > 1 ? `Start ${total.toLocaleString()} scans` : "Start scan"}
          </button>
          <p className="text-xs text-muted">Results are saved in <b className="font-medium text-foreground">{isNew ? newGroup.trim() || "a new group" : groupName}</b>.</p>
        </div>

        <details ref={advanced} className="group border-t border-border pt-2">
          <summary className="flex min-h-10 w-fit list-none items-center gap-1.5 rounded-lg text-[13px] text-muted hover:text-foreground [&::-webkit-details-marker]:hidden">
            <Icon name="chevron-right" size={15} className="transition-transform group-open:rotate-90" /> Advanced
          </summary>
          <div className="mt-2 grid gap-4 sm:grid-cols-2">
            <div className="flex min-w-0 flex-col gap-3">
              <label className="flex min-w-0 flex-col gap-1.5">
                <span className="text-xs text-muted">Save results in</span>
                <select value={groupId} onChange={(event) => onGroup(event.target.value)} className="field">
                  {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
                  <option value={NEW_GROUP}>New group…</option>
                </select>
              </label>
              {isNew && (
                <label className="flex min-w-0 flex-col gap-1.5">
                  <span className="text-xs text-muted">Name of the new group</span>
                  <input ref={nameField} value={newGroup} onChange={(event) => { onNewGroup(event.target.value); setMissing(null); }} placeholder="Example University" aria-invalid={missing === "group"} className="field" />
                  {missing === "group" && <span role="alert" className="text-xs text-danger">Give the new group a name first.</span>}
                </label>
              )}
            </div>
            <WorkflowSelect workflows={workflows} value={depth} onChange={onDepth} />
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 sm:col-span-2">
              <button type="button" onClick={() => check(onSaveOnly)} disabled={busy} className="btn min-h-10"><Icon name="bookmark" size={14} /> Save for later</button>
              <p className="min-w-0 flex-1 basis-48 text-xs text-muted">Keeps these targets in the group without scanning them.</p>
            </div>
          </div>
        </details>
      </form>
    </Card>
  );
}
