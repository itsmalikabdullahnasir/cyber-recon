"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { MembersTab } from "@/components/console/MembersTab";
import { NEW_GROUP, NewScanCard } from "@/components/console/NewScanCard";
import { parseInput } from "@/components/console/parse";
import { ResultsTab } from "@/components/console/ResultsTab";
import { RunningCard } from "@/components/console/RunningCard";
import { saveTargets } from "@/components/console/saveTargets";
import { ScansTab } from "@/components/console/ScansTab";
import { describeOutcome, leftOver, sendScans, type Batch, type Message } from "@/components/console/send";
import { useGroupScans } from "@/components/console/useGroupScans";
import { DEFAULT_DEPTH, useWorkflows } from "@/components/console/useWorkflows";
import { ScopeManager } from "@/components/ScopeManager";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon } from "@/components/ui/Icon";
import { createClient } from "@/lib/supabase/client";
import type { Scan, Target } from "@/lib/types";

type Group = Pick<Target, "id" | "name"> & Partial<Pick<Target, "scope" | "is_console">>;

const TABS = [
  { id: "scans", label: "Scans" },
  { id: "results", label: "Results" },
  { id: "saved", label: "Saved targets" },
  { id: "allowlist", label: "Allowlist" },
] as const;

export function ConsoleClient({ consoleTargetId, userEmail, groups: initialGroups, initialScans, workflow }: {
  consoleTargetId: string; userEmail: string; groups: Group[]; initialScans: Scan[];
  /** The workflow a link asked for. */
  workflow?: string;
}) {
  const [groups, setGroups] = useState(initialGroups);
  const [groupId, setGroupId] = useState(consoleTargetId);
  const [newGroup, setNewGroup] = useState("");
  const [input, setInput] = useState("");
  const [depth, setDepth] = useState(workflow || DEFAULT_DEPTH);
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("scans");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message | null>(null);
  const [started, setStarted] = useState<string[]>([]);
  const [savedCount, setSavedCount] = useState(0);
  const running = useRef<HTMLDivElement>(null);

  const workflows = useWorkflows();
  const group = useGroupScans(groupId, { groupId: consoleTargetId, scans: initialScans });
  const parsed = useMemo(() => parseInput(input), [input]);

  const isNew = groupId === NEW_GROUP;
  const current = groups.find((item) => item.id === groupId);
  const fullBlocked = current?.scope === "Out of Scope" ? "This group is marked Out of Scope. Change that on its page first" : undefined;
  const wanted = workflows.planFor(workflows.stateOf(depth) === "gone" ? DEFAULT_DEPTH : depth);
  const plan = fullBlocked && wanted.mode === "full" ? workflows.planFor(DEFAULT_DEPTH) : wanted;
  const options = [
    { id: consoleTargetId, name: groups.find((item) => item.id === consoleTargetId)?.name ?? "Scan Console" },
    ...groups.filter((item) => item.id !== consoleTargetId).map(({ id, name }) => ({ id, name })),
  ];
  const groupName = options.find((item) => item.id === groupId)?.name ?? "this group";

  const say = (kind: Message["kind"], ...lines: string[]) => setMessage({ kind, lines });

  // After a start, show the running scan: on a phone it is below the form.
  useEffect(() => {
    if (started.length) running.current?.scrollIntoView({ block: "nearest" });
  }, [started]);

  async function audit(action: string, targetId: string | null, metadata: Record<string, unknown>) {
    const { error } = await createClient().from("audit_logs").insert({ actor_email: userEmail, action, target_id: targetId, metadata });
    if (error) console.error("Could not write the audit row:", error.message);
  }

  /** Runs one action at a time, and turns whatever goes wrong into a message. */
  async function run(failure: string, action: () => Promise<void>) {
    setBusy(true);
    setMessage(null);
    try {
      await action();
    } catch (error) {
      say("err", `${failure}: ${error instanceof Error ? error.message : "unknown error"}`);
    } finally {
      setBusy(false);
    }
  }

  function openGroup(id: string) {
    setGroupId(id);
    setStarted([]);
    setMessage(null);
  }

  async function ensureGroup(): Promise<string> {
    if (!isNew) return groupId;
    const { data, error } = await createClient().from("targets")
      .insert({ name: newGroup.trim(), category: "Engagement", scope: "In Scope", status: "Recon" })
      .select("id, name, scope").single();
    if (error) throw new Error(`the new group was not created (${error.message})`);
    setGroups((list) => [data, ...list]);
    void audit("group_created", data.id, { name: data.name });
    setNewGroup("");
    openGroup(data.id);
    return data.id;
  }

  /**
   * Queue scans. `authorize` is the user's "I may test these" answer: the server
   * adds exactly those targets to the allowlist and starts them in one step.
   */
  async function launch(batch: Batch, authorize = false) {
    const many = batch.targets.length > 500;
    const outcome = await sendScans(batch, authorize, (sent) => {
      if (many) say("ok", `Sending ${sent.toLocaleString()} of ${batch.targets.length.toLocaleString()}…`);
    });
    setMessage(describeOutcome(outcome, batch));
    if (outcome.started.length) setStarted(outcome.started.map((scan) => scan.id));
    await group.reload();
    return outcome;
  }

  /** False when some were scanned before and the user would rather not repeat them. */
  function repeatIsFine(targets: string[]) {
    const wanted = new Set(targets);
    const before = [...new Set(group.scans.filter((scan) => scan.status === "done" && wanted.has(scan.input)).map((scan) => scan.input))];
    return !before.length || confirm(
      before.length === 1 ? `${before[0]} was scanned before. Scan it again?`
        : `${before.length} of these were scanned before: ${before.slice(0, 5).join(", ")}${before.length > 5 ? ", …" : ""}. Scan them again?`,
    );
  }

  const start = () => run("Could not start the scan", async () => {
    if (!repeatIsFine(parsed.targets)) return;
    const target = await ensureGroup();
    if (parsed.hosts.length) {
      await saveTargets(target, parsed);
      setSavedCount((n) => n + 1);
    }
    const outcome = await launch({ targets: parsed.targets, plan, groupId: target });
    // Keep whatever did not start in the box, so nothing typed is lost.
    setInput(leftOver(outcome, parsed.invalid).join("\n"));
  });

  const answer = (batch: Batch, authorize: boolean) => run("Could not start the scan", async () => {
    const outcome = await launch(batch, authorize);
    const startedNow = new Set(outcome.started.map((scan) => scan.target));
    setInput((text) => {
      const left = parseInput(text);
      return left.targets.some((target) => startedNow.has(target))
        ? [...left.targets.filter((target) => !startedNow.has(target)), ...left.invalid].join("\n") : text;
    });
  });

  const saveOnly = () => run("Could not save the targets", async () => {
    const target = await ensureGroup();
    const { added, known, invalid } = await saveTargets(target, parsed);
    void audit("group_members_imported", target, { count: added });
    setSavedCount((n) => n + 1);
    setInput(parsed.invalid.join("\n"));
    setTab("saved");
    say(invalid ? "err" : "ok",
      [`${added.toLocaleString()} added`, known && `${known.toLocaleString()} already saved`, invalid && `${invalid.toLocaleString()} not valid`].filter(Boolean).join(", ") + ".",
      "Nothing was scanned. Find them under Saved targets.");
  });

  const stopAll = () => {
    if (!confirm("Stop every scan of this group that is running or waiting? What was found so far is kept.")) return;
    void run("Could not stop the scans", async () => {
      // The worker reads the status between steps and stops the scan it is working on.
      const { count, error } = await createClient().from("scans")
        .update({ status: "failed", error: "cancelled by user", finished_at: new Date().toISOString() }, { count: "exact" })
        .eq("target_id", groupId).in("status", ["queued", "running"]);
      if (error) throw new Error(error.message);
      const all = group.counts ? group.counts.queued + group.counts.running : 0;
      await group.reload();
      if (!count) return say("err", "Nothing was stopped. The scans ended already, or someone else started them.");
      say("ok", `${count.toLocaleString()} scan${count === 1 ? "" : "s"} stopped. A running one ends at its next step.`,
        ...(count < all ? ["Scans that someone else started were left alone."] : []));
    });
  };

  const runFailed = () => {
    if (group.canRerun > 20 && !confirm(`Run ${group.canRerun.toLocaleString()} failed scans again? Full tests actively test their targets.`)) return;
    void run("Could not run the failed scans again", async () => {
      const supabase = createClient();
      // Scans the user stopped are stored as "failed" too, and must not come back.
      const { data, error } = await supabase.from("scans").select("id").eq("target_id", groupId).eq("status", "failed")
        .or('error.is.null,error.neq."cancelled by user"').order("created_at").limit(1000);
      if (error) throw new Error(error.message);
      let queued = 0;
      const refused: string[] = [];
      for (let i = 0; i < (data?.length ?? 0); i += 10) {
        const answers = await Promise.all(data!.slice(i, i + 10).map((scan) => supabase.rpc("retry_scan", { p_scan_id: scan.id })));
        for (const result of answers) {
          if (result.data === true) queued += 1;
          else if (result.error) refused.push(result.error.message);
        }
      }
      await group.reload();
      const left = (data?.length ?? 0) - queued;
      say(queued ? "ok" : "err", queued ? `${queued.toLocaleString()} scan${queued === 1 ? " is" : "s are"} in line again.` : "No scan was started again.",
        ...(left ? [`${left.toLocaleString()} could not be repeated: they reached the retry limit or belong to someone else.`] : []), ...new Set(refused));
    });
  };

  const deleteGroup = () => {
    if (!confirm(`Delete "${groupName}" with all its hosts, subdomains, findings and scans? This cannot be undone.`)) return;
    void run("Could not delete the group", async () => {
      const supabase = createClient();
      const ask = (confirmOthers: boolean) => supabase.rpc("delete_target", { p_target_id: groupId, p_confirm_others: confirmOthers });
      let { data, error } = await ask(false);
      if (!error && !data?.deleted && (data?.others_scans || data?.others_findings)) {
        if (!confirm(`Other people have work in "${groupName}": ${data.others_scans} scans and ${data.others_findings} findings. Delete those too?`)) return;
        ({ data, error } = await ask(true));
      }
      if (error?.code === "PGRST202") {
        // This database does not have the guarded delete yet. Stop the scans first, so none keeps running.
        const stopped = await supabase.from("scans").update({ status: "failed", error: "group deleted" }).eq("target_id", groupId).in("status", ["queued", "running"]);
        if (stopped.error) throw new Error(stopped.error.message);
        const removed = await supabase.from("targets").delete().eq("id", groupId).select("id");
        ({ error } = removed);
        data = { deleted: !!removed.data?.length, reason: "your role does not allow it" };
        if (data.deleted) void audit("group_deleted", null, { name: groupName });
      }
      if (error) throw new Error(error.message);
      if (!data?.deleted) throw new Error(data?.reason ?? "the database refused it");
      setGroups((list) => list.filter((item) => item.id !== groupId));
      openGroup(consoleTargetId);
      say("ok", `"${groupName}" was deleted.`);
    });
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
        <NewScanCard
          input={input} onInput={setInput} parsed={parsed}
          depth={plan.id} onDepth={setDepth} plan={plan} workflows={workflows} fullBlocked={fullBlocked}
          groupId={groupId} groupName={groupName} groups={options} onGroup={openGroup} newGroup={newGroup} onNewGroup={setNewGroup}
          busy={busy} onStart={() => void start()} onSaveOnly={() => void saveOnly()}
        />
        {!isNew && <div ref={running} className="scroll-mb-28 scroll-mt-4"><RunningCard group={group} started={started} busy={busy} onStop={stopAll} /></div>}
      </div>

      {!isNew && (
        <>
          <Card className="mt-2">
            <CardHeader
              icon="folder"
              title={groupName}
              sub="Earlier scans, results and saved targets of this group"
              action={options.length > 1 && (
                <select value={groupId} onChange={(event) => openGroup(event.target.value)} aria-label="Group to show" className="field field-sm min-h-10 w-full sm:w-56">
                  {options.map((option) => <option key={option.id} value={option.id}>{option.name}</option>)}
                </select>
              )}
            />
            <div className="seg mt-4" role="group" aria-label="What to show of this group">
              {TABS.map((item) => (
                <button key={item.id} type="button" aria-pressed={tab === item.id} data-active={tab === item.id} onClick={() => setTab(item.id)} className="seg-item min-h-10">{item.label}</button>
              ))}
            </div>
          </Card>
          {tab === "scans" && <ScansTab key={groupId} group={group} busy={busy} onRunFailed={runFailed} />}
          {tab === "results" && <ResultsTab key={groupId} groupId={groupId} finished={group.finished} assignTargets={groups.filter((item) => !item.is_console && item.id !== groupId)} />}
          {tab === "saved" && (
            <MembersTab
              key={groupId} groupId={groupId} groupName={groupName} depthName={plan.name} busy={busy} refreshKey={savedCount}
              onScan={(targets) => run("Could not start the scans", async () => { await launch({ targets, plan, groupId }); })}
              onDeleteGroup={groupId === consoleTargetId ? undefined : deleteGroup}
            />
          )}
          {tab === "allowlist" && <ScopeManager key={groupId} targetId={groupId} />}
        </>
      )}

      {/* Sticks to the bottom of the screen, because the buttons that report here are spread over the page. */}
      <div role="status" className="sticky bottom-24 z-30 mx-auto w-full max-w-2xl empty:hidden md:bottom-5">
        {message && (
          <div className="card animate-slide-in flex items-start gap-3 rounded-2xl border-border-strong bg-surface-raised px-4 py-3 text-[13px]">
            <Icon name={message.kind === "ok" ? "check" : "findings"} size={17} strokeWidth={2} className={`mt-0.5 ${message.kind === "ok" ? "text-success" : "text-warning"}`} />
            <div className="flex max-h-56 min-w-0 flex-1 flex-col gap-1.5 overflow-y-auto [overflow-wrap:anywhere]">
              {message.lines.map((line, i) => <span key={i}>{line}</span>)}
              {message.ask && (
                <button type="button" onClick={() => void answer(message.ask!, true)} disabled={busy} className="btn btn-accent mt-1 min-h-10 w-fit max-w-full whitespace-normal">
                  {message.ask.targets.length === 1 ? "I have permission: allow and start" : `I have permission: allow all ${message.ask.targets.length.toLocaleString()} and start`}
                </button>
              )}
              {message.unsent && (
                <button type="button" onClick={() => void answer(message.unsent!, false)} disabled={busy} className="btn mt-1 min-h-10 w-fit">
                  <Icon name="refresh" size={14} /> Send {message.unsent.targets.length.toLocaleString()} again
                </button>
              )}
            </div>
            <button type="button" onClick={() => setMessage(null)} aria-label="Close message" className="btn btn-icon btn-ghost -mr-2 -mt-1 min-h-9 w-9"><Icon name="x" size={14} /></button>
          </div>
        )}
      </div>
    </div>
  );
}
