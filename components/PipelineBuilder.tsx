"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Card, CardHeader } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import { groupStages, inRunOrder, STAGE_ABOUT, STAGE_LABELS, stageIcon, toolsOf } from "@/lib/stages";
import { ToolTags } from "@/components/ToolTags";
import type { ModuleDef, ModuleRegistry, PipelineModule, PipelineProfile } from "@/lib/types";

const START = "basic_passive";
type Notice = { kind: "ok" | "err"; text: string };

async function ask(url: string, init?: RequestInit) {
  const response = await fetch(url, init && { ...init, headers: { "Content-Type": "application/json" } });
  const answer = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error([answer.error ?? `The server answered with an error (HTTP ${response.status})`, answer.detail].filter(Boolean).join(": "));
  return answer;
}

/**
 * Builds a workflow: a named set of checks. The order is fixed, because each
 * check uses what earlier ones found. Checks that need each other switch together.
 */
export function PipelineBuilder({ edit }: { edit?: string }) {
  const [registry, setRegistry] = useState<ModuleRegistry | null>(null);
  const [saved, setSaved] = useState<PipelineProfile[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [modules, setModules] = useState<PipelineModule[]>([]);
  const [changed, setChanged] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [find, setFind] = useState("");

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      const [answer, profiles]: [ModuleRegistry, { profiles?: PipelineProfile[] }] = await Promise.all([ask("/api/modules"), ask("/api/pipelines")]);
      setRegistry(answer);
      setSaved(profiles.profiles ?? []);
      const asked = profiles.profiles?.find((profile) => profile.id === edit);
      if (asked) {
        setName(asked.name);
        setEditingId(asked.id);
      }
      setModules(asked ? (Array.isArray(asked.modules) ? asked.modules : []).filter((module) => module?.id) : (answer.profiles[START]?.modules ?? []).map((id) => ({ id, enabled: true })));
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Unknown error");
    }
  }, [edit]);
  useEffect(() => {
    const timer = setTimeout(() => void load(), 0);
    return () => clearTimeout(timer);
  }, [load]);

  // "Change its checks" on New scan leads here: go straight to that workflow, below the list to start from.
  const form = useRef<HTMLDivElement>(null);
  const jump = !!registry && !!edit && editingId === edit;
  useEffect(() => {
    if (jump) form.current?.scrollIntoView({ block: "start" });
  }, [jump]);

  const byId = useMemo(() => new Map((registry?.modules ?? []).map((module) => [module.id, module])), [registry]);
  const on = useMemo(() => new Set(modules.filter((module) => module.enabled).map((module) => module.id)), [modules]);
  const nameOf = (id: string) => STAGE_LABELS[id] ?? byId.get(id)?.name ?? id;
  const isActive = (id: string) => byId.get(id)?.tier === "active";

  if (loadError) {
    return (
      <Card>
        <CardHeader icon="pipeline" title="Could not load the checks" action={<button type="button" onClick={() => void load()} className="btn min-h-10"><Icon name="refresh" size={14} /> Try again</button>} />
        <p role="alert" className="mt-4 text-sm text-danger [overflow-wrap:anywhere]">{loadError}</p>
        <p className="mt-2 text-xs text-muted">
          Usually the scan server is offline, or <code className="font-mono">RECON_WORKER_URL</code> and <code className="font-mono">RECON_WORKER_SECRET</code> are not set in Vercel.
        </p>
      </Card>
    );
  }
  if (!registry) return <Card><p role="status" className="py-6 text-center text-sm text-muted">Loading the checks…</p></Card>;

  function open(next: { name: string; id: string | null; modules: PipelineModule[] }) {
    if (changed && !confirm("Your changes are not saved. Leave them?")) return;
    setName(next.name);
    setEditingId(next.id);
    setModules(next.modules);
    setChanged(false);
    setNote(null);
    setNotice(null);
  }

  /** Switches one check, with everything it needs, or everything that needs it. */
  function toggle(id: string) {
    const turnOn = !on.has(id);
    const reach = new Set([id]);
    // A set can grow while it is walked, so this follows the whole chain.
    for (const current of reach) {
      const linked = turnOn ? byId.get(current)?.dependencies ?? []
        : registry!.modules.filter((module) => module.dependencies.includes(current)).map((module) => module.id);
      for (const other of linked) reach.add(other);
    }
    const extra = [...reach].filter((other) => other !== id && on.has(other) !== turnOn);
    setModules((now) => [
      ...now.map((module) => (reach.has(module.id) ? { ...module, enabled: turnOn } : module)),
      ...(turnOn ? [...reach].filter((other) => !now.some((module) => module.id === other)).map((other) => ({ id: other, enabled: true })) : []),
    ]);
    setChanged(true);
    setNotice(null);
    setNote(extra.length ? `${nameOf(id)} is ${turnOn ? "on" : "off"}. Also turned ${turnOn ? "on, because it needs them" : "off, because they need it"}: ${extra.map(nameOf).join(", ")}.` : null);
  }

  async function save(asNew: boolean) {
    if (!name.trim()) return setNotice({ kind: "err", text: "Give the workflow a name first." });
    if (!on.size) return setNotice({ kind: "err", text: "Turn on at least one check." });
    const update = editingId && !asNew;
    setBusy(true);
    setNotice(null);
    try {
      const order = inRunOrder(modules.map((module) => module.id));
      const body = JSON.stringify({ name: name.trim(), modules: order.map((id) => modules.find((module) => module.id === id)) });
      const { profile } = await ask(update ? `/api/pipelines/${editingId}` : "/api/pipelines", { method: update ? "PATCH" : "POST", body }) as { profile: PipelineProfile };
      setSaved((list) => (update ? list.map((item) => (item.id === profile.id ? profile : item)) : [profile, ...list]));
      setEditingId(profile.id);
      setChanged(false);
      setNote(null);
      setNotice({ kind: "ok", text: `"${profile.name}" is saved. You can pick it on New scan now.` });
    } catch (error) {
      setNotice({ kind: "err", text: `Not saved: ${error instanceof Error ? error.message : "unknown error"}` });
    } finally {
      setBusy(false);
    }
  }

  async function remove(profile: PipelineProfile) {
    if (!confirm(`Delete the workflow "${profile.name}"? Scans that used it are kept.`)) return;
    setBusy(true);
    setNotice(null);
    try {
      await ask(`/api/pipelines/${profile.id}`, { method: "DELETE" });
      setSaved((list) => list.filter((item) => item.id !== profile.id));
      if (editingId === profile.id) setEditingId(null); // The switches stay, so it can be saved again.
      setNotice({ kind: "ok", text: `"${profile.name}" was deleted.` });
    } catch (error) {
      setNotice({ kind: "err", text: `Not deleted: ${error instanceof Error ? error.message : "unknown error"}` });
    } finally {
      setBusy(false);
    }
  }

  const activeOn = [...on].filter(isActive).length;
  const editing = saved.find((profile) => profile.id === editingId);
  const wanted = find.trim().toLowerCase();
  const matches = (id: string) => !wanted || [nameOf(id), STAGE_ABOUT[id] ?? "", ...toolsOf(id).names].some((text) => text.toLowerCase().includes(wanted));
  const shown = groupStages([...byId.keys(), ...modules.map((module) => module.id), "screenshots"].filter(matches));
  // Two columns of about the same height, in reading order.
  const columns = [shown.filter((group) => ["find", "look"].includes(group.id)), shown.filter((group) => !["find", "look"].includes(group.id))].filter((column) => column.length > 0);
  const same = (ids: string[]) => !editing && on.size === ids.length && ids.every((id) => on.has(id));

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader icon="list-checks" title="Start from" sub="Pick the closest one, then switch checks on or off below" />
        <ul className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {Object.entries(registry.profiles).map(([key, profile]) => (
            <ProfileTile
              key={key} name={profile.name} description={profile.description} checks={profile.modules.length} ids={profile.modules}
              active={profile.modules.some(isActive)} chosen={same(profile.modules)}
              onOpen={() => open({ name: "", id: null, modules: profile.modules.map((id) => ({ id, enabled: true })) })}
            />
          ))}
          {saved.map((profile) => {
            const list = Array.isArray(profile.modules) ? profile.modules.filter((module) => module?.id) : [];
            const enabled = list.filter((module) => module.enabled);
            return (
              <ProfileTile
                key={profile.id} name={profile.name} description={profile.description || "Saved by your team"} checks={enabled.length} ids={enabled.map((module) => module.id)}
                active={enabled.some((module) => isActive(module.id))} chosen={editingId === profile.id} busy={busy}
                onOpen={() => open({ name: profile.name, id: profile.id, modules: list })} onDelete={() => void remove(profile)}
              />
            );
          })}
        </ul>
      </Card>

      <div ref={form} className="scroll-mt-4">
      <Card>
        <CardHeader
          icon="pipeline"
          title={editing ? `Edit "${editing.name}"` : "New workflow"}
          sub={`${on.size} ${on.size === 1 ? "check" : "checks"} on${activeOn ? `, ${activeOn} of them active tests` : ", all safe on any target"}`}
        />
        <form onSubmit={(event) => { event.preventDefault(); void save(false); }} className="mt-4 flex flex-wrap items-end gap-2">
          <label className="flex min-w-0 flex-1 basis-60 flex-col gap-1.5">
            <span className="text-xs text-muted">Name</span>
            <input value={name} onChange={(event) => { setName(event.target.value); setChanged(true); }} maxLength={120} placeholder="Weekly check" className="field min-h-11" />
          </label>
          <button type="submit" disabled={busy} className="btn btn-accent min-h-11 max-sm:flex-1">{busy ? "Saving…" : editing ? "Save changes" : "Save workflow"}</button>
          {editing && <button type="button" onClick={() => void save(true)} disabled={busy} className="btn min-h-11 max-sm:flex-1">Save as new</button>}
          {editing && !changed && <Link href={`/console?workflow=${editing.id}`} className="btn min-h-11 max-sm:flex-1"><Icon name="play" size={14} /> Scan with it</Link>}
        </form>
        {notice && <p role={notice.kind === "ok" ? "status" : "alert"} className={`mt-3 text-[13px] [overflow-wrap:anywhere] ${notice.kind === "ok" ? "text-success" : "text-danger"}`}>{notice.text}</p>}
        {activeOn > 0 && (
          <p className="mt-3 flex items-start gap-2 text-xs text-warning">
            <Icon name="lock" size={14} className="mt-px" /> Active tests only run on targets you have permission to test.
          </p>
        )}
        <p className="mt-3 text-xs text-muted">The scan server runs the checks in the right order by itself. Saved workflows are listed on <Link href="/console" className="text-accent underline-offset-4 hover:underline">New scan</Link>.</p>
      </Card>
      </div>

      {/* Close to the switches, which can be far below the form. */}
      <p role="status" className="card sticky top-3 z-20 border-border-strong bg-surface-raised px-4 py-3 text-[13px] empty:hidden">{note}</p>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <label className="relative min-w-0 flex-1 basis-64 sm:max-w-sm">
          <span className="sr-only">Find a check or tool</span>
          <Icon name="search" size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
          <input type="search" value={find} onChange={(event) => setFind(event.target.value)} placeholder="Find a check or tool, like ffuf" className="field min-h-11 w-full !pl-10" />
        </label>
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          <span><span className="tool-tag">nmap</span> the tool it runs</span>
          <span><span className="tool-tag tool-tag-own">built in</span> our own code</span>
        </p>
      </div>
      {shown.length === 0 && <p className="card p-6 text-center text-sm text-muted">No check or tool is called &quot;{find.trim()}&quot;.</p>}

      <div className="grid items-start gap-4 lg:grid-cols-2">
        {columns.map((column) => (
          <div key={column[0].id} className="grid min-w-0 gap-4">
            {column.map((group) => (
              <Card key={group.id}>
                <h2 className="card-title">{group.label}</h2>
                <p className="mt-0.5 text-xs text-muted">{group.about}</p>
                <ul className="mt-3 divide-y divide-border">
                  {group.stages.map((id) => (id === "screenshots" ? <ScreenshotRow key={id} /> : (
                    <CheckRow key={id} id={id} icon={stageIcon(id)} name={nameOf(id)} about={STAGE_ABOUT[id] ?? byId.get(id)?.description ?? ""} module={byId.get(id)} on={on.has(id)} onToggle={() => toggle(id)} nameOf={nameOf} />
                  )))}
                </ul>
              </Card>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

function ProfileTile({ name, description, checks, ids, active, chosen, onOpen, onDelete, busy }: {
  name: string; description: string; checks: number; ids: string[]; active: boolean; chosen: boolean; onOpen: () => void; onDelete?: () => void; busy?: boolean;
}) {
  const tools = [...new Set(ids.flatMap((id) => (toolsOf(id).builtIn ? [] : toolsOf(id).names)))];
  return (
    <li className={`tile tile-hover relative flex min-w-0 ${chosen ? "border-accent bg-accent/10" : ""}`}>
      <button type="button" aria-pressed={chosen} onClick={onOpen} className="flex min-w-0 flex-1 flex-col items-start rounded-[13px] p-3.5 text-left">
        <span className={`max-w-full text-sm font-medium [overflow-wrap:anywhere] ${onDelete ? "pr-9" : ""}`}>{name}</span>
        <span className="mt-1 line-clamp-2 text-xs text-muted">{description}</span>
        {tools.length > 0 && (
          <span className="mt-2 flex flex-wrap gap-1" title={tools.join(", ")}>
            {tools.slice(0, 5).map((tool) => <span key={tool} className="tool-tag">{tool}</span>)}
            {tools.length > 5 && <span className="self-center text-xs text-muted">and {tools.length - 5} more</span>}
          </span>
        )}
        <span className="mt-auto flex flex-wrap items-center gap-1.5 pt-2.5">
          <span className="badge">{checks} {checks === 1 ? "check" : "checks"}</span>
          {active && <ActiveBadge />}
        </span>
      </button>
      {onDelete && (
        <button type="button" onClick={onDelete} disabled={busy} aria-label={`Delete ${name}`} title="Delete" className="btn btn-icon btn-ghost absolute right-1 top-1 min-h-10 w-10 hover:text-danger"><Icon name="trash" size={15} /></button>
      )}
    </li>
  );
}

const ActiveBadge = () => <span className="badge border-warning/35 text-warning">Needs permission</span>;

/** Not a switch: the worker takes the pictures by itself once it has found live websites. */
function ScreenshotRow() {
  return (
    <li className="flex min-h-14 items-center gap-3 py-2.5">
      <Icon name={stageIcon("screenshots")} size={19} className="text-accent" />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-sm font-medium">{STAGE_LABELS.screenshots}</span>
          <ToolTags id="screenshots" />
        </span>
        <span className="mt-0.5 block text-xs text-muted">{STAGE_ABOUT.screenshots}</span>
      </span>
      <span className="shrink-0 text-xs text-muted">Every scan</span>
    </li>
  );
}

function CheckRow({ id, icon, name, about, module, on, onToggle, nameOf }: {
  id: string; icon: IconName; name: string; about: string; module?: ModuleDef; on: boolean; onToggle: () => void; nameOf: (id: string) => string;
}) {
  return (
    <li>
      <button type="button" role="switch" aria-checked={on} onClick={onToggle} className="flex min-h-14 w-full items-center gap-3 rounded-lg py-2.5 text-left">
        <Icon name={icon} size={19} className={`transition-colors ${on ? "text-accent" : "text-muted-dim"}`} />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-sm font-medium [overflow-wrap:anywhere]">{name}</span>
            <ToolTags id={id} />
            {module?.tier === "active" && <ActiveBadge />}
            {!module ? <span className="badge">No longer on the server</span>
              : !module.installed ? <span className="badge border-danger/35 text-danger">Not installed</span>
                : !module.enabled_on_vm && <span className="badge">Turned off on the server</span>}
          </span>
          <span className="mt-0.5 block text-xs text-muted">{about}</span>
          {!!module?.dependencies.length && <span className="mt-0.5 block text-xs text-muted-dim">Needs {module.dependencies.map(nameOf).join(", ")}</span>}
        </span>
        <span aria-hidden className={`flex h-6 w-11 shrink-0 items-center rounded-full border px-0.5 transition-colors ${on ? "justify-end border-transparent bg-accent" : "border-border-strong bg-tint"}`}>
          <span className={`h-[18px] w-[18px] rounded-full ${on ? "bg-on-accent" : "bg-muted-dim"}`} />
        </span>
      </button>
    </li>
  );
}
