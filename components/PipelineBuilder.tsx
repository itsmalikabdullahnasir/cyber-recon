"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Card, CardHeader, Empty } from "@/components/ui/Card";
import { Icon, type IconName } from "@/components/ui/Icon";
import type { ModuleDef, ModuleRegistry, PipelineModule, PipelineProfile } from "@/lib/types";

/** The open row. A module can be in both lists; only the one that was clicked opens. */
type Selected = { id: string; from: "library" | "pipeline" };
type NoticeText = { kind: "ok" | "err"; text: string; at: "profiles" | "pipeline" };

const MODULE_ICON: Record<string, IconName> = {
  subfinder: "globe", dnsx: "server", httpx: "activity", fingerprint: "eye", origin: "target", cve: "shield",
  nmap: "grid", testssl: "lock", dirs: "folder", nuclei: "findings", nikto: "scan", web_headers: "note",
  email_dns: "message", wayback: "clock", subdomain_takeover: "flag", exposure: "file", api_discovery: "search",
  ctlogs: "key", dns_zone: "layers", well_known: "info", api_security: "terminal", open_redirect: "external",
};

// Profiles on top, the module library (from the worker registry, /api/modules) on
// the left, the pipeline being built on the right. Clicking a module opens its
// details in place. Custom pipelines persist via /api/pipelines; built-in profiles
// are starting points, and saving one creates a custom profile.
export function PipelineBuilder() {
  const [registry, setRegistry] = useState<ModuleRegistry | null>(null);
  const [saved, setSaved] = useState<PipelineProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [pipeline, setPipeline] = useState<PipelineModule[]>([]);
  const [name, setName] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [selected, setSelected] = useState<Selected | null>(null);
  const [search, setSearch] = useState("");
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<NoticeText | null>(null);

  useEffect(() => {
    load();
  }, []);

  async function load() {
    setLoading(true);
    setLoadError(null);
    try {
      const [mRes, pRes] = await Promise.all([fetch("/api/modules"), fetch("/api/pipelines")]);
      if (!mRes.ok) {
        const d = await mRes.json().catch(() => ({}));
        throw new Error(d.detail ? `${d.error}: ${d.detail}` : d.error || `modules ${mRes.status}`);
      }
      setRegistry(await mRes.json());
      if (!pRes.ok) {
        const d = await pRes.json().catch(() => ({}));
        throw new Error(d.error || `pipelines ${pRes.status}`);
      }
      setSaved((await pRes.json()).profiles ?? []);
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "failed to load the registry");
    } finally {
      setLoading(false);
    }
  }

  const byId = useMemo(() => {
    const m: Record<string, ModuleDef> = {};
    for (const mod of registry?.modules ?? []) m[mod.id] = mod;
    return m;
  }, [registry]);

  const inPipeline = useMemo(() => new Set(pipeline.map((p) => p.id)), [pipeline]);

  // Available modules grouped by category, honoring the search box.
  const grouped = useMemo(() => {
    const q = search.trim().toLowerCase();
    const out: Record<string, ModuleDef[]> = {};
    for (const m of registry?.modules ?? []) {
      if (q && !`${m.name} ${m.id} ${m.description} ${m.category}`.toLowerCase().includes(q)) continue;
      (out[m.category] ??= []).push(m);
    }
    return out;
  }, [registry, search]);

  // -- pipeline edits --------------------------------------------------------
  const addModule = useCallback(
    (id: string) => {
      if (inPipeline.has(id)) return;
      setPipeline((p) => [...p, { id, enabled: true }]);
      setSelected({ id, from: "pipeline" });
    },
    [inPipeline],
  );
  const removeModule = (id: string) => setPipeline((p) => p.filter((x) => x.id !== id));
  const toggle = (id: string) => setPipeline((p) => p.map((x) => (x.id === id ? { ...x, enabled: !x.enabled } : x)));
  const reorder = (from: number, to: number) =>
    setPipeline((p) => {
      if (to < 0 || to >= p.length || from === to) return p;
      const c = [...p];
      const [moved] = c.splice(from, 1);
      c.splice(to, 0, moved);
      return c;
    });
  const select = (id: string, from: Selected["from"]) =>
    setSelected((now) => (now?.id === id && now.from === from ? null : { id, from }));
  const isOpen = (id: string, from: Selected["from"]) => selected?.id === id && selected.from === from;

  function loadBuiltin(key: string) {
    const prof = registry?.profiles?.[key];
    if (!prof) return;
    setPipeline(prof.modules.map((id) => ({ id, enabled: true })));
    setName(prof.name);
    setEditingId(null);
    setSelected(prof.modules[0] ? { id: prof.modules[0], from: "pipeline" } : null);
    setNotice(null);
  }
  function loadSaved(prof: PipelineProfile) {
    setPipeline(prof.modules ?? []);
    setName(prof.name);
    setEditingId(prof.id);
    setSelected(prof.modules?.[0] ? { id: prof.modules[0].id, from: "pipeline" } : null);
    setNotice(null);
  }
  function reset() {
    setPipeline([]);
    setName("");
    setEditingId(null);
    setSelected(null);
    setNotice(null);
  }

  // Dependencies of the module at idx not enabled earlier in the pipeline.
  const missingDeps = useCallback(
    (idx: number): string[] => {
      const mod = byId[pipeline[idx].id];
      if (!mod) return [];
      const earlier = new Set(pipeline.slice(0, idx).filter((x) => x.enabled).map((x) => x.id));
      return mod.dependencies.filter((d) => !earlier.has(d));
    },
    [byId, pipeline],
  );

  // Add every missing dependency and re-order the whole pipeline into the
  // registry's natural (dependency-respecting) order. Keeps existing on/off.
  function autoFix() {
    if (!registry) return;
    const need = new Set<string>();
    const visit = (id: string) => {
      const m = byId[id];
      if (!m || need.has(id)) return;
      need.add(id);
      m.dependencies.forEach(visit);
    };
    pipeline.filter((p) => p.enabled).forEach((p) => visit(p.id));
    const existing = new Map(pipeline.map((p) => [p.id, p]));
    const ordered = registry.modules.map((m) => m.id).filter((id) => need.has(id));
    setPipeline(ordered.map((id) => existing.get(id) ?? { id, enabled: true }));
    setNotice({ kind: "ok", text: "Added the missing modules and put the steps in order.", at: "pipeline" });
  }

  // -- persistence -----------------------------------------------------------
  async function refreshSaved() {
    const r = await fetch("/api/pipelines");
    if (r.ok) setSaved((await r.json()).profiles ?? []);
  }
  async function save(asNew = false) {
    if (!name.trim()) return setNotice({ kind: "err", text: "Give the pipeline a name first.", at: "pipeline" });
    if (pipeline.length === 0) return setNotice({ kind: "err", text: "Add at least one module.", at: "pipeline" });
    setBusy(true);
    setNotice(null);
    try {
      const body = JSON.stringify({ name: name.trim(), modules: pipeline });
      const res =
        editingId && !asNew
          ? await fetch(`/api/pipelines/${editingId}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body })
          : await fetch("/api/pipelines", { method: "POST", headers: { "Content-Type": "application/json" }, body });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "save failed");
      if (data.profile?.id) setEditingId(data.profile.id);
      await refreshSaved();
      setNotice({ kind: "ok", text: editingId && !asNew ? "Profile updated." : "Profile saved.", at: "pipeline" });
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "save failed", at: "pipeline" });
    } finally {
      setBusy(false);
    }
  }
  async function del(id: string) {
    if (!confirm("Delete this saved pipeline?")) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/pipelines/${id}`, { method: "DELETE" });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "delete failed");
      if (editingId === id) reset();
      await refreshSaved();
      setNotice({ kind: "ok", text: "Profile deleted.", at: "profiles" });
    } catch (e) {
      setNotice({ kind: "err", text: e instanceof Error ? e.message : "delete failed", at: "profiles" });
    } finally {
      setBusy(false);
    }
  }

  // -- derived summary -------------------------------------------------------
  const stats = useMemo(() => {
    const enabled = pipeline.filter((p) => p.enabled);
    let active = 0;
    let notInstalled = 0;
    let seconds = 0;
    for (const p of enabled) {
      const m = byId[p.id];
      if (!m) continue;
      if (m.tier === "active") active++;
      if (!m.installed) notInstalled++;
      if (typeof m.timeout === "number") seconds += m.timeout;
    }
    const depGaps = pipeline.reduce((n, _p, i) => n + (missingDeps(i).length > 0 ? 1 : 0), 0);
    return { total: enabled.length, active, notInstalled, seconds, depGaps };
  }, [pipeline, byId, missingDeps]);

  // -- render ----------------------------------------------------------------
  if (loading) return <Card><p role="status" className="py-6 text-center text-sm text-muted">Loading modules…</p></Card>;
  if (loadError)
    return (
      <Card>
        <CardHeader icon="pipeline" title="Could not load the modules" action={<button type="button" onClick={load} className="btn btn-sm"><Icon name="refresh" size={14} /> Try again</button>} />
        <p role="alert" className="mt-4 text-sm text-danger">{loadError}</p>
        <p className="mt-2 text-xs text-muted">
          Usually the worker is unreachable, or <code className="font-mono">RECON_WORKER_URL</code> and{" "}
          <code className="font-mono">RECON_WORKER_SECRET</code> are not set in Vercel.
        </p>
      </Card>
    );

  const openName = saved.find((p) => p.id === editingId)?.name;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader icon="layers" title="Start from a profile" sub="Load one, change its steps, then save it as your own. TLS Audit is optional and not part of the basic scans." />
        <ul className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-[repeat(auto-fit,minmax(230px,1fr))]">
          {Object.entries(registry?.profiles ?? {}).map(([key, p]) => (
            <ProfileTile
              key={key}
              name={p.name}
              description={p.description}
              steps={p.modules.length}
              active={p.modules.some((id) => byId[id]?.tier === "active")}
              loaded={!editingId && pipeline.length === p.modules.length && pipeline.every((step, i) => step.enabled && step.id === p.modules[i])}
              onLoad={() => loadBuiltin(key)}
            />
          ))}
          {saved.map((p) => (
            <ProfileTile
              key={p.id}
              name={p.name}
              description={p.description || "Saved profile"}
              steps={p.modules?.length ?? 0}
              active={(p.modules ?? []).some((step) => step.enabled && byId[step.id]?.tier === "active")}
              loaded={editingId === p.id}
              onLoad={() => loadSaved(p)}
              onDelete={() => del(p.id)}
              busy={busy}
            />
          ))}
        </ul>
        {notice?.at === "profiles" && <Notice notice={notice} />}
      </Card>

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <Card className="lg:sticky lg:top-4">
          <CardHeader icon="tool" title="Module library" sub={`${registry?.modules.length ?? 0} modules. Click one for its details.`} />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search modules"
            aria-label="Search modules"
            className="field field-sm mt-4"
          />
          <div className="-mx-2 mt-3 flex max-h-[420px] flex-col gap-4 overflow-y-auto px-2 lg:max-h-[calc(100dvh-220px)]">
            {Object.keys(grouped).length === 0 && <p className="py-8 text-center text-sm text-muted">No module matches this search.</p>}
            {(registry?.categories ?? []).map((category) => {
              const mods = grouped[category];
              if (!mods || mods.length === 0) return null;
              return (
                <section key={category}>
                  <h3 className="text-xs text-muted">{category}</h3>
                  <ul className="mt-1 divide-y divide-border">
                    {mods.map((m) => (
                      <LibraryRow
                        key={m.id}
                        module={m}
                        byId={byId}
                        added={inPipeline.has(m.id)}
                        open={isOpen(m.id, "library")}
                        onSelect={() => select(m.id, "library")}
                        onAdd={() => addModule(m.id)}
                      />
                    ))}
                  </ul>
                </section>
              );
            })}
          </div>
        </Card>

        <Card glow>
          <CardHeader
            icon="pipeline"
            title="Your pipeline"
            sub={openName ? `Editing the saved profile ${openName}` : "The steps run from top to bottom"}
            action={<button type="button" onClick={reset} disabled={busy} className="btn btn-sm"><Icon name="plus" size={14} /> New pipeline</button>}
          />
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Name this pipeline"
              aria-label="Pipeline name"
              className="field min-w-0 flex-1 basis-52"
            />
            <button type="button" onClick={() => save(false)} disabled={busy} className="btn btn-accent">
              {busy ? "Saving…" : editingId ? "Update profile" : "Save profile"}
            </button>
            {editingId && <button type="button" onClick={() => save(true)} disabled={busy} className="btn">Save as new</button>}
          </div>
          {notice?.at === "pipeline" && <Notice notice={notice} />}

          {pipeline.length === 0 ? (
            <Empty icon="pipeline" className="mt-4" title="No steps yet">Load a profile above, or add modules from the library.</Empty>
          ) : (
            <>
              <dl className="mt-5 flex flex-wrap gap-x-8 gap-y-4">
                <Stat label={stats.total === 1 ? "step on" : "steps on"} value={String(stats.total)} />
                <Stat label="active" value={String(stats.active)} />
                <Stat label="longest run" value={stats.seconds ? `~${Math.ceil(stats.seconds / 60)} min` : "—"} />
                {stats.depGaps > 0 && <Stat label="missing a dependency" value={String(stats.depGaps)} tone="text-warning" />}
                {stats.notInstalled > 0 && <Stat label="not installed" value={String(stats.notInstalled)} tone="text-danger" />}
              </dl>
              {stats.depGaps > 0 && (
                <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warning/30 bg-warning/10 px-3.5 py-2.5">
                  <p className="text-xs text-warning">Some steps need another module turned on before them.</p>
                  <button type="button" onClick={autoFix} title="Add the missing modules and put the steps in order" className="btn btn-sm">Fix dependencies</button>
                </div>
              )}

              <ol className="mt-5">
                {pipeline.map((pm, i) => (
                  <li
                    key={pm.id}
                    draggable
                    onDragStart={() => setDragIdx(i)}
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={() => {
                      if (dragIdx !== null) reorder(dragIdx, i);
                      setDragIdx(null);
                    }}
                    onDragEnd={() => setDragIdx(null)}
                    className={`relative flex gap-3 pb-2 last:pb-0 ${dragIdx === i ? "opacity-40" : ""}`}
                  >
                    {i < pipeline.length - 1 && <span aria-hidden className="absolute -bottom-6 left-[13px] top-6 w-0.5 bg-accent-deep" />}
                    <span className={`relative mt-2.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border text-xs font-semibold tabular-nums ${pm.enabled ? "border-transparent bg-accent text-on-accent" : "border-border-strong bg-surface text-muted-dim"}`}>
                      {i + 1}
                    </span>
                    <PipelineStep
                      step={pm}
                      module={byId[pm.id]}
                      byId={byId}
                      missing={missingDeps(i)}
                      open={isOpen(pm.id, "pipeline")}
                      onSelect={() => select(pm.id, "pipeline")}
                      onUp={i > 0 ? () => reorder(i, i - 1) : undefined}
                      onDown={i < pipeline.length - 1 ? () => reorder(i, i + 1) : undefined}
                      onToggle={() => toggle(pm.id)}
                      onRemove={() => removeModule(pm.id)}
                    />
                  </li>
                ))}
              </ol>
            </>
          )}

          {stats.active > 0 && (
            <p className="mt-4 flex items-start gap-2 text-xs text-warning">
              <Icon name="lock" size={14} className="mt-px" />
              Active modules only run against targets in your authorized scope.
            </p>
          )}
          <p className="mt-3 text-xs text-muted">
            Drag a step or use the arrows to change the order. Pick a saved profile when you start a <Link href="/console" className="text-accent hover:underline">new scan</Link>.
          </p>
        </Card>
      </div>
    </div>
  );
}

function ProfileTile({ name, description, steps, active, loaded, onLoad, onDelete, busy }: {
  name: string; description: string; steps: number; active: boolean; loaded: boolean; onLoad: () => void; onDelete?: () => void; busy?: boolean;
}) {
  return (
    <li className={`tile tile-hover relative flex min-w-0 ${loaded ? "border-accent/60 bg-tint-strong" : ""}`}>
      <button type="button" aria-pressed={loaded} onClick={onLoad} className="flex min-w-0 flex-1 flex-col items-start rounded-[13px] p-3.5 text-left">
        <span className={`text-sm font-medium ${onDelete ? "pr-7" : ""}`}>{name}</span>
        <span className="mt-1 line-clamp-2 text-xs text-muted max-sm:hidden">{description}</span>
        <span className="mt-auto flex flex-wrap items-center gap-1.5 pt-2.5">
          <span className="badge">{steps} {steps === 1 ? "module" : "modules"}</span>
          <TierBadge tier={active ? "active" : "passive"} />
        </span>
      </button>
      {onDelete && (
        <button type="button" onClick={onDelete} disabled={busy} aria-label={`Delete ${name}`} title="Delete" className="btn btn-sm btn-icon btn-ghost absolute right-1.5 top-1.5 hover:text-danger">
          <Icon name="trash" size={15} />
        </button>
      )}
    </li>
  );
}

function LibraryRow({ module: m, byId, added, open, onSelect, onAdd }: {
  module: ModuleDef; byId: Record<string, ModuleDef>; added: boolean; open: boolean; onSelect: () => void; onAdd: () => void;
}) {
  return (
    <li className="py-1">
      <div className="flex items-center gap-2">
        <button type="button" aria-expanded={open} onClick={onSelect} className="-ml-2 flex min-w-0 flex-1 items-center gap-3 rounded-xl px-2 py-1.5 text-left transition-colors hover:bg-tint">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-tint-strong text-accent"><Icon name={MODULE_ICON[m.id] ?? "tool"} size={17} /></span>
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-sm font-medium">{m.name}</span>
              <TierBadge tier={m.tier} />
              <ProblemBadge module={m} />
            </span>
            <span className="mt-0.5 line-clamp-2 text-xs text-muted sm:line-clamp-1">{m.description}</span>
          </span>
        </button>
        <button type="button" onClick={onAdd} disabled={added} aria-label={added ? `${m.name} is in the pipeline` : `Add ${m.name}`} className="btn btn-sm shrink-0">
          {added ? "Added" : <><Icon name="plus" size={13} /> Add</>}
        </button>
      </div>
      {open && <ModuleFacts module={m} byId={byId} className="tile mb-2 mt-1.5 p-3.5" />}
    </li>
  );
}

function PipelineStep({ step, module: m, byId, missing, open, onSelect, onUp, onDown, onToggle, onRemove }: {
  step: PipelineModule; module?: ModuleDef; byId: Record<string, ModuleDef>; missing: string[]; open: boolean;
  onSelect: () => void; onUp?: () => void; onDown?: () => void; onToggle: () => void; onRemove: () => void;
}) {
  const name = m?.name ?? step.id;
  return (
    <div className={`tile min-w-0 flex-1 px-3 py-2 ${open ? "border-border-strong" : ""}`}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span title="Drag to change the order" className="cursor-grab text-muted-dim max-sm:hidden"><Icon name="drag" size={16} strokeWidth={2.4} /></span>
        <button type="button" aria-expanded={open} onClick={onSelect} className="flex min-h-[30px] min-w-0 flex-1 basis-40 flex-wrap items-center gap-x-2 gap-y-1 text-left">
          <span className={`text-sm font-medium ${step.enabled ? "" : "text-muted-dim line-through"}`}>{name}</span>
          {m && <TierBadge tier={m.tier} />}
          {m && <ProblemBadge module={m} />}
        </button>
        <span className="flex items-center gap-0.5 max-sm:-ml-2">
          <button type="button" onClick={onUp} disabled={!onUp} aria-label={`Move ${name} up`} title="Move up" className="btn btn-sm btn-icon btn-ghost"><Icon name="arrow-up" size={15} /></button>
          <button type="button" onClick={onDown} disabled={!onDown} aria-label={`Move ${name} down`} title="Move down" className="btn btn-sm btn-icon btn-ghost"><Icon name="arrow-down" size={15} /></button>
          <button type="button" role="switch" aria-checked={step.enabled} aria-label={`Run ${name}`} title={step.enabled ? "On. Click to skip this step." : "Off. Click to run this step."} onClick={onToggle} className="flex h-[30px] w-11 items-center justify-center rounded-full">
            <span className={`flex h-5 w-9 items-center rounded-full border px-0.5 transition-colors ${step.enabled ? "justify-end border-transparent bg-accent" : "border-border-strong bg-tint"}`}>
              <span className={`h-3.5 w-3.5 rounded-full ${step.enabled ? "bg-on-accent" : "bg-muted-dim"}`} />
            </span>
          </button>
          <button type="button" onClick={onRemove} aria-label={`Remove ${name}`} title="Remove" className="btn btn-sm btn-icon btn-ghost hover:text-danger"><Icon name="x" size={15} /></button>
        </span>
      </div>
      {missing.length > 0 && (
        <p className="mt-1 flex items-start gap-1.5 text-xs text-warning">
          <Icon name="findings" size={14} className="mt-px" />
          Needs {missing.map((id) => byId[id]?.name ?? id).join(", ")} turned on before it.
        </p>
      )}
      {open && m && <ModuleFacts module={m} byId={byId} className="mt-2 border-t border-border pb-1.5 pt-3" />}
    </div>
  );
}

function ModuleFacts({ module: m, byId, className }: { module: ModuleDef; byId: Record<string, ModuleDef>; className: string }) {
  const facts = [
    ["Category", m.category],
    ["Type", m.tier === "active" ? "Active, only in your scope" : "Passive"],
    ["Tools", m.tools.length ? m.tools.map((tool) => tool.replace(/_bin$/, "")).join(", ") : "None, built in"],
    ["Time limit", m.timeout != null ? `${m.timeout} s` : "—"],
    ["Needs", m.dependencies.length ? m.dependencies.map((id) => byId[id]?.name ?? id).join(", ") : "Nothing"],
    ["Produces", m.outputs.length ? m.outputs.join(", ") : "—"],
    ["On the server", !m.installed ? "Not installed" : m.enabled_on_vm ? "Ready" : "Turned off"],
  ];
  return (
    <div className={`text-xs ${className}`}>
      <p className="text-muted">{m.description}</p>
      <dl className="mt-3 grid gap-x-6 gap-y-2 sm:grid-cols-2">
        {facts.map(([label, value]) => (
          <div key={label} className="flex min-w-0 gap-2">
            <dt className="w-20 shrink-0 text-muted-dim">{label}</dt>
            <dd className="min-w-0 break-words">{value}</dd>
          </div>
        ))}
      </dl>
      {!m.installed && <p className="mt-3 text-warning">This tool is not installed on the server. Scans skip the step until you install it.</p>}
    </div>
  );
}

function TierBadge({ tier }: { tier: "passive" | "active" }) {
  return tier === "active"
    ? <span className="badge border-warning/35 text-warning" title="Only runs against targets in your scope">Active</span>
    : <span className="badge">Passive</span>;
}

/** Nothing when the module is ready to run; the details say "Ready". */
function ProblemBadge({ module: m }: { module: ModuleDef }) {
  if (!m.installed) return <span className="badge border-danger/35 text-danger">Not installed</span>;
  if (!m.enabled_on_vm) return <span className="badge">Turned off on the server</span>;
  return null;
}

function Stat({ label, value, tone = "" }: { label: string; value: string; tone?: string }) {
  return (
    <div className="flex flex-col-reverse gap-1.5">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`numeral text-2xl ${tone}`}>{value}</dd>
    </div>
  );
}

function Notice({ notice }: { notice: NoticeText }) {
  return (
    <p role={notice.kind === "ok" ? "status" : "alert"} className={`mt-3 text-sm ${notice.kind === "ok" ? "text-success" : "text-danger"}`}>
      {notice.text}
    </p>
  );
}
