"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { QUICK_STAGES } from "@/lib/stages";
import type { ModuleRegistry, PipelineModule, PipelineProfile } from "@/lib/types";

export type ScanMode = "passive" | "full";

/** What a choice of depth means for the scan. `checks` is null while the list is unknown. */
export interface ScanPlan {
  id: string;
  name: string;
  mode: ScanMode;
  pipeline: PipelineModule[] | null;
  profileId: string | null;
  checks: string[] | null;
}

/** The three plain choices. Everything else is a "custom workflow". */
export const DEPTHS = [
  { id: "quick", label: "Quick look", mode: "passive", text: "Finds the sites, their software and known CVEs.", time: "A few minutes" },
  { id: "builtin:basic_passive", label: "Safe check", mode: "passive", text: "Everything we can learn without attacking. Safe on any target.", time: "About 5 to 20 minutes" },
  { id: "builtin:basic_full", label: "Full test", mode: "full", text: "Adds active tests: open ports, hidden folders and known flaws.", time: "30 minutes to 2 hours" },
] as const satisfies { id: string; label: string; mode: ScanMode; text: string; time: string }[];

export const DEFAULT_DEPTH: string = DEPTHS[1].id;

export type Workflow = { id: string; name: string; full: boolean; own: boolean; checks: number; about?: string | null };

const enabledIds = (modules: PipelineModule[] | null) =>
  (Array.isArray(modules) ? modules : []).filter((module) => module?.enabled).map((module) => module.id);

/** The worker's modules and the saved workflows. A scan can start without them: the worker knows its own defaults. */
export function useWorkflows() {
  const [registry, setRegistry] = useState<ModuleRegistry | null>(null);
  const [saved, setSaved] = useState<PipelineProfile[]>([]);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    try {
      const [modules, profiles] = await Promise.all(["/api/modules", "/api/pipelines"].map(async (url) => {
        const response = await fetch(url);
        if (!response.ok) throw new Error(url);
        return response.json();
      }));
      setRegistry(modules);
      setSaved(profiles.profiles ?? []);
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => void load(), 0);
    return () => clearTimeout(timer);
  }, [load]);

  const active = useMemo(() => new Set((registry?.modules ?? []).filter((module) => module.tier === "active").map((module) => module.id)), [registry]);

  /** Everything beyond the three choices: other built-in workflows, then saved ones. */
  const custom = useMemo<Workflow[]>(() => [
    ...Object.entries(registry?.profiles ?? {})
      .map(([key, profile]) => ({ id: `builtin:${key}`, name: profile.name, about: profile.description, own: false, checks: profile.modules.length, full: profile.modules.some((id) => active.has(id)) }))
      .filter((workflow) => !DEPTHS.some((depth) => depth.id === workflow.id)),
    ...(registry ? saved : []).map((profile) => ({ id: profile.id, name: profile.name, about: profile.description, own: true, checks: enabledIds(profile.modules).length, full: enabledIds(profile.modules).some((id) => active.has(id)) })),
  ], [active, registry, saved]);

  const planFor = useCallback((id: string): ScanPlan => {
    const depth = DEPTHS.find((item) => item.id === id);
    const known = registry && new Set(registry.modules.map((module) => module.id));
    const profile = saved.find((item) => item.id === id);
    const checks = id === "quick" ? QUICK_STAGES.filter((check) => !known || known.has(check))
      : profile ? enabledIds(profile.modules)
        : registry?.profiles[id.slice("builtin:".length)]?.modules ?? null;
    return {
      id,
      name: depth?.label ?? profile?.name ?? registry?.profiles[id.slice("builtin:".length)]?.name ?? "Workflow",
      mode: depth?.mode ?? (checks?.some((check) => active.has(check)) ? "full" : "passive"),
      pipeline: profile ? profile.modules : checks?.map((check) => ({ id: check, enabled: true })) ?? null,
      profileId: profile?.id ?? null,
      checks,
    };
  }, [active, registry, saved]);

  /** A choice that came with a link: "wait" while the list loads, "gone" when nobody has it (any more). */
  const stateOf = (id: string): "ok" | "wait" | "gone" =>
    DEPTHS.some((depth) => depth.id === id) || custom.some((workflow) => workflow.id === id) ? "ok" : registry || failed ? "gone" : "wait";

  return { registry, custom, failed, reload: load, planFor, stateOf };
}

export type Workflows = ReturnType<typeof useWorkflows>;
