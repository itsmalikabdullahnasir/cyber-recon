import { NextResponse } from "next/server";
import type { PipelineModule } from "@/lib/types";

/**
 * A workflow as the browser sent it, or null when it is not one. Profiles are
 * shared, so one malformed row would break the console for everybody.
 */
export function cleanModules(raw: unknown): PipelineModule[] | null {
  if (!Array.isArray(raw) || raw.length > 100) return null;
  const modules: PipelineModule[] = [];
  for (const item of raw as (Partial<PipelineModule> | null)[]) {
    if (!item || typeof item.id !== "string" || !/^[a-z0-9_]{1,40}$/.test(item.id) || typeof item.enabled !== "boolean") return null;
    if (item.config !== undefined && (typeof item.config !== "object" || item.config === null || Array.isArray(item.config))) return null;
    if (modules.some((module) => module.id === item.id)) return null;
    modules.push({ id: item.id, enabled: item.enabled, ...(item.config && { config: item.config }) });
  }
  return modules;
}

export const isUuid = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);

/** The parts of a saved workflow that were sent, checked, or the reason they are refused. */
export function readProfile(body: { name?: unknown; description?: unknown; modules?: unknown }, isNew: boolean) {
  const fields: { name?: string; description?: string | null; modules?: PipelineModule[] } = {};
  if (isNew || body.name !== undefined) {
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) return { error: "Give the workflow a name." };
    if (name.length > 120) return { error: "The name can be 120 characters at most." };
    fields.name = name;
  }
  if (isNew || body.modules !== undefined) {
    const modules = cleanModules(body.modules);
    if (!modules) return { error: "The list of checks is not valid. Reload the page and try again." };
    if (!modules.some((module) => module.enabled)) return { error: "Turn on at least one check." };
    fields.modules = modules;
  }
  if (typeof body.description === "string") fields.description = body.description.trim().slice(0, 1000) || null;
  return { fields };
}

export function databaseError(error: { code?: string; message?: string }) {
  if (error.code === "42P01" || error.code === "PGRST205") {
    return NextResponse.json(
      { error: "Saved workflows are not set up yet. Apply supabase/migrations/20261031000200_pipelines.sql in the Supabase SQL Editor." },
      { status: 503 },
    );
  }
  return NextResponse.json({ error: error.message ?? "The database did not accept this. Try again." }, { status: 500 });
}
