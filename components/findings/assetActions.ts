import { createClient } from "@/lib/supabase/client";

export type Assets = { subdomains: string[]; hosts: string[] };
/** What the move and delete functions answer. */
type Outcome = {
  moved?: boolean; deleted?: boolean; reason?: string | null;
  subdomains?: number; hosts?: number; findings?: number;
  kept_shared_hosts?: number; blocked?: string[] | null;
} | null;

const count = (value: number | undefined, one: string) => `${(value ?? 0).toLocaleString()} ${value === 1 ? one : `${one}s`}`;
const listed = (names: string[]) => names.slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");

/**
 * The database moves or deletes names, hosts and their findings in one step,
 * so nothing is left half done. Throws with a message for the user when it refused.
 */
async function run(name: "move_assets" | "delete_assets", args: Record<string, unknown>, verb: "move" | "delete"): Promise<string> {
  const { data, error } = await createClient().rpc(name, args);
  if (error) throw new Error(`Could not ${verb} them: ${error.message}`);
  const outcome = data as Outcome;
  const kept = [
    outcome?.reason && (outcome.blocked?.length ? `${outcome.reason} Kept: ${listed(outcome.blocked)}.` : outcome.reason),
    outcome?.kept_shared_hosts && `${count(outcome.kept_shared_hosts, "host")} stayed, because another name still uses the same address.`,
  ].filter(Boolean).join(" ");
  if (!(verb === "move" ? outcome?.moved : outcome?.deleted)) throw new Error(kept || `Nothing was ${verb}d. Somebody else may have been faster. Reload the page.`);
  return `${verb === "move" ? "Moved" : "Deleted"} ${count(outcome?.subdomains, "name")}, ${count(outcome?.hosts, "host")} and ${count(outcome?.findings, "finding")}.${kept ? ` ${kept}` : ""}`;
}

export const moveAssets = (assets: Assets, to: string) =>
  run("move_assets", { p_subdomain_ids: assets.subdomains, p_host_ids: assets.hosts, p_to: to }, "move");

export const deleteAssets = (assets: Assets) =>
  run("delete_assets", { p_subdomain_ids: assets.subdomains, p_host_ids: assets.hosts }, "delete");
