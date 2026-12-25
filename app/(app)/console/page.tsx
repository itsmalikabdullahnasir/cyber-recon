import { createClient } from "@/lib/supabase/server";
import { redirect } from "next/navigation";
import { ConsoleClient } from "@/components/ConsoleClient";
import { getUser } from "@/lib/supabase/user";

export const dynamic = "force-dynamic";

export default async function ConsolePage() {
  const supabase = await createClient();

  const user = await getUser();
  if (!user) redirect("/login");

  // Find or create the single console target (its scope entries = allowlist).
  let { data: target } = await supabase
    .from("targets")
    .select("id")
    .eq("is_console", true)
    .maybeSingle();

  if (!target) {
    const { data: created } = await supabase
      .from("targets")
      .insert({
        name: "Scan Console",
        category: "Console",
        scope: "In Scope",
        status: "Recon",
        is_console: true,
        description:
          "Ad-hoc scans launched from the Scan Console. Scope entries here are the active-scan allowlist.",
      })
      .select("id")
      .single();
    target = created ?? null;
    if (!target) {
      // Someone created it concurrently — re-read.
      const { data: again } = await supabase.from("targets").select("id").eq("is_console", true).maybeSingle();
      target = again ?? null;
    }
  }

  if (!target) {
    return (
      <div className="card p-5">
        <p className="text-sm text-danger">
          Could not initialize the Scan Console. Make sure the migration{" "}
          <code>20261030000100_console_and_tools.sql</code> has been applied.
        </p>
      </div>
    );
  }

  const id = target.id;
  const [{ data: scopeEntries }, { data: scans }, { data: subdomains }, { data: hosts }, { data: findings }, { data: groups }, { data: members }, { count: memberCount }] =
    await Promise.all([
      supabase.from("scope_entries").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 49),
      supabase.from("scans").select("*").eq("target_id", id).order("created_at", { ascending: false }).limit(25),
      supabase.from("subdomains").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("hosts").select("*").eq("target_id", id).order("risk_score", { ascending: false, nullsFirst: false }).order("id").range(0, 199),
      supabase.from("findings").select("*").eq("target_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("targets").select("id, name, category, is_console").order("created_at", { ascending: false }),
      supabase.from("engagement_group_members").select("*").eq("group_id", id).order("created_at", { ascending: false }).order("id").range(0, 199),
      supabase.from("engagement_group_members").select("id", { count: "exact", head: true }).eq("group_id", id),
    ]);

  return (
        <ConsoleClient
          consoleTargetId={id}
          userEmail={user.email ?? ""}
          groups={groups ?? []}
          scopeEntries={scopeEntries ?? []}
          initialScans={scans ?? []}
          subdomains={subdomains ?? []}
          hosts={hosts ?? []}
          findings={findings ?? []}
          members={members ?? []}
          initialMemberCount={memberCount ?? 0}
        />
  );
}
