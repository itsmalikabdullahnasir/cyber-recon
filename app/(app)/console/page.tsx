import { createClient } from "@/lib/supabase/server";
import { redirect } from "next/navigation";
import { ConsoleClient } from "@/components/ConsoleClient";
import { getUser } from "@/lib/supabase/user";

export const dynamic = "force-dynamic";

export default async function ConsolePage({ searchParams }: { searchParams: Promise<{ [key: string]: string | string[] | undefined }> }) {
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
      // Someone created it at the same time, so read it again.
      const { data: again } = await supabase.from("targets").select("id").eq("is_console", true).maybeSingle();
      target = again ?? null;
    }
  }

  if (!target) {
    return (
      <div className="card p-5">
        <p className="text-sm text-danger">
          The console could not be set up. Reload the page. If this stays, check that the migration{" "}
          <code>20261030000100_console_and_tools.sql</code> has been applied, and that your role may start scans.
        </p>
      </div>
    );
  }

  // Results, saved targets and the allowlist load when their tab opens.
  const [{ data: scans }, { data: groups }] = await Promise.all([
    supabase.from("scans").select("*").eq("target_id", target.id).order("created_at", { ascending: false }).limit(25),
    supabase.from("targets").select("id, name, scope, is_console").order("created_at", { ascending: false }),
  ]);

  const { workflow } = await searchParams;
  return <ConsoleClient workflow={typeof workflow === "string" ? workflow : undefined} consoleTargetId={target.id} userEmail={user.email ?? ""} groups={groups ?? []} initialScans={scans ?? []} />;
}
