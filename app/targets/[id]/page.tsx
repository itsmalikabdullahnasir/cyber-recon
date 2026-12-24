import { createClient } from "@/lib/supabase/server";
import { redirect, notFound } from "next/navigation";
import Link from "next/link";
import { TopNav } from "@/components/TopNav";
import { ScopeBanner } from "@/components/ScopeBanner";
import { TargetDetailClient } from "@/components/TargetDetailClient";
import type { TargetStats } from "@/lib/types";

// The page lists the riskiest rows; totals and reports cover all of them.
const LISTED = 300;

export default async function TargetDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const supabase = await createClient();

  const [
    { data: { user } },
    { data: target },
    { data: stats },
    { data: hosts },
    { data: findings },
    { data: subdomains, count: subdomainCount },
    { data: scopeEntries },
    { data: scans },
    { data: screenshots },
  ] = await Promise.all([
    supabase.auth.getUser(),
    supabase.from("targets").select("*").eq("id", id).maybeSingle(),
    supabase.rpc("get_target_stats", { p_target_id: id }),
    supabase.from("hosts").select("*").eq("target_id", id)
      .order("risk_score", { ascending: false, nullsFirst: false }).order("id").limit(LISTED),
    supabase.from("findings").select("*").eq("target_id", id)
      .order("severity", { ascending: false }).order("created_at", { ascending: false }).order("id").limit(LISTED),
    supabase.from("subdomains").select("*", { count: "exact" }).eq("target_id", id)
      .order("created_at", { ascending: false }).order("id").range(0, 199),
    supabase.from("scope_entries").select("*").eq("target_id", id).order("created_at", { ascending: true }).order("id").limit(1000),
    supabase.from("scans").select("*").eq("target_id", id).order("created_at", { ascending: false }).limit(10),
    supabase.from("web_screenshots").select("*").eq("target_id", id).order("captured_at", { ascending: false }).limit(30),
  ]);
  if (!user) redirect("/login");
  if (!target) notFound();

  return (
    <>
      <TopNav userEmail={user.email ?? ""} />
      <div className="mx-auto flex w-full max-w-[1200px] flex-col gap-6 px-4 py-6 sm:px-6">
        <div>
          <Link
            href="/"
            className="inline-flex items-center gap-1 text-xs text-muted hover:text-foreground"
          >
            ← Back to dashboard
          </Link>
        </div>

        <ScopeBanner scope={target.scope} />

        <TargetDetailClient
          target={target}
          stats={(stats as TargetStats[] | null)?.[0] ?? null}
          hosts={hosts ?? []}
          findings={findings ?? []}
          subdomains={subdomains ?? []}
          subdomainCount={subdomainCount ?? 0}
          scopeEntries={scopeEntries ?? []}
          scans={scans ?? []}
          screenshots={screenshots ?? []}
        />
      </div>
    </>
  );
}
