import { redirect, notFound } from "next/navigation";
import { attentionQuery } from "@/components/findings/queries";
import type { FindingRow } from "@/components/findings/types";
import { ScopeBanner } from "@/components/ScopeBanner";
import { TargetDetailClient } from "@/components/TargetDetailClient";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";
import type { AssetEvent, TargetStats } from "@/lib/types";

/** Loads what the overview shows. The other tabs load their own rows, page by page. */
export default async function TargetDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const [user, { data: target }, { data: stats }, names, { data: scans }, { data: screenshots }, { data: events }, attention, { data: firstHost }] = await Promise.all([
    getUser(),
    supabase.from("targets").select("*").eq("id", id).maybeSingle(),
    supabase.rpc("get_target_stats", { p_target_id: id }),
    supabase.from("subdomains").select("id", { count: "exact", head: true }).eq("target_id", id),
    supabase.from("scans").select("*").eq("target_id", id).order("created_at", { ascending: false }).limit(10),
    supabase.from("web_screenshots").select("*").eq("target_id", id).order("captured_at", { ascending: false }).limit(12),
    supabase.from("asset_events").select("*").eq("target_id", id).order("id", { ascending: false }).limit(6),
    attentionQuery(supabase, id, "exact").order("severity", { ascending: false }).order("cvss", { ascending: false, nullsFirst: false }).order("id").limit(5),
    supabase.from("hosts").select("ip").eq("target_id", id).order("risk_score", { ascending: false, nullsFirst: false }).order("id").limit(1),
  ]);
  if (!user) redirect("/login");
  if (!target) notFound();

  return (
    <div className="flex flex-col gap-4">
      <ScopeBanner scope={target.scope} />
      <TargetDetailClient
        key={target.id}
        target={target}
        firstIp={firstHost?.[0]?.ip ?? ""}
        data={{
          stats: (stats as TargetStats[] | null)?.[0] ?? null,
          names: names.count ?? 0,
          scans: scans ?? [],
          screenshots: screenshots ?? [],
          events: (events ?? []) as AssetEvent[],
          attention: attention.error ? null : { rows: (attention.data ?? []) as FindingRow[], total: attention.count ?? 0 },
        }}
      />
    </div>
  );
}
