import { redirect, notFound } from "next/navigation";
import { COLUMNS } from "@/components/findings/queries";
import type { FindingRow } from "@/components/findings/types";
import { HostDetailClient } from "@/components/HostDetailClient";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export default async function HostDetailPage({ params }: { params: Promise<{ id: string; hostId: string }> }) {
  const { id, hostId } = await params;
  if (!(await getUser())) redirect("/login");
  const supabase = await createClient();
  const [{ data: host }, { data: target }] = await Promise.all([
    supabase.from("hosts").select("*").eq("id", hostId).eq("target_id", id).maybeSingle(),
    supabase.from("targets").select("id, name, domain").eq("id", id).maybeSingle(),
  ]);
  if (!host || !target) notFound();

  // Asked by address, not "the first 100 names of the target": this host's names could be missing from those.
  const pointsHere = [`ip.eq."${host.ip}"`, `resolved_ips.cs.{${host.ip}}`, ...(host.hostname ? [`name.eq."${host.hostname}"`] : [])].join(",");
  const [{ data: findings }, { data: history }, { data: names }, { data: scans }] = await Promise.all([
    supabase.from("findings").select(COLUMNS).eq("host_id", hostId).order("severity", { ascending: false }).order("created_at", { ascending: false }).limit(1000),
    supabase.from("host_history").select("*").eq("host_id", hostId).order("captured_at", { ascending: false }).limit(50),
    supabase.from("subdomains").select("*").eq("target_id", id).or(pointsHere).order("name").limit(500),
    supabase.from("scans").select("*").eq("target_id", id).order("created_at", { ascending: false }).limit(5),
  ]);

  return (
    <HostDetailClient
      host={host}
      target={target}
      findings={(findings ?? []) as FindingRow[]}
      history={history ?? []}
      names={names ?? []}
      scans={scans ?? []}
    />
  );
}
