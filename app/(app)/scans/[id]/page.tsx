import { redirect, notFound } from "next/navigation";
import { ScanHistoryClient, type ScanLog, type ScanWithTarget } from "@/components/ScanHistoryClient";
import { Card, CardHeader } from "@/components/ui/Card";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

const NOT_A_UUID = "22P02";

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await getUser();
  if (!user) redirect("/login");
  const supabase = await createClient();
  const [{ data: scan, error }, logs] = await Promise.all([
    supabase.from("scans").select("*, targets(name)").eq("id", id).maybeSingle(),
    supabase.from("scan_logs").select("*").eq("scan_id", id).order("created_at", { ascending: false }).limit(1000),
  ]);
  if (error && error.code !== NOT_A_UUID) {
    return <Card><CardHeader as="h1" icon="scan" title="The scan could not be loaded" sub={`Reload the page to try again. The database said: ${error.message}`} /></Card>;
  }
  if (!scan) notFound();
  return <ScanHistoryClient key={scan.id} scan={scan as ScanWithTarget} logs={(logs.data ?? []) as ScanLog[]} logError={logs.error?.message} />;
}
