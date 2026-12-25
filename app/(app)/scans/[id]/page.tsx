import { redirect, notFound } from "next/navigation";
import { ScanHistoryClient } from "@/components/ScanHistoryClient";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export default async function ScanHistoryPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await getUser();
  if (!user) redirect("/login");
  const supabase = await createClient();
  const { data, error } = await supabase.rpc("get_scan_history", { p_scan_id: id });
  if (error) {
    return (
      <div className="card p-5 text-sm text-danger">
        Could not load scan history: {error.message}. Apply migration 20261108001300_scan_observability_permissions.sql.
      </div>
    );
  }
  const scan = (data as Array<Record<string, unknown>> | null)?.[0];
  if (!scan) notFound();
  return <ScanHistoryClient scan={scan} />;
}
