import { redirect } from "next/navigation";
import { DeploymentHealth } from "@/components/DeploymentHealth";
import { OperationsClient } from "@/components/OperationsClient";
import { ServerAlarms, type WorkerStatusRow } from "@/components/ServerAlarms";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export default async function OperationsPage() {
  const supabase = await createClient();
  const [user, status, health, quality] = await Promise.all([
    getUser(),
    supabase.rpc("get_worker_status"),
    supabase.rpc("get_database_health"),
    supabase.rpc("get_findings_data_quality"),
  ]);
  if (!user) redirect("/login");

  return (
    <div className="flex flex-col gap-4">
      <ServerAlarms status={(status.data as WorkerStatusRow | null) ?? null} error={status.error?.message ?? null} />
      <OperationsClient />
      <DeploymentHealth health={health.data ?? null} quality={quality.data ?? null} />
    </div>
  );
}
