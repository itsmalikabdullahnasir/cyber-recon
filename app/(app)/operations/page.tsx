import { redirect } from "next/navigation";
import { DeploymentHealth } from "@/components/DeploymentHealth";
import { OperationsClient } from "@/components/OperationsClient";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export default async function OperationsPage() {
  const supabase = await createClient();
  const [user, { data: health }, { data: quality }] = await Promise.all([
    getUser(),
    supabase.rpc("get_database_health"),
    supabase.rpc("get_findings_data_quality"),
  ]);
  if (!user) redirect("/login");

  return (
    <div className="flex flex-col gap-4">
      <OperationsClient />
      <DeploymentHealth health={health ?? null} quality={quality ?? null} />
    </div>
  );
}
