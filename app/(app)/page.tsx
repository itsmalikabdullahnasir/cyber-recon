import { redirect } from "next/navigation";
import { DashboardClient } from "@/components/DashboardClient";
import { loadAttention } from "@/lib/attention";
import { loadDashboard } from "@/lib/dashboard";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

export default async function DashboardPage() {
  const [user, initial, attention] = await Promise.all([getUser(), loadDashboard(), createClient().then(loadAttention)]);
  if (!user) redirect("/login");
  return <DashboardClient initial={initial} initialAttention={attention} />;
}
