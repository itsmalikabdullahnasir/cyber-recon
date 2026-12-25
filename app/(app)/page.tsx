import { redirect } from "next/navigation";
import { DashboardClient } from "@/components/DashboardClient";
import { loadDashboard } from "@/lib/dashboard";
import { getUser } from "@/lib/supabase/user";

export default async function DashboardPage() {
  const [user, initial] = await Promise.all([getUser(), loadDashboard()]);
  if (!user) redirect("/login");
  return <DashboardClient initial={initial} />;
}
