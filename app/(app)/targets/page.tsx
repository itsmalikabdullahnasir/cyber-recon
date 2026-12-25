import { redirect } from "next/navigation";
import { TargetsClient } from "@/components/TargetsClient";
import { loadDashboard } from "@/lib/dashboard";
import { getUser } from "@/lib/supabase/user";

export default async function TargetsPage() {
  const [user, initial] = await Promise.all([getUser(), loadDashboard()]);
  if (!user) redirect("/login");
  return <TargetsClient initial={initial} />;
}
