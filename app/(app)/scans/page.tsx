import { redirect } from "next/navigation";
import { ScansClient } from "@/components/ScansClient";
import { loadDashboard } from "@/lib/dashboard";
import { getUser } from "@/lib/supabase/user";

export default async function ScansPage() {
  const [user, initial] = await Promise.all([getUser(), loadDashboard()]);
  if (!user) redirect("/login");
  return <ScansClient initial={initial} />;
}
