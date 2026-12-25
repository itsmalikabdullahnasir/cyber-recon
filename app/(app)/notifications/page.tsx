import { createClient } from "@/lib/supabase/server";
import { redirect } from "next/navigation";
import { NotificationsClient } from "@/components/NotificationsClient";
import { getUser } from "@/lib/supabase/user";

export const dynamic = "force-dynamic";

export default async function NotificationsPage() {
  const supabase = await createClient();
  const user = await getUser();
  if (!user) redirect("/login");

  const { data: notifications } = await supabase
    .from("notifications")
    .select("*")
    .eq("user_email", user.email ?? "")
    .order("created_at", { ascending: false })
    .limit(200);

  return <NotificationsClient userEmail={user.email ?? ""} initial={notifications ?? []} />;
}
