import { redirect } from "next/navigation";
import { FindingsWorkbench } from "@/components/FindingsWorkbench";
import { getUser } from "@/lib/supabase/user";

export default async function FindingsPage() {
  if (!(await getUser())) redirect("/login");
  return <FindingsWorkbench />;
}
