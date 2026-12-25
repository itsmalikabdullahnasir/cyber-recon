import { redirect } from "next/navigation";
import { NewTargetForm } from "@/components/NewTargetForm";
import { getUser } from "@/lib/supabase/user";

export default async function NewTargetPage() {
  if (!(await getUser())) redirect("/login");
  return <NewTargetForm />;
}
