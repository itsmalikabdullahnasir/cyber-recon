import { redirect } from "next/navigation";
import { NewTargetForm } from "@/components/NewTargetForm";
import { TopNav } from "@/components/TopNav";
import { createClient } from "@/lib/supabase/server";

export default async function NewTargetPage() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");
  return (
    <>
      <TopNav userEmail={user.email ?? ""} />
      <NewTargetForm />
    </>
  );
}
