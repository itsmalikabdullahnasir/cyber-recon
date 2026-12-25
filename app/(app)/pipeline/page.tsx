import { redirect } from "next/navigation";
import { getUser } from "@/lib/supabase/user";
import { PipelineBuilder } from "@/components/PipelineBuilder";

export const dynamic = "force-dynamic";

export default async function PipelinePage() {
  const user = await getUser();
  if (!user) redirect("/login");

  return <PipelineBuilder />;
}
