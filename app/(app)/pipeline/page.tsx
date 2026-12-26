import { redirect } from "next/navigation";
import { getUser } from "@/lib/supabase/user";
import { PipelineBuilder } from "@/components/PipelineBuilder";

export const dynamic = "force-dynamic";

export default async function PipelinePage({ searchParams }: { searchParams: Promise<{ [key: string]: string | string[] | undefined }> }) {
  const user = await getUser();
  if (!user) redirect("/login");

  const { edit } = await searchParams;
  return <PipelineBuilder edit={typeof edit === "string" ? edit : undefined} />;
}
