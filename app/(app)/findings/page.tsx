import { redirect } from "next/navigation";
import { FindingsWorkbench } from "@/components/FindingsWorkbench";
import { getUser } from "@/lib/supabase/user";

export default async function FindingsPage({ searchParams }: { searchParams: Promise<{ q?: string | string[] }> }) {
  const [user, { q }] = await Promise.all([getUser(), searchParams]);
  if (!user) redirect("/login");
  const search = (Array.isArray(q) ? q[0] : q) ?? "";
  // The key starts the list again when a link opens it with another search.
  return <FindingsWorkbench key={search} initialSearch={search} />;
}
