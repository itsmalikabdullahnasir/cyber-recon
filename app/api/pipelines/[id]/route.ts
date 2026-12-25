import { NextResponse } from "next/server";
import { databaseError, isUuid, readProfile } from "@/app/api/_lib/modules";
import { createClient } from "@/lib/supabase/server";

export const runtime = "nodejs";

const gone = () => NextResponse.json({ error: "This workflow does not exist any more. Someone may have deleted it." }, { status: 404 });

// PATCH /api/pipelines/:id -> update name / description / modules.
// (Next 16 passes route params as a Promise, hence `await params`.)
export async function PATCH(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  if (!isUuid(id)) return gone();

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  const { fields, error: problem } = readProfile(body, false);
  if (!fields) return NextResponse.json({ error: problem }, { status: 400 });

  const { data, error } = await supabase
    .from("pipeline_profiles")
    .update({ ...fields, updated_at: new Date().toISOString() })
    .eq("id", id)
    .select("*")
    .maybeSingle();
  if (error) return databaseError(error);
  if (!data) return gone();
  return NextResponse.json({ profile: data });
}

// DELETE /api/pipelines/:id -> remove a saved workflow.
export async function DELETE(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  if (!isUuid(id)) return gone();

  const { data, error } = await supabase.from("pipeline_profiles").delete().eq("id", id).select("id");
  if (error) return databaseError(error);
  if (!data?.length) return gone();
  return NextResponse.json({ ok: true });
}
