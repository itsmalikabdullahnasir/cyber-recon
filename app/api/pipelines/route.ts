import { NextResponse } from "next/server";
import { databaseError, readProfile } from "@/app/api/_lib/modules";
import { createClient } from "@/lib/supabase/server";

export const runtime = "nodejs";

// GET /api/pipelines -> list the saved custom workflows.
export async function GET() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });

  const { data, error } = await supabase
    .from("pipeline_profiles")
    .select("*")
    .order("created_at", { ascending: false });
  if (error) return databaseError(error);
  return NextResponse.json({ profiles: data ?? [] });
}

// POST /api/pipelines -> save a new workflow.
// Body: { name, description?, modules: [{ id, enabled, config? }] }
export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  const { fields, error: problem } = readProfile(body, true);
  if (!fields) return NextResponse.json({ error: problem }, { status: 400 });

  const { data, error } = await supabase.from("pipeline_profiles").insert(fields).select("*").single();
  if (error) return databaseError(error);
  return NextResponse.json({ profile: data }, { status: 201 });
}
