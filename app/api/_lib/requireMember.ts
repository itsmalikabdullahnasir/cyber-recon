import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

/**
 * For routes that use a server key or call out from the server, where the
 * database rules do not apply. Returns the answer to send when the caller may
 * not use the route, or null. `write` also keeps viewers out.
 */
export async function requireMember({ write = false } = {}) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  const { data: role, error } = await supabase.rpc("recon_role");
  if (error) return NextResponse.json({ error: "Could not check your role. Try again." }, { status: 503 });
  if (!role) return NextResponse.json({ error: "You are not on the team yet. Ask an admin to add you." }, { status: 403 });
  if (write && role === "viewer") return NextResponse.json({ error: "Your role can look but not run lookups." }, { status: 403 });
  return null;
}
