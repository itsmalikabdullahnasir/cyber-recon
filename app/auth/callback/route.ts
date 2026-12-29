import { createClient } from "@/lib/supabase/server";
import type { EmailOtpType } from "@supabase/supabase-js";
import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const { searchParams, origin } = new URL(request.url);
  const code = searchParams.get("code");
  // The recovery/confirmation email can arrive two ways. A PKCE link carries a `code`
  // and only works in the browser that asked for it (the verifier is stored there). A
  // `token_hash` link carries the token itself, so it also works when the email is opened
  // on another device -- the cross-device case. We accept both; the email template decides
  // which one is sent ({{ .ConfirmationURL }} -> code, {{ .TokenHash }} -> token_hash).
  const tokenHash = searchParams.get("token_hash");
  const type = searchParams.get("type") as EmailOtpType | null;

  if (code) {
    const supabase = await createClient();
    await supabase.auth.exchangeCodeForSession(code);
  } else if (tokenHash && type) {
    const supabase = await createClient();
    await supabase.auth.verifyOtp({ type, token_hash: tokenHash });
  }

  // `next` lets a flow land somewhere other than the dashboard (the password-reset
  // email points here with next=/reset-password). Only same-site relative paths are
  // honoured, so the parameter cannot be used as an open redirect.
  const next = searchParams.get("next");
  const safeNext = next && next.startsWith("/") && !next.startsWith("//") ? next : "/";
  return NextResponse.redirect(`${origin}${safeNext}`);
}
