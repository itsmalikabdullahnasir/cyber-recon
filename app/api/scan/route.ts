import { NextResponse } from "next/server";
import { assertPublicUrl, safeFetch } from "@/lib/ssrfGuard";
import { createClient } from "@/lib/supabase/server";
import { analyzeCookies, checkCors, checkSecurityHeaders, detectWaf, parseHsts, PROBE_ORIGIN, readCertificate } from "@/lib/checks/web";

export const runtime = "nodejs";

const AGENT = { "User-Agent": "CyberRecon-Scanner/1.0" };

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  }

  try {
    const { url, test } = (await request.json()) as { url?: unknown; test?: string };
    if (typeof url !== "string" || !url.trim()) return NextResponse.json({ error: "URL required" }, { status: 400 });
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    const wants = (name: string) => !test || test === name;

    const res = await safeFetch(target, {
      method: "GET",
      headers: wants("cors") ? { ...AGENT, Origin: PROBE_ORIGIN } : AGENT,
      signal: AbortSignal.timeout(10000),
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => { headers[key.toLowerCase()] = headers[key.toLowerCase()] ? `${headers[key.toLowerCase()]}, ${value}` : value; });

    const results: Record<string, unknown> = { status: res.status, url: target };
    if (wants("headers")) results.headers = checkSecurityHeaders(headers);
    if (wants("cors")) results.cors = checkCors(headers);
    if (wants("waf")) results.waf = detectWaf(headers, res.status, await res.text().catch(() => ""));
    if (wants("cookies")) results.cookies = analyzeCookies(res.headers.getSetCookie?.() ?? []);

    if (wants("methods")) {
      try {
        const options = await safeFetch(target, { method: "OPTIONS", headers: AGENT, signal: AbortSignal.timeout(5000) });
        const allowed = (options.headers.get("allow") ?? "").split(",").map((m) => m.trim().toUpperCase()).filter(Boolean);
        results.methods = {
          allowed, hasPut: allowed.includes("PUT"), hasDelete: allowed.includes("DELETE"),
          hasPatch: allowed.includes("PATCH"), hasTrace: allowed.includes("TRACE"),
        };
      } catch {
        results.methods = { allowed: [], error: "The server did not answer an OPTIONS request" };
      }
    }

    if (wants("tls")) {
      const hsts = parseHsts(headers["strict-transport-security"]);
      const address = await assertPublicUrl(target);
      results.tls = address.protocol === "https:"
        ? { ...hsts, ...(await readCertificate(address.hostname, Number(address.port) || 443).catch((error: Error) => ({ error: error.message }))) }
        : { ...hsts, error: "This address uses plain HTTP" };
    }

    return NextResponse.json(results);
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Scan failed" }, { status: 500 });
  }
}
