import { NextResponse } from "next/server";
import { RefusedUrlError, safeFetch } from "@/lib/ssrfGuard";
import { requireMember } from "@/app/api/_lib/requireMember";
import { analyzeCookies, checkCors, checkSecurityHeaders, detectWaf, parseHsts, PROBE_ORIGIN, readCertificate } from "@/lib/checks/web";

export const runtime = "nodejs";
export const maxDuration = 25;

const AGENT = { "User-Agent": "CyberRecon-Scanner/1.0" };

export async function POST(request: Request) {
  const refused = await requireMember({ write: true });
  if (refused) return refused;

  try {
    const { url, test } = (await request.json()) as { url?: unknown; test?: string };
    if (typeof url !== "string" || !url.trim()) return NextResponse.json({ error: "URL required" }, { status: 400 });
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    const wants = (name: string) => !test || test === name;

    // A broken certificate is one of the things to report, so it must not end the check.
    const res = await safeFetch(target, {
      headers: wants("cors") ? { ...AGENT, Origin: PROBE_ORIGIN } : AGENT,
      maxBody: wants("waf") ? 32_768 : 0,
      allowBadCertificate: true,
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => { headers[key] = headers[key] ? `${headers[key]}, ${value}` : value; });

    const results: Record<string, unknown> = { status: res.status, url: res.url.href };
    if (wants("headers")) results.headers = checkSecurityHeaders(headers);
    if (wants("cors")) results.cors = checkCors(headers);
    if (wants("waf")) results.waf = detectWaf(headers, res.status, res.body);
    if (wants("cookies")) results.cookies = analyzeCookies(res.headers.getSetCookie());

    if (wants("methods")) {
      try {
        const options = await safeFetch(target, { method: "OPTIONS", headers: AGENT, timeoutMs: 5000, allowBadCertificate: true });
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
      // Both halves describe the page the headers came from, after any redirect.
      const { url: page, ip } = res;
      results.tls = page.protocol === "https:"
        ? { ...hsts, ...(await readCertificate(ip, page.hostname.replace(/^\[|\]$/g, ""), Number(page.port) || 443).catch((error: Error) => ({ error: error.message }))) }
        : { ...hsts, error: "The page is served over plain HTTP" };
    }

    return NextResponse.json(results);
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "The check failed. Try again in a moment." },
      { status: error instanceof RefusedUrlError ? 400 : 502 },
    );
  }
}
