import { NextResponse } from "next/server";
import { RefusedUrlError, safeFetch } from "@/lib/ssrfGuard";
import { requireMember } from "@/app/api/_lib/requireMember";
import { parseTarget } from "@/lib/target";

export const runtime = "nodejs";
export const maxDuration = 20;

const WHOIS_KEY = process.env.WHOISXML_API_KEY;

async function fetchJSON(url: string) {
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000) }).catch((error: Error) => {
    // Never pass the message on: it can hold the address, and with it the key.
    throw new Error(error.name === "TimeoutError" ? "The lookup service did not answer in time. Try again in a moment." : "The lookup service could not be reached. Try again later.");
  });
  if (res.status === 401 || res.status === 403) throw new Error("The lookup service refused our key. Check it on the server.");
  if (res.status === 429) throw new Error("The lookup service is limiting us. Try again in a few minutes.");
  if (!res.ok) throw new Error(`The lookup service answered with an error (HTTP ${res.status}). Try again later.`);
  return res.json();
}

async function lookupBGP(ip: string) {
  const data = await fetchJSON(`https://ipinfo.io/${encodeURIComponent(ip)}/json`);
  return {
    ip: data.ip,
    hostname: data.hostname,
    city: data.city,
    region: data.region,
    country: data.country,
    loc: data.loc,
    org: data.org, // "AS15169 Google LLC"
    postal: data.postal,
    timezone: data.timezone,
  };
}

async function detectCDN(url: string) {
  const res = await safeFetch(url, {
    method: "HEAD",
    headers: { "User-Agent": "CyberRecon-Scanner/1.0" },
    timeoutMs: 8000,
  });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });

  const cdns: { name: string; evidence: string }[] = [];

  if (headers["cf-ray"] || headers["cf-cache-status"]) cdns.push({ name: "Cloudflare", evidence: "cf-ray header" });
  if (headers["x-amz-cf-id"] || headers["x-amz-cf-age"]) cdns.push({ name: "AWS CloudFront", evidence: "x-amz-cf-id header" });
  if (headers["x-cdn"]) cdns.push({ name: headers["x-cdn"], evidence: "x-cdn header" });
  if (headers["x-served-by"]?.includes("cache")) cdns.push({ name: "Fastly", evidence: "x-served-by cache" });
  if (headers["x-fastly-request-id"]) cdns.push({ name: "Fastly", evidence: "x-fastly-request-id" });
  if (headers["x-akamai"]) cdns.push({ name: "Akamai", evidence: "x-akamai header" });
  if (headers["server"]?.includes("cloudfront")) cdns.push({ name: "AWS CloudFront", evidence: "server: cloudfront" });
  if (headers["x-azure-ref"]) cdns.push({ name: "Azure CDN", evidence: "x-azure-ref header" });
  if (headers["x-msedge-ref"]) cdns.push({ name: "Azure Front Door", evidence: "x-msedge-ref" });
  if (headers["x-guploader-uploadid"]) cdns.push({ name: "Google Cloud", evidence: "gcloud header" });
  if (headers["via"]?.includes("varnish")) cdns.push({ name: "Varnish", evidence: "via: varnish" });
  if (headers["x-varnish"]) cdns.push({ name: "Varnish", evidence: "x-varnish header" });

  return {
    server: headers["server"] || null,
    poweredBy: headers["x-powered-by"] || null,
    cdns,
    headers,
  };
}

const lookupNetblocks = (ip: string) =>
  fetchJSON(`https://www.whoisxmlapi.com/ipnetblocks/api/?apiKey=${WHOIS_KEY}&ip=${encodeURIComponent(ip)}&outputFormat=json`);

const lookupDomainHistory = (domain: string) =>
  fetchJSON(`https://www.whoisxmlapi.com/whoisserver/WhoisService?domainName=${encodeURIComponent(domain)}&apiKey=${WHOIS_KEY}&outputFormat=json&mode=history`);

/** What each lookup needs: an address, a name, or anything that can be opened in a browser. */
const SERVICES = {
  bgp: { needs: "ip", run: lookupBGP },
  cdn: { needs: "url", run: detectCDN },
  netblocks: { needs: "ip", run: lookupNetblocks, key: true },
  history: { needs: "domain", run: lookupDomainHistory, key: true },
} as const;

const bad = (error: string, status = 400) => NextResponse.json({ error }, { status });

export async function POST(request: Request) {
  const refused = await requireMember({ write: true });
  if (refused) return refused;

  const body = await request.json().catch(() => null) as { service?: unknown; target?: unknown } | null;
  const { service, target } = body ?? {};
  if (typeof service !== "string" || typeof target !== "string" || !target.trim()) return bad("Enter an address first.");
  if (!Object.hasOwn(SERVICES, service)) return bad(`Unknown service: ${service}`);
  const lookup = SERVICES[service as keyof typeof SERVICES];
  if ("key" in lookup && !WHOIS_KEY) return bad("This lookup needs WHOISXML_API_KEY to be set on the server.", 503);

  let value = target.trim();
  if (lookup.needs !== "url") {
    const parsed = parseTarget(value);
    if (parsed?.kind !== lookup.needs) {
      return bad(lookup.needs === "ip" ? "Enter a public IP address, like 203.0.113.10." : "Enter a domain, like example.com.");
    }
    value = parsed.value;
  }

  try {
    return NextResponse.json({ data: await lookup.run(value), service, target: value });
  } catch (error) {
    return bad(error instanceof Error ? error.message : "The lookup failed. Try again later.", error instanceof RefusedUrlError ? 400 : 502);
  }
}
