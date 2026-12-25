import { NextResponse } from "next/server";
import { requireMember } from "@/app/api/_lib/requireMember";

export const runtime = "nodejs";
export const maxDuration = 25;

const API_KEY = process.env.WHOISXML_API_KEY;
// Separate vendors need their own keys. Never send the WhoisXML key to a host
// that is not whoisxmlapi.com — a key sent to a third party is a leaked key.
const SCREENSHOT_API_TOKEN = process.env.SCREENSHOT_API_TOKEN;

async function fetchJSON(url: string) {
  const res = await fetch(url, { signal: AbortSignal.timeout(8000) }).catch((error: Error) => {
    // Never pass the message on: it can hold the address, and with it the key.
    throw new Error(error.name === "TimeoutError" ? "The lookup service did not answer in time. Try again in a moment." : "The lookup service could not be reached. Try again later.");
  });
  const text = await res.text();
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try { msg = JSON.parse(text).message || JSON.parse(text).error || msg; } catch {}
    throw new Error(msg);
  }
  try { return JSON.parse(text); } catch { return { raw: text }; }
}

export async function POST(request: Request) {
  const refused = await requireMember({ write: true });
  if (refused) return refused;

  try {
    const { service, target: rawTarget } = await request.json().catch(() => ({}));
    if (!service || !rawTarget) {
      return NextResponse.json({ error: "service and target required" }, { status: 400 });
    }
    if (typeof rawTarget !== "string" || typeof service !== "string") {
      return NextResponse.json({ error: "service and target must be strings" }, { status: 400 });
    }
    // Encode the user-supplied target exactly once so it can't inject extra query
    // parameters (e.g. "x&apiKey=attacker") or break out of the path segment.
    const target = encodeURIComponent(rawTarget.trim());
    if (!API_KEY) {
      return NextResponse.json({ error: "WHOISXML_API_KEY is not configured" }, { status: 503 });
    }

    let data: unknown;

    switch (service) {
      case "whois": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/whoisserver/WhoisService?domainName=${target}&apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "dns": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/dnsapi/info/${target}?apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "geo": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/ip-geolocation-api/json/${target}?apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "screenshot": {
        // screenshotapi.net is a DIFFERENT vendor; it needs its own token, never
        // the WhoisXML key. Without a dedicated token we refuse rather than leak.
        if (!SCREENSHOT_API_TOKEN) {
          return NextResponse.json(
            { error: "Screenshot service is not configured (SCREENSHOT_API_TOKEN)" },
            { status: 503 }
          );
        }
        data = await fetchJSON(
          `https://screenshotapi.net/api/v1/screenshot?token=${SCREENSHOT_API_TOKEN}&url=${target}&full_page=false&output=json&file_format=json&wait_for_event=load`
        );
        break;
      }
      case "ssl": {
        // Try v3 first (more widely available), fallback to v4
        try {
          data = await fetchJSON(
            `https://www.whoisxmlapi.com/ssl-certificate-api/api/analyze?domain=${target}&apiKey=${API_KEY}&outputFormat=json`
          );
        } catch {
          data = await fetchJSON(
            `https://ssl-certificate.whoisxmlapi.com/api/v4/?domain=${target}&apiKey=${API_KEY}&outputFormat=json`
          );
        }
        break;
      }
      case "reputation": {
        // Try with different parameter names
        try {
          data = await fetchJSON(
            `https://www.whoisxmlapi.com/domainReputationApi/api/v2?domainName=${target}&apiKey=${API_KEY}&outputFormat=json`
          );
        } catch {
          data = await fetchJSON(
            `https://domain-reputation.whoisxmlapi.com/api/v2/?domainName=${target}&apiKey=${API_KEY}&outputFormat=json`
          );
        }
        break;
      }
      case "categorization": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/websiteCategorizationApi/api/v3/?url=${target}&apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "availability": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/domain-availability-api/api/?domainName=${target}&apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "threat": {
        data = await fetchJSON(
          `https://www.whoisxmlapi.com/threat-intelligence-api/api/v2/?ip=${target}&apiKey=${API_KEY}&outputFormat=json`
        );
        break;
      }
      case "vpn": {
        data = await fetchJSON(
          `https://vpn-detection.whoisxmlapi.com/api/?apiKey=${API_KEY}&ip=${target}&outputFormat=json`
        );
        break;
      }
      case "netblocks": {
        data = await fetchJSON(
          `https://ipnetblocks.whoisxmlapi.com/api/?apiKey=${API_KEY}&ip=${target}&outputFormat=json`
        );
        break;
      }
      case "email": {
        data = await fetchJSON(
          `https://emailverification.whoisxmlapi.com/api/v3/?apiKey=${API_KEY}&email=${target}&outputFormat=json`
        );
        break;
      }
      default:
        return NextResponse.json({ error: `Unknown service: ${service}` }, { status: 400 });
    }

    return NextResponse.json({ data, service, target: rawTarget.trim() });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : "The lookup failed. Try again later.";
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
