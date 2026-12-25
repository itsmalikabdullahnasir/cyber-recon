import { NextResponse } from "next/server";
import { requireMember } from "@/app/api/_lib/requireMember";
import { parseTarget } from "@/lib/target";

export const runtime = "nodejs";
export const maxDuration = 30;

const SHODAN_API_KEY = process.env.SHODAN_API_KEY;

type Service = { port: number; protocol: string; product: string; version: string; banner: string };

/** Only the fields this route reads. Shodan leaves out what it does not know. */
interface ShodanHost {
  ports?: number[]; vulns?: string[]; hostnames?: string[]; os?: string | null;
  country_name?: string; city?: string; isp?: string; org?: string; last_update?: string;
  data?: { port: number; transport?: string; product?: string; version?: string; data?: string }[];
}
interface InternetDbHost { ports?: number[]; vulns?: string[]; cpes?: string[]; hostnames?: string[] }

interface NvdMetric { cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }
interface NvdItem {
  cve: {
    id: string; published?: string;
    descriptions?: { lang: string; value: string }[]; references?: { url: string }[];
    metrics?: { cvssMetricV31?: NvdMetric[]; cvssMetricV30?: NvdMetric[]; cvssMetricV2?: NvdMetric[] };
  };
}

async function askShodan(ip: string): Promise<ShodanHost> {
  if (!SHODAN_API_KEY) throw new Error("SHODAN_API_KEY is not set on the server");
  const res = await fetch(`https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${SHODAN_API_KEY}`, { signal: AbortSignal.timeout(8000) })
    .catch(() => { throw new Error("Shodan did not answer. Try again in a moment."); }); // The original message can hold the key.
  if (!res.ok) {
    const answer = await res.json().catch(() => ({})) as { error?: string };
    throw new Error(answer.error || `Shodan answered with an error (HTTP ${res.status})`);
  }
  return res.json();
}

async function askInternetDb(ip: string): Promise<InternetDbHost> {
  const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`InternetDB returned ${res.status}`);
  return res.json();
}

async function searchNVD(keyword: string, signal: AbortSignal) {
  const res = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=5`, { signal });
  if (!res.ok) return [];
  const { vulnerabilities = [] } = await res.json() as { vulnerabilities?: NvdItem[] };
  return vulnerabilities.map(({ cve }) => {
    const metrics = (cve.metrics?.cvssMetricV31 ?? cve.metrics?.cvssMetricV30 ?? cve.metrics?.cvssMetricV2)?.[0]?.cvssData;
    return {
      id: cve.id,
      description: cve.descriptions?.find((d) => d.lang === "en")?.value ?? "",
      cvss: metrics?.baseScore ?? null,
      severity: metrics?.baseSeverity ?? null,
      vector: metrics?.vectorString ?? null,
      published: cve.published ?? "",
      references: (cve.references ?? []).slice(0, 3).map((r) => r.url),
    };
  });
}

/** Extra detail with its own time limit, so a slow NVD never costs the Shodan answer. */
async function lookupCVEs(services: Service[]) {
  const queries = [...new Set(services.filter((s) => s.product && s.product !== "unknown").map((s) => (s.version ? `${s.product} ${s.version}` : s.product)))].slice(0, 2);
  const budget = AbortSignal.timeout(10_000);
  const results: Record<string, Awaited<ReturnType<typeof searchNVD>>> = {};
  await Promise.all(queries.map(async (query) => {
    const cves = await searchNVD(query, budget).catch(() => []);
    if (cves.length) results[query] = cves;
  }));
  return results;
}

export async function POST(request: Request) {
  const refused = await requireMember({ write: true });
  if (refused) return refused;

  const body = await request.json().catch(() => null) as { ip?: unknown; skipCVE?: boolean } | null;
  const target = typeof body?.ip === "string" ? parseTarget(body.ip) : null;
  if (target?.kind !== "ip") {
    return NextResponse.json({ error: "Enter a public IPv4 or IPv6 address, like 203.0.113.10." }, { status: 400 });
  }
  const ip = target.value;

  // The full Shodan API first, then the free InternetDB, which only knows ports, CPEs and CVEs.
  let host: ShodanHost & InternetDbHost;
  let source = "shodan";
  try {
    host = await askShodan(ip);
  } catch (shodanError) {
    try {
      host = await askInternetDb(ip);
      source = "internetdb";
    } catch {
      return NextResponse.json({ error: shodanError instanceof Error ? shodanError.message : "The Shodan lookup failed. Try again later." }, { status: 502 });
    }
  }

  const ports = host.ports ?? [];
  const services: Service[] = source === "internetdb"
    ? ports.map((port) => ({ port, protocol: "tcp", product: "", version: "", banner: "" }))
    : (host.data ?? []).map((s) => ({
      port: s.port, protocol: s.transport || "tcp", product: s.product || "", version: s.version || "", banner: (s.data || "").slice(0, 200),
    }));

  return NextResponse.json({
    ip,
    hostname: host.hostnames?.[0] ?? "",
    os: typeof host.os === "string" ? host.os : null,
    country: host.country_name || null,
    city: host.city || null,
    isp: host.isp || null,
    organization: host.org || null,
    ports,
    services,
    vulnerabilities: host.vulns ?? [],
    // Software identifiers, not vulnerabilities.
    cpes: host.cpes ?? [],
    techCVEs: body?.skipCVE ? {} : await lookupCVEs(services),
    lastUpdate: host.last_update ?? null,
    source,
  });
}
