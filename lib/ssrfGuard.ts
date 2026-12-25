// Best-effort SSRF protection for server-side fetches of user-supplied URLs.
// Resolves the host and refuses private / loopback / link-local / CGNAT /
// cloud-metadata addresses, and re-validates every redirect hop. Node runtime
// only (uses node:dns / node:net), so routes that use this must export
// `runtime = "nodejs"`.

import dns from "node:dns/promises";
import net from "node:net";

function isPrivateIpv4(ip: string): boolean {
  const [a, b] = ip.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127) return true; // "this", 10/8, loopback
  if (a === 169 && b === 254) return true; // link-local incl. 169.254.169.254 metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 192 && b === 0) return true; // 192.0.0/24, 192.0.2/24
  if (a >= 224) return true; // multicast + reserved
  return false;
}

// Pull the embedded IPv4 out of an IPv4-mapped/compatible IPv6 address, in BOTH
// the dotted form (::ffff:169.254.169.254) and the hex form (::ffff:a9fe:a9fe).
// Node's net.isIPv6 accepts the hex form, so a guard that only matches the
// dotted form lets ::ffff:a9fe:a9fe (= 169.254.169.254, the cloud metadata IP)
// through — a real SSRF bypass.
function embeddedIpv4(ipv6: string): string | null {
  // Dotted tail, e.g. ::ffff:169.254.169.254 or ::169.254.169.254
  const dotted = ipv6.match(/:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted && net.isIPv4(dotted[1])) return dotted[1];
  // Hex tail that follows an ::ffff: (IPv4-mapped) or :: (IPv4-compatible) prefix.
  const m = ipv6.match(/^(?:::ffff:|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (m) {
    const hi = parseInt(m[1], 16);
    const lo = parseInt(m[2], 16);
    const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    if (net.isIPv4(v4)) return v4;
  }
  return null;
}

export function isPrivateIp(ipRaw: string): boolean {
  let ip = ipRaw.trim().toLowerCase();
  // Strip a zone id (fe80::1%eth0) before classifying.
  const pct = ip.indexOf("%");
  if (pct !== -1) ip = ip.slice(0, pct);

  if (net.isIPv4(ip)) return isPrivateIpv4(ip);

  if (net.isIPv6(ip)) {
    if (ip === "::1" || ip === "::") return true; // loopback / unspecified
    // Any IPv4 embedded in the v6 address must pass the v4 rules too.
    const v4 = embeddedIpv4(ip);
    if (v4) return isPrivateIpv4(v4);
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // ULA fc00::/7
    if (/^fe[89ab]/.test(ip)) return true; // link-local fe80::/10
    if (ip.startsWith("ff")) return true; // multicast ff00::/8
    return false;
  }
  return true; // unknown format → refuse
}

// Resolve the URL's host and throw if it (or any resolved IP) is internal.
export async function assertPublicUrl(raw: string): Promise<URL> {
  let u: URL;
  try {
    u = new URL(raw.startsWith("http") ? raw : `https://${raw}`);
  } catch {
    throw new Error("Invalid URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Only http(s) URLs are allowed");
  }
  const host = u.hostname.replace(/^\[|\]$/g, "");
  let ips: string[];
  if (net.isIP(host)) {
    ips = [host];
  } else {
    const records = await dns.lookup(host, { all: true }).catch(() => []);
    ips = records.map((r) => r.address);
  }
  if (!ips.length) throw new Error(`Could not resolve ${host}`);
  for (const ip of ips) {
    if (isPrivateIp(ip)) throw new Error(`Refused: ${host} resolves to a private/internal address`);
  }
  return u;
}

// Drop-in replacement for fetch() that validates the host and re-validates
// every redirect hop (so a 30x to an internal address is also blocked).
export async function safeFetch(raw: string, init: RequestInit = {}, maxRedirects = 4): Promise<Response> {
  let current = raw;
  for (let i = 0; i <= maxRedirects; i++) {
    const u = await assertPublicUrl(current);
    const res = await fetch(u, { ...init, redirect: "manual" });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return res;
      current = new URL(loc, u).toString();
      continue;
    }
    return res;
  }
  throw new Error("Too many redirects");
}
