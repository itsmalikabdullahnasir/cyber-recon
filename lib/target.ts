// Shared target validation — mirrors the worker's app/validation.py.
// A value must be a domain name or a globally-routable IP before it is ever
// written to a scan row or sent to the worker.

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

export type TargetKind = "domain" | "ip";

function isPrivateV4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255)) return true;
  const [a, b, c] = parts.map(Number);
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||        // link-local incl. 169.254.169.254 metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    a >= 224 ||                         // multicast / reserved
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||           // 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1)
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||          // TEST-NET-2
    (a === 203 && b === 0 && c === 113)              // TEST-NET-3
  );
}

/** An IP as bytes, or null. Handles IPv4, IPv6 and "::" shorthand. */
export function ipBytes(ip: string): number[] | null {
  const v = ip.trim().toLowerCase();
  if (!v.includes(":")) {
    const parts = v.split(".");
    if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) return null;
    return parts.map(Number);
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const groups = (s: string) => (s ? s.split(":") : []);
  const head = groups(halves[0]), tail = groups(halves[1] ?? "");
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = [...head, ...Array<string>(halves.length === 1 ? 0 : missing).fill("0"), ...tail];
  if (!all.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return all.flatMap((g) => { const n = parseInt(g, 16); return [n >> 8, n & 255]; });
}

/** Global unicast (2000::/3) without the documentation, Teredo and 6to4 blocks. */
function isPublicV6(ip: string): boolean {
  const b = ipBytes(ip);
  if (!b || b.length !== 16 || (b[0] & 0xe0) !== 0x20) return false;
  if (b[0] === 0x20 && b[1] === 0x02) return false; // 6to4 wraps an IPv4 address
  if (b[0] === 0x20 && b[1] === 0x01 && ((b[2] === 0x0d && b[3] === 0xb8) || b[2] < 2)) return false; // docs, 2001::/23
  return true;
}

/** False for private, loopback, link-local, metadata, documentation and other special ranges. */
export function isPublicIp(ip: string): boolean {
  return ip.includes(":") ? isPublicV6(ip) : !isPrivateV4(ip);
}

/** One spelling per address or name: "2606:4700:0:0::1" and "bücher.example" as the worker writes them. */
function canonicalHost(host: string): string | null {
  try {
    return new URL(`http://${host}/`).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return null;
  }
}

/** People paste addresses from the browser: keep only the host of a URL or host:port. */
function stripUrl(raw: string): string {
  let v = raw.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0].replace(/^[^@]*@/, "");
  if (v.startsWith("[")) v = v.slice(1).split("]")[0];
  else if (/^[^:]+:\d{1,5}$/.test(v)) v = v.split(":")[0];
  return v;
}

export function parseTarget(raw: string): { kind: TargetKind; value: string } | null {
  if (typeof raw !== "string") return null;
  // "203.0.113.0/24" is a network, not the address before the slash.
  if (/^[^/]+\/\d{1,3}$/.test(raw.trim()) && ipBytes(raw.trim().split("/")[0])) return null;
  let value = stripUrl(raw).toLowerCase().replace(/\.$/, "");
  if (/[^\x00-\x7f]/.test(value)) value = canonicalHost(value) ?? "";
  if (!value || value.length > 253) return null;

  if (/^[0-9.]+$/.test(value)) {
    return isPrivateV4(value) ? null : { kind: "ip", value };
  }
  if (value.includes(":") && /^[0-9a-f:]+$/.test(value)) {
    return isPublicV6(value) ? { kind: "ip", value: canonicalHost(`[${value}]`) ?? value } : null;
  }

  const labels = value.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l)) || !TLD.test(labels[labels.length - 1])) {
    return null;
  }
  return { kind: "domain", value };
}
