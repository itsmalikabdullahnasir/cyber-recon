import net from "node:net";
import tls from "node:tls";

type Headers = Record<string, string>;

/** An origin no real site would list, so seeing it echoed back means "any site is allowed". */
export const PROBE_ORIGIN = "https://cors-check.example";

/** True when a CSP really limits who may frame the page: "*" and bare schemes allow everyone. */
function limitsFraming(csp: string) {
  const sources = csp.match(/(?:^|[;,])\s*frame-ancestors\s+([^;,]+)/i)?.[1].trim().toLowerCase().split(/\s+/);
  return !!sources && !sources.some((source) => ["*", "http:", "https:"].includes(source));
}

export function checkSecurityHeaders(headers: Headers) {
  const csp = headers["content-security-policy"] ?? "";
  return [
    { name: "Strict-Transport-Security", good: parseHsts(headers["strict-transport-security"]).hsts, desc: "Forces HTTPS" },
    { name: "Content-Security-Policy", good: !!csp, desc: "Limits what scripts can run" },
    { name: "X-Content-Type-Options", good: headers["x-content-type-options"]?.trim().toLowerCase() === "nosniff", desc: "Stops MIME sniffing" },
    // frame-ancestors is the modern replacement for X-Frame-Options.
    { name: "Clickjacking protection", good: /^(deny|sameorigin)$/i.test(headers["x-frame-options"]?.trim() ?? "") || limitsFraming(csp), desc: "X-Frame-Options or frame-ancestors" },
    { name: "Referrer-Policy", good: !!headers["referrer-policy"], desc: "Limits leaked URLs" },
    { name: "Permissions-Policy", good: !!headers["permissions-policy"], desc: "Limits camera, location, etc." },
  ];
}

/** Reads the answer to a request that was sent with `Origin: PROBE_ORIGIN`. */
export function checkCors(headers: Headers) {
  const acao = headers["access-control-allow-origin"] ?? null;
  const acac = headers["access-control-allow-credentials"] ?? null;
  if (!acao) return { status: "none", issues: [] as string[], acao, acac };
  const withCredentials = acac?.toLowerCase() === "true";
  const issues: string[] = [];
  if (acao === PROBE_ORIGIN) {
    issues.push(withCredentials
      ? "Any website can read this site's responses as the signed-in visitor (origin echoed back, credentials allowed)"
      : "Any website is allowed: the server echoes back whatever origin asks");
  } else if (acao === "null") {
    issues.push('The "null" origin is allowed, which sandboxed pages can use');
  } else if (acao === "*" && withCredentials) {
    issues.push("Wildcard with credentials: browsers block this, but the setup is a mistake");
  }
  return { status: issues.length ? "vulnerable" : "safe", issues, acao, acac };
}

const WAFS: { name: string; test: (h: Headers) => boolean }[] = [
  { name: "Cloudflare", test: (h) => !!h["cf-ray"] || /cloudflare/i.test(h.server ?? "") },
  { name: "AWS WAF", test: (h) => !!h["x-amzn-waf-action"] || /awswaf|aws-waf/i.test(h["set-cookie"] ?? "") },
  { name: "Akamai", test: (h) => /akamai/i.test(h.server ?? "") || Object.keys(h).some((k) => k.startsWith("x-akamai")) },
  { name: "Sucuri", test: (h) => !!h["x-sucuri-id"] || /sucuri/i.test(h.server ?? "") },
  { name: "Imperva", test: (h) => !!h["x-iinfo"] || /incap_ses|visid_incap/i.test(h["set-cookie"] ?? "") || /imperva|incapsula/i.test(h["x-cdn"] ?? "") },
  { name: "Barracuda", test: (h) => /barra_counter_session/i.test(h["set-cookie"] ?? "") },
  { name: "FortiWeb", test: (h) => /fortiwafsid/i.test(h["set-cookie"] ?? "") || /fortiweb/i.test(h.server ?? "") },
  { name: "F5 BIG-IP", test: (h) => /(^|[\s,;])(bigipserver|ts[0-9a-f]{8})/i.test(h["set-cookie"] ?? "") || /big-?ip/i.test(h.server ?? "") },
  { name: "NetScaler", test: (h) => /(citrix_ns_id|nsc_)/i.test(h["set-cookie"] ?? "") },
  { name: "ModSecurity", test: (h) => /mod_security|modsecurity/i.test(h.server ?? "") },
];

/** Only headers and cookies are used: words in a page's text say nothing about its firewall. */
export function detectWaf(headers: Headers, status: number, body: string) {
  const found = WAFS.filter((waf) => waf.test(headers)).map(({ name }) => ({ name, confidence: "high" }));
  if (!found.length && [403, 406, 429, 503].includes(status) && /access denied|request blocked|security (check|challenge)/i.test(body.slice(0, 20_000))) {
    found.push({ name: "Unknown firewall (block page)", confidence: "medium" });
  }
  return found;
}

export function analyzeCookies(setCookies: string[]) {
  return setCookies.map((cookie) => {
    const [pair, ...rest] = cookie.split(";").map((part) => part.trim());
    const flags = rest.map((flag) => flag.toLowerCase());
    const samesite = flags.find((flag) => flag.startsWith("samesite="))?.split("=")[1] ?? null;
    const secure = flags.includes("secure");
    const httponly = flags.includes("httponly");
    return {
      name: pair?.split("=")[0], secure, httponly, samesite: samesite ?? "not set",
      issues: [
        secure ? null : "Missing Secure flag",
        httponly ? null : "Missing HttpOnly flag",
        samesite ? null : "Missing SameSite attribute",
        samesite === "none" && !secure ? "SameSite=None needs Secure" : null,
      ].filter(Boolean) as string[],
    };
  });
}

export function parseHsts(value: string | undefined) {
  if (!value) return { hsts: false, maxAge: null, includeSubDomains: false, preload: false };
  const maxAge = value.match(/max-age\s*=\s*"?(\d+)/i)?.[1] ?? null;
  return {
    // max-age=0 switches HSTS off again, and without a max-age browsers ignore the header.
    hsts: Number(maxAge) > 0,
    maxAge,
    includeSubDomains: /includesubdomains/i.test(value),
    preload: /preload/i.test(value),
  };
}

export type Certificate = {
  version: string | null; cipher: string | null; trusted: boolean; problem: string | null;
  subject: string | null; issuer: string | null; expires: string | null; daysLeft: number | null;
};

/** Connects once to the address the caller has checked, and reports what was negotiated for this host name. */
export function readCertificate(ip: string, host: string, port = 443, timeoutMs = 6000): Promise<Certificate> {
  const first = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value) ?? null;
  return new Promise((resolve, reject) => {
    // Bad certificates are what this looks for, so they must not end the connection.
    const socket = tls.connect({ host: ip, port, servername: net.isIP(host) ? "" : host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const cert = socket.getPeerCertificate();
      const expires = cert?.valid_to ? new Date(cert.valid_to) : null;
      resolve({
        version: socket.getProtocol(), cipher: socket.getCipher()?.standardName ?? null,
        trusted: socket.authorized, problem: socket.authorized ? null : String(socket.authorizationError ?? "Not trusted"),
        subject: first(cert?.subject?.CN), issuer: first(cert?.issuer?.O) ?? first(cert?.issuer?.CN),
        expires: expires?.toISOString() ?? null,
        daysLeft: expires ? Math.floor((expires.getTime() - Date.now()) / 86_400_000) : null,
      });
      socket.end();
    });
    socket.once("timeout", () => socket.destroy(new Error("TLS connection timed out")));
    socket.once("error", reject);
  });
}
