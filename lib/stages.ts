// Pipeline stages in the order they run, with short names for the interface.
// Keep this in step with MODULES / BUILTIN_PROFILES in
// worker/app/modules/registry.py — same ids, same execution order.
export const STAGE_ORDER = [
  "subfinder", "ctlogs", "dnsx", "httpx", "fingerprint", "origin", "cve",
  "web_headers", "well_known", "email_dns", "dns_zone", "wayback", "subdomain_takeover",
  "nmap", "testssl", "dirs", "nuclei", "nikto", "exposure", "api_discovery",
  "api_security", "open_redirect",
];

export const STAGE_LABELS: Record<string, string> = {
  subfinder: "Subdomains",
  ctlogs: "CT logs",
  dnsx: "DNS resolve",
  httpx: "HTTP probe",
  fingerprint: "Fingerprint",
  origin: "Origin IP",
  cve: "CVE match",
  web_headers: "Headers & CORS",
  well_known: "Well-known files",
  email_dns: "Email & DNS",
  dns_zone: "DNS zone",
  wayback: "Archived URLs",
  subdomain_takeover: "Takeover",
  nmap: "Port scan",
  testssl: "TLS audit",
  dirs: "Dir brute",
  nuclei: "Vuln templates",
  nikto: "Nikto",
  exposure: "File exposure",
  api_discovery: "API surface",
  api_security: "API security",
  open_redirect: "Open redirect",
};
