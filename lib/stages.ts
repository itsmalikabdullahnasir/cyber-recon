// Pipeline stages in the order they run, with short names for the interface.
export const STAGE_ORDER = [
  "subfinder", "dnsx", "httpx", "fingerprint", "origin", "cve",
  "web_headers", "email_dns", "wayback", "subdomain_takeover",
  "nmap", "testssl", "dirs", "nuclei", "nikto", "exposure", "api_discovery",
];

export const STAGE_LABELS: Record<string, string> = {
  subfinder: "Subdomains",
  dnsx: "DNS resolve",
  httpx: "HTTP probe",
  fingerprint: "Fingerprint",
  origin: "Origin IP",
  cve: "CVE match",
  web_headers: "Headers & CORS",
  email_dns: "Email & DNS",
  wayback: "Archived URLs",
  subdomain_takeover: "Takeover",
  nmap: "Port scan",
  testssl: "TLS audit",
  dirs: "Dir brute",
  nuclei: "Vuln templates",
  nikto: "Nikto",
  exposure: "File exposure",
  api_discovery: "API surface",
};
