// Pipeline stages in the order they run, with short names for the interface.
export const STAGE_ORDER = [
  "subfinder", "dnsx", "httpx", "fingerprint", "origin", "cve",
  "nmap", "testssl", "dirs", "nuclei", "nikto",
];

export const STAGE_LABELS: Record<string, string> = {
  subfinder: "Subdomains",
  dnsx: "DNS resolve",
  httpx: "HTTP probe",
  fingerprint: "Fingerprint",
  origin: "Origin IP",
  cve: "CVE match",
  nmap: "Port scan",
  testssl: "TLS audit",
  dirs: "Dir brute",
  nuclei: "Vuln templates",
  nikto: "Nikto",
};
