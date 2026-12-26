import type { IconName } from "@/components/ui/Icon";

// Pipeline stages in the order they run, with short names for the interface.
// Keep this in step with MODULES / BUILTIN_PROFILES in
// worker/app/modules/registry.py: same ids, same execution order.
export const STAGE_ORDER = [
  "subfinder", "ctlogs", "dnsx", "httpx", "fingerprint", "tls_cert", "js_surface", "origin", "cve",
  "web_headers", "well_known", "email_dns", "wayback", "subdomain_takeover",
  "dns_zone", "ipv6", "nmap", "service_exposure", "testssl", "crawler", "dirs", "nuclei", "nikto",
  "exposure", "cloud_storage", "api_discovery", "api_security", "open_redirect", "api_fuzz",
  "validator", "change_monitor",
];

export const STAGE_LABELS: Record<string, string> = {
  subfinder: "Subdomains",
  ctlogs: "Certificate logs",
  dnsx: "DNS lookup",
  httpx: "Live websites",
  fingerprint: "Technologies",
  tls_cert: "Certificates",
  js_surface: "JavaScript files",
  origin: "Real server IP",
  cve: "Known CVEs",
  web_headers: "Security headers",
  well_known: "Public info files",
  email_dns: "Email protection",
  wayback: "Archived URLs",
  subdomain_takeover: "Subdomain takeover",
  dns_zone: "DNS configuration",
  ipv6: "IPv6 addresses",
  nmap: "Open ports",
  service_exposure: "Exposed services",
  testssl: "TLS settings",
  crawler: "Site crawler",
  dirs: "Hidden folders",
  nuclei: "Known flaws",
  nikto: "Web server flaws",
  exposure: "Exposed files",
  cloud_storage: "Cloud storage",
  api_discovery: "API discovery",
  api_security: "API security",
  open_redirect: "Open redirects",
  api_fuzz: "Hidden API paths",
  validator: "Double-check findings",
  change_monitor: "What changed",
  screenshots: "Screenshots",
};

/** One icon per check, used wherever a check is listed. No two checks share one. */
export const STAGE_ICONS: Record<string, IconName> = {
  subfinder: "network",
  ctlogs: "scroll",
  dnsx: "signpost",
  httpx: "globe",
  fingerprint: "layers",
  tls_cert: "award",
  js_surface: "file-code",
  origin: "map-pin",
  cve: "shield-alert",
  web_headers: "shield",
  well_known: "audit",
  email_dns: "mail-check",
  wayback: "archive",
  subdomain_takeover: "flag",
  dns_zone: "settings",
  ipv6: "binary",
  nmap: "door",
  service_exposure: "lock-open",
  testssl: "lock",
  crawler: "waypoints",
  dirs: "folder-search",
  nuclei: "bug",
  nikto: "server",
  exposure: "file-warning",
  cloud_storage: "cloud",
  api_discovery: "braces",
  api_security: "key",
  open_redirect: "corner-up-right",
  api_fuzz: "route",
  validator: "check-check",
  change_monitor: "compare",
  screenshots: "camera",
};
/** A check this app does not know yet gets the general scan icon. */
export const stageIcon = (id: string): IconName => STAGE_ICONS[id] ?? "scan";

/**
 * The exact program, or public source, that does the work of each check. An empty list
 * means our own code in worker/app/runners.
 */
export const STAGE_TOOLS: Record<string, string[]> = {
  subfinder: ["subfinder"],
  ctlogs: ["crt.sh"],
  dnsx: ["dnsx"],
  httpx: ["httpx"],
  fingerprint: ["WhatWeb", "wafw00f"],
  tls_cert: [],
  js_surface: ["jsluice"],
  origin: ["dnsx"],
  cve: ["NVD", "CISA KEV"],
  web_headers: [],
  well_known: [],
  email_dns: [],
  wayback: ["waymore"],
  subdomain_takeover: [],
  dns_zone: [],
  ipv6: [],
  nmap: ["nmap"],
  service_exposure: [],
  testssl: ["testssl.sh"],
  crawler: ["katana", "jsluice"],
  dirs: ["feroxbuster"],
  nuclei: ["nuclei"],
  nikto: ["nikto"],
  exposure: [],
  cloud_storage: [],
  api_discovery: [],
  api_security: [],
  open_redirect: [],
  api_fuzz: ["ffuf"],
  validator: [],
  change_monitor: [],
  screenshots: ["gowitness"],
};

/** What to show as the tool of a check. Nothing for a check this app does not know. */
export function toolsOf(id: string): { names: string[]; builtIn: boolean } {
  const names = STAGE_TOOLS[id];
  return names && !names.length ? { names: ["built in"], builtIn: true } : { names: names ?? [], builtIn: false };
}

/** The programs on the scan server. Most of them do the work of one check and share its icon. */
const TOOL_STAGE: Record<string, string> = {
  feroxbuster: "dirs", whatweb: "fingerprint", katana: "crawler", jsluice: "js_surface", ffuf: "api_fuzz", waymore: "wayback",
  gowitness: "screenshots", chromium: "screenshots",
};
/** "Site crawler, JavaScript files": the checks a program of the scan server works for. */
export function toolUse(name: string): string {
  if (name === "chromium") return "Browser for screenshots and the site crawler";
  const same = (tool: string) => tool.toLowerCase().replace(/\.sh$/, "") === name.toLowerCase();
  return Object.keys(STAGE_TOOLS).filter((id) => STAGE_TOOLS[id].some(same)).map((id) => STAGE_LABELS[id]).join(", ");
}
export const toolIcon = (name: string): IconName => (name === "wafw00f" ? "wall" : STAGE_ICONS[TOOL_STAGE[name] ?? name] ?? "tool");

/** What each check does, in plain words. The worker's own text is used for ids missing here. */
export const STAGE_ABOUT: Record<string, string> = {
  subfinder: "Finds subdomains in public sources.",
  ctlogs: "Finds more names in public certificate logs.",
  dnsx: "Looks up the address of every name.",
  httpx: "Checks which names answer as a website.",
  fingerprint: "Identifies the software and firewall behind each site.",
  tls_cert: "Reads each certificate: who issued it and when it ends.",
  js_surface: "Reads the code of the site's scripts for API calls, their parameters and leaked keys.",
  origin: "Looks for the real server behind a CDN.",
  cve: "Matches software versions with known vulnerabilities.",
  web_headers: "Looks for missing security headers and unsafe cookies.",
  well_known: "Reads robots.txt, security.txt and similar files.",
  email_dns: "Checks whether others can send mail as this domain.",
  wayback: "Lists old addresses from the Wayback Machine, Common Crawl and urlscan.io.",
  subdomain_takeover: "Finds names that point to services nobody owns any more.",
  dns_zone: "Asks the name servers for mistakes, such as open zone transfers.",
  ipv6: "Finds IPv6 addresses the IPv4 scan would miss.",
  nmap: "Finds open ports and the service on each one.",
  service_exposure: "Checks for databases and admin services open to anyone.",
  testssl: "Tests the encryption settings in depth. Slow.",
  crawler: "Follows links and scripts to map pages, forms and the API calls behind them.",
  dirs: "Tries common folder and file names.",
  nuclei: "Tests for thousands of known flaws with templates.",
  nikto: "Tests the web server for old, known mistakes. Slow and noisy.",
  exposure: "Checks for public .git, .env and backup files.",
  cloud_storage: "Checks whether storage buckets the site uses are public.",
  api_discovery: "Finds API descriptions and GraphQL endpoints.",
  api_security: "Checks for open API management pages.",
  open_redirect: "Checks whether links can send visitors to another site.",
  api_fuzz: "Tries names in the API folders that were found, to uncover addresses nothing mentions.",
  validator: "Repeats important findings safely to confirm them.",
  change_monitor: "Compares the result with the previous scan.",
  screenshots: "Takes a picture of each live website.",
};

export interface StageGroup { id: string; label: string; about: string; stages: string[] }

/** The same checks sorted by what they are for. */
export const STAGE_GROUPS: StageGroup[] = [
  { id: "find", label: "Find assets", about: "Which names, addresses and sites exist", stages: ["subfinder", "ctlogs", "dnsx", "httpx", "ipv6", "origin", "wayback"] },
  { id: "look", label: "Look closer", about: "What runs on them", stages: ["fingerprint", "tls_cert", "js_surface", "well_known", "nmap", "crawler", "dirs", "api_discovery", "api_fuzz", "screenshots"] },
  {
    id: "test", label: "Test for problems", about: "What could be abused",
    stages: ["cve", "web_headers", "email_dns", "subdomain_takeover", "dns_zone", "service_exposure", "testssl", "nuclei", "nikto", "exposure", "cloud_storage", "api_security", "open_redirect", "validator"],
  },
  { id: "compare", label: "Compare", about: "What is new since last time", stages: ["change_monitor"] },
];

/** These ids by purpose, without empty groups. Ids this app does not know yet come last. */
export function groupStages(ids: Iterable<string>): StageGroup[] {
  const wanted = new Set(ids);
  const groups = STAGE_GROUPS.map((group) => ({ ...group, stages: group.stages.filter((id) => wanted.delete(id)) }));
  groups.push({ id: "other", label: "Other checks", about: "Newer checks from the scan server", stages: [...wanted] });
  return groups.filter((group) => group.stages.length > 0);
}

/** Stage ids in the order the worker runs them. */
export const inRunOrder = (ids: string[]) => {
  const place = (id: string) => (STAGE_ORDER.includes(id) ? STAGE_ORDER.indexOf(id) : STAGE_ORDER.length);
  return [...ids].sort((a, b) => place(a) - place(b));
};

/** "Quick look": the passive basics only. The other two choices use the worker's own profiles. */
export const QUICK_STAGES = ["subfinder", "dnsx", "httpx", "fingerprint", "cve", "web_headers"];
