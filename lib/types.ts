export type Likelihood = "Info" | "Low" | "Medium" | "High" | "Critical";
export type HostStatus = "Live" | "Down" | "Filtered";
// These must match the target_status_t enum in the database.
export const TARGET_STATUSES = ["Not Started", "Recon", "Testing", "Reporting", "Done"] as const;
export type TargetStatus = (typeof TARGET_STATUSES)[number];
export type Scope = "In Scope" | "Out of Scope";
export type Severity = "Info" | "Low" | "Medium" | "High" | "Critical";
export type FindingStatus = "New" | "Confirmed" | "Reported" | "Fixed" | "False Positive";
export type Priority = "None" | "Low" | "Medium" | "High" | "Critical";
export type AttackVector = "Network" | "Web" | "Wireless" | "Social" | "Physical" | "Cloud" | "API" | "Mobile";

export interface Target {
  id: string;
  name: string;
  category: string;
  domain: string | null;
  ip_range: string | null;
  scope: Scope;
  status: TargetStatus;
  owner: string | null;
  created_at: string;
  description: string | null;
  priority: Priority;
  methodology: string | null;
  notes: string | null;
  tags: string[] | null;
  updated_at: string;
  is_console?: boolean;
}

/** Totals over all of a target's rows, from get_target_stats(). */
export interface TargetStats {
  target_id: string;
  hosts: number;
  live_hosts: number;
  likelihood: Partial<Record<Likelihood, number>>;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  resolved: number;
  risk_score: number;
}

export interface Host {
  id: string;
  target_id: string;
  ip: string;
  status: HostStatus;
  open_ports: string | null;
  services: string | null;
  os_guess: string | null;
  exploitability: Likelihood;
  notes: string | null;
  last_scanned: string | null;
  checked_by: string | null;
  created_at: string;
  vulnerability_count: number | null;
  banners: string | null;
  attack_vector: AttackVector | null;
  hostname: string | null;
  http_title: string | null;
  ssl_info: string | null;
  // Added by the recon worker (all nullable).
  scan_id: string | null;
  is_cdn: boolean | null;
  cdn_name: string | null;
  waf: string | null;
  asn: string | null;
  tech: string[] | null;
  ports: PortInfo[] | null;
  risk_score: number | null;
  origin_ips: string[] | null;
}

export interface Finding {
  id: string;
  target_id: string;
  host_id: string | null;
  title: string;
  type: string | null;
  severity: Severity;
  status: FindingStatus;
  evidence: string | null;
  remediation: string | null;
  found_by: string | null;
  created_at: string;
  cvss: number | null;
  cwe: string | null;
  affected_url: string | null;
  fix_priority: Priority;
  tags: string[] | null;
  // Added by the recon worker (all nullable).
  scan_id: string | null;
  subdomain_id: string | null;
  cve_id: string | null;
  source: string | null;
  fingerprint: string | null;
}

export interface Activity {
  id: string;
  target_id: string | null;
  host_id: string | null;
  user_name: string | null;
  action: string;
  detail: string | null;
  created_at: string;
}

export interface Subdomain {
  id: string;
  target_id: string;
  name: string;
  ip: string | null;
  status: "Active" | "Inactive" | "Unknown";
  ports: string | null;
  services: string | null;
  discovered_by: string | null;
  created_at: string;
  // Added by the recon worker (all nullable).
  scan_id: string | null;
  resolved_ips: string[] | null;
  is_cdn: boolean | null;
  cdn_name: string | null;
  url: string | null;
  http_status: number | null;
  http_title: string | null;
  webserver: string | null;
  tech: string[] | null;
  asn: string | null;
  last_seen: string | null;
}

export interface WebScreenshot {
  id: string; target_id: string; subdomain_id: string | null; scan_id: string | null;
  hostname: string; url: string; page_type: "login" | "dashboard" | "public";
  image_path: string; byte_size: number | null; captured_at: string;
}

export interface PortInfo {
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
  extrainfo: string | null;
  cpe: string[];
}

export type ScopeKind = "domain" | "wildcard" | "ip" | "cidr";

export interface ScopeEntry {
  id: string;
  target_id: string;
  kind: ScopeKind;
  value: string;
  note: string | null;
  created_at: string;
}

export interface EngagementGroupMember {
  id: string;
  group_id: string;
  value: string;
  kind: "domain" | "ip";
  created_at: string;
  created_by: string | null;
}

export type ScanStatus = "queued" | "running" | "done" | "failed";

export interface Scan {
  id: string;
  target_id: string;
  input: string;
  mode: "passive" | "full" | "enrich";
  status: ScanStatus;
  stage: string | null;
  stages: Record<string, { status: string; at: string; [k: string]: unknown }>;
  error: string | null;
  requested_by_email: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  last_stage_at?: string | null;
  total_stages?: number;
  completed_stages?: number;
  queue_position?: number | null;
  lifecycle_status?: string;
  retry_count?: number;
  max_retries?: number;
  priority?: number;
  worker_heartbeat_at?: string | null;
  duration_seconds?: number | null;
  hosts_discovered?: number;
  findings_created?: number;
  findings_updated?: number;
  findings_resolved?: number;
  // Pipeline Builder (both nullable; a scan with no pipeline runs the fixed sequence).
  profile_id?: string | null;
  pipeline?: PipelineModule[] | null;
}

// ---- Pipeline Builder -----------------------------------------------------

// One scanning module as described by the worker's registry (GET /modules).
export interface ModuleDef {
  id: string;
  name: string;
  description: string;
  category: string;
  tier: "passive" | "active";
  tools: string[];
  tools_any: boolean;
  dependencies: string[];
  optional_dependencies: string[];
  inputs: string[];
  outputs: string[];
  enabled_by_default: boolean;
  parallel_safe: boolean;
  timeout_setting: string | null;
  enable_setting: string | null;
  installed: boolean;       // the tool is present & executable on the VM
  enabled_on_vm: boolean;   // the VM's ENABLE_* flag for it is on
  timeout: number | null;
}

export interface BuiltinProfile {
  name: string;
  description: string;
  modules: string[];
  builtin: boolean;
}

// The full payload from GET /modules (proxied by /api/modules).
export interface ModuleRegistry {
  categories: string[];
  modules: ModuleDef[];
  profiles: Record<string, BuiltinProfile>;
}

// One module as placed in a (custom) pipeline. Array order = execution order.
export interface PipelineModule {
  id: string;
  enabled: boolean;
  config?: Record<string, unknown>;
}

// A saved custom pipeline (public.pipeline_profiles).
export interface PipelineProfile {
  id: string;
  name: string;
  description: string | null;
  modules: PipelineModule[];
  is_builtin: boolean;
  owner: string | null;
  created_at: string;
  updated_at: string;
}

export interface Notification {
  id: string;
  user_email: string | null;
  title: string;
  message: string;
  read: boolean;
  target_id: string | null;
  created_at: string;
}

export const LIKELIHOOD_ORDER: Record<Likelihood, number> = {
  Info: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export const SEVERITY_ORDER: Record<Severity, number> = {
  Info: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export const PRIORITY_ORDER: Record<Priority, number> = {
  None: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export const STATUS_COLORS: Record<TargetStatus, string> = {
  "Not Started": "bg-zinc-500/10 text-zinc-400 border-zinc-500/20",
  Recon: "bg-indigo-500/10 text-indigo-400 border-indigo-500/20",
  Testing: "bg-fuchsia-500/10 text-fuchsia-400 border-fuchsia-500/20",
  Reporting: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Done: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
};

export const CATEGORY_ICONS: Record<string, string> = {
  University: "🎓",
  Corp: "🏢",
  Government: "🏛️",
  CTF: "🏆",
  Healthcare: "🏥",
  Finance: "🏦",
  Retail: "🛒",
  Telecom: "📡",
  Startup: "🚀",
  Other: "📁",
};

export const ATTACK_VECTOR_ICONS: Record<string, string> = {
  Network: "🌐",
  Web: "🕸️",
  Wireless: "📡",
  Social: "👥",
  Physical: "🔑",
  Cloud: "☁️",
  API: "⚡",
  Mobile: "📱",
};

export const COMMON_PORTS: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  135: "RPC",
  139: "NetBIOS",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  1521: "Oracle",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  8888: "HTTP-Proxy",
  9090: "Web-Console",
  27017: "MongoDB",
};

export const METHODOLOGY_PRESETS = [
  "OWASP Top 10",
  "PTES",
  "OSSTMM",
  "NIST SP 800-115",
  "ISSAF",
  "Web Application",
  "Network Infrastructure",
  "Social Engineering",
  "Wireless",
  "Custom",
];
