"""Settings, read once from the environment (systemd loads them from .env)."""

import os
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


# Templates that try passwords. This platform never does that, so no .env value
# can switch them back on.
NEVER_TAGS = ("default-login", "brute-force", "bruteforce")


def _exclude_tags() -> str:
    tags = [t.strip() for t in os.environ.get("NUCLEI_EXCLUDE_TAGS", "dos,fuzz,intrusive").split(",") if t.strip()]
    return ",".join(dict.fromkeys([*tags, *NEVER_TAGS]))


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


@dataclass(frozen=True)
class Settings:
    worker_secret: str = field(default_factory=lambda: _required("WORKER_SECRET"))
    supabase_url: str = field(default_factory=lambda: _required("SUPABASE_URL").rstrip("/"))
    supabase_service_key: str = field(default_factory=lambda: _required("SUPABASE_SERVICE_ROLE_KEY"))

    results_dir: Path = field(default_factory=lambda: Path(os.environ.get("RESULTS_DIR", "/home/ubuntu/recon/results")))
    cve_db_path: Path = field(default_factory=lambda: Path(os.environ.get("CVE_DB_PATH", "/home/ubuntu/recon/cve.sqlite3")))
    nvd_api_key: str = field(default_factory=lambda: os.environ.get("NVD_API_KEY", "").strip())
    # Optional Discord webhook for scan alerts (failures, high/critical findings). Empty = off.
    discord_webhook_url: str = field(default_factory=lambda: os.environ.get("DISCORD_WEBHOOK_URL", "").strip())

    # The scanner's HTTP identity for passive reads (pages, scripts, crawl). An obvious
    # bot user-agent gets a 403/challenge from Cloudflare and other WAFs, which hides the
    # site's JavaScript and API surface; a current-browser UA lets an authorized scan read
    # what a visitor's browser reads. Override with WORKER_USER_AGENT. Tool stages (nuclei,
    # feroxbuster, katana) set their own UA.
    user_agent: str = field(default_factory=lambda: os.environ.get(
        "WORKER_USER_AGENT",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36").strip())

    # Only the systemd unit sets RUN_POLLER=1. Any other copy of the worker (a
    # smoke test, a laptop) serves the API but never touches the scan queue.
    run_poller: bool = field(default_factory=lambda: _bool("RUN_POLLER", False))

    # Tool binaries. Full paths so the service never depends on ~/.bashrc.
    subfinder_bin: str = field(default_factory=lambda: os.environ.get("SUBFINDER_BIN", "/home/ubuntu/.pdtm/go/bin/subfinder"))
    dnsx_bin: str = field(default_factory=lambda: os.environ.get("DNSX_BIN", "/home/ubuntu/.pdtm/go/bin/dnsx"))
    httpx_bin: str = field(default_factory=lambda: os.environ.get("HTTPX_BIN", "/home/ubuntu/.pdtm/go/bin/httpx"))
    nuclei_bin: str = field(default_factory=lambda: os.environ.get("NUCLEI_BIN", "/home/ubuntu/.pdtm/go/bin/nuclei"))
    nmap_bin: str = field(default_factory=lambda: os.environ.get("NMAP_BIN", "/usr/bin/nmap"))
    nuclei_templates: str = field(default_factory=lambda: os.environ.get("NUCLEI_TEMPLATES", "/home/ubuntu/nuclei-templates"))
    # Extra Kali-style tools (installed separately; see worker/README).
    feroxbuster_bin: str = field(default_factory=lambda: os.environ.get("FEROXBUSTER_BIN", "/usr/bin/feroxbuster"))
    whatweb_bin: str = field(default_factory=lambda: os.environ.get("WHATWEB_BIN", "/usr/bin/whatweb"))
    wafw00f_bin: str = field(default_factory=lambda: os.environ.get("WAFW00F_BIN", "/usr/bin/wafw00f"))
    nikto_bin: str = field(default_factory=lambda: os.environ.get("NIKTO_BIN", "/usr/bin/nikto"))
    wpscan_bin: str = field(default_factory=lambda: os.environ.get("WPSCAN_BIN", "/usr/local/bin/wpscan"))
    # Optional WPScan API token: without it, enumeration still works but the known-
    # vulnerability lookups for core/plugins/themes are limited. Never logged.
    wpscan_api_token: str = field(default_factory=lambda: os.environ.get("WPSCAN_API_TOKEN", "").strip())
    # wapiti: active web-app scanner (XSS/SQLi/RCE/LFI...). Installed via pipx; see
    # deploy/install-tools.sh. Opt-in (it submits forms), like nikto.
    wapiti_bin: str = field(default_factory=lambda: os.environ.get("WAPITI_BIN", "/home/ubuntu/.local/bin/wapiti"))
    # Which wapiti attack modules to load. The injection set, leaving out the slow
    # brute-force/buster modules the pipeline already covers with feroxbuster.
    wapiti_modules: str = field(default_factory=lambda: os.environ.get(
        "WAPITI_MODULES", "sql,xss,permanentxss,exec,file,ssrf,crlf,redirect,xxe").strip())
    # graphql-cop: GraphQL misconfiguration/abuse checks. Installed from git into its
    # own venv with a wrapper at tools/bin/graphql-cop. Fires only on an API stack.
    graphql_cop_bin: str = field(default_factory=lambda: os.environ.get("GRAPHQL_COP_BIN", "/home/ubuntu/tools/bin/graphql-cop"))
    testssl_bin: str = field(default_factory=lambda: os.environ.get("TESTSSL_BIN", "/home/ubuntu/testssl.sh/testssl.sh"))
    # Screenshots are opt-in: a browser also loads what a page includes from other
    # sites. deploy/install-chromium.sh installs it; its traffic goes through
    # runners/browser_proxy.py, which refuses internal addresses.
    chromium_bin: str = field(default_factory=lambda: os.environ.get("CHROMIUM_BIN", "/opt/google/chrome/chrome"))
    screenshot_profile_dir: str = field(default_factory=lambda: os.environ.get("SCREENSHOT_PROFILE_DIR", "").strip())
    enable_screenshots: bool = field(default_factory=lambda: _bool("ENABLE_SCREENSHOTS", False))
    screenshot_max_hosts: int = field(default_factory=lambda: _int("SCREENSHOT_MAX_HOSTS", 20))
    # Installed by deploy/install-tools.sh. A check that has its own way to do the job
    # (crawler, JavaScript, archive, screenshots) falls back to it when one is missing.
    katana_bin: str = field(default_factory=lambda: os.environ.get("KATANA_BIN", "/home/ubuntu/tools/bin/katana"))
    jsluice_bin: str = field(default_factory=lambda: os.environ.get("JSLUICE_BIN", "/home/ubuntu/tools/bin/jsluice"))
    ffuf_bin: str = field(default_factory=lambda: os.environ.get("FFUF_BIN", "/home/ubuntu/tools/bin/ffuf"))
    gowitness_bin: str = field(default_factory=lambda: os.environ.get("GOWITNESS_BIN", "/home/ubuntu/tools/bin/gowitness"))
    waymore_bin: str = field(default_factory=lambda: os.environ.get("WAYMORE_BIN", "/home/ubuntu/tools/bin/waymore"))
    wordlist: str = field(default_factory=lambda: os.environ.get("WORDLIST", "/usr/share/seclists/Discovery/Web-Content/common.txt"))
    # Optional stack-specific wordlists, folded into the dir-brute when fingerprinting
    # sees that stack. Empty = use the bundled list (worker/wordlists/<stack>.txt).
    wordlist_wordpress: str = field(default_factory=lambda: os.environ.get("WORDLIST_WORDPRESS", "").strip())
    wordlist_api: str = field(default_factory=lambda: os.environ.get("WORDLIST_API", "").strip())
    wordlist_dotnet: str = field(default_factory=lambda: os.environ.get("WORDLIST_DOTNET", "").strip())

    # Per-tool enable flags (so a missing binary doesn't fail every scan).
    enable_whatweb: bool = field(default_factory=lambda: _bool("ENABLE_WHATWEB", True))
    enable_wafw00f: bool = field(default_factory=lambda: _bool("ENABLE_WAFW00F", True))
    enable_testssl: bool = field(default_factory=lambda: _bool("ENABLE_TESTSSL", True))
    enable_feroxbuster: bool = field(default_factory=lambda: _bool("ENABLE_FEROXBUSTER", True))
    enable_nikto: bool = field(default_factory=lambda: _bool("ENABLE_NIKTO", False))  # noisy/slow: off by default
    enable_wpscan: bool = field(default_factory=lambda: _bool("ENABLE_WPSCAN", True))  # only fires where WordPress is detected
    enable_wapiti: bool = field(default_factory=lambda: _bool("ENABLE_WAPITI", False))  # active form-fuzzer: opt-in, like nikto
    enable_default_creds: bool = field(default_factory=lambda: _bool("ENABLE_DEFAULT_CREDS", False))  # tries default logins: intrusive, opt-in
    default_creds_web_max: int = field(default_factory=lambda: _int("DEFAULT_CREDS_WEB_MAX", 5))  # max cred pairs per web admin panel
    # Red-team credential strategist (needs ENABLE_GEMINI too): for a panel whose product the
    # static map does not know, Gemini suggests that product's documented defaults to fold into
    # the same capped, canary-guarded, scope-gated check -- at most cred_ai_pairs_max pairs per
    # panel and cred_ai_calls_max model calls per scan, so it never becomes a brute force.
    cred_ai_pairs_max: int = field(default_factory=lambda: _int("CRED_AI_PAIRS_MAX", 5))
    cred_ai_calls_max: int = field(default_factory=lambda: _int("CRED_AI_CALLS_MAX", 4))
    # AI-guided unauthenticated API probe: read-only GETs of the API routes the scan recovered,
    # to flag ones that answer with data and no login (broken access control). Intrusive (it
    # touches the API), so opt-in; the AI only ranks which to look at (needs ENABLE_GEMINI).
    enable_api_auth_probe: bool = field(default_factory=lambda: _bool("ENABLE_API_AUTH_PROBE", False))
    api_auth_probe_max: int = field(default_factory=lambda: _int("API_AUTH_PROBE_MAX", 12))
    enable_graphql_cop: bool = field(default_factory=lambda: _bool("ENABLE_GRAPHQL_COP", True))  # only fires on a GraphQL/API stack
    # Fold the same CVE found by several tools into one finding (nuclei proof + version guess).
    correlate_findings: bool = field(default_factory=lambda: _bool("CORRELATE_FINDINGS", True))
    # Reason over the findings: synthesize "chain" findings for combinations that together
    # mean more than their parts (exposed secret + reachable admin surface, etc.).
    chain_insights: bool = field(default_factory=lambda: _bool("CHAIN_INSIGHTS", True))
    # Run the HTTP modules (dir-brute, nuclei, ...) against CDN-fronted hosts too. Normally
    # off: those requests hit the CDN edge, not the origin, so they are noisy and mostly
    # blocked. Turn on only for sites you own/authorize; WAF-pacing keeps the dir-brute
    # polite. Never lifts the nmap/port gate -- that still skips CDN IPs (not your infra).
    scan_cdn: bool = field(default_factory=lambda: _bool("SCAN_CDN", False))
    # Lightweight Python-only modules (HTTP/DNS, no external binary). On by default.
    enable_web_headers: bool = field(default_factory=lambda: _bool("ENABLE_WEB_HEADERS", True))
    enable_exposure: bool = field(default_factory=lambda: _bool("ENABLE_EXPOSURE", True))
    enable_api_discovery: bool = field(default_factory=lambda: _bool("ENABLE_API_DISCOVERY", True))
    enable_email_dns: bool = field(default_factory=lambda: _bool("ENABLE_EMAIL_DNS", True))
    enable_wayback: bool = field(default_factory=lambda: _bool("ENABLE_WAYBACK", True))
    enable_takeover: bool = field(default_factory=lambda: _bool("ENABLE_TAKEOVER", True))
    # Newer keyless modules (crt.sh CT logs, .well-known, DNS zone transfer,
    # API security surface, open redirect). On by default; each skips gracefully.
    enable_ctlogs: bool = field(default_factory=lambda: _bool("ENABLE_CTLOGS", True))
    enable_well_known: bool = field(default_factory=lambda: _bool("ENABLE_WELL_KNOWN", True))
    enable_dns_zone: bool = field(default_factory=lambda: _bool("ENABLE_DNS_ZONE", True))
    enable_api_security: bool = field(default_factory=lambda: _bool("ENABLE_API_SECURITY", True))
    enable_open_redirect: bool = field(default_factory=lambda: _bool("ENABLE_OPEN_REDIRECT", True))
    enable_js_surface: bool = field(default_factory=lambda: _bool("ENABLE_JS_SURFACE", True))
    enable_tls_cert: bool = field(default_factory=lambda: _bool("ENABLE_TLS_CERT", True))
    enable_crawler: bool = field(default_factory=lambda: _bool("ENABLE_CRAWLER", True))
    enable_ipv6: bool = field(default_factory=lambda: _bool("ENABLE_IPV6", True))
    enable_api_fuzz: bool = field(default_factory=lambda: _bool("ENABLE_API_FUZZ", True))
    enable_cloud_storage: bool = field(default_factory=lambda: _bool("ENABLE_CLOUD_STORAGE", True))
    enable_service_exposure: bool = field(default_factory=lambda: _bool("ENABLE_SERVICE_EXPOSURE", True))
    enable_validator: bool = field(default_factory=lambda: _bool("ENABLE_VALIDATOR", True))
    enable_change_monitor: bool = field(default_factory=lambda: _bool("ENABLE_CHANGE_MONITOR", True))

    # feroxbuster intensity. Polite on purpose: other tools hit the same server.
    ferox_threads: int = field(default_factory=lambda: _int("FEROX_THREADS", 10))
    ferox_rate_limit: int = field(default_factory=lambda: _int("FEROX_RATE_LIMIT", 30))
    ferox_depth: int = field(default_factory=lambda: _int("FEROX_DEPTH", 1))
    ferox_max_results: int = field(default_factory=lambda: _int("FEROX_MAX_RESULTS", 200))
    ferox_status: str = field(default_factory=lambda: os.environ.get("FEROX_STATUS", "200,204,301,302,307,401,403,405,500"))

    # katana and ffuf: requests per second and how long each may take on one site.
    katana_rate: int = field(default_factory=lambda: max(1, _int("KATANA_RATE", 8)))
    katana_seconds: int = field(default_factory=lambda: max(10, _int("KATANA_SECONDS", 120)))
    katana_browser_seconds: int = field(default_factory=lambda: _int("KATANA_BROWSER_SECONDS", 20))
    ffuf_rate: int = field(default_factory=lambda: max(1, _int("FFUF_RATE", 20)))
    ffuf_seconds: int = field(default_factory=lambda: max(10, _int("FFUF_SECONDS", 90)))

    # Parallelism. MAX_TOOLS caps external programs across all running scans;
    # nuclei and whatever drives a browser count as two.
    scan_concurrency: int = field(default_factory=lambda: max(1, _int("SCAN_CONCURRENCY", 2)))
    # How many 'full' scans may run at once. Below scan_concurrency it keeps places
    # free for quick passive scans; set it equal to scan_concurrency to let full
    # scans fill every place (best for draining a backlog that is all full scans).
    max_full_concurrent: int = field(default_factory=lambda: max(1, _int("MAX_FULL_CONCURRENT", 3)))
    host_parallel: int = field(default_factory=lambda: max(1, _int("HOST_PARALLEL", 4)))
    parallel_stages: bool = field(default_factory=lambda: _bool("PARALLEL_STAGES", True))
    max_tools: int = field(default_factory=lambda: max(1, _int("MAX_TOOLS", 4)))
    nuclei_rate: int = field(default_factory=lambda: _int("NUCLEI_RATE", 30))
    nuclei_concurrency: int = field(default_factory=lambda: _int("NUCLEI_CONCURRENCY", 15))

    # Resource limits.
    max_subdomains: int = field(default_factory=lambda: _int("MAX_SUBDOMAINS", 500))
    max_heavy_hosts: int = field(default_factory=lambda: _int("MAX_HEAVY_HOSTS", 20))
    cve_max_per_product: int = field(default_factory=lambda: _int("CVE_MAX_PER_PRODUCT", 10))

    # Time budget of a whole scan, minutes. A tool gets the smaller of its own
    # timeout and what is left; stages that no longer fit are skipped and say so.
    passive_deadline_min: int = field(default_factory=lambda: _int("PASSIVE_DEADLINE_MIN", 20))
    full_deadline_min: int = field(default_factory=lambda: _int("FULL_DEADLINE_MIN", 120))
    # An address port-scanned less than this many hours ago is not scanned again. 0 = always scan.
    nmap_fresh_hours: int = field(default_factory=lambda: _int("NMAP_FRESH_HOURS", 24))
    # Disk: scan folders older than this go; no scan starts below MIN_FREE_GB;
    # a tool that writes more than MAX_OUTPUT_MB is stopped.
    results_keep_days: int = field(default_factory=lambda: _int("RESULTS_KEEP_DAYS", 14))
    min_free_gb: float = field(default_factory=lambda: float(os.environ.get("MIN_FREE_GB", "2")))
    max_output_mb: int = field(default_factory=lambda: _int("MAX_OUTPUT_MB", 200))
    # Monitors add no scans while more than this many are waiting.
    schedule_queue_cap: int = field(default_factory=lambda: _int("SCHEDULE_QUEUE_CAP", 200))
    # Adaptive cadence (opt-in): back a monitor off when its scans keep coming back quiet, up
    # to this cap, and snap back to its set interval the moment something changes. Never runs
    # more often than the user asked; off unless enabled.
    enable_adaptive_monitor: bool = field(default_factory=lambda: _bool("ENABLE_ADAPTIVE_MONITOR", False))
    monitor_backoff_max_hours: int = field(default_factory=lambda: _int("MONITOR_BACKOFF_MAX_HOURS", 168))
    # Optional Gemini narrative/explainer (boundary A: only a redacted digest of titles,
    # severities, counts and stack leaves the VM -- never evidence, secrets, or identity).
    # Off unless a key is set and the flag is on.
    enable_gemini: bool = field(default_factory=lambda: _bool("ENABLE_GEMINI", False))
    gemini_api_key: str = field(default_factory=lambda: os.environ.get("GEMINI_API_KEY", ""))
    # A maintained "latest" alias, and the lite tier: fast (sub-second), cheap, and barely uses
    # the slow "thinking" budget -- right for short summaries, and far steadier under load than
    # the full flash models (which can 503 or run past the timeout mid-thought).
    gemini_model: str = field(default_factory=lambda: os.environ.get("GEMINI_MODEL", "").strip() or "gemini-flash-lite-latest")
    gemini_timeout: int = field(default_factory=lambda: _int("GEMINI_TIMEOUT", 45))
    gemini_max_tokens: int = field(default_factory=lambda: _int("GEMINI_MAX_TOKENS", 512))
    # Bulk safety: scans only store a digest; a background drainer makes at most
    # gemini_batch_per_tick summaries a minute, up to gemini_daily_cap a day, so a bulk run
    # never each calls the LLM and burns the quota. A digest that keeps failing is dropped
    # after gemini_max_attempts tries.
    gemini_batch_per_tick: int = field(default_factory=lambda: _int("GEMINI_BATCH_PER_TICK", 3))
    gemini_daily_cap: int = field(default_factory=lambda: _int("GEMINI_DAILY_CAP", 200))
    gemini_max_attempts: int = field(default_factory=lambda: _int("GEMINI_MAX_ATTEMPTS", 3))

    # Per-command timeouts, seconds.
    subfinder_timeout: int = field(default_factory=lambda: _int("SUBFINDER_TIMEOUT", 600))
    dnsx_timeout: int = field(default_factory=lambda: _int("DNSX_TIMEOUT", 600))
    httpx_timeout: int = field(default_factory=lambda: _int("HTTPX_TIMEOUT", 900))
    nmap_host_timeout: int = field(default_factory=lambda: _int("NMAP_HOST_TIMEOUT", 900))
    nuclei_timeout: int = field(default_factory=lambda: _int("NUCLEI_TIMEOUT", 1200))
    # Kill an active tool that produces no output for this long (likely WAF/Cloudflare).
    waf_inactivity_timeout: int = field(default_factory=lambda: _int("WAF_INACTIVITY_TIMEOUT", 90))
    whatweb_timeout: int = field(default_factory=lambda: _int("WHATWEB_TIMEOUT", 120))
    # whatweb tags an unsure detection with a certainty below 100 ("probably"=75,
    # "maybe"=25). Those guesses are dropped: a wrong product here becomes a wrong
    # CVE and could aim an active tool at the wrong stack. Lower it to keep guesses.
    whatweb_min_certainty: int = field(default_factory=lambda: _int("WHATWEB_MIN_CERTAINTY", 100))
    wafw00f_timeout: int = field(default_factory=lambda: _int("WAFW00F_TIMEOUT", 120))
    testssl_timeout: int = field(default_factory=lambda: _int("TESTSSL_TIMEOUT", 900))
    feroxbuster_timeout: int = field(default_factory=lambda: _int("FEROXBUSTER_TIMEOUT", 1200))
    nikto_timeout: int = field(default_factory=lambda: _int("NIKTO_TIMEOUT", 900))
    wpscan_timeout: int = field(default_factory=lambda: _int("WPSCAN_TIMEOUT", 600))
    wapiti_timeout: int = field(default_factory=lambda: _int("WAPITI_TIMEOUT", 900))
    graphql_cop_timeout: int = field(default_factory=lambda: _int("GRAPHQL_COP_TIMEOUT", 150))
    waymore_timeout: int = field(default_factory=lambda: _int("WAYMORE_TIMEOUT", 180))
    screenshot_timeout: int = field(default_factory=lambda: _int("SCREENSHOT_TIMEOUT", 45))

    # True: nmap only hits IPs that are themselves in a scope 'ip'/'cidr' entry.
    # False: an in-scope hostname also authorizes the IP it resolves to.
    nmap_require_ip_scope: bool = field(default_factory=lambda: _bool("NMAP_REQUIRE_IP_SCOPE", False))

    httpx_asn: bool = field(default_factory=lambda: _bool("HTTPX_ASN", True))
    nmap_top_ports: int = field(default_factory=lambda: _int("NMAP_TOP_PORTS", 1000))
    nuclei_severity: str = field(default_factory=lambda: os.environ.get("NUCLEI_SEVERITY", "low,medium,high,critical"))
    nuclei_exclude_tags: str = field(default_factory=_exclude_tags)

    def tool_env(self) -> dict[str, str]:
        """Minimal, explicit environment for child processes."""
        home = os.environ.get("HOME", "/home/ubuntu")
        return {
            "PATH": f"{home}/.pdtm/go/bin:{home}/tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": home,
            "LANG": "C.UTF-8",
        }


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
