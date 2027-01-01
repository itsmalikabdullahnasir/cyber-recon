"""Exploit-chain reasoning: the combinations a scan's findings imply, and the ones they
must not. chains() is pure, so these drive it directly with finding dicts."""
from app import insights


def secret(url="https://x/.env", **f):
    return {"source": "exposure", "title": "Exposed .env", "severity": "High", "affected_url": url, **f}


def admin(url="https://x/admin", **f):
    return {"source": "feroxbuster", "title": "Admin panel", "severity": "Medium", "affected_url": url, **f}


def ordinary(**f):
    return {"source": "web_headers", "title": "No CSP header", "severity": "Low", "affected_url": "https://x/", **f}


def titles(cs):
    return {c["key"] for c in cs}


def test_a_secret_next_to_an_admin_surface_is_one_chain():
    cs = insights.chains([secret(), admin()])
    assert titles(cs) == {"chain:secret-and-admin"}
    assert cs[0]["severity"] == "High" and "exploit-chain" in cs[0]["tags"]
    assert "Exposed .env" in cs[0]["evidence"] and "Admin panel" in cs[0]["evidence"]


def test_a_confirmed_secret_makes_the_chain_critical():
    cs = insights.chains([secret(verification="confirmed"), admin()])
    assert cs[0]["severity"] == "Critical"


def test_an_exploited_flaw_beside_exposed_surface_is_critical():
    kev = {"source": "cve-local", "title": "CVE-2024-1", "severity": "Critical",
           "tags": ["cve", "kev"], "affected_url": "https://x"}
    cs = insights.chains([kev, secret()])
    assert "chain:exploited-and-exposed" in titles(cs)
    chain = next(c for c in cs if c["key"] == "chain:exploited-and-exposed")
    assert chain["severity"] == "Critical"


def test_a_hijackable_host_with_other_issues_amplifies():
    takeover = {"source": "subdomain_takeover", "title": "Dangling CNAME", "severity": "High",
                "affected_url": "https://gone.x"}
    cs = insights.chains([takeover, ordinary()])
    assert "chain:takeover-amplified" in titles(cs)
    assert "1 issue" in next(c for c in cs if c["key"] == "chain:takeover-amplified")["evidence"]


def test_several_secrets_on_one_host_is_a_systemic_chain():
    cs = insights.chains([secret(url="https://x/.env"), secret(url="https://x/.git/config", title="Exposed .git")])
    assert "chain:multiple-secrets" in titles(cs)
    chain = next(c for c in cs if c["key"] == "chain:multiple-secrets")
    assert chain["severity"] == "High" and "2 separate" in chain["evidence"]
    # one secret alone is not "several"
    assert "chain:multiple-secrets" not in titles(insights.chains([secret()]))


def test_open_redirect_next_to_a_login_is_a_takeover_chain():
    redir = {"source": "open_redirect", "title": "Open redirect via 'next' parameter",
             "severity": "Medium", "affected_url": "https://x/go", "tags": ["open-redirect"]}
    login = {"source": "feroxbuster", "title": "Login page", "severity": "Low", "affected_url": "https://x/login"}
    cs = insights.chains([redir, login])
    assert "chain:redirect-to-auth" in titles(cs)
    assert next(c for c in cs if c["key"] == "chain:redirect-to-auth")["severity"] == "High"
    assert "chain:redirect-to-auth" not in titles(insights.chains([redir]))  # redirect alone is not a chain


def test_permissive_cors_over_an_api_is_a_chain():
    cors = {"source": "web_headers", "title": "Permissive CORS policy", "severity": "Medium",
            "affected_url": "https://x/", "tags": ["cors"]}
    api = {"source": "api_discovery", "title": "REST API", "severity": "Info", "affected_url": "https://x/api/v1"}
    cs = insights.chains([cors, api])
    assert "chain:cors-and-api" in titles(cs)
    assert insights.chains([cors]) == [] and insights.chains([api]) == []  # neither half alone chains


def test_exposed_git_plus_known_cve_is_source_disclosure():
    git = {"source": "exposure", "title": "Exposed .git directory", "severity": "High",
           "affected_url": "https://x/.git/config"}
    cve = {"source": "cve-local", "title": "nginx 1.18 known CVE", "severity": "High",
           "cve_id": "CVE-2021-23017", "affected_url": "https://x"}
    assert next(c for c in insights.chains([git, cve]) if c["key"] == "chain:source-disclosure")["severity"] == "High"
    # confirmed VCS exposure makes it critical
    cs2 = insights.chains([{**git, "verification": "confirmed"}, cve])
    assert next(c for c in cs2 if c["key"] == "chain:source-disclosure")["severity"] == "Critical"


def default_login(url="https://x/admin", **f):
    return {"source": "default-creds", "title": "Default credentials accepted on a web admin panel",
            "severity": "Critical", "verification": "confirmed", "affected_url": url,
            "tags": ["default-creds"], **f}


def test_a_default_login_with_other_issues_amplifies():
    cs = insights.chains([default_login(), ordinary()])
    assert "chain:default-login-amplified" in titles(cs)
    chain = next(c for c in cs if c["key"] == "chain:default-login-amplified")
    assert chain["severity"] == "Critical" and "1 issue" in chain["evidence"]
    assert "Default credentials accepted on a web admin panel" in chain["evidence"]
    # a default login with nothing else on the host is already Critical on its own, not a chain
    assert "chain:default-login-amplified" not in titles(insights.chains([default_login()]))


def test_a_default_login_counts_as_the_way_in_for_an_exploited_flaw():
    kev = {"source": "cve-local", "title": "CVE-2024-9", "severity": "Critical",
           "tags": ["cve", "kev"], "affected_url": "https://x"}
    cs = insights.chains([kev, default_login()])
    assert "chain:exploited-and-exposed" in titles(cs)


def test_one_issue_across_many_hosts_is_systemic():
    by_host = {f"h{i}": [{"source": "web_headers", "title": "No CSP header", "severity": "Low"}] for i in range(6)}
    out = insights.systemic(by_host, min_hosts=5)
    assert len(out) == 1
    assert out[0]["key"] == "systemic:web_headers:no csp header"
    assert "on 6 hosts" in out[0]["title"] and out[0]["severity"] == "Low" and "systemic" in out[0]["tags"]


def test_below_threshold_is_not_systemic():
    by_host = {f"h{i}": [{"source": "web_headers", "title": "No CSP header", "severity": "Low"}] for i in range(3)}
    assert insights.systemic(by_host, min_hosts=5) == []


def test_systemic_ignores_chains_and_keeps_the_worst_severity():
    by_host = {f"h{i}": [
        {"source": "insight", "title": "a chain", "severity": "Critical", "tags": ["chain"]},
        {"source": "cve-local", "title": f"nginx 1.18 CVE-2021-{i}", "severity": "High" if i == 0 else "Medium"},
    ] for i in range(5)}
    out = insights.systemic(by_host, min_hosts=5)
    assert len(out) == 1  # the insight row is never folded into a systemic one
    assert out[0]["key"].startswith("systemic:cve-local:") and out[0]["severity"] == "High"


def test_no_chain_without_both_halves():
    # A secret alone, an admin alone, and ordinary findings imply nothing on their own.
    assert insights.chains([secret()]) == []
    assert insights.chains([admin()]) == []
    assert insights.chains([ordinary(), ordinary(title="Server banner")]) == []
    # A takeover with nothing else to inherit is not a chain either.
    assert insights.chains([{"source": "subdomain_takeover", "title": "t", "severity": "High"}]) == []


def test_a_closed_or_disproven_finding_is_the_caller_s_job_not_chains():
    # chains() trusts the list it is given; the pipeline filters closed/not_confirmed first.
    # So two real halves always chain -- this documents that contract.
    assert len(insights.chains([secret(), admin()])) == 1
