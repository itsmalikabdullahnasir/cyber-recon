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
