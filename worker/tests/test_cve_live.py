"""The full public record of a CVE for its page."""

import httpx
import pytest
from fastapi.testclient import TestClient

from app import cve_live, main

RECORD = {
    "id": "CVE-2026-142747", "sourceIdentifier": "secure@microsoft.com", "vulnStatus": "Analyzed", "published": "2026-12-08T18:23:29.990",
    "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "Use after free in Windows DNS."}],
    "affected": [{"affectedData": [
        {"vendor": "Microsoft", "product": f"Windows Server 2019{suffix}", "versions": [
            {"version": "10.0.17763.0", "lessThan": "10.0.17763.9623", "status": "affected"}, {"version": "11", "status": "unaffected"}]}
        for suffix in ("", " (Server Core installation)")]}],
    "metrics": {
        "cvssMetricV31": [{"source": "secure@microsoft.com", "cvssData": {"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}],
        "ssvcV203": [{"ssvcData": {"options": [{"exploitation": "none"}, {"automatable": "no"}]}}]},
    "weaknesses": [{"description": [{"value": "CWE-416"}, {"value": "NVD-CWE-noinfo"}]}],
    "references": [{"url": "https://blog.example/x", "tags": []}, {"url": "javascript:alert(1)", "tags": ["Patch"]},
                   {"url": "https://gone.example", "tags": ["Broken Link"]}, {"url": "https://msrc.example/x", "tags": ["Vendor Advisory", "Patch"]}],
}


@pytest.fixture
def client(monkeypatch):
    settings = type("S", (), {"worker_secret": "s", "nvd_api_key": ""})()
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(cve_live, "get_settings", lambda: settings)
    cve_live._cache.clear()
    calls, answers = [], {"nvd": {"vulnerabilities": [{"cve": RECORD}]}, "epss": {"data": [{"epss": "0.00536", "percentile": "0.46", "date": "2026-12-25"}]}}

    def get(url, **_):
        kind = "epss" if "first.org" in url else "nvd"
        calls.append(kind)
        if answers[kind] is None:
            raise httpx.ConnectTimeout("slow")
        return httpx.Response(200, json=answers[kind], request=httpx.Request("GET", url))

    monkeypatch.setattr(cve_live.httpx, "get", get)
    web = TestClient(main.app)
    web.ask = lambda i="CVE-2026-142747", **h: web.get(f"/cve/{i}/public", headers=h or {"X-Worker-Secret": "s"})
    web.calls, web.answers = calls, answers
    return web


def test_the_record_in_short(client):
    answer = client.ask().json()
    record = answer["record"]
    assert record["summary"] == "Use after free in Windows DNS." and record["weaknesses"] == ["CWE-416"] and record["reporter"] == "microsoft.com"
    assert record["affected"] == [{"name": "Microsoft Windows Server 2019", "versions": [
        {"from": "10.0.17763.0", "fixed": "10.0.17763.9623", "last": "", "single": False}]}]
    assert [link["url"] for link in record["links"]] == ["https://msrc.example/x", "https://blog.example/x"]
    assert record["cisa"] == {"exploitation": "none", "automatable": "no"} and record["attacked"] is None
    assert record["scores"][0]["score"] == 8.1 and answer["forecast"]["chance"] == 0.00536
    client.ask()
    assert sorted(client.calls) == ["epss", "nvd"]  # the second time from memory


def test_without_the_list_of_the_reporter_the_one_of_nvd_is_used():
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", "versionEndExcluding": "10.0.14393.9782"}
    record = cve_live.parse({"configurations": [{"nodes": [{"cpeMatch": [match]}]}]})
    assert record["affected"] == [{"name": "microsoft windows server 2016", "versions": [{"from": "", "fixed": "10.0.14393.9782", "last": "", "single": False}]}]


def test_a_release_and_a_build_are_no_range():
    row = lambda low, before: cve_live._row(low, before, None)["from"]  # noqa: E731
    assert row("3.5.0", "2.0.50727.9192") == row("3.0.0.0", "2.0.50727.8990 AND 4.7.4152.0") == ""
    assert row("10.0.17763.0", "10.0.17763.9623") == "10.0.17763.0"


def test_a_silent_public_list_is_said_and_asked_again(client):
    client.answers["nvd"] = None
    assert client.ask().json() == {"answered": False, "record": None, "forecast": {"chance": 0.00536, "higher_than": 0.46, "date": "2026-12-25"}}
    client.answers["nvd"] = {"vulnerabilities": []}
    assert client.ask().json()["answered"] is True and client.ask().json()["record"] is None
    client.answers.update(nvd={"vulnerabilities": [{"cve": RECORD}]}, epss=None)
    answer = client.ask().json()
    assert answer["record"] and answer["forecast"] is None


def test_only_a_cve_number_and_only_with_the_secret(client):
    assert client.ask("CVE-1&x=2").status_code == 400
    assert client.get("/cve/CVE-2026-142747/public").status_code == 401
    assert client.calls == []
