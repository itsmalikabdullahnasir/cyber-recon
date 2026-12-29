"""The CVE list: products from the reporter, .NET Framework, and the lookup of one CVE."""

import pytest
from fastapi.testclient import TestClient

from app import cve_db, main
from app.modules.registry import BUILTIN_PROFILES, MODULES, MODULES_BY_ID


def item(cve_id, affected=None, configurations=None, published="2026-12-08T00:00:00"):
    return {"cve": {"id": cve_id, "published": published, "descriptions": [{"lang": "en", "value": "text"}],
                    "affected": [{"affectedData": affected}] if affected else [], "configurations": configurations or []}}


def framework(*versions):
    return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:microsoft:.net_framework:{v}:*:*:*:*:*:*:*"} for v in versions]}]}]


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "cve.sqlite3"
    conn = cve_db.connect(path)
    yield conn, path
    conn.close()


def ids(conn, name, version):
    vendor, product, _ = cve_db.resolve_product(name)
    return [c["id"] for c in cve_db.lookup(conn, product, version, vendor)]


def test_new_cve_matches_by_the_versions_its_reporter_gave(db):
    conn, _ = db
    cve_db._store(conn, item("CVE-2026-100001", [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server", "versions": [
        {"version": "2.4.0", "lessThan": "2.4.99", "status": "affected", "versionType": "semver"},
        {"version": "2.2.1", "status": "affected"}, {"version": "3.0.0", "status": "unaffected"}]}]))
    assert ids(conn, "apache", "2.4.60") == ["CVE-2026-100001"]
    assert ids(conn, "apache", "2.2.1") == ["CVE-2026-100001"]
    assert ids(conn, "apache", "2.4.99") == ids(conn, "apache", "3.0.0") == ids(conn, "apache", "2.3.9") == []


@pytest.mark.parametrize("version", [
    {"version": "0", "lessThan": "*", "status": "affected"},
    {"version": "n/a", "status": "affected"},
    {"version": "0", "status": "affected"},
    {"version": "7d1c26cc", "lessThan": "01e9026a", "versionType": "git", "status": "affected"},
    {"version": "3.0", "lessThan": "2.0.50727.8990 AND 4.7.4152.0", "status": "affected"},
    {"version": "1.0.0-6.1.7 and older", "status": "affected"},
])
def test_unclear_ranges_match_nothing(db, version):
    conn, _ = db
    cve_db._store(conn, item("CVE-2026-100002", [{"vendor": "x", "product": "thing", "versions": [version]}]))
    assert conn.execute("select count(*) from cpe_match").fetchone()[0] == 0


def test_the_list_of_nvd_replaces_the_one_of_the_reporter(db):
    conn, _ = db
    affected = [{"vendor": "x", "product": "nginx", "versions": [{"version": "0", "lessThan": "9", "status": "affected"}]}]
    cve_db._store(conn, item("CVE-2026-100003", affected))
    cve_db._store(conn, item("CVE-2026-100003", affected, framework("4.8")))
    assert [r["product"] for r in conn.execute("select product from cpe_match")] == [".net_framework"]


def cpe(vendor, product, before):
    return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", "versionEndExcluding": before}]}]}]


@pytest.mark.parametrize("name, vendor, product", [
    ("nginx", "f5", "nginx_open_source"), ("mysql", "oracle", "mysql_server"), ("node.js", "nodejs", "node"), ("isc bind", "isc", "bind_9")])
def test_a_product_is_found_under_its_other_names(db, name, vendor, product):
    conn, _ = db
    cve_db._store(conn, item("CVE-2026-100005", configurations=cpe(vendor, product, "2.0")))
    cve_db._store(conn, item("CVE-2026-100006", configurations=cpe(vendor, product + "_plugin", "2.0")))
    assert ids(conn, name, "1.9") == ["CVE-2026-100005"]
    assert ids(conn, name, "2.0") == []


def test_an_add_on_named_after_a_library_is_not_the_library(db):
    conn, _ = db
    versions = [{"version": "0", "lessThan": "9.0", "status": "affected"}]
    cve_db._store(conn, item("CVE-2026-100007", [{"vendor": "Drupal", "product": "Bootstrap", "versions": versions}]))
    cve_db._store(conn, item("CVE-2026-100008", [{"vendor": "Bootstrap", "product": "Bootstrap", "versions": versions}]))
    assert ids(conn, "bootstrap", "3.3.7") == ["CVE-2026-100008"]


def test_dotnet_release_narrows_the_exploited_cves(db):
    conn, _ = db
    cve_db._store(conn, item("CVE-2026-142748", configurations=framework("3.5", "4.8")))
    cve_db._store(conn, item("CVE-2024-29059", configurations=framework("4.8"), published="2024-03-23"))
    cve_db._store(conn, item("CVE-2026-100004", configurations=framework("4.8")))
    kev = {"CVE-2026-142748", "CVE-2024-29059"}
    found = lambda version: [c["id"] for c in cve_db.dotnet_exploited(conn, version, kev)[1]]  # noqa: E731
    assert found("4.0.30319") == found(None) == ["CVE-2026-142748", "CVE-2024-29059"]
    assert found("2.0.50727") == ["CVE-2026-142748"]
    assert cve_db.dotnet_exploited(conn, "4.0.30319", set())[1] == []


def test_epss_for_returns_scores_for_known_cves(db):
    conn, _ = db
    conn.executemany("insert into epss values (?,?,?)",
                     [("CVE-2026-100010", 0.42, 0.99), ("CVE-2026-100011", 0.01, 0.30)])
    conn.commit()
    scores = cve_db.epss_for(conn, ["cve-2026-100010", "CVE-2026-100011", "CVE-2026-404040"])
    assert scores == {"CVE-2026-100010": 0.42, "CVE-2026-100011": 0.01}  # case-folded, misses skipped


def test_lookup_ranks_by_exploit_probability(db):
    conn, _ = db
    affected = [{"vendor": "x", "product": "thing", "versions": [{"version": "1.0", "status": "affected"}]}]
    cve_db._store(conn, item("CVE-2026-100012", affected))
    cve_db._store(conn, item("CVE-2026-100013", affected))
    conn.executemany("insert into epss values (?,?,?)",
                     [("CVE-2026-100012", 0.02, 0.5), ("CVE-2026-100013", 0.80, 0.99)])
    conn.commit()
    out = cve_db.lookup(conn, "thing", "1.0", "x", kev=set())
    assert [c["id"] for c in out] == ["CVE-2026-100013", "CVE-2026-100012"]  # higher EPSS first
    assert out[0]["epss"] == 0.80 and out[1]["epss"] == 0.02


def test_sync_epss_parses_the_gzipped_feed(db, monkeypatch):
    import gzip
    conn, path = db
    csv = ("#model_version:v2026.06.15,score_date:2026-12-28T12:00:19Z\n"
           "cve,epss,percentile\n"
           "CVE-2026-100014,0.12345,0.98765\n"
           "CVE-2026-100015,0.00010,0.11111\n")

    class FakeResp:
        content = gzip.compress(csv.encode())

        def raise_for_status(self):
            pass

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url):
            return FakeResp()

    orig_connect = cve_db.connect
    monkeypatch.setattr(cve_db.httpx, "Client", FakeClient)
    monkeypatch.setattr(cve_db, "connect", lambda *a, **k: orig_connect(path))
    assert cve_db.sync_epss() == 2  # the comment and header lines are skipped
    assert cve_db.epss_for(conn, ["CVE-2026-100014"])["CVE-2026-100014"] == 0.12345


def test_one_cve_can_be_looked_up(db, monkeypatch, tmp_path):
    conn, path = db
    cve_db._store(conn, item("CVE-2026-142748", configurations=framework("3.5", "4.8")))
    conn.execute("insert into kev values ('CVE-2026-142748')")
    conn.execute("insert into meta values ('last_sync', '2026-12-26T00:00:00+00:00')")
    conn.commit()
    (tmp_path / "http/cves/2026").mkdir(parents=True)
    (tmp_path / "http/cves/2026/CVE-2026-142748.yaml").write_text("id: x")
    settings = type("S", (), {"cve_db_path": path, "nuclei_templates": str(tmp_path), "worker_secret": "s"})()
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(cve_db, "get_settings", lambda: settings)
    client, secret = TestClient(main.app), {"X-Worker-Secret": "s"}
    answer = client.get("/cve/cve-2026-142748", headers=secret).json()
    assert answer["active_test"] and answer["cve"]["known_exploited"]
    assert answer["cve"]["products"] == [{"vendor": "microsoft", "product": ".net_framework", "versions": ["3.5", "4.8"]}]
    assert client.get("/cve/CVE-2026-999999", headers=secret).json()["cve"] is None
    assert client.get("/cve/..%2f..%2fetc", headers=secret).status_code in (400, 404)
    assert client.get("/cve/CVE-2026-142748").status_code == 401


def test_every_built_in_workflow_is_complete():
    order = [m.id for m in MODULES]
    names = [p["name"] for p in BUILTIN_PROFILES.values()]
    assert len(set(names)) == len(names)
    for key, profile in BUILTIN_PROFILES.items():
        chosen = profile["modules"]
        assert chosen == sorted(set(chosen), key=order.index), key
        assert all(need in chosen for i in chosen for need in MODULES_BY_ID[i].dependencies), key
    assert BUILTIN_PROFILES["full_all"]["modules"] == order
