"""wpscan: the pure JSON->rows parser, and that the module is wired tech-gated."""

from app.runners.wpscan import _rows, _sev_for
from app.modules.registry import MODULES_BY_ID, BUILTIN_PROFILES
from app.strategy import classify

URL = "https://blog.example.com"

SAMPLE = {
    "version": {"number": "5.8", "status": "outdated", "found_by": "meta",
                "vulnerabilities": [{"title": "WP < 5.8.1 - Stored XSS"}]},
    "plugins": {
        "contact-form-7": {"version": {"number": "5.4"},
                           "location": f"{URL}/wp-content/plugins/contact-form-7/", "vulnerabilities": []},
        "akismet": {"version": {"number": "4.1"},
                    "location": f"{URL}/wp-content/plugins/akismet/",
                    "vulnerabilities": [{"title": "Akismet - XSS"}]},
    },
    "themes": {"twentytwenty": {"version": {"number": "1.2"},
                                "location": f"{URL}/wp-content/themes/twentytwenty/", "vulnerabilities": []}},
    "interesting_findings": [
        {"type": "headers", "to_s": "Interesting header", "url": f"{URL}/"},
        {"type": "config_backup", "to_s": "wp-config.php.bak found", "url": f"{URL}/wp-config.php.bak"},
    ],
    "users": {"admin": {}, "editor": {}},
}


def _by_id(rows):
    out = {}
    for r in rows:
        out.setdefault(r["id"], []).append(r)
    return out


def test_rows_covers_version_plugins_themes_findings_users():
    rows = _rows(SAMPLE, URL)
    by = _by_id(rows)
    # Core version is reported, and its known vulnerability is High.
    assert any("5.8" in r["msg"] for r in by["wp-version"])
    assert by["wp-version"][0]["severity"] == "Medium"  # outdated
    assert by["wp-core-vuln"][0]["severity"] == "High"
    # A plugin with no known vuln is Info; one with a vuln is High.
    assert by["wp-plugin"][0]["severity"] == "Info"
    assert "contact-form-7" in by["wp-plugin"][0]["msg"]
    assert by["wp-plugin-vuln"][0]["severity"] == "High"
    assert "akismet" in by["wp-plugin-vuln"][0]["msg"].lower()
    # Theme without a vuln is Info.
    assert by["wp-theme"][0]["severity"] == "Info"
    # Exposed config backup is High; a plain interesting header is Low.
    assert by["wp-config_backup"][0]["severity"] == "High"
    assert by["wp-headers"][0]["severity"] == "Low"
    # Enumerated usernames are reported once, Low.
    assert len(by["wp-users"]) == 1
    assert "admin" in by["wp-users"][0]["msg"]


def test_rows_of_empty_report_is_empty():
    assert _rows({}, URL) == []


def test_sev_marks_exposed_backups_high():
    assert _sev_for("config_backup") == "High"
    assert _sev_for("db_export") == "High"
    assert _sev_for("readme") == "Low"


def test_every_row_has_a_stable_key_and_url():
    for r in _rows(SAMPLE, URL):
        assert r["key"] and r["url"].startswith("http") and r["method"] == "GET"


# -- the module is registered and gated on WordPress ---------------------------

def test_wpscan_module_is_wordpress_gated_and_in_the_full_scan():
    m = MODULES_BY_ID["wpscan"]
    assert m.requires_stack == "wordpress"
    assert m.tier.name == "ACTIVE" if hasattr(m.tier, "name") else True
    assert m.entry == "run" and m.runner == "wpscan"
    # It ships in the default full scan (gated, so it only fires on WordPress).
    assert "wpscan" in BUILTIN_PROFILES["basic_full"]["modules"]


def test_requires_stack_matches_only_a_wordpress_stack():
    wp = classify(["WordPress", "PHP", "nginx"])
    assert wp.matches("wordpress") and wp.matches("cms")
    react = classify(["React", "Next.js"])
    assert not react.matches("wordpress")
    assert react.matches("spa") and not react.matches("cms")
    drupal = classify(["Drupal"])
    assert drupal.matches("cms") and not drupal.matches("wordpress")
