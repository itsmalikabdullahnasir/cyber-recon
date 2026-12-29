"""End-of-life flagging: a detected version is matched against the curated support table.
These use cycles that are long past or far in the future, so they stay stable over time."""
from app import eol


def test_a_version_past_vendor_support_is_flagged():
    st = eol.status("PHP", "8.0.30")
    assert st and st["product"] == "php" and st["cycle"] == "8.0" and st["eol_date"] == "2023-11-26"
    # OpenSSL cycles are three-part; the most specific match wins.
    assert eol.status("OpenSSL", "1.1.1w")["cycle"] == "1.1.1"
    # Apache 2.2 is long dead.
    assert eol.status("Apache httpd", "2.2.34")["cycle"] == "2.2"


def test_a_still_supported_version_reports_clean():
    assert eol.status("PHP", "8.3.1") is None            # 8.3 supported into 2027
    assert eol.status("Apache", "2.4.52") is None         # 2.4 marked still-supported
    assert eol.status("nginx", "1.24.0") is None


def test_unknown_or_versionless_software_is_not_guessed():
    assert eol.status("jQuery", "1.12.4") is None         # not in the table
    assert eol.status("PHP", None) is None
    assert eol.status("PHP", "") is None
    assert eol.status("", "8.0.0") is None


def test_aliases_map_to_one_product():
    assert eol.status("Microsoft-IIS", "7.5")["product"] == "iis"
    assert eol.status("postgres", "11.2")["product"] == "postgresql"
    assert eol.status("node", "16.20.0")["product"] == "node.js"
