"""wapiti: the pure JSON->rows parser, and that the module is wired opt-in."""

from app.runners.wapiti import _rows, _sev
from app.modules.registry import MODULES_BY_ID, BUILTIN_PROFILES

URL = "https://shop.example.com/app/"

SAMPLE = {
    "vulnerabilities": {
        "SQL Injection": [
            {"method": "GET", "path": "https://shop.example.com/item.php?id=1",
             "info": "SQL injection via id", "level": 4, "parameter": "id", "module": "sql"},
        ],
        "Cross Site Scripting": [
            {"method": "POST", "path": "/search", "info": "Reflected XSS",
             "level": 3, "parameter": "q", "module": "xss"},
        ],
        "Htaccess Bypass": [
            {"method": "GET", "path": "/admin/", "info": "Access control bypass",
             "level": 2, "parameter": "", "module": "htaccess"},
        ],
    },
    # wapiti's maybes and notes: deliberately NOT turned into findings.
    "anomalies": {"Internal Server Error": [{"method": "GET", "path": "/x", "level": 1}]},
    "additionals": {"Fingerprint": [{"path": "/", "info": "nginx"}]},
    "classifications": {"SQL Injection": {"desc": "...", "sol": "..."}},
}


def _by_module(rows):
    out = {}
    for r in rows:
        out.setdefault(r["id"], []).append(r)
    return out


def test_rows_reads_only_confirmed_vulnerabilities_with_severity_by_level():
    rows = _rows(SAMPLE, URL)
    assert len(rows) == 3  # three vulnerabilities; anomalies/additionals ignored
    by = _by_module(rows)
    assert by["sql"][0]["severity"] == "Critical"   # level 4
    assert by["xss"][0]["severity"] == "High"       # level 3
    assert by["htaccess"][0]["severity"] == "Medium"  # level 2
    assert "id" in by["sql"][0]["msg"] and "SQL Injection" in by["sql"][0]["msg"]


def test_rows_keeps_absolute_urls_and_joins_relative_paths():
    by = _by_module(_rows(SAMPLE, URL))
    assert by["sql"][0]["url"] == "https://shop.example.com/item.php?id=1"  # absolute kept
    assert by["xss"][0]["url"] == "https://shop.example.com/search"        # relative joined
    assert by["xss"][0]["method"] == "POST"


def test_every_row_has_a_stable_distinct_key():
    rows = _rows(SAMPLE, URL)
    keys = [r["key"] for r in rows]
    assert len(set(keys)) == len(keys) and all(k.startswith("wapiti:") for k in keys)


def test_sev_defaults_to_low_on_a_missing_or_odd_level():
    assert _sev(0) == "Info" and _sev(1) == "Low"
    assert _sev(None) == "Low" and _sev("x") == "Low"


def test_rows_of_empty_or_malformed_report_is_empty():
    assert _rows({}, URL) == []
    assert _rows({"vulnerabilities": "oops"}, URL) == []


# -- the module is registered, opt-in, and in the web-vuln profile --------------

def test_wapiti_module_is_opt_in_not_in_default_full_but_in_web_vuln():
    m = MODULES_BY_ID["wapiti"]
    assert m.entry == "run" and m.runner == "wapiti" and m.source == "wapiti"
    assert m.enabled_by_default is False and m.enable_setting == "enable_wapiti"
    assert m.requires_stack is None  # runs on any web app it is pointed at
    # It submits forms, so it is NOT in the standard full scan...
    assert "wapiti" not in BUILTIN_PROFILES["basic_full"]["modules"]
    # ...but it is in the "Website vulnerabilities" workflow and in Everything.
    assert "wapiti" in BUILTIN_PROFILES["web_vuln"]["modules"]
    assert "wapiti" in BUILTIN_PROFILES["full_all"]["modules"]
