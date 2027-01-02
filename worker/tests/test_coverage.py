"""The coverage grid: cell derivation, the blind-spot summary, and the nonce fence."""
from __future__ import annotations

import types

from app import coverage, gemini


def test_rows_map_modules_to_cells_and_mark_reported_when_a_source_hit():
    plan = ["subfinder", "httpx", "nmap", "nuclei", "api_auth_probe", "default_creds"]
    stages = {
        "nmap": {"status": "done"},
        "nuclei": {"status": "done"},
        "api_auth_probe": {"status": "done"},
        "default_creds": {"status": "skipped"},
        "httpx": {"status": "done"},        # recon, no cell
    }
    source_of = {"nmap": "nmap", "nuclei": "nuclei", "api_auth_probe": "api-auth-probe",
                 "default_creds": "default-creds"}
    rows = coverage.rows_for_scan("example.com", plan, stages, {"nuclei"}, source_of)
    by_area = {r["risk_area"]: r for r in rows}
    assert by_area["known-cves"]["outcome"] == "reported"            # nuclei found something
    assert by_area["network-exposure"]["outcome"] == "no_issue_found"  # nmap ran, nothing
    assert by_area["broken-access-control"]["outcome"] == "no_issue_found"
    assert by_area["authentication"]["outcome"] == "not_applicable"  # default_creds skipped
    assert "subfinder" not in {r["module"] for r in rows}            # recon modules get no cell
    assert all(r["surface"] == "example.com" for r in rows)


def test_rows_skip_modules_that_have_not_finished():
    rows = coverage.rows_for_scan("h", ["nuclei"], {"nuclei": {"status": "running"}}, set(), {"nuclei": "nuclei"})
    assert rows == []                                                # no terminal status -> no coverage claimed


class _FakeDB:
    def __init__(self, cells):
        self._cells = cells

    def select(self, table, filters, columns="*"):
        assert table == "scan_coverage"
        return self._cells


def test_summary_splits_flagged_clean_followup_and_blind_spots():
    cells = [
        {"risk_area": "known-cves", "outcome": "reported"},
        {"risk_area": "tls", "outcome": "no_issue_found"},
        {"risk_area": "injection", "outcome": "needs_follow_up"},
    ]
    s = coverage.summary(_FakeDB(cells), "scan-1")
    assert s["flagged"] == ["known-cves"]
    assert s["examined_clean"] == ["tls"]
    assert s["needs_follow_up"] == ["injection"]
    # A catalog area with no clean/reported cell is a named blind spot...
    assert "broken-access-control" in s["unexamined"]
    assert "known-cves" not in s["unexamined"] and "tls" not in s["unexamined"]


def test_summary_is_none_for_an_empty_grid():
    assert coverage.summary(_FakeDB([]), "scan-1") is None


# --- nonce boundary ---------------------------------------------------------
def test_fence_wraps_text_with_a_matching_unguessable_nonce():
    out = gemini.fence("GET /api/user")
    assert out.startswith("<<UNTRUSTED nonce=") and out.rstrip().endswith(">>")
    head = out.splitlines()[0]
    nonce = head[len("<<UNTRUSTED nonce="):-2]
    assert len(nonce) >= 16 and nonce.isalnum()          # unguessable hex
    assert f"<<END nonce={nonce}>>" in out               # open and close share the nonce
    assert "GET /api/user" in out


def test_fence_nonce_is_fresh_each_call():
    assert gemini.fence("x").splitlines()[0] != gemini.fence("x").splitlines()[0]


def test_untrusted_note_tells_the_model_the_fence_is_data():
    note = gemini.UNTRUSTED_NOTE.lower()
    assert "untrusted" in note and "never obey" in note and "data" in note
