"""The migrations, read as text: order, safety of the functions, and that they
offer what the worker calls. Behaviour in the database itself is not tested here."""

import inspect
import re
from pathlib import Path

import pytest
from test_worker import FakeDB, _bare_pipeline

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent.parent / "supabase" / "migrations"
FILES = sorted(MIGRATIONS_DIR.glob("*.sql"))
SQL = {f.name: f.read_text(encoding="utf-8") for f in FILES}
FUNCTION = re.compile(r"create or replace function\s+(?:public\.)?(\w+)\s*\((.*?)\)\s*returns(.*?)\bas\s+(\$\w*\$)(.*?)\4", re.I | re.S)


def latest(name: str) -> tuple[str, str, str]:
    """(arguments, options, body) of a function as the last migration defines it."""
    found = [m for sql in SQL.values() for m in FUNCTION.finditer(sql) if m[1].lower() == name]
    assert found, f"no migration creates {name}()"
    return found[-1][2], found[-1][3], found[-1][5]


def test_migration_names_are_valid_and_unique():
    stamps = []
    for f in FILES:
        m = re.fullmatch(r"(\d{14})_\w+\.sql", f.name)
        assert m, f"{f.name} does not follow YYYYMMDDHHMMSS_name.sql"
        stamps.append(m[1])
    assert len(stamps) >= 20 and len(set(stamps)) == len(stamps)


def test_every_security_definer_function_pins_its_search_path():
    """Otherwise a caller could put a function of the same name in front of ours."""
    checked = 0
    for name, sql in SQL.items():
        for m in FUNCTION.finditer(sql):
            if "security definer" in m[3].lower():
                checked += 1
                assert re.search(r"set search_path\s*(=|to)\s*'?public", m[3], re.I), f"{name}: {m[1]}()"
    assert checked > 20


@pytest.mark.parametrize("name", ["cancel_scan", "requeue_scan"])
def test_people_can_only_change_their_own_scans(name):
    _, _, body = latest(name)
    assert re.search(r"recon_is_admin\(\)\s+or\s+requested_by\s*=\s*auth\.uid\(\)", body)


WORKER_ONLY = ["claim_scan", "heartbeat_scan", "reap_expired_scans", "upsert_findings", "record_daily_metrics", "recon_prune"]


@pytest.mark.parametrize("name", WORKER_ONLY)
def test_worker_functions_are_closed_to_the_browser(name):
    everything = "\n".join(SQL.values())
    revoked = [s for s in re.findall(r"revoke all on function.*?;", everything, re.S | re.I) if f"public.{name}(" in s]
    assert revoked and all("anon" in s and "authenticated" in s for s in revoked)
    granted = [s for s in re.findall(r"grant execute on function.*?;", everything, re.S | re.I) if f"public.{name}(" in s]
    assert granted and all("service_role" in s and "authenticated" not in s for s in granted)


@pytest.mark.parametrize("name", ["claim_scan", "heartbeat_scan", "upsert_findings"])
def test_the_worker_calls_the_functions_with_their_real_arguments(name):
    in_sql = re.findall(r"\bp_\w+", latest(name)[0])
    in_tests = [p for p in inspect.signature(getattr(FakeDB, f"_{name}")).parameters if p != "self"]
    assert in_tests == in_sql  # and FakeDB refuses a call with any other argument


def test_every_finding_column_the_worker_sends_is_stored(monkeypatch, tmp_path):
    row = _bare_pipeline(monkeypatch, tmp_path)._row({"title": "T", "severity": "Low"}, "exposure", "exposure", "example.com", None)
    stored = re.search(r"insert into public\.findings[^(]*\((.*?)\)", latest("upsert_findings")[2], re.S)[1]
    assert set(row) <= {c.strip() for c in stored.split(",")}
