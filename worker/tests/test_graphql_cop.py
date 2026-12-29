"""graphql-cop: the pure parser (JSON array + result filter), and api-gated wiring."""

from app.runners.graphql_cop import _rows, _parse_json_array
from app.modules.registry import MODULES_BY_ID, BUILTIN_PROFILES
from app.strategy import classify

URL = "https://api.example.com/graphql"

# graphql-cop emits every test it ran; only result:true are real findings.
SAMPLE = [
    {"title": "Introspection", "description": "Introspection is enabled",
     "impact": "Information Leakage", "severity": "HIGH", "result": True, "curl_verify": "curl ..."},
    {"title": "Alias Overloading", "description": "100+ aliases allowed",
     "impact": "Denial of Service", "severity": "HIGH", "result": True, "curl_verify": ""},
    {"title": "Field Suggestions", "description": "not enabled",
     "impact": "Information Leakage", "severity": "LOW", "result": False, "curl_verify": ""},
]


def test_rows_keeps_only_fired_tests_and_maps_severity():
    rows = _rows(SAMPLE, URL)
    assert len(rows) == 2  # the result:false "Field Suggestions" is dropped
    titles = " ".join(r["msg"] for r in rows)
    assert "Introspection" in titles and "Alias Overloading" in titles
    assert all(r["severity"] == "High" for r in rows)   # HIGH -> High
    assert all(r["url"] == URL and r["method"] == "POST" for r in rows)
    assert all(r["key"].startswith("graphql-cop:") for r in rows)
    assert len({r["key"] for r in rows}) == 2


def test_parse_json_array_finds_the_array_after_a_human_notice_line():
    out = ("https://api.example.com/graphql does not seem... (consider -f)\n"
           '[{"title": "Introspection", "result": true, "severity": "HIGH", "description": "on"}]')
    data = _parse_json_array(out)
    assert isinstance(data, list) and data and data[0]["title"] == "Introspection"


def test_parse_json_array_empty_when_not_graphql():
    assert _parse_json_array("foo.com does not seem to be running GraphQL.\n[]") == []
    assert _parse_json_array("") == []
    assert _parse_json_array("not json at all") == []


def test_rows_of_empty_or_malformed_is_empty():
    assert _rows([], URL) == []
    assert _rows("oops", URL) == []


# -- the module is registered and gated on an API stack -------------------------

def test_graphql_cop_module_is_api_gated_and_in_the_api_and_full_profiles():
    m = MODULES_BY_ID["graphql_cop"]
    assert m.requires_stack == "api"
    assert m.entry == "run" and m.runner == "graphql_cop" and m.source == "graphql-cop"
    assert m.enable_setting == "enable_graphql_cop"
    # Gated, so it is safe to ship in the default full scan and the API workflow.
    assert "graphql_cop" in BUILTIN_PROFILES["basic_full"]["modules"]
    assert "graphql_cop" in BUILTIN_PROFILES["api_check"]["modules"]


def test_api_gate_matches_a_graphql_stack_only():
    gql = classify(["GraphQL", "Apollo"])
    assert gql.matches("api")
    plain = classify(["nginx", "PHP"])
    assert not plain.matches("api")
