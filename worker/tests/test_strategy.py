"""Tech-stack strategy: what the active scan does with what fingerprinting found."""

from app.strategy import Strategy, classify


def test_a_react_spa_is_recognised_and_earns_a_longer_browser_crawl():
    s = classify(["React", "Next.js", "nginx"])
    assert s.spa and not s.cms and not s.api_heavy
    assert s.labels == ["SPA"]
    assert s.katana_browser_seconds(20) == 40  # doubled, SPA routes live in the browser
    assert s.katana_browser_seconds(60) == 90  # but capped
    assert s.api_fuzz_seconds(90) == 90         # unchanged: not API-first


def test_a_wordpress_site_is_recognised_by_its_fingerprints():
    for tech in (["WordPress 6.2"], ["wp-content"], ["WooCommerce"]):
        assert classify(tech).cms == "wordpress"
    assert classify(["Drupal"]).cms == "drupal"
    assert classify(["Joomla!"]).cms == "joomla"
    # Most-specific-first: a plain CMS with no SPA markers stays CMS-only.
    assert not classify(["WordPress"]).spa


def test_an_api_backend_earns_a_longer_fuzz_but_a_plain_site_does_not():
    api = classify(["GraphQL", "Apollo", "Express"])
    assert api.api_heavy and api.api_fuzz_seconds(90) == 135
    assert api.api_fuzz_seconds(200) == 240  # capped
    plain = classify(["nginx", "PHP"])
    assert not plain.api_heavy and plain.api_fuzz_seconds(90) == 90
    assert plain.labels == [] and plain.summary() == ""


def test_a_waf_is_flagged_from_tech_or_from_the_waf_name():
    assert classify(["Cloudflare"]).behind_waf
    assert classify(["nginx"], waf="Akamai").behind_waf
    assert not classify(["nginx"]).behind_waf


def test_zero_base_is_left_alone_so_a_disabled_pass_stays_disabled():
    s = classify(["React", "GraphQL"])
    assert s.katana_browser_seconds(0) == 0 and s.api_fuzz_seconds(0) == 0


def test_a_full_stack_summary_reads_as_a_plan():
    s = classify(["React", "WordPress", "GraphQL"], waf="Cloudflare")
    assert s.spa and s.cms == "wordpress" and s.api_heavy and s.behind_waf
    text = s.summary()
    assert "SPA" in text and "CMS:wordpress" in text and "API" in text and "WAF" in text
    assert "deeper browser crawl" in text and "wider API-path hunt" in text


def test_empty_input_is_a_blank_strategy():
    s = classify(None)
    assert s == Strategy() and s.summary() == ""
