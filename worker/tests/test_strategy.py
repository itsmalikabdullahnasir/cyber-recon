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


def test_a_php_cms_guess_is_vetoed_on_a_dotnet_stack():
    # The int.bahria case: an ASP.NET/IIS site a stray signal mislabelled "WordPress".
    # A PHP CMS never runs on .NET, so the guess is dropped and wpscan will not fire.
    for dotnet in (["Microsoft-IIS:10.0"], ["ASP.NET", "IIS"], ["ASP_NET:4.0.30319"],
                   ["Windows Server"], ["Microsoft ASP.NET"]):
        s = classify(["WordPress", *dotnet])
        assert s.cms is None, f"WordPress should be vetoed alongside {dotnet}"
        assert not s.matches("wordpress") and not s.matches("cms")
    # The veto is specific to PHP CMSes: SharePoint genuinely IS a .NET CMS, so it stays.
    assert classify(["SharePoint", "Microsoft-IIS:10.0"]).cms == "sharepoint"
    # A real WordPress site on a normal LAMP stack is untouched — wpscan still runs.
    assert classify(["WordPress 6.4", "nginx", "PHP"]).cms == "wordpress"


def test_paced_goes_gentler_only_behind_a_waf():
    s = classify(["nginx"], waf="Cloudflare")
    assert s.behind_waf
    assert s.paced(40, 0) == (20, 25)    # threads halved; an unlimited rate gets capped
    assert s.paced(40, 10) == (20, 10)   # a lower configured rate is kept as-is
    assert s.paced(3, 100) == (2, 25)    # threads floored at 2, rate capped
    plain = classify(["nginx"])
    assert not plain.behind_waf and plain.paced(40, 0) == (40, 0)  # untouched off a WAF


def test_wordlist_keys_follow_the_detected_stack():
    assert classify(["WordPress", "PHP"]).wordlist_keys() == ["wordpress"]
    assert classify(["React", "Next.js"]).wordlist_keys() == ["api"]   # a SPA earns the API list
    assert "api" in classify(["GraphQL", "Express"]).wordlist_keys()
    assert classify(["Microsoft-IIS:10.0", "ASP.NET"]).wordlist_keys() == ["dotnet"]
    assert classify(["nginx"]).wordlist_keys() == []                   # plain site: common list only
    # WordPress on IIS: the CMS is vetoed, so only the .NET list is folded in.
    assert classify(["WordPress", "Microsoft-IIS:10.0"]).wordlist_keys() == ["dotnet"]
    assert classify(["ASP.NET"]).dotnet and not classify(["nginx"]).dotnet


def test_backend_frameworks_are_recognised_and_name_their_wordlist():
    # Each framework is detected and drives its own wordlist key.
    assert classify(["Laravel"]).framework == "laravel"
    assert classify(["Symfony"]).framework == "symfony"
    assert classify(["CodeIgniter"]).framework == "codeigniter"
    assert classify(["Django"]).framework == "django"
    assert classify(["Flask", "Werkzeug"]).framework == "flask"
    assert classify(["Ruby on Rails"]).framework == "rails"
    assert classify(["Spring Boot"]).framework == "spring"
    # A plain site has no framework.
    assert classify(["nginx", "PHP"]).framework is None
    # The framework shows up in the labels and the plan summary.
    s = classify(["Laravel", "nginx"])
    assert "fw:laravel" in s.labels and "laravel paths" in s.summary()


def test_a_framework_folds_its_list_in_on_top_of_the_api_list():
    # Frameworks the API regex already knows stay API-heavy AND name their framework
    # list, so the dir-brute folds in both the generic and the specific paths.
    assert classify(["Laravel"]).wordlist_keys() == ["api", "laravel"]
    assert classify(["Django"]).wordlist_keys() == ["api", "django"]
    assert classify(["Spring Boot"]).wordlist_keys() == ["api", "spring"]
    assert classify(["Flask"]).wordlist_keys() == ["api", "flask"]
    assert classify(["Ruby on Rails"]).wordlist_keys() == ["api", "rails"]
    # CodeIgniter is an MVC framework, not API-first: only its own list is folded in.
    ci = classify(["CodeIgniter"])
    assert not ci.api_heavy and ci.wordlist_keys() == ["codeigniter"]


def test_a_php_framework_guess_is_vetoed_on_a_dotnet_stack():
    # Same reasoning as the PHP CMS veto: Laravel/Symfony/CodeIgniter never run on .NET.
    for fw in (["Laravel"], ["Symfony"], ["CodeIgniter"]):
        s = classify([*fw, "Microsoft-IIS:10.0", "ASP.NET"])
        assert s.framework is None, f"{fw} should be vetoed on a .NET stack"
    # A JVM/Python framework is not PHP, so it survives a stray .NET signal.
    assert classify(["Spring Boot", "ASP.NET"]).framework == "spring"
    # On a normal stack the PHP framework is kept.
    assert classify(["Laravel", "nginx"]).framework == "laravel"


def test_empty_input_is_a_blank_strategy():
    s = classify(None)
    assert s == Strategy() and s.summary() == ""


def test_escalation_deepens_the_later_discovery_stages():
    # The engine sets escalate after a serious finding; on its own it deepens the crawl,
    # the API hunt and the wordlists, and shows up in the summary -- even with no stack.
    s = Strategy(escalate=True, escalate_reason="a default login was accepted")
    assert s.katana_browser_seconds(20) == 40
    assert s.api_fuzz_seconds(60) == 90
    assert "api" in s.wordlist_keys()
    assert "deeper surface mapping" in s.summary() and "default login" in s.summary()
    # A plain scan with nothing found does none of that.
    plain = Strategy()
    assert plain.katana_browser_seconds(20) == 20 and plain.wordlist_keys() == [] and plain.summary() == ""
