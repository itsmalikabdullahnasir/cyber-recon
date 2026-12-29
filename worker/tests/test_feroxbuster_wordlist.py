"""feroxbuster: the stack-aware wordlist builder (common + stack lists, merged)."""

from app.runners import feroxbuster
from app.strategy import classify


def test_build_wordlist_folds_in_the_wordpress_list(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["WordPress", "PHP", "nginx"]))
    assert folded == ["wordpress"]
    words = wl.read_text(encoding="utf-8").split()
    assert "wp-login.php" in words          # from the WordPress list
    assert "admin" in words                 # from the common list
    assert len(words) == len(set(words))    # deduped


def test_build_wordlist_folds_in_dotnet_for_an_iis_stack(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["Microsoft-IIS:10.0", "ASP.NET"]))
    assert folded == ["dotnet"]
    assert "web.config" in wl.read_text(encoding="utf-8").split()


def test_build_wordlist_a_spa_gets_the_api_list(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["React", "Next.js"]))
    assert folded == ["api"]


def test_build_wordlist_folds_in_a_framework_list_on_top_of_the_api_one(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["Laravel", "nginx"]))
    assert folded == ["api", "laravel"]            # generic API list, then Laravel's own
    words = wl.read_text(encoding="utf-8").split()
    assert "artisan" in words                      # from the Laravel list
    assert len(words) == len(set(words))           # still deduped across all three lists


def test_build_wordlist_a_spring_stack_gets_the_actuator_paths(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["Spring Boot"]))
    assert folded == ["api", "spring"]
    words = wl.read_text(encoding="utf-8").split()
    assert "actuator/env" in words
    assert "actuator/heapdump" not in words        # never brute a path that writes a dump


def test_every_stack_key_has_a_bundled_wordlist_file():
    # Each key classify() can return must map to a real bundled list, or the fold is
    # silently dropped. Guards against adding a key without shipping its file.
    for key, name in feroxbuster.STACK_WORDLISTS.items():
        assert (feroxbuster.BUNDLED_DIR / name).exists(), f"missing wordlist for {key}"


def test_build_wordlist_no_stack_returns_the_common_list_unchanged(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["nginx"]))
    assert folded == [] and wl == feroxbuster.resolve_wordlist()


def test_build_wordlist_without_a_strategy_is_safe(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", None)
    assert folded == [] and wl == feroxbuster.resolve_wordlist()
