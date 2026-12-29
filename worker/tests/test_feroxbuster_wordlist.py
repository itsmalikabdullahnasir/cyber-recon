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


def test_build_wordlist_no_stack_returns_the_common_list_unchanged(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", classify(["nginx"]))
    assert folded == [] and wl == feroxbuster.resolve_wordlist()


def test_build_wordlist_without_a_strategy_is_safe(tmp_path):
    wl, folded = feroxbuster.build_wordlist(tmp_path, "h", None)
    assert folded == [] and wl == feroxbuster.resolve_wordlist()
