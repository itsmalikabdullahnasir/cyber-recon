"""The endpoint interest score: the surface worth a look must outrank static noise."""
from app.endpoints_rank import interest


def score(path, **kw):
    return interest("https://x" + path, path, **kw)


def test_admin_and_auth_paths_rank_high():
    assert score("/admin") >= 60
    assert score("/administrator/index.php") >= 60
    assert score("/administration") >= 60
    assert score("/wp-admin/") >= 60
    assert score("/.git/config") >= 60
    assert score("/login", kind="form") >= 80  # a login form is the top of the pile


def test_admin_named_themes_do_not_rank_as_admin():
    # /adminlte and friends are front-end themes, not an admin surface.
    assert score("/Content/adminlte/dist/css/x.css", kind="script") <= 5
    assert score("/assets/adminkit/app.js", kind="script") <= 5


def test_api_and_data_paths_rank_medium():
    assert 30 <= score("/api/v1/users", kind="api") <= 100
    assert score("/data/export.json") >= 30
    assert score("/backup.sql") >= 30


def test_static_assets_sink():
    assert score("/assets/app.4f3a.js", kind="script") <= 5
    assert score("/img/logo.png") == 0
    assert score("/fonts/inter.woff2") == 0


def test_interesting_beats_boring():
    assert score("/admin", kind="form") > score("/static/main.css", kind="script")
    assert score("/oauth/token") > score("/images/hero.jpg")


def test_params_and_reachability_add_weight():
    assert score("/search", params=["q", "page"], status=200) > score("/search")
    assert score("/admin", status=404) < score("/admin", status=200)  # a gone URL is less worth a look


def test_score_is_clamped_0_to_100():
    for p in ["/", "/admin/login/config/.git/.env/secret", "/a/b/c/d/e/f/g.js"]:
        s = score(p, kind="form", params=["a", "b", "c", "d", "e"], status=200)
        assert 0 <= s <= 100
