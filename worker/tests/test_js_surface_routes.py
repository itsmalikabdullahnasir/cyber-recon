"""Next.js SPA route recovery in js_surface: build manifests, __NEXT_DATA__ and the
app-router manifest. Pure functions plus the Reader. No network."""

import os

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import js_surface  # noqa: E402


# --- helpers ----------------------------------------------------------------
def test_js_unescape_handles_unicode_and_backslash_slash():
    assert js_surface._js_unescape(r"\u002fusers\u002f[id]") == "/users/[id]"
    assert js_surface._js_unescape(r"\/api\/v1") == "/api/v1"
    assert js_surface._js_unescape("/plain/path") == "/plain/path"


def test_norm_next_path_dynamic_segments():
    assert js_surface._norm_next_path("/users/[id]") == "/users/{id}"
    assert js_surface._norm_next_path("/blog/[...slug]") == "/blog/{slug}"
    assert js_surface._norm_next_path("/shop/[[...cat]]") == "/shop/{cat}"
    assert js_surface._norm_next_path("/about") == "/about"
    assert js_surface._norm_next_path("/") == "/"
    assert js_surface._norm_next_path("/trailing/") == "/trailing"
    assert js_surface._norm_next_path("relative") is None


def test_array_strings_keeps_bracketed_routes_intact():
    # A dynamic-route string contains ']' which must not end the array early.
    text = r'x:["\u002f","\u002fusers\u002f[id]","\u002fabout"] , rest:1'
    start = text.index("[") + 1
    got = [js_surface._js_unescape(s) for s in js_surface._array_strings(text, start)]
    assert got == ["/", "/users/[id]", "/about"]


# --- find_next_routes -------------------------------------------------------
def test_find_next_routes_from_build_manifest():
    # _buildManifest.js: unquoted sortedPages key, \u002f-escaped values, a dynamic route,
    # and internal pages that must be dropped.
    js = (r'self.__BUILD_MANIFEST=function(a){return {'
          r'"\u002f":[a],"\u002fusers\u002f[id]":[a],'
          r'sortedPages:["\u002f","\u002fabout","\u002fusers\u002f[id]","\u002f_app","\u002f_error"]}}')
    routes = js_surface.find_next_routes(js)
    assert "/" in routes
    assert "/about" in routes
    assert "/users/{id}" in routes
    assert "/_app" not in routes
    assert "/_error" not in routes


def test_find_next_routes_from_next_data():
    nd = '{"props":{"pageProps":{}},"page":"/dashboard/[team]","buildId":"abc123","query":{}}'
    assert "/dashboard/{team}" in js_surface.find_next_routes(nd)


def test_find_next_routes_from_app_manifest():
    app = '{"/page":["a.js"],"/settings/page":["b.js"],"/api/users/route":["c.js"]}'
    got = js_surface.find_next_routes(app)
    assert "/" in got            # "/page" -> root
    assert "/settings" in got    # "/settings/page" -> /settings
    assert "/api/users" in got   # "/api/users/route" -> /api/users


def test_find_next_routes_filters_static_and_dedupes():
    js = r'sortedPages:["\u002fabout","\u002fabout","\u002fmain.css","\u002flogo.png","\u002fapp.js"]'
    got = js_surface.find_next_routes(js)
    assert got.count("/about") == 1
    assert "/main.css" not in got
    assert "/logo.png" not in got
    assert "/app.js" not in got


def test_find_next_routes_empty_for_plain_script():
    assert js_surface.find_next_routes('function f(){return fetch("/api/x")}') == []


# --- webpack lazy-chunk enumeration -----------------------------------------
_WP = "https://h.example/_next/static/chunks/webpack-abc.js"


def test_find_webpack_chunks_rebuilds_lazy_chunk_urls_from_the_hash_map():
    runtime = ('var s={};s.p="/_next/";'
               's.u=function(e){return"static/chunks/"+e+"."+{40:"aaaa11",211:"c0ffee",55:"deadbe"}[e]+".js"};'
               's.miniCssF=function(e){return"static/css/"+e+"."+{40:"0f0f0f"}[e]+".css"};'
               'self.webpackChunk_N_E=self.webpackChunk_N_E||[];')
    got = js_surface.find_webpack_chunks(runtime, _WP)
    assert "https://h.example/_next/static/chunks/40.aaaa11.js" in got
    assert "https://h.example/_next/static/chunks/211.c0ffee.js" in got
    assert "https://h.example/_next/static/chunks/55.deadbe.js" in got
    assert not any(c.endswith(".css") for c in got)           # the css map is not a js chunk


def test_find_webpack_chunks_uses_the_app_router_name_map():
    runtime = ('s.u=e=>"static/chunks/"+({13:"app/dashboard/page",99:"main-app"}[e]||e)+"."'
               '+{13:"abc123",99:"def456"}[e]+".js";self.webpackChunk_N_E=[];')
    got = js_surface.find_webpack_chunks(runtime, _WP)
    assert "https://h.example/_next/static/chunks/app/dashboard/page.abc123.js" in got
    assert "https://h.example/_next/static/chunks/main-app.def456.js" in got


def test_find_webpack_chunks_empty_for_non_runtime_or_off_origin():
    assert js_surface.find_webpack_chunks('fetch("/api/x")', _WP) == []            # not a webpack runtime
    plain = 's.u=function(e){return"static/chunks/"+e+".js"}'                      # runtime but no hash map
    assert js_surface.find_webpack_chunks(plain, _WP) == []
    runtime = 's.u=function(e){return"static/chunks/"+e+"."+{40:"aaaa11",55:"bbbb22"}[e]+".js"};webpackChunk'
    assert js_surface.find_webpack_chunks(runtime, "https://h.example/assets/app.js") == []  # not under /_next/


def test_find_chunks_includes_both_literal_and_webpack_refs():
    runtime = ('self.webpackChunk_N_E=[];s.u=function(e){return"static/chunks/"+e+"."'
               '+{7:"11aa22",8:"33bb44"}[e]+".js"};importScripts("static/chunks/framework-x.js")')
    got = js_surface.find_chunks(runtime, _WP)
    assert "https://h.example/_next/static/chunks/framework-x.js" in got          # literal
    assert "https://h.example/_next/static/chunks/7.11aa22.js" in got             # enumerated


# --- Reader integration -----------------------------------------------------
def _reader():
    return js_surface.Reader("https://app.example.com/", "example.com", None, "app.example.com", "js_surface")


def test_reader_surfaces_next_pages_as_endpoints():
    r = _reader()
    r.markup(r'sortedPages:["\u002f","\u002fdashboard","\u002fusers\u002f[id]"]'
             ',"page":"/login","/api/orders/route":["x.js"]')
    kinds = {(e["kind"], e["url"]) for e in r.endpoints()}
    assert ("url", "https://app.example.com/dashboard") in kinds
    assert ("url", "https://app.example.com/users/{id}") in kinds
    assert ("url", "https://app.example.com/login") in kinds
    # an /api route is classified as an API endpoint, not a page
    assert ("api", "https://app.example.com/api/orders") in kinds


def test_reader_next_pages_carry_source():
    r = _reader()
    r.markup('"page":"/only-this"')
    page = next(e for e in r.endpoints() if e["url"].endswith("/only-this"))
    assert page["kind"] == "url"
    assert page["method"] == "GET"
    assert page["source"] == "js_surface"
