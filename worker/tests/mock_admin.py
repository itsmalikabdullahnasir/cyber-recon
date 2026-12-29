"""A tiny, dependency-free mock admin panel for exercising a default-credential scanner.

Standard library only; binds to 127.0.0.1 and is meant for LOCAL testing, never a real
deployment. It mimics the login shapes a scanner meets in the wild:

  * /login          form login protected by a per-GET CSRF token (token echoed in a
                    hidden field *and* a cookie; the POST must present a matching pair)
  * /nocsrf/login   the same, minus the CSRF check (creds alone decide the outcome)
  * /basic          HTTP Basic auth
  * /dashboard      a page reachable only with a valid session cookie

Use ``start()`` from a test, or run the module to serve it for a browser.
"""
from __future__ import annotations

import argparse
import base64
import html
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

_LOGIN_FORM = """<!doctype html><html><head><title>Admin</title></head><body>
<h1>Sign in</h1>{error}
<form method="POST" action="{action}">
<input name="username" placeholder="username">
<input type="password" name="password" placeholder="password">
{csrf}<button type="submit">Sign in</button>
</form></body></html>"""


def _make_handler(user: str, password: str):
    csrf_tokens: set[str] = set()      # tokens handed out by a GET of a CSRF-guarded form
    sessions: set[str] = set()         # session ids issued after a successful login
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):  # silence the default stderr access log
            pass

        # -- small response helpers --------------------------------------
        def _send(self, status: int, body: str = "", headers: dict | None = None):
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _cookies(self) -> SimpleCookie:
            jar = SimpleCookie()
            if "Cookie" in self.headers:
                jar.load(self.headers["Cookie"])
            return jar

        def _login_page(self, action: str, *, csrf: bool, error: bool = False):
            fields = ""
            headers = {}
            if csrf:
                token = secrets.token_hex(16)
                with lock:
                    csrf_tokens.add(token)
                fields = f'<input type="hidden" name="csrf" value="{token}">'
                headers["Set-Cookie"] = f"csrftoken={token}; Path=/"
            page = _LOGIN_FORM.format(
                action=action, csrf=fields,
                error='<p class="error">Invalid credentials</p>' if error else "")
            self._send(200, page, headers)

        def _authenticate(self, posted_user: str, posted_pass: str) -> str | None:
            """Return a fresh session id on correct creds, else None."""
            if posted_user == user and posted_pass == password:
                sid = secrets.token_hex(16)
                with lock:
                    sessions.add(sid)
                return sid
            return None

        def _form(self) -> dict[str, str]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode() if length else ""
            return {k: v[0] for k, v in parse_qs(raw).items()}

        # -- routes ------------------------------------------------------
        def do_GET(self):
            if self.path == "/" or self.path == "":
                self._send(200, '<ul><li><a href="/login">/login</a></li>'
                                '<li><a href="/nocsrf/login">/nocsrf/login</a></li>'
                                '<li><a href="/basic">/basic</a></li>'
                                '<li><a href="/dashboard">/dashboard</a></li></ul>')
            elif self.path == "/login":
                self._login_page("/login", csrf=True)
            elif self.path == "/nocsrf/login":
                self._login_page("/nocsrf/login", csrf=False)
            elif self.path == "/dashboard":
                sid = self._cookies().get("session")
                if sid and sid.value in sessions:
                    self._send(200, "<h1>Welcome admin — control panel</h1>")
                else:
                    self._send(302, "", {"Location": "/login"})
            elif self.path == "/basic":
                want = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
                if self.headers.get("Authorization") == want:
                    self._send(200, "basic-ok")
                else:
                    self._send(401, "auth required", {"WWW-Authenticate": 'Basic realm="Mock Admin"'})
            else:
                self._send(404, "not found")

        def do_POST(self):
            if self.path == "/login":
                form = self._form()
                cookie = self._cookies().get("csrftoken")
                posted = form.get("csrf", "")
                csrf_ok = bool(cookie) and cookie.value == posted and posted in csrf_tokens
                sid = self._authenticate(form.get("username", ""), form.get("password", "")) if csrf_ok else None
                if sid:
                    with lock:
                        csrf_tokens.discard(posted)
                    self._send(302, "", {"Location": "/dashboard", "Set-Cookie": f"session={sid}; HttpOnly; Path=/"})
                else:
                    self._login_page("/login", csrf=True, error=True)
            elif self.path == "/nocsrf/login":
                form = self._form()
                sid = self._authenticate(form.get("username", ""), form.get("password", ""))
                if sid:
                    self._send(302, "", {"Location": "/dashboard", "Set-Cookie": f"session={sid}; HttpOnly; Path=/"})
                else:
                    self._login_page("/nocsrf/login", csrf=False, error=True)
            else:
                self._send(404, "not found")

    return Handler


def start(port: int = 0, user: str = "admin", password: str = "admin") -> tuple:
    """Start the server in a daemon thread. Returns (httpd, base_url, thread).
    port=0 picks a free port. Caller shuts it down with httpd.shutdown()."""
    httpd = ThreadingHTTPServer(("127.0.0.1", port), _make_handler(user, password))
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, base_url, thread


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Mock admin panel (local testing only).")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="admin")
    args = ap.parse_args()
    httpd, base_url, _ = start(args.port, args.user, args.password)
    print(f"mock admin panel serving at {base_url}  (creds: {args.user}/{args.password})")
    print(f"  {base_url}/login  {base_url}/nocsrf/login  {base_url}/basic  {base_url}/dashboard")
    try:
        threading.Event().wait()  # start() already serves in a daemon thread; just block
    except KeyboardInterrupt:
        httpd.shutdown()
