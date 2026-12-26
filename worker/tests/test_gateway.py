"""The gateway (Caddy) lets only named addresses through. One that is missing there
works on the server itself and is a 404 for the website."""

import re
from fnmatch import fnmatch
from pathlib import Path

from fastapi.routing import APIRoute

from app import main

CADDYFILE = (Path(__file__).parent.parent / "deploy" / "Caddyfile").read_text(encoding="utf-8")


def test_every_worker_address_passes_the_gateway():
    allowed = " ".join(re.findall(r"^\s*(?:path|handle) (/.*?)(?: \{)?$", CADDYFILE, re.M)).split()
    for route in (r for r in main.app.routes if isinstance(r, APIRoute)):
        path = re.sub(r"\{\w+\}", "x", route.path)
        assert any(fnmatch(path, pattern) for pattern in allowed), f"{route.path} is not in the Caddyfile"
