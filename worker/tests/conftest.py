import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Required settings, so get_settings() works in any test file run on its own
# (otherwise only tests imported after the first setter would have them).
os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app import pipeline  # noqa: E402

STILL_ANSWER = pipeline.Pipeline._still_answer


@pytest.fixture(autouse=True)
def _sites_are_up(monkeypatch):
    """No test talks to a real site: after nuclei, every host counts as still up."""
    monkeypatch.setattr(pipeline.Pipeline, "_still_answer", staticmethod(list))
