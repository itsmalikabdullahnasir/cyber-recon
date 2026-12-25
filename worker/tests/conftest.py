import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import pipeline  # noqa: E402

STILL_ANSWER = pipeline.Pipeline._still_answer


@pytest.fixture(autouse=True)
def _sites_are_up(monkeypatch):
    """No test talks to a real site: after nuclei, every host counts as still up."""
    monkeypatch.setattr(pipeline.Pipeline, "_still_answer", staticmethod(list))
