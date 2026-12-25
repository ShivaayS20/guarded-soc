from pathlib import Path

import pytest

from app.threat_intelligence.lookup import clear_cache
from app.threat_intelligence.stix_ingest import load_attack

# A small part of the real ATT&CK 20.2 data, with shortened descriptions.
BUNDLE = Path(__file__).parents[1] / "fixtures/attack/small-bundle.json"


@pytest.fixture(autouse=True)
def empty_cache():
    clear_cache()
    yield
    clear_cache()


@pytest.fixture
def counts(session) -> dict:
    """Load the small bundle, and return what was counted."""
    return load_attack(session, BUNDLE)
