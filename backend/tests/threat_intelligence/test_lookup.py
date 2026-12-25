"""Looking up techniques, and the cache."""

import pytest
from sqlalchemy import event

from app.schemas.attack import TechniqueSummary
from app.threat_intelligence.lookup import (
    AttackDataMissing,
    UnknownTechnique,
    get_technique_details,
    search_attack_techniques,
)


def ids(found: list[TechniqueSummary]) -> list[str]:
    return [technique.technique_id for technique in found]


def test_details_of_t1078(session, counts):
    technique = get_technique_details(session, "T1078")
    assert technique.name == "Valid Accounts"
    assert "Initial Access" in [tactic.name for tactic in technique.tactics]
    assert technique.description.startswith("Adversaries may obtain and abuse credentials")
    assert get_technique_details(session, " t1078 ") == technique


@pytest.mark.parametrize("technique_id", ["T1066", "T1153", "T9999", "Valid Accounts", ""])
def test_unknown_revoked_and_deprecated_ids_are_refused(session, counts, technique_id):
    with pytest.raises(UnknownTechnique):
        get_technique_details(session, technique_id)


def test_second_lookup_does_not_ask_the_database(session, counts):
    statements = []

    def record(connection, cursor, statement, *_):
        statements.append(statement)

    engine = session.get_bind().engine
    event.listen(engine, "before_cursor_execute", record)
    try:
        get_technique_details(session, "T1078")
        assert len(statements) == 1
        get_technique_details(session, "T1110")
        search_attack_techniques(session, "accounts")
        assert len(statements) == 1
    finally:
        event.remove(engine, "before_cursor_execute", record)


def test_missing_data_is_an_error_and_is_not_cached(session):
    with pytest.raises(AttackDataMissing, match="load_attack.py"):
        search_attack_techniques(session, "accounts")
    with pytest.raises(AttackDataMissing):
        get_technique_details(session, "T1078")


def test_search_ranks_names_first(session, counts):
    assert ids(search_attack_techniques(session, "Valid accounts!"))[0] == "T1078"
    assert ids(search_attack_techniques(session, "registry run keys"))[0] == "T1547.001"
    assert ids(search_attack_techniques(session, "t1110")) == ["T1110"]


def test_search_results_are_short(session, counts):
    """The details would fill the context of an agent."""
    [found] = search_attack_techniques(session, "T1078")
    assert set(found.model_dump()) == {"technique_id", "name", "tactics"}


def test_search_can_be_limited(session, counts):
    everything = ids(search_attack_techniques(session, "accounts registry password"))
    assert len(everything) > 1
    assert ids(search_attack_techniques(session, "accounts registry password", limit=1)) == (
        everything[:1]
    )
    for tactic in ("credential access", "TA0006"):
        found = search_attack_techniques(session, "accounts registry password", tactic=tactic)
        assert ids(found) == ["T1110"]


@pytest.mark.parametrize("query", ["", "???", "may", "zzzz", "' OR 1=1"])
def test_search_without_useful_words_finds_nothing(session, counts, query):
    assert search_attack_techniques(session, query) == []
