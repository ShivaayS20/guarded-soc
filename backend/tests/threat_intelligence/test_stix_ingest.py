"""Loading ATT&CK from STIX, and the rules of both tables."""

import json
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models import AttackTechnique, Incident, TechniqueMapping
from app.threat_intelligence.stix_ingest import _plain, load_attack
from tests.correlation.helpers import START
from tests.threat_intelligence.conftest import BUNDLE


def bundle_without(*technique_ids: str) -> dict:
    bundle = json.loads(BUNDLE.read_text("utf-8"))
    bundle["objects"] = [
        item
        for item in bundle["objects"]
        if item["type"] != "attack-pattern"
        or item["external_references"][0]["external_id"] not in technique_ids
    ]
    return bundle


def test_expected_techniques_and_tactics(session, counts):
    rows = {row.technique_id: row for row in session.scalars(select(AttackTechnique))}
    assert set(rows) == {"T1078", "T1078.002", "T1110", "T1547", "T1547.001"}
    technique = rows["T1078.002"]
    assert (technique.name, technique.parent_id) == ("Domain Accounts", "T1078")
    assert rows["T1078"].parent_id is None
    assert rows["T1547.001"].tactics == [
        {"id": "TA0003", "name": "Persistence"},
        {"id": "TA0004", "name": "Privilege Escalation"},
    ]
    assert technique.url == "https://attack.mitre.org/techniques/T1078/002"
    assert {row.attack_version for row in rows.values()} == {"20.2"}


def test_revoked_and_deprecated_are_left_out_and_counted(session, counts):
    # The bundle holds T1066 (revoked) and T1153 (deprecated).
    assert counts == {"version": "20.2", "techniques": 5, "skipped as outdated": 2}
    assert session.get(AttackTechnique, "T1066") is None
    assert session.get(AttackTechnique, "T1153") is None


def test_descriptions_are_plain_text(session, counts):
    text = _plain(
        "Use [Valid Accounts](https://attack.mitre.org/techniques/T1078) with "
        "<code>net use &lt;host&gt;</code>.(Citation: Some Blog 2020)"
    )
    assert text == "Use Valid Accounts with net use <host>."
    for description in session.scalars(select(AttackTechnique.description)):
        assert description and "Citation" not in description and "](http" not in description


def test_loading_again_changes_nothing(session, counts):
    assert load_attack(session, BUNDLE) == counts
    assert session.scalar(select(func.count()).select_from(AttackTechnique)) == 5


def test_new_version_replaces_the_old_one(session, counts, tmp_path):
    bundle = bundle_without("T1110")
    for item in bundle["objects"]:
        if item["type"] == "x-mitre-collection":
            item["x_mitre_version"] = "21.0"
    file = tmp_path / "new.json"
    file.write_text(json.dumps(bundle), "utf-8")
    load_attack(session, file)
    session.expire_all()
    assert session.get(AttackTechnique, "T1110") is None
    assert session.get(AttackTechnique, "T1078").attack_version == "21.0"


def make_mapping(session, **values) -> TechniqueMapping:
    incident = Incident(title="x", first_event_at=START, last_event_at=START)
    session.add(incident)
    session.flush()
    defaults = {
        "incident_id": incident.id,
        "technique_id": "T1110",
        "event_ids": [uuid.uuid4()],
        "rationale": "Many failed logons",
        "confidence": "medium",
    }
    return TechniqueMapping(**defaults | values)


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"event_ids": []}, "has_evidence"),
        ({"technique_id": "T9999"}, "fk_technique_mappings_technique_id"),
        ({"confidence": "certain"}, "ck_technique_mappings_confidence"),
    ],
)
def test_database_refuses_a_bad_mapping(session, counts, values, constraint):
    session.add(make_mapping(session, **values))
    with pytest.raises(IntegrityError, match=constraint):
        session.flush()


def test_technique_in_use_cannot_disappear(session, counts, tmp_path):
    session.add(make_mapping(session))
    session.flush()
    file = tmp_path / "new.json"
    file.write_text(json.dumps(bundle_without("T1110")), "utf-8")
    with pytest.raises(IntegrityError, match="fk_technique_mappings_technique_id"):
        load_attack(session, file)
