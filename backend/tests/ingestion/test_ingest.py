import hashlib
import json
import zipfile

import pytest
from sqlalchemy import delete, func, select

from app.ingestion.ingest import ingest
from app.ingestion.scenarios import read_otrf
from app.models import SecurityEvent
from tests.ingestion.helpers import FIXTURES, by_event_id, load

DATASET = "TEST-1"


def run(session, records, tmp_path, dataset_id=DATASET):
    pairs = [(record, {"index": i}) for i, record in enumerate(records)]
    return ingest(session, pairs, dataset_id, tmp_path / "rejects")


def stored(session) -> list[SecurityEvent]:
    return list(session.scalars(select(SecurityEvent)))


@pytest.fixture
def archive(tmp_path):
    """An OTRF-style zip with a blank line, built from the sample events."""
    lines = (FIXTURES / "sysmon.jsonl").read_text("utf-8").splitlines()
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as file:
        file.writestr("sample.json", "\n".join([lines[0], "", *lines[1:]]) + "\n")
    return path


def test_ingesting_the_same_file_twice_adds_nothing(session, archive, tmp_path):
    def once():
        return ingest(session, read_otrf(archive, tmp_path, "x"), DATASET, tmp_path)

    first, second = once(), once()
    assert (first.inserted, first.duplicate, first.rejected) == (4, 0, 0)
    assert (second.inserted, second.duplicate, second.rejected) == (0, 4, 0)
    assert len(stored(session)) == 4


def test_repeats_inside_one_batch_count_as_duplicates(session, tmp_path):
    record = by_event_id("sysmon", 11)
    result = run(session, [record, record], tmp_path)
    assert (result.inserted, result.duplicate) == (1, 1)


def test_same_record_id_on_another_host_or_channel_is_a_different_event(session, tmp_path):
    record = by_event_id("win_security", 4624)
    records = [
        record,
        record | {"Hostname": "WORKSTATION5.theshire.local"},
        by_event_id("sysmon", 11) | {"RecordNumber": record["RecordNumber"]},
    ]
    assert run(session, records, tmp_path).inserted == 3


def test_event_ids_are_identical_after_a_rebuild(session, tmp_path):
    records = load("sysmon") + load("win_security") + load("app_events")
    run(session, records, tmp_path)
    before = {event.event_id for event in stored(session)}
    session.execute(delete(SecurityEvent))
    session.expunge_all()
    run(session, reversed(records), tmp_path)
    assert {event.event_id for event in stored(session)} == before


def test_event_id_formula_has_not_changed(session, tmp_path):
    """Labels store these IDs. If this fails, every existing label is broken."""
    run(session, [by_event_id("sysmon", 11)], tmp_path, "SDWIN-200806015757")
    assert str(stored(session)[0].event_id) == "cb04ecbc-38d2-5804-9520-4224ed1f13a5"


def test_records_without_a_source_id_are_identified_by_content(session, tmp_path):
    record = by_event_id("sysmon", 11)
    del record["RecordNumber"]
    result = run(session, [record, record | {"Image": "other.exe"}, record], tmp_path)
    assert (result.inserted, result.duplicate) == (2, 1)


def test_original_record_is_preserved(session, tmp_path):
    record = by_event_id("win_security", 5145)
    run(session, [record], tmp_path)
    assert stored(session)[0].source_fields == record


def test_raw_ref_points_to_the_original_line(session, archive, tmp_path):
    sha256 = hashlib.sha256(archive.read_bytes()).hexdigest()
    ingest(session, read_otrf(archive, tmp_path, sha256), DATASET, tmp_path)
    events = stored(session)
    assert {event.raw_ref["line"] for event in events} == {1, 3, 4, 5}
    for event in events:
        ref = event.raw_ref
        path = tmp_path / ref["path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == ref["sha256"]
        with zipfile.ZipFile(path) as file:
            line = file.read(ref["member"]).decode().split("\n")[ref["line"] - 1]
        assert json.loads(line) == event.source_fields


def test_mixed_batch_keeps_the_good_events(session, tmp_path):
    good = load("app_events")[0]
    records = [
        good,
        good | {"record_id": "b1", "timestamp": "not a time"},
        good | {"record_id": "b2", "timestamp": "2026-01-14T10:00:00"},
        "{broken json",
        "[1, 2]",
        '{"source_type": "db_audit", "rows": NaN}',
        good | {"record_id": "b3", "table": "nul\0"},
        good | {"record_id": "b4", "table": "\ud800"},
        good | {"record_id": "g2"},
    ]
    result = run(session, records, tmp_path)
    assert (result.inserted, result.duplicate, result.rejected) == (2, 0, 7)
    assert result.rejected_by_reason == {
        "invalid_timestamp": 1,
        "ambiguous_timezone": 1,
        "invalid_json": 3,
        "invalid_characters": 2,
    }
    lines = (tmp_path / "rejects" / result.rejects_file).read_text("utf-8").splitlines()
    rejects = [json.loads(line) for line in lines]
    assert [reject["raw_ref"]["index"] for reject in rejects] == [1, 2, 3, 4, 5, 6, 7]
    assert rejects[2] == {
        "reason": "invalid_json",
        "raw_ref": {"index": 3},
        "record": "{broken json",
    }


def test_out_of_range_field_rejects_only_that_event(session, tmp_path):
    record = by_event_id("sysmon", 1)
    bad = record | {"RecordNumber": 1, "ProcessId": "99999999999999999999"}
    result = run(session, [record, bad], tmp_path)
    assert result.inserted == 1
    assert result.rejected_by_reason == {"invalid_field:process_id": 1}


def test_literal_backslash_u0000_text_is_not_mistaken_for_nul(session, tmp_path):
    record = load("app_events")[0] | {"table": r"a\u0000b"}
    assert run(session, [record], tmp_path).inserted == 1


def test_no_rejects_file_when_everything_is_valid(session, tmp_path):
    assert run(session, load("app_events"), tmp_path).rejects_file is None
    assert not (tmp_path / "rejects").exists()


def test_batches_larger_than_one_chunk(session, tmp_path):
    base = load("app_events")[0]
    result = run(session, [base | {"record_id": str(i)} for i in range(1005)], tmp_path)
    assert result.inserted == 1005
    assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 1005


HOSTILE_VALUES = [
    None,
    "",
    -1,
    1.5,
    True,
    [],
    {"a": 1},
    float("inf"),
    10**400,
    "0x" + "f" * 40,
    "0001-01-01 00:00:00",
    "0001-01-01T00:00:00+05:00",
    "9999-12-31 23:59:59",
    "9999-12-31T23:59:59-05:00",
    "".join(chr(0x4E00 + i) for i in range(9000)),  # too long to index, hard to compress
]


@pytest.mark.parametrize("name", ["sysmon", "win_security", "win_powershell", "app_events"])
def test_no_single_bad_value_can_fail_a_batch(session, tmp_path, name):
    """Put every hostile value in every field of every sample event."""
    records = [
        record | {field: value}
        for record in load(name)
        for field in record
        for value in HOSTILE_VALUES
    ]
    result = run(session, records, tmp_path)
    assert result.inserted + result.duplicate + result.rejected == len(records)
    assert result.inserted and result.rejected


@pytest.mark.parametrize("raw", ["[" * 100_000, '{"a":' * 50_000, '{"source_type": 1e400}'])
def test_pathological_json_is_rejected(session, tmp_path, raw):
    assert run(session, [raw], tmp_path).rejected_by_reason == {"invalid_json": 1}
