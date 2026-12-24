from datetime import UTC, datetime

import pytest

from app.ingestion.ingest import parse_record
from app.ingestion.normalize import RejectedEvent, clean_ip
from tests.ingestion.helpers import by_event_id, load


def test_sysmon_process_create():
    event = parse_record(by_event_id("sysmon", 1))
    assert (event.track, event.source_type) == ("host", "sysmon")
    assert event.action == "process_create"
    assert event.actor == "pgustavo"
    assert event.host == "workstation5"
    assert event.process_id == 6504
    assert event.resource == r"C:\Windows\System32\whoami.exe"


def test_sysmon_and_security_describe_the_same_process_the_same_way():
    """Correlation depends on both logs agreeing on user, host, session and process."""
    sysmon = parse_record(by_event_id("sysmon", 1))
    security = parse_record(by_event_id("win_security", 4688))
    for field in ("actor", "host", "session_id", "process_id", "resource", "action"):
        assert getattr(sysmon, field) == getattr(security, field), field


def test_sysmon_service_account_is_not_reported_as_the_actor():
    record = by_event_id("sysmon", 11)
    assert record["AccountName"] == "SYSTEM"
    assert parse_record(record).actor is None


def test_security_logon_uses_the_account_that_logged_on():
    event = parse_record(by_event_id("win_security", 4624))
    assert event.actor == "pgustavo"
    assert event.source_ip == "172.18.39.5"
    assert event.session_id == "workstation6:0x4e13b2e"
    assert event.outcome == "success"


def test_security_share_access_names_the_file():
    event = parse_record(by_event_id("win_security", 5145))
    assert event.resource == r"\\*\C$\ProgramData\GruntHTTP.exe"
    assert event.session_id == "workstation6:0x4e13b2e"


def test_kerberos_user_and_mapped_ipv4_address_are_normalized():
    event = parse_record(by_event_id("win_security", 4769))
    assert event.actor == "pgustavo"
    assert event.source_ip == "172.18.39.5"


@pytest.mark.parametrize(
    ("event_id", "action"), [(4103, "command_invoke"), (800, "pipeline_execute")]
)
def test_both_powershell_logs_identify_the_user(event_id, action):
    event = parse_record(by_event_id("win_powershell", event_id))
    assert event.source_type == "win_powershell"
    assert event.actor == "pgustavo"
    assert event.action == action


@pytest.mark.parametrize(
    ("source_type", "actor", "resource"),
    [
        ("api_gateway", "alice.kumar", "/api/orders"),
        ("app_auth", "alice.kumar", None),
        ("db_audit", "svc_reporting", "orders.orders"),
        ("mcp_tool_call", "ext-support-agent", "get_ticket"),
    ],
)
def test_each_track_b_source_type(source_type, actor, resource):
    record = next(r for r in load("app_events") if r["source_type"] == source_type)
    event = parse_record(record)
    assert (event.track, event.source_type) == ("app_ai", source_type)
    assert (event.actor, event.resource) == (actor, resource)
    assert event.host == record["service"]


def test_security_local_time_uses_the_records_own_offset():
    # The attacker's own console logged this copy at 2020-09-22 18:53:30 UTC.
    record = by_event_id("win_security", 5145)
    assert record["EventTime"] == "2020-09-22 14:53:30"
    assert parse_record(record).timestamp == datetime(2020, 9, 22, 18, 53, 30, tzinfo=UTC)


def test_sysmon_prefers_utc_time_over_event_time():
    event = parse_record(by_event_id("sysmon", 11))
    assert event.timestamp == datetime(2020, 9, 22, 18, 53, 30, 880000, tzinfo=UTC)


def test_sysmon_without_utc_time_falls_back_to_the_offset():
    record = by_event_id("sysmon", 11)
    del record["UtcTime"]
    assert parse_record(record).timestamp == datetime(2020, 9, 22, 18, 53, 30, tzinfo=UTC)


def test_half_hour_offset_east_of_utc():
    record = by_event_id("win_security", 5145) | {
        "EventTime": "2020-09-23 00:23:30",
        "EventReceivedTime": "2020-09-23 00:23:32",
        "@timestamp": "2020-09-22T18:53:32.900Z",
    }
    assert parse_record(record).timestamp == datetime(2020, 9, 22, 18, 53, 30, tzinfo=UTC)


@pytest.mark.parametrize("missing", ["@timestamp", "EventReceivedTime"])
def test_local_time_without_an_offset_is_ambiguous(missing):
    record = by_event_id("win_security", 4624)
    del record[missing]
    with pytest.raises(RejectedEvent, match="ambiguous_timezone"):
        parse_record(record)


def test_non_utc_timestamp_is_stored_as_the_same_instant():
    record = load("app_events")[0] | {"timestamp": "2026-01-14T15:30:00+05:30"}
    assert parse_record(record).timestamp == datetime(2026, 1, 14, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"timestamp": "yesterday"}, "invalid_timestamp"),
        ({"timestamp": "0001-01-01T00:00:00+05:00"}, "invalid_timestamp"),
        ({"timestamp": "2026-01-14T10:00:00"}, "ambiguous_timezone"),
        ({"timestamp": None}, "missing_field:timestamp"),
        ({"source_type": "firewall"}, "unsupported_source"),
        (
            {"db_user": None, "service": "-", "client_ip": ""},
            "missing_field:actor_host_or_ip",
        ),
    ],
)
def test_bad_records_are_rejected_with_a_reason(change, reason):
    with pytest.raises(RejectedEvent) as error:
        parse_record(load("app_events")[0] | change)
    assert str(error.value) == reason


def test_record_without_a_source_type_is_rejected():
    with pytest.raises(RejectedEvent, match="missing_field:source_type"):
        parse_record({"timestamp": "2026-01-14T10:00:00Z", "user": "a"})


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("172.18.39.5", "172.18.39.5"),
        ("::ffff:172.18.39.5", "172.18.39.5"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("fe80:0:0:0:3816:b2ee:1b9b:324b", "fe80::3816:b2ee:1b9b:324b"),
        ("0.0.0.0", None),
        ("-", None),
        ("LOCAL", None),
    ],
)
def test_ip_addresses_have_one_form(raw, expected):
    assert clean_ip(raw) == expected
