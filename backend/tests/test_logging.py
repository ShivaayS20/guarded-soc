import json
import logging

from app.core.logging import JsonFormatter


def test_log_record_is_json_with_extra_fields():
    record = logging.makeLogRecord(
        {"name": "ingest", "levelname": "INFO", "msg": "stored %d", "args": (3,), "batch_id": "b1"}
    )
    entry = json.loads(JsonFormatter().format(record))
    assert entry["message"] == "stored 3"
    assert entry["batch_id"] == "b1"
    assert entry["timestamp"].endswith("+00:00")
