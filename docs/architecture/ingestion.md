# Event ingestion

## Flow

```
scenario ID
  → scenarios.py    find the OTRF file (check SHA-256) or synthetic definition
  → ingest.decode   read JSON, refuse text PostgreSQL cannot store
  → parser          choose by Channel or source_type, map to common fields, convert to UTC
  → dedup.py        dedup_key, then event_id
  → repositories    insert, skip rows whose dedup_key exists
  → rejects file    bad records with a reason
```

## Parsers

| Source type | Track | Module | Chosen by |
|---|---|---|---|
| `sysmon` | host | `sysmon.py` | `Channel` |
| `win_security` | host | `win_security.py` | `Channel` |
| `win_powershell` | host | `win_powershell.py` | `Channel` (classic and Operational logs) |
| `api_gateway`, `app_auth`, `db_audit`, `mcp_tool_call` | app_ai | `app_events.py` | `source_type` |

Other Windows channels, such as System and WMI-Activity, are rejected as `unsupported_source`.

## How common fields are normalized

The original record is always kept unchanged in `source_fields`.

- **host:** short lower-case name, because OTRF writes one machine as both `WORKSTATION6` and `WORKSTATION6.theshire.local`.
- **actor:** lower-case user name without the domain. Two accounts with the same name in different domains look the same here.
- **session_id:** `host:logon_id` for Windows, because logon IDs repeat across machines.
- **process_id:** the acting process. For event 4688 it is the created process.
- **Sysmon actor:** taken only from `User`. `AccountName` is the account running the Sysmon service, not the user, so many Sysmon events have no actor.
- **source_ip:** one standard form for each address. Loopback addresses are kept, so correlation must not join events on them.

## Time

All timestamps are stored in UTC. OTRF `EventTime` is local time without a zone, four hours behind UTC in the shortlisted files. So:

- Sysmon: use `UtcTime`.
- Other channels: use `EventTime` plus the offset of the record, which is `@timestamp` minus `EventReceivedTime` rounded to 15 minutes. Without those fields the record is rejected as `ambiguous_timezone`.

Security and PowerShell events have whole-second precision, while Sysmon has milliseconds. Events within a second or two of each other cannot be reliably ordered across logs.

## Identity

- `dedup_key`: SHA-256 of source type, dataset, original host, original channel and record ID. Without a record ID it is the hash of the whole record.
- `event_id`: UUIDv5 of `dedup_key`, so it survives a database rebuild.
- `test_event_id_formula_has_not_changed` pins one real ID. **Never update that value once labels exist.**

Re-ingesting skips events that already exist, so it does not apply parser improvements to them. After changing a parser, empty `security_events` and ingest again. Event IDs stay the same.

## Rejects

A bad record never fails the batch. It goes to `datasets/processed/rejects/<batch_id>.jsonl` with its reason and `raw_ref`.

| Reason | Meaning |
|---|---|
| `invalid_json` | Not a JSON object |
| `invalid_characters` | Contains NUL or broken Unicode, which JSONB cannot store |
| `unsupported_source` | No parser for this channel or source type |
| `missing_field:…` | No timestamp, no source type, or none of actor, host and source IP |
| `invalid_field:…` | A value is outside its allowed range |
| `invalid_timestamp` | The timestamp cannot be read |
| `ambiguous_timezone` | Local time with no way to find the offset |

## Tracing an event to its source

`raw_ref` for an OTRF event holds the archive path, its SHA-256, the file inside the archive and the line number. For a synthetic event it holds the scenario ID, generator version, seed and index. `test_raw_ref_points_to_the_original_line` performs the full round trip.

## API

- `POST /events/ingest` takes `{"scenario_id": "..."}`. It accepts only known scenarios, never a file path, so a caller cannot make the server read other files.
- `GET /events` filters by track, source type, dataset, actor, host and time range, with `limit` and `offset`.

Neither needs a login yet, so the API is published on localhost only.
