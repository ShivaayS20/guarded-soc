"""Seeded generators for synthetic Track B scenarios.

A scenario is a YAML file in datasets/synthetic/. The same file always produces the
same events. Increase GENERATOR_VERSION when the output changes: it is part of every
record ID, so changed events are never mistaken for old ones.
"""

from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from random import Random

GENERATOR_VERSION = 1


def _brute_force_login(rng: Random, params: dict) -> Iterator[tuple[float, dict]]:
    """Failed logins from one address, optionally followed by a success and API use."""
    service = {"service": "customer-portal"}
    for user in params["background_users"]:
        at = rng.uniform(0, 600)
        client = {"client_ip": f"10.20.0.{rng.randint(10, 200)}", "user": user}
        session = f"s-{rng.getrandbits(32):08x}"
        yield at, service | client | {
            "source_type": "app_auth",
            "outcome": "success",
            "session_id": session,
        }
        yield at + rng.uniform(1, 20), service | client | {
            "source_type": "api_gateway",
            "session_id": session,
            "method": "GET",
            "path": "/api/orders",
            "status": 200,
            "bytes_out": rng.randint(500, 4000),
            "outcome": "success",
        }

    client = {"client_ip": params["client_ip"], "user": params["user"]}
    at = 120.0
    for _ in range(params["failures"]):
        at += rng.uniform(*params["seconds_between_attempts"])
        yield at, service | client | {
            "source_type": "app_auth",
            "outcome": "failure",
            "failure_reason": "bad_password",
        }
    if params["then_succeeds"]:
        at += rng.uniform(*params["seconds_between_attempts"])
        session = f"s-{rng.getrandbits(32):08x}"
        yield at, service | client | {
            "source_type": "app_auth",
            "outcome": "success",
            "session_id": session,
        }
        for path in params["paths_after_login"]:
            at += rng.uniform(1, 10)
            yield at, service | client | {
                "source_type": "api_gateway",
                "session_id": session,
                "method": "GET",
                "path": path,
                "status": 200,
                "bytes_out": rng.randint(500, 4000),
                "outcome": "success",
            }


def _database_access(rng: Random, params: dict) -> Iterator[tuple[float, dict]]:
    """One database session that runs the listed queries in order."""
    session = f"db-{rng.getrandbits(32):08x}"
    at = 0.0
    for query in params["queries"]:
        for _ in range(query.get("repeat", 1)):
            at += rng.uniform(2, 30)
            rows = rng.randint(*query["rows"])
            yield at, {
                "source_type": "db_audit",
                "service": params["service"],
                "client_ip": params["client_ip"],
                "db_user": params["db_user"],
                "session_id": session,
                "database": params["database"],
                "table": query["table"],
                "operation": query["operation"],
                "rows": rows,
                "bytes_out": rows * rng.randint(80, 200),
                "outcome": query.get("outcome", "success"),
            }


def _mcp_tool_sequence(rng: Random, params: dict) -> Iterator[tuple[float, dict]]:
    """One agent session that makes the listed tool calls in order."""
    session = f"mcp-{rng.getrandbits(32):08x}"
    at = 0.0
    for call in params["calls"]:
        at += rng.uniform(1, 8)
        yield at, {
            "source_type": "mcp_tool_call",
            "service": params["service"],
            "agent_id": params["agent_id"],
            "session_id": session,
            "tool_name": call["tool"],
            "arguments": call["arguments"],
            "outcome": call.get("outcome", "success"),
        }


GENERATORS: dict[str, Callable[[Random, dict], Iterator[tuple[float, dict]]]] = {
    "brute_force_login": _brute_force_login,
    "database_access": _database_access,
    "mcp_tool_sequence": _mcp_tool_sequence,
}


def generate(scenario: dict) -> Iterator[tuple[dict, dict]]:
    """Yield (record, raw_ref) pairs in time order."""
    seed = scenario["seed"]
    start = datetime.fromisoformat(scenario["start"])
    drafts = GENERATORS[scenario["generator"]](Random(seed), scenario["parameters"])
    for index, (at, fields) in enumerate(sorted(drafts, key=lambda draft: draft[0])):
        record = {
            "record_id": f"v{GENERATOR_VERSION}-{seed}-{index:04d}",
            "timestamp": (start + timedelta(seconds=at)).isoformat(timespec="milliseconds"),
        } | fields
        yield record, {
            "scenario_id": scenario["scenario_id"],
            "generator_version": GENERATOR_VERSION,
            "seed": seed,
            "index": index,
        }
