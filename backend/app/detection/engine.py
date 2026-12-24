"""Applies detection rules to events. Deterministic: the same input gives the same output."""

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from app.detection.rules import Conditions, Rule
from app.ingestion.normalize import clean_int
from app.models import SecurityEvent


@dataclass(frozen=True)
class Detection:
    rule_id: str
    title: str
    severity: str
    # In time order.
    event_ids: tuple[UUID, ...]


def field_value(event: SecurityEvent, name: str) -> object:
    for option in name.split("|"):
        if option.startswith("fields."):
            value = event.source_fields.get(option.removeprefix("fields."))
        else:
            value = getattr(event, option)
        if value not in (None, ""):
            return value
    return None


def meets(event: SecurityEvent, conditions: Conditions) -> bool:
    for name, allowed in conditions.equals.items():
        if str(field_value(event, name)).lower() not in {value.lower() for value in allowed}:
            return False
    for name, excluded in conditions.not_in.items():
        if str(field_value(event, name)).lower() in {value.lower() for value in excluded}:
            return False
    for name, bits in conditions.any_bits.items():
        if not (clean_int(field_value(event, name)) or 0) & bits:
            return False
    for name, pattern, wanted in conditions.patterns:
        value = field_value(event, name)
        found = value is not None and pattern.search(str(value)) is not None
        if found != wanted:
            return False
    return True


def _group(event: SecurityEvent, rule: Rule) -> tuple | None:
    """The group key, or None when the event has none of the group fields."""
    key = tuple(field_value(event, name) for name in rule.group_by)
    return None if all(value is None for value in key) else key


def _weight(event: SecurityEvent, rule: Rule) -> int:
    if rule.sum_field is None:
        return 1
    return max(clean_int(field_value(event, rule.sum_field)) or 0, 0)


def _bursts(events: list[SecurityEvent], rule: Rule) -> Iterable[list[SecurityEvent]]:
    groups = defaultdict(list)
    for event in events:
        if meets(event, rule.where) and (key := _group(event, rule)) is not None:
            groups[key].append(event)
    for group in groups.values():
        first = total = 0
        burst: list[SecurityEvent] = []
        burst_end = 0  # position in the group after the last event of the burst
        for position, event in enumerate(group):
            total += _weight(event, rule)
            while event.timestamp - group[first].timestamp > rule.window:
                total -= _weight(group[first], rule)
                first += 1
            if total < rule.at_least:
                continue
            # Overlapping windows are one burst, not many alerts.
            if burst and first >= burst_end:
                yield burst
                burst = []
            burst += group[max(first, burst_end) if burst else first : position + 1]
            burst_end = position + 1
        if burst:
            yield burst


def _successes_after_failures(
    events: list[SecurityEvent], rule: Rule
) -> Iterable[list[SecurityEvent]]:
    failures = defaultdict(deque)
    for event in events:
        failed = meets(event, rule.where)
        if not failed and not meets(event, rule.success):
            continue
        key = _group(event, rule)
        if key is None:
            continue
        recent = failures[key]
        while recent and event.timestamp - recent[0].timestamp > rule.window:
            recent.popleft()
        if failed:
            recent.append(event)
            continue
        if len(recent) >= rule.at_least:
            yield [*recent, event]
        recent.clear()


def _apply(events: list[SecurityEvent], rule: Rule) -> Iterable[list[SecurityEvent]]:
    if rule.kind == "burst":
        return _bursts(events, rule)
    if rule.kind == "success_after_failures":
        return _successes_after_failures(events, rule)
    matching = [event for event in events if meets(event, rule.where)]
    if rule.kind == "tool_permission":
        # An agent that is not listed has no permissions.
        return [
            [event]
            for event in matching
            if event.resource not in rule.allowed_tools.get(event.actor, [])
        ]
    return [[event] for event in matching]


def detect(events: Iterable[SecurityEvent], rules: list[Rule]) -> list[Detection]:
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    return [
        Detection(rule.id, rule.title, rule.severity, tuple(e.event_id for e in found))
        for rule in rules
        for found in _apply([e for e in ordered if e.track == rule.track], rule)
    ]
