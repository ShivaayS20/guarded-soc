"""Groups suspicious events into incidents. Deterministic, and reads no database.

1. Events that a detection rule points at are suspicious. Suspicious events that share strong
   evidence (session, process, user, remote address, connection) join one incident.
2. Suspicious events that name no user have only a host or resource in common with others. They
   join the one incident that is nearest in time, so they never connect two users' incidents.
3. Each incident also gets the context that explains it: the logon of its session, the parent
   and child processes of its programs, and their connections.
"""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, PositiveInt

from app.correlation import keys
from app.detection.engine import Detection
from app.models import SecurityEvent

SETTINGS_FILE = Path(__file__).with_name("correlation.yaml")
SEVERITIES = ("low", "medium", "high", "critical")


class Windows(BaseModel):
    """Largest gap in minutes for each kind of evidence."""

    model_config = ConfigDict(extra="forbid")

    session: PositiveInt
    process: PositiveInt
    user: PositiveInt
    source_ip: PositiveInt
    connection: PositiveInt
    resource: PositiveInt
    host: PositiveInt

    def of(self, kind: str) -> timedelta:
        return timedelta(minutes=getattr(self, kind))


def load_windows(file: Path = SETTINGS_FILE) -> Windows:
    return Windows.model_validate(yaml.safe_load(file.read_text("utf-8"))["window_minutes"])


@dataclass(frozen=True)
class CorrelatedIncident:
    title: str
    suspicious: tuple[SecurityEvent, ...]
    context: tuple[SecurityEvent, ...]

    @property
    def events(self) -> tuple[SecurityEvent, ...]:
        return in_order(self.suspicious + self.context)


def in_order(events: Iterable[SecurityEvent]) -> tuple[SecurityEvent, ...]:
    return tuple(sorted(events, key=lambda event: (event.timestamp, event.event_id)))


class Groups:
    """Union-find over event IDs."""

    def __init__(self, event_ids: Iterable[UUID]) -> None:
        self.parent = {event_id: event_id for event_id in event_ids}

    def find(self, event_id: UUID) -> UUID:
        while self.parent[event_id] != event_id:
            self.parent[event_id] = self.parent[self.parent[event_id]]
            event_id = self.parent[event_id]
        return event_id

    def join(self, one: UUID, other: UUID) -> None:
        self.parent[self.find(one)] = self.find(other)


class Timeline:
    """Times at which each key was seen."""

    def __init__(self) -> None:
        self.times: dict[keys.Key, list[tuple[datetime, UUID]]] = defaultdict(list)

    def add(self, found: Iterable[keys.Key], event: SecurityEvent) -> None:
        for key in found:
            self.times[key].append((event.timestamp, event.event_id))

    def sort(self) -> None:
        for times in self.times.values():
            times.sort()

    def nearest(self, key: keys.Key, moment: datetime) -> tuple[timedelta, UUID] | None:
        times = self.times.get(key)
        if not times:
            return None
        position = bisect_left(times, moment, key=lambda item: item[0])
        around = times[max(position - 1, 0) : position + 1]
        return min((abs(time - moment), event_id) for time, event_id in around)


def _strong_keys(event: SecurityEvent) -> Iterable[tuple[str, keys.Key]]:
    for kind, value in (
        ("session", keys.session(event)),
        ("user", keys.user(event)),
        ("source_ip", keys.source_ip(event)),
        ("connection", keys.connection(event)),
    ):
        if value is not None:
            yield kind, value
    for key in keys.process(event) | keys.parent_process(event):
        yield "process", key


def _weak_keys(event: SecurityEvent) -> Iterable[tuple[str, keys.Key]]:
    if (resource := keys.resource(event)) is not None:
        yield "resource", resource
    if event.host is not None:
        yield "host", event.host


KeyFinder = Callable[[SecurityEvent], Iterable[tuple[str, keys.Key]]]
SetFinder = Callable[[SecurityEvent], set[keys.Key]]


def _join_neighbours(
    groups: Groups, events: Iterable[SecurityEvent], find_keys: KeyFinder, windows: Windows
) -> None:
    """Join each event to the previous one with the same key. Events must be in time order."""
    previous: dict[tuple, SecurityEvent] = {}
    for event in events:
        for kind, key in find_keys(event):
            earlier = previous.get((kind, key))
            if earlier and event.timestamp - earlier.timestamp <= windows.of(kind):
                groups.join(earlier.event_id, event.event_id)
            previous[kind, key] = event


def _attach_unnamed(groups: Groups, events: tuple[SecurityEvent, ...], windows: Windows) -> None:
    """Give events without any user to the nearest incident on the same host or resource."""
    named = {groups.find(event.event_id) for event in events if keys.user(event)}
    unnamed_events = [event for event in events if groups.find(event.event_id) not in named]
    _join_neighbours(groups, unnamed_events, _weak_keys, windows)

    timeline = Timeline()
    for event in events:
        if groups.find(event.event_id) in named:
            timeline.add(_weak_keys(event), event)
    timeline.sort()
    nearest: dict[UUID, tuple[timedelta, UUID]] = {}
    for event in unnamed_events:
        for kind, key in _weak_keys(event):
            found = timeline.nearest((kind, key), event.timestamp)
            if found and found[0] <= windows.of(kind):
                group = groups.find(event.event_id)
                nearest[group] = min(found, nearest.get(group, found))
    for group, (_, event_id) in nearest.items():
        groups.join(group, event_id)


def _session_keys(event: SecurityEvent) -> set[keys.Key]:
    return {keys.session(event)} - {None}


def _connection_keys(event: SecurityEvent) -> set[keys.Key]:
    return {keys.connection(event)} - {None}


class Context:
    """Finds the events that explain a group of suspicious events."""

    def __init__(self, events: Iterable[SecurityEvent], windows: Windows) -> None:
        self.windows = windows
        self.logons = defaultdict(list)
        self.started = defaultdict(list)
        self.children = defaultdict(list)
        self.by_process = defaultdict(list)
        self.by_connection = defaultdict(list)
        for event in events:
            if event.action == "logon" and (session := keys.session(event)):
                self.logons[session].append(event)
            elif event.action == "process_create":
                for key in keys.process(event):
                    self.started[key].append(event)
                for key in keys.parent_process(event):
                    self.children[key].append(event)
            elif event.action in keys.CONNECTIONS:
                for key in keys.process(event):
                    self.by_process[key].append(event)
                if (connection := keys.connection(event)) is not None:
                    self.by_connection[connection].append(event)

    def _near(
        self, kind: str, index: dict, find_keys: SetFinder, sources: Iterable[SecurityEvent]
    ) -> list[SecurityEvent]:
        """Indexed events that share a key with a source event within the window."""
        timeline = Timeline()
        for event in sources:
            timeline.add(find_keys(event), event)
        timeline.sort()
        return [
            other
            for key in timeline.times
            for other in index.get(key, ())
            if timeline.nearest(key, other.timestamp)[0] <= self.windows.of(kind)
        ]

    def of(self, suspicious: Iterable[SecurityEvent]) -> dict[UUID, SecurityEvent]:
        """Context events by ID. Suspicious events can be among them."""
        suspicious = list(suspicious)
        logons = self._near("session", self.logons, _session_keys, suspicious)
        # The program that started a suspicious one. Its other children are not included.
        parents = self._near("process", self.started, keys.parent_process, suspicious)
        clients = suspicious + logons
        connections = self._near("connection", self.by_connection, _connection_keys, clients)
        # Everything a suspicious program started, directly or not.
        programs = {event.event_id: event for event in suspicious}
        newest = suspicious
        while newest:
            children = self._near("process", self.children, keys.process, newest)
            newest = [event for event in children if event.event_id not in programs]
            programs |= {event.event_id: event for event in newest}
        connections += self._near("process", self.by_process, keys.process, programs.values())
        found = [*logons, *parents, *connections, *programs.values()]
        return {event.event_id: event for event in found}


def _title(detections: list[Detection], events: tuple[SecurityEvent, ...]) -> str:
    """The most severe finding, with who and where."""
    main = max(detections, key=lambda d: SEVERITIES.index(d.severity))
    users = sorted({name for event in events if (name := keys.user(event))})
    hosts = sorted({event.host for event in events if event.host})
    # Three names are enough for a title.
    places = [", ".join(names[:3] + ["…"] * (len(names) > 3)) for names in (users, hosts)]
    where = " on ".join(place for place in places if place)
    return f"{main.title} ({where})" if where else main.title


def correlate(
    events: Iterable[SecurityEvent], detections: list[Detection], windows: Windows
) -> list[CorrelatedIncident]:
    """Return incidents in time order. Every suspicious event is in exactly one of them."""
    by_id = {event.event_id: event for event in events}
    suspicious = in_order({by_id[i] for detection in detections for i in detection.event_ids})
    groups = Groups(event.event_id for event in suspicious)
    for detection in detections:
        for event_id in detection.event_ids[1:]:
            groups.join(detection.event_ids[0], event_id)
    _join_neighbours(groups, suspicious, _strong_keys, windows)
    _attach_unnamed(groups, suspicious, windows)

    members, reasons = defaultdict(list), defaultdict(list)
    for event in suspicious:
        members[groups.find(event.event_id)].append(event)
    for detection in detections:
        reasons[groups.find(detection.event_ids[0])].append(detection)
    all_context = Context(by_id.values(), windows)
    suspicious_ids = {event.event_id for event in suspicious}
    return [
        CorrelatedIncident(
            title=_title(reasons[group], tuple(found)),
            suspicious=tuple(found),
            context=in_order(
                event
                for event_id, event in all_context.of(found).items()
                if event_id not in suspicious_ids
            ),
        )
        for group, found in members.items()
    ]
