"""Looks up ATT&CK techniques. They are read once and kept in memory."""

import math
import re
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AttackTechnique
from app.schemas.attack import Technique, TechniqueSummary

# A match in the name counts more
NAME_WEIGHT = 3

_cache: dict[str, Technique] = {}


class AttackDataMissing(RuntimeError):
    pass


class UnknownTechnique(ValueError):
    pass


def techniques(session: Session) -> dict[str, Technique]:
    """All techniques by ID."""
    global _cache
    if not _cache:
        rows = session.scalars(select(AttackTechnique).order_by(AttackTechnique.technique_id))
        loaded = {row.technique_id: Technique.model_validate(row) for row in rows}
        if not loaded:
            raise AttackDataMissing("no ATT&CK data; run scripts/load_attack.py")
        _cache = loaded
    return _cache


def clear_cache() -> None:
    global _cache
    _cache = {}


def _summary(technique: Technique) -> TechniqueSummary:
    return TechniqueSummary(
        technique_id=technique.technique_id, name=technique.name, tactics=technique.tactics
    )


def get_technique_details(session: Session, technique_id: str) -> Technique:
    """One technique. Revoked and deprecated IDs are unknown, like IDs that never existed."""
    found = techniques(session).get(technique_id.strip().upper())
    if found is None:
        raise UnknownTechnique(f"{technique_id} is not a current ATT&CK Enterprise technique")
    return found


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def search_attack_techniques(
    session: Session, query: str, tactic: str | None = None, limit: int = 10
) -> list[TechniqueSummary]:
    """Find techniques that share words with the query, best match first."""
    known = techniques(session)
    exact = query.strip().upper()
    if exact in known:
        return [_summary(known[exact])]
    names = {key: _words(technique.name) for key, technique in known.items()}
    texts = {key: names[key] | _words(technique.description) for key, technique in known.items()}
    frequency = Counter()
    for words in texts.values():
        frequency.update(words)
    # Rare words count more than common ones
    weights = {}
    for word in _words(query):
        if 0 < frequency[word] <= len(known) / 2:
            weights[word] = math.log(len(known) / frequency[word])
    results = []
    for key, technique in known.items():
        tactics = []
        for item in technique.tactics:
            tactics += [item.name.lower(), item.id.lower()]
        if tactic and tactic.lower() not in tactics:
            continue
        score = 0
        for word, weight in weights.items():
            if word in names[key]:
                score += weight * NAME_WEIGHT
            elif word in texts[key]:
                score += weight
        if score > 0:
            results.append((-score, key))
    return [_summary(known[key]) for _, key in sorted(results)[: max(limit, 0)]]
