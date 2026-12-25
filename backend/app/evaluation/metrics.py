"""Precision and recall. A value that cannot be computed is None, never 0 or 1."""

from collections.abc import Iterable
from uuid import UUID


def scores(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def compare(found: set, expected: set, ignored: frozenset | set = frozenset()) -> dict:
    """Score found items. Ignored items are neither rewarded nor penalised."""
    return scores(
        tp=len(found & expected),
        fp=len(found - expected - ignored),
        fn=len(expected - found),
    )


def compare_paths(found: dict[tuple, bool], expected: set[tuple]) -> dict:
    """Score paths. `found` says for each path whether it was reported as confirmed.

    A path is right only if it has the same relationships in the same order as an expected one.
    """
    confirmed = {path for path, is_confirmed in found.items() if is_confirmed}
    return compare(set(found), expected) | false_confirmed(
        len(confirmed), len(confirmed - expected)
    )


def false_confirmed(confirmed: int, wrong: int) -> dict:
    """The share of paths reported as confirmed that are not in the label."""
    return {
        "confirmed": confirmed,
        "false_confirmed": wrong,
        "false_confirmed_rate": wrong / confirmed if confirmed else None,
    }


def compare_techniques(
    found: dict[str, set[UUID]], expected: set[str], attack_events: set[UUID]
) -> dict:
    """Score technique IDs. `found` gives the events that each one cites.

    A technique is unsupported if none of its events belongs to the attack. It can be wrong and
    still be supported: a poor reading of the right events.
    """
    unsupported = sum(not events & attack_events for events in found.values())
    return compare(set(found), expected) | unsupported_rate(len(found), unsupported)


def unsupported_rate(mapped: int, unsupported: int) -> dict:
    return {
        "mapped": mapped,
        "unsupported": unsupported,
        "unsupported_rate": unsupported / mapped if mapped else None,
    }


def aggregate(results: Iterable[dict]) -> dict:
    """Micro: score the summed counts. Macro: average the values that are defined."""
    results = list(results)
    micro = scores(*(sum(result[key] for result in results) for key in ("tp", "fp", "fn")))
    if results and "confirmed" in results[0]:
        micro |= false_confirmed(
            *(sum(result[key] for result in results) for key in ("confirmed", "false_confirmed"))
        )
    if results and "mapped" in results[0]:
        micro |= unsupported_rate(
            *(sum(result[key] for result in results) for key in ("mapped", "unsupported"))
        )
    macro = {}
    for name in ("precision", "recall", "f1"):
        values = [result[name] for result in results if result[name] is not None]
        macro[name] = sum(values) / len(values) if values else None
        macro[f"{name}_scenarios"] = len(values)
    return {"micro": micro, "macro": macro}
