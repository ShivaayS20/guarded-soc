"""Precision and recall. A value that cannot be computed is None, never 0 or 1."""

from collections.abc import Iterable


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


def aggregate(results: Iterable[dict]) -> dict:
    """Micro: score the summed counts. Macro: average the values that are defined."""
    results = list(results)
    micro = scores(*(sum(result[key] for result in results) for key in ("tp", "fp", "fn")))
    macro = {}
    for name in ("precision", "recall", "f1"):
        values = [result[name] for result in results if result[name] is not None]
        macro[name] = sum(values) / len(values) if values else None
        macro[f"{name}_scenarios"] = len(values)
    return {"micro": micro, "macro": macro}
