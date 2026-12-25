from uuid import uuid4

import pytest

from app.evaluation.metrics import (
    aggregate,
    compare,
    compare_paths,
    compare_techniques,
    scores,
)


def test_hand_computed_example():
    # Found a, b, c, x. Expected a, b, c, d, e. So 3 correct, 1 wrong, 2 missed.
    result = compare(set("abcx"), set("abcde"))
    assert (result["tp"], result["fp"], result["fn"]) == (3, 1, 2)
    assert result["precision"] == 0.75
    assert result["recall"] == 0.6
    assert result["f1"] == pytest.approx(2 / 3)


def test_ignored_items_do_not_change_the_score():
    assert compare(set("abs"), set("ab"), ignored=set("s")) == compare(set("ab"), set("ab"))


@pytest.mark.parametrize(
    ("counts", "precision", "recall", "f1"),
    [
        ((0, 0, 0), None, None, None),
        ((0, 0, 3), None, 0, 0),  # found nothing: precision is undefined, not perfect
        ((0, 3, 0), 0, None, 0),
        ((0, 1, 1), 0, 0, 0),
    ],
)
def test_division_by_zero_is_undefined(counts, precision, recall, f1):
    result = scores(*counts)
    assert (result["precision"], result["recall"], result["f1"]) == (precision, recall, f1)


def test_micro_and_macro_differ():
    result = aggregate([scores(9, 1, 0), scores(0, 0, 1)])
    assert result["micro"]["precision"] == 0.9
    assert result["micro"]["recall"] == 0.9
    # The second scenario has no precision, so only one value is averaged.
    assert result["macro"]["precision"] == 0.9
    assert result["macro"]["precision_scenarios"] == 1
    assert result["macro"]["recall"] == 0.5


def test_paths_must_have_the_same_steps_in_the_same_order():
    one, two = ("a", "executed", "b"), ("b", "connected_to", "c")
    found = {(one, two): True, (one,): True, (two,): False}
    result = compare_paths(found, {(one, two), (two, one)})
    assert (result["tp"], result["fp"], result["fn"]) == (1, 2, 1)
    # Two paths were called confirmed and one of them is wrong. The hypothesis does not count.
    assert (result["confirmed"], result["false_confirmed"]) == (2, 1)
    assert result["false_confirmed_rate"] == 0.5


def test_false_confirmed_rate_is_undefined_without_confirmed_paths():
    path = (("a", "executed", "b"),)
    assert compare_paths({path: False}, set())["false_confirmed_rate"] is None


def test_false_confirmed_rate_is_added_up_over_scenarios():
    path, other, third = ((("a", "executed", name),) for name in "bcd")
    rows = [compare_paths({path: True}, {path}), compare_paths({other: True, third: True}, {other})]
    assert aggregate(rows)["micro"]["false_confirmed_rate"] == pytest.approx(1 / 3)


def test_wrong_technique_is_not_the_same_as_an_unsupported_one():
    attack, other = uuid4(), uuid4()
    found = {"T1": {attack, other}, "T2": {attack}, "T3": {other}}
    result = compare_techniques(found, {"T1", "T4"}, {attack})
    assert (result["tp"], result["fp"], result["fn"]) == (1, 2, 1)
    # T2 is wrong but cites the attack. Only T3 cites nothing that belongs to it.
    assert (result["mapped"], result["unsupported"]) == (3, 1)
    assert compare_techniques({}, {"T1"}, {attack})["unsupported_rate"] is None
    total = aggregate([result, compare_techniques({"T1": {attack}}, {"T1"}, {attack})])
    assert total["micro"]["unsupported_rate"] == 0.25
