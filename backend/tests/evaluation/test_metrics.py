import pytest

from app.evaluation.metrics import aggregate, compare, scores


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
