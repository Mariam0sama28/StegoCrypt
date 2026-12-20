import numpy as np

from attacks.rs_analysis import MASK, analyze, classify, estimate


def test_regular_singular_and_unchanged_groups():
    groups = np.array([[0, 0, 0, 0], [0, 1, 1, 0], [0, 0, 1, 0]], dtype=np.int16)
    assert classify(groups, MASK) == {"regular": 1, "singular": 1, "unchanged": 1}


def test_negative_flip_uses_signed_values_at_endpoints():
    groups = np.array([[0, 0, 0, 0], [255, 255, 255, 255]], dtype=np.int16)
    assert classify(groups, -MASK) == {"regular": 2, "singular": 0, "unchanged": 0}


def test_group_count_and_degenerate_estimate():
    result = analyze(np.zeros((2, 7, 3), dtype=np.uint8))
    assert result["groups"] == 6
    assert all(sum(counts.values()) == 6 for counts in result["counts"].values())
    zero = {k: {"regular": 0, "singular": 0} for k in
            ("positive", "negative", "flipped_positive", "flipped_negative")}
    assert estimate(zero) is None
