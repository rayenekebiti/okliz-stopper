import pytest


def merged(intervals):
    """Independent oracle: half-integer grid, so [1,2],[3,4] stays two intervals."""
    points = {x for lo, hi in intervals for x in range(2 * lo, 2 * hi + 1)}
    starts = sorted(x for x in points if x - 1 not in points)
    ends = sorted(x for x in points if x + 1 not in points)
    return [[a // 2, b // 2] for a, b in zip(starts, ends)]


def test_examples(sut):
    assert sut("intervals:merge", []) == []
    assert sut("intervals:merge", [[1, 3], [2, 6], [8, 10]]) == [[1, 6], [8, 10]]
    assert sut("intervals:merge", [[1, 2], [2, 3]]) == [[1, 3]]


def test_inverted_is_rejected(sut):
    with pytest.raises(sut.Error) as e:
        sut("intervals:merge", [[5, 1]])
    assert e.value.isa("RangeError")


def test_random_against_oracle(sut, rng):
    for _ in range(200):
        given = []
        for _ in range(rng.randrange(8)):
            lo = rng.randrange(-30, 30)
            given.append([lo, lo + rng.randrange(10)])
        # Compare the whole answer. Checking only properties of it let [99, 0] through unseen.
        assert sut("intervals:merge", given) == merged(given)
