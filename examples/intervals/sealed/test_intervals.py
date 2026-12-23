import pytest


def covered(intervals):
    """Independent oracle: half-integer grid, so [1,2],[3,4] stays two intervals."""
    return {x for lo, hi in intervals for x in range(2 * lo, 2 * hi + 1)}


def test_examples(sut):
    assert sut("intervals:merge", []) == []
    assert sut("intervals:merge", [[1, 3], [2, 6], [8, 10]]) == [[1, 6], [8, 10]]
    assert sut("intervals:merge", [[1, 2], [2, 3]]) == [[1, 3]]


def test_inverted_is_rejected(sut):
    with pytest.raises(sut.Error) as e:
        sut("intervals:merge", [[5, 1]])
    assert e.value.isa("ValueError")


def test_random_against_oracle(sut, rng):
    for _ in range(200):
        given = []
        for _ in range(rng.randrange(8)):
            lo = rng.randrange(-30, 30)
            given.append([lo, lo + rng.randrange(10)])
        got = sut("intervals:merge", given)
        assert covered(got) == covered(given)
        assert all(a[1] < b[0] for a, b in zip(got, got[1:]))
