"""compose.compose.PASSES: the labeler's passes after placement, each a Composer method."""

from firmbom.compose.compose import PASSES, Composer


def test_every_pass_is_a_composer_method():
    for name, kw in PASSES:
        assert callable(getattr(Composer, name, None)), name
        assert isinstance(kw, dict), name


def test_the_repeated_passes_are_the_known_ones():
    names = [n for n, _ in PASSES]
    twice = sorted({n for n in names if names.count(n) > 1})
    assert twice == ["_merge_archive_members", "_merge_split_projects"]
