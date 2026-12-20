"""Regressions for REDTEAM-REPORT bounded regex evaluation."""
import pytest

from common.matchers import _REGEX_HAYSTACK_LIMIT, evaluate_matcher


def _regex(pattern: str, value: str):
    return evaluate_matcher(
        {"tag": "regex", "field": "matched", "pattern": pattern},
        {"matched": value},
    )


@pytest.mark.parametrize("pattern", [r"(a+)+b", r"(a*)*b"])
def test_nested_quantifiers_are_rejected(pattern):
    passed, reason = _regex(pattern, "a" * 100 + "c")
    assert not passed
    assert "nested quantifiers are not supported" in reason


@pytest.mark.parametrize("pattern", [r"a+", r"(a+)"])
def test_ordinary_quantifiers_remain_supported(pattern):
    passed, _ = _regex(pattern, "aaab")
    assert passed


def test_ordinary_regex_search_behavior_is_unchanged():
    passed, _ = _regex(r"^\d+$", "12345")
    assert passed
    passed, _ = _regex(r"^\d+$", "12x")
    assert not passed


@pytest.mark.parametrize("value", ["a" * _REGEX_HAYSTACK_LIMIT,
                                   "é" * (_REGEX_HAYSTACK_LIMIT // 2)])
def test_utf8_haystack_at_eight_kib_is_evaluated(value):
    pattern = "a" if value[0] == "a" else "é"
    passed, _ = _regex(pattern, value)
    assert passed


@pytest.mark.parametrize("value", ["a" * (_REGEX_HAYSTACK_LIMIT + 1),
                                   "é" * (_REGEX_HAYSTACK_LIMIT // 2) + "a"])
def test_utf8_haystack_over_eight_kib_is_not_evaluated(value):
    passed, reason = _regex("a|é", value)
    assert not passed
    assert f"exceeds length limit {_REGEX_HAYSTACK_LIMIT}" in reason
