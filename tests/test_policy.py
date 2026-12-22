import pytest
from pydantic import ValidationError

from mcpgw.policy import Condition, Rule, evaluate, may_list

SUPPORT = frozenset({"support"})


def rule(id=1, role="support", server="tickets", tool="search", effect="allow", when=()):
    return Rule(id, role, server, tool, effect, tuple(Condition(arg=a, op=o, value=v) for a, o, v in when))


def allowed(rules, arguments=None, roles=SUPPORT, server="tickets", tool="search"):
    return evaluate(rules, roles, server, tool, arguments or {}).allowed


def test_default_is_deny():
    decision = evaluate([], SUPPORT, "tickets", "search", {})
    assert (decision.allowed, decision.reason) == (False, "no_matching_rule")


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, True),
        ({"role": "*"}, True),
        ({"role": "admin"}, False),
        ({"role": "supp*"}, False),
        ({"server": "tick*"}, True),
        ({"server": "docs"}, False),
        ({"tool": "*"}, True),
        ({"tool": "SEARCH"}, False),
        ({"tool": "sear"}, False),
    ],
)
def test_matching(changes, expected):
    assert allowed([rule(**changes)]) is expected


def test_deny_wins_in_any_order():
    allow, deny = rule(1), rule(2, effect="deny")
    assert not allowed([allow, deny])
    assert evaluate([deny, allow], SUPPORT, "tickets", "search", {}).rule_id == 2


@pytest.mark.parametrize(
    ("condition", "arguments", "expected"),
    [
        (("project", "eq", "demo"), {"project": "demo"}, True),
        (("project", "eq", "demo"), {"project": "other"}, False),
        (("project", "eq", "demo"), {}, False),
        (("project", "eq", "demo"), {"project": ["demo"]}, False),
        (("project", "ne", "secret"), {}, False),
        (("project", "in", ["a", "b"]), {"project": "b"}, True),
        (("project", "not_in", ["a", "b"]), {"project": "b"}, False),
        (("count", "eq", 1), {"count": True}, False),
        (("count", "lte", 5), {"count": 5}, True),
        (("count", "lt", 5), {"count": 5}, False),
        (("count", "lte", 5), {"count": "1"}, False),
        (("count", "lte", 5), {"count": True}, False),
    ],
)
def test_allow_conditions(condition, arguments, expected):
    assert allowed([rule(when=[condition])], arguments) is expected


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [({"count": 5}, True), ({"count": 500}, False), ({"count": "500"}, False), ({}, False)],
)
def test_undecidable_deny_conditions_deny(arguments, expected):
    rules = [rule(1), rule(2, effect="deny", when=[("count", "gt", 100)])]
    assert allowed(rules, arguments) is expected


def test_listing_ignores_conditions_but_not_flat_denials():
    conditional = rule(1, when=[("project", "eq", "demo")])
    assert may_list([conditional], SUPPORT, "tickets", "search")
    conditional_deny = rule(2, effect="deny", when=[("x", "eq", 1)])
    assert may_list([conditional, conditional_deny], SUPPORT, "tickets", "search")
    assert not may_list([conditional, rule(3, effect="deny")], SUPPORT, "tickets", "search")
    assert not may_list([], SUPPORT, "tickets", "search")


@pytest.mark.parametrize(("op", "value"), [("in", "demo"), ("lt", "5"), ("gt", True), ("like", "x")])
def test_bad_conditions_are_rejected(op, value):
    with pytest.raises(ValidationError):
        Condition(arg="a", op=op, value=value)
