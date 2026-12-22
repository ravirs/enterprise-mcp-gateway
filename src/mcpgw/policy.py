"""Access rules. Pure functions: no I/O, so every case is cheap to test.

A call is allowed when at least one allow rule matches and no deny rule does.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

Operator = Literal["eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte"]


class Condition(BaseModel):
    """A test on one top-level tool argument."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    arg: str
    op: Operator
    value: Any

    @model_validator(mode="after")
    def _check_value(self) -> "Condition":
        if self.op in ("in", "not_in") and not isinstance(self.value, list):
            raise ValueError(f"'{self.op}' needs a list")
        if self.op in ("lt", "lte", "gt", "gte") and not _is_number(self.value):
            raise ValueError(f"'{self.op}' needs a number")
        return self

    def test(self, arguments: Mapping[str, Any]) -> bool | None:
        """Return whether the argument meets the condition, or None when that cannot be decided."""
        if self.arg not in arguments:
            return None
        actual = arguments[self.arg]
        match self.op:
            case "eq":
                return _same(actual, self.value)
            case "ne":
                return not _same(actual, self.value)
            case "in":
                return any(_same(actual, item) for item in self.value)
            case "not_in":
                return not any(_same(actual, item) for item in self.value)
        if not _is_number(actual):
            return None
        match self.op:
            case "lt":
                return bool(actual < self.value)
            case "lte":
                return bool(actual <= self.value)
            case "gt":
                return bool(actual > self.value)
            case "gte":
                return bool(actual >= self.value)


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _same(left: Any, right: Any) -> bool:
    # In Python True == 1, which would let `true` satisfy a rule about the number 1.
    return isinstance(left, bool) == isinstance(right, bool) and bool(left == right)


@dataclass(frozen=True, slots=True)
class Rule:
    id: int
    role: str
    server: str
    tool: str
    effect: Literal["allow", "deny"]
    conditions: tuple[Condition, ...] = ()

    def covers(self, roles: frozenset[str], server: str, tool: str) -> bool:
        return (
            (self.role == "*" or self.role in roles)
            and fnmatchcase(server, self.server)
            and fnmatchcase(tool, self.tool)
        )

    def applies(self, arguments: Mapping[str, Any]) -> bool:
        """Undecidable conditions fail closed: they stop an allow rule and trigger a deny rule."""
        results = [condition.test(arguments) for condition in self.conditions]
        if self.effect == "allow":
            return all(result is True for result in results)
        return all(result is not False for result in results)


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    rule_id: int | None = None


def evaluate(
    rules: Iterable[Rule], roles: frozenset[str], server: str, tool: str, arguments: Mapping[str, Any]
) -> Decision:
    allowed_by: int | None = None
    for rule in rules:
        if rule.covers(roles, server, tool) and rule.applies(arguments):
            if rule.effect == "deny":
                return Decision(False, "denied_by_rule", rule.id)
            if allowed_by is None:
                allowed_by = rule.id
    if allowed_by is None:
        return Decision(False, "no_matching_rule")
    return Decision(True, "allowed_by_rule", allowed_by)


def may_list(rules: Iterable[Rule], roles: frozenset[str], server: str, tool: str) -> bool:
    """Whether some call to this tool could be allowed. Conditions are only known at call time."""
    covering = [rule for rule in rules if rule.covers(roles, server, tool)]
    if any(rule.effect == "deny" and not rule.conditions for rule in covering):
        return False
    return any(rule.effect == "allow" for rule in covering)
