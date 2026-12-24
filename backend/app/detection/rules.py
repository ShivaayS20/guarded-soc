"""Loads detection rules from rules.yaml. The logic that applies them is in engine.py."""

import re
from datetime import timedelta
from functools import cached_property
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from app.models import SecurityEvent

RULES_FILE = Path(__file__).with_name("rules.yaml")


def _check_field(name: str) -> str:
    """A misspelled column must fail at load time, not silently never match."""
    for option in name.split("|"):
        if not option.startswith("fields.") and option not in SecurityEvent.__table__.columns:
            raise ValueError(f"unknown event field {option}")
    return name


# An event column, or "fields.X" for source_fields["X"]. "a|b" uses the first one with a value.
FieldName = Annotated[str, AfterValidator(_check_field)]


class RuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Conditions(RuleModel):
    """All conditions must hold. Text is compared without regard to case."""

    equals: dict[FieldName, list[str]] = {}
    not_in: dict[FieldName, list[str]] = {}
    matches: dict[FieldName, str] = {}
    not_matches: dict[FieldName, str] = {}
    # At least one of these bits is set, for Windows access masks such as "0x2".
    any_bits: dict[FieldName, int] = {}

    @cached_property
    def patterns(self) -> list[tuple[str, re.Pattern, bool]]:
        """(field, pattern, should it match)"""
        wanted = [(name, text, True) for name, text in self.matches.items()]
        unwanted = [(name, text, False) for name, text in self.not_matches.items()]
        return [(name, re.compile(text, re.I), hit) for name, text, hit in wanted + unwanted]


class Rule(RuleModel):
    id: Annotated[str, Field(pattern=r"^[a-z0-9-]+$")]
    title: str
    track: Literal["host", "app_ai"]
    severity: Literal["low", "medium", "high", "critical"]
    # match: each event that meets `where`.
    # burst: `where` events of one group whose count, or sum of `sum_field`, reaches `at_least`.
    # success_after_failures: a `success` event after `at_least` failures (`where`) in one group.
    # tool_permission: a tool call that `allowed_tools` does not list for the calling agent.
    kind: Literal["match", "burst", "success_after_failures", "tool_permission"]
    where: Conditions
    success: Conditions | None = None
    group_by: list[FieldName] = []
    window_minutes: Annotated[int, Field(gt=0)] | None = None
    at_least: Annotated[int, Field(gt=0)] | None = None
    sum_field: FieldName | None = None
    allowed_tools: dict[str, list[str]] | None = None

    @model_validator(mode="after")
    def check_settings(self) -> "Rule":
        grouped = {"group_by", "window_minutes", "at_least"}
        required = {
            "match": set(),
            "burst": grouped,
            "success_after_failures": grouped | {"success"},
            "tool_permission": {"allowed_tools"},
        }[self.kind]
        optional = {"sum_field"} if self.kind == "burst" else set()
        special = grouped | {"success", "sum_field", "allowed_tools"}
        given = {name for name in special if name in self.model_fields_set}
        if missing := required - given:
            raise ValueError(f"{self.id}: missing {sorted(missing)}")
        if unused := given - required - optional:
            raise ValueError(f"{self.id}: {sorted(unused)} not used by kind {self.kind}")
        # Compile now, so that a bad pattern fails when the rules are loaded.
        for conditions in (self.where, self.success):
            try:
                _ = conditions and conditions.patterns
            except re.error as error:
                raise ValueError(f"{self.id}: bad pattern: {error}") from error
        return self

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)


def load_rules(file: Path = RULES_FILE) -> list[Rule]:
    rules = [Rule.model_validate(item) for item in yaml.safe_load(file.read_text("utf-8"))]
    ids = [rule.id for rule in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("rule IDs must be unique")
    return rules
