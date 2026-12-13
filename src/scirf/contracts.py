"""Load and validate SCIRF JSON Schema contracts."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from .paths import CONTRACTS

NAMES = ("telemetry", "security-event", "risk-decision", "experiment")


class ContractError(ValueError):
    pass


@cache
def validator(name: str) -> Draft202012Validator:
    if name not in NAMES:
        raise KeyError(f"unknown contract {name!r}; known: {NAMES}")
    schema = json.loads((CONTRACTS / f"{name}.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def errors(name: str, obj: Any) -> list[str]:
    return [
        f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
        for e in sorted(validator(name).iter_errors(obj), key=lambda e: list(e.absolute_path))
    ]


def validate(name: str, obj: Any) -> Any:
    errs = errors(name, obj)
    if errs:
        raise ContractError(f"{name} contract violation:\n  " + "\n  ".join(errs[:20]))
    return obj
