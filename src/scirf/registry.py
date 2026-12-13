"""Module registry (integration/module-registry.yaml)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .paths import REGISTRY

ROLES = {"runtime", "validation", "ci", "data"}
INTERFACES = {"http", "cli", "action", "mcp", "container", "python", "file"}


@dataclass(frozen=True)
class Module:
    id: str
    name: str
    repo: str
    ref: str
    plane: str
    priority: str
    role: str
    interface: str
    experiment_flag: str | None
    adapter: str
    extra: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)


def load(path: Path = REGISTRY) -> list[Module]:
    doc = yaml.safe_load(path.read_text())
    if doc.get("schema") != "scirf.module-registry/v1":
        raise ValueError(f"{path}: unexpected schema {doc.get('schema')!r}")
    planes = doc["planes"]
    core = set(Module.__dataclass_fields__) - {"extra"}
    modules, seen = [], set()
    for raw in doc["modules"]:
        missing = core - raw.keys()
        if missing:
            raise ValueError(f"{path}: module {raw.get('id')} missing {sorted(missing)}")
        m = Module(**{k: raw[k] for k in core}, extra={k: v for k, v in raw.items() if k not in core})
        if m.id in seen:
            raise ValueError(f"{path}: duplicate module id {m.id}")
        if m.plane not in planes:
            raise ValueError(f"{path}: {m.id} has unknown plane {m.plane}")
        if m.role not in ROLES or m.interface not in INTERFACES:
            raise ValueError(f"{path}: {m.id} has invalid role/interface")
        if m.priority not in {"P0", "P1", "P2"}:
            raise ValueError(f"{path}: {m.id} has invalid priority")
        seen.add(m.id)
        modules.append(m)
    return modules


def by_id(modules: list[Module] | None = None) -> dict[str, Module]:
    return {m.id: m for m in (modules or load())}
