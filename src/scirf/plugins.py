"""Adapter plugin discovery (entry-point group ``scirf.adapters``).

Each module in ``integration/module-registry.yaml`` names an adapter (``adapter:``
= Python module path). Adapters are registered as entry points, so a module
repo can ship its own adapter package without changing this hub:

    [project.entry-points."scirf.adapters"]
    space_soc = "scirf.adapters.space_soc:PLUGIN"

Configuration, policies and recorded fixtures for adapters live under
``integration/adapters/<name>/``; the code is in the entry-point package.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from typing import Any, Literal

GROUP = "scirf.adapters"
Kind = Literal["ingest", "stage", "export", "harness", "data"]


@dataclass(frozen=True)
class AdapterPlugin:
    name: str
    module_ids: tuple[str, ...]          # registry ids this adapter serves (C1, M2, ...)
    kinds: tuple[Kind, ...]              # ingest → SecurityEvent, stage → decision pipeline, ...
    description: str
    to_security_events: Callable[..., list[dict]] | None = None   # native → schema-valid SecurityEvents
    extras: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)


def discover() -> dict[str, tuple[str, AdapterPlugin]]:
    """name → (entry-point value, plugin)."""
    found = {}
    for ep in entry_points(group=GROUP):
        plugin = ep.load()
        if not isinstance(plugin, AdapterPlugin):
            raise TypeError(f"entry point {ep.name} does not resolve to an AdapterPlugin")
        found[ep.name] = (ep.value, plugin)
    return found


def check_registry(modules) -> list[str]:
    """Every registry module must be served by a discovered plugin from its declared adapter package."""
    plugins = discover()
    by_path = {value.split(":")[0]: p for value, p in plugins.values()}
    problems = []
    for m in modules:
        p = by_path.get(m.adapter)
        if p is None:
            problems.append(f"{m.id}: adapter {m.adapter} not registered in entry-point group {GROUP}")
        elif m.id not in p.module_ids:
            problems.append(f"{m.id}: adapter {p.name} does not declare module {m.id}")
    return problems
