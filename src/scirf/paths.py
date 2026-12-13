"""Repository paths. SCIRF_ROOT overrides discovery (useful in containers)."""

from __future__ import annotations

import os
from pathlib import Path


def _discover() -> Path:
    env = os.environ.get("SCIRF_ROOT")
    if env:
        return Path(env).resolve()
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "integration" / "module-registry.yaml").exists():
            return parent
    return Path.cwd()


ROOT = _discover()
INTEGRATION = ROOT / "integration"
CONTRACTS = INTEGRATION / "contracts"
REGISTRY = INTEGRATION / "module-registry.yaml"
LOCK = INTEGRATION / "module-lock.yaml"
ADAPTER_DATA = INTEGRATION / "adapters"
EXPERIMENTS = ROOT / "experiments"
RESULTS = ROOT / "research" / "results"
DATASETS = ROOT / "research" / "datasets"


def rel(path: Path) -> str:
    """Path relative to the repo root, for portable records."""
    try:
        return str(Path(path).resolve().relative_to(ROOT))
    except ValueError:
        return str(path)
