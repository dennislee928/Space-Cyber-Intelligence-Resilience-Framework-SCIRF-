"""Location-uncertainty profiles.

A profile maps a location source (e.g. ``gnss``, ``ip:maxmind-geolite2``) to an
error distribution and to the uncertainty radius the source *claims*. The IP
sources are parameterised from geo-context-live's measured geolocation error
(see scirf.adapters.geo_context), so the GeoAI experiments use observed error
magnitudes rather than invented ones.

Error model per source: horizontal error ~ Rayleigh(sigma) with
mean = sigma * sqrt(pi/2), plus, with probability ``tail_p``, a gross error
scaled by ``tail_scale`` (IP geolocation is known to have heavy tails; the tail
parameters are explicit assumptions and are recorded in every run).
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np


@dataclass(frozen=True)
class SourceModel:
    source: str
    mean_error_m: float
    claimed_r95_m: float
    tail_p: float
    tail_scale: float
    provenance: str

    @property
    def sigma_m(self) -> float:
        return self.mean_error_m / math.sqrt(math.pi / 2)

    def sample_error_m(self, rng: np.random.Generator, n: int) -> np.ndarray:
        err = rng.rayleigh(self.sigma_m, n)
        tail = rng.random(n) < self.tail_p
        err[tail] *= self.tail_scale
        return err


@dataclass(frozen=True)
class Profile:
    sources: dict[str, SourceModel]
    origin: str

    def get(self, source: str) -> SourceModel:
        try:
            return self.sources[source]
        except KeyError:
            raise KeyError(f"no uncertainty model for source {source!r}; have {sorted(self.sources)}") from None

    def to_dict(self) -> dict:
        return {"origin": self.origin, "sources": {k: asdict(v) for k, v in self.sources.items()}}


def load(path: Path) -> Profile:
    doc = json.loads(Path(path).read_text())
    sources = {k: SourceModel(source=k, **v) for k, v in doc["sources"].items()}
    return Profile(sources=sources, origin=doc.get("origin", str(path)))
