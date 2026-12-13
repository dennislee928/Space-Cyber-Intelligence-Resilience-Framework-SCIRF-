"""Ground segment configuration used by the synthetic scenarios."""

from __future__ import annotations

from dataclasses import dataclass

from .orbit import OrbitElements


@dataclass(frozen=True)
class GroundStation:
    station_id: str
    name: str
    lat: float
    lon: float
    fence_radius_m: float
    location_source: str  # key into the uncertainty profile
    min_elevation_deg: float = 10.0


# Illustrative sites at real locations; geofence radii and location sources are
# scenario parameters, not claims about any operator's infrastructure.
STATIONS: tuple[GroundStation, ...] = (
    GroundStation("GS-GLA", "Glasgow", 55.8721, -4.2882, 5_000, "gnss"),
    GroundStation("GS-HSZ", "Hsinchu", 24.8138, 120.9675, 5_000, "ip:maxmind-geolite2"),
    GroundStation("GS-SVB", "Svalbard", 78.2298, 15.4078, 5_000, "gnss"),
    GroundStation("GS-KRN", "Kiruna", 67.8558, 20.2253, 5_000, "ip:ipapi"),
)

# Sun-synchronous-like LEO constellation (synthetic elements).
SATELLITES: tuple[OrbitElements, ...] = (
    OrbitElements("SAT-1", 520.0, 97.5, 10.0, 0.0),
    OrbitElements("SAT-2", 540.0, 97.6, 150.0, 120.0),
    OrbitElements("SAT-3", 560.0, 53.0, 200.0, 240.0),
)


def by_id() -> dict[str, GroundStation]:
    return {s.station_id: s for s in STATIONS}
