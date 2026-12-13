"""Orbital geometry: SGP4 propagation, ground-station visibility and eclipse.

Satellites are built from explicit orbital elements (no external TLE feed),
so scenarios are reproducible offline. Sun direction uses the low-precision
solar coordinates of the Astronomical Almanac (~0.01° accuracy), which is
ample for a cylindrical-shadow eclipse test, and needs no ephemeris download.
"""

from __future__ import annotations

import math
import zlib
from dataclasses import dataclass
from datetime import datetime

import numpy as np
from sgp4.api import WGS72, Satrec
from skyfield.api import EarthSatellite, load, wgs84

TS = load.timescale(builtin=True)
EARTH_RADIUS_KM = 6378.137
MU = 398600.4418  # km^3/s^2


@dataclass(frozen=True)
class OrbitElements:
    sat_id: str
    altitude_km: float
    inclination_deg: float
    raan_deg: float
    mean_anomaly_deg: float
    eccentricity: float = 0.0005
    arg_perigee_deg: float = 0.0
    bstar: float = 2.0e-5


def _sgp4_epoch(epoch: datetime) -> float:
    """Days since 1949-12-31 00:00 UT, as sgp4init expects."""
    jd = TS.from_datetime(epoch).ut1
    return jd - 2433281.5


def make_satellite(el: OrbitElements, epoch: datetime) -> EarthSatellite:
    a = EARTH_RADIUS_KM + el.altitude_km
    n_rad_min = math.sqrt(MU / a**3) * 60.0
    sat = Satrec()
    sat.sgp4init(
        WGS72, "i", zlib.crc32(el.sat_id.encode()) % 99999, _sgp4_epoch(epoch),
        el.bstar, 0.0, 0.0, el.eccentricity,
        math.radians(el.arg_perigee_deg), math.radians(el.inclination_deg),
        math.radians(el.mean_anomaly_deg), n_rad_min, math.radians(el.raan_deg),
    )
    return EarthSatellite.from_satrec(sat, TS)


def times(dts: list[datetime] | np.ndarray):
    return TS.from_datetimes(list(dts))


def elevation_deg(sat: EarthSatellite, lat: float, lon: float, t) -> np.ndarray:
    topo = wgs84.latlon(lat, lon)
    alt, _, _ = (sat - topo).at(t).altaz()
    return np.asarray(alt.degrees)


def subpoint(sat: EarthSatellite, t) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    geo = sat.at(t)
    lat, lon = wgs84.latlon_of(geo)
    height = wgs84.height_of(geo)
    return np.asarray(lat.degrees), np.asarray(lon.degrees), np.asarray(height.km)


def sun_unit_vector(t) -> np.ndarray:
    """Unit vector to the Sun in an Earth-centred inertial frame, shape (3, n)."""
    d = np.atleast_1d(t.tt - 2451545.0)
    L = np.radians((280.460 + 0.9856474 * d) % 360)
    g = np.radians((357.528 + 0.9856003 * d) % 360)
    lam = L + np.radians(1.915) * np.sin(g) + np.radians(0.020) * np.sin(2 * g)
    eps = np.radians(23.439 - 0.0000004 * d)
    return np.vstack([np.cos(lam), np.cos(eps) * np.sin(lam), np.sin(eps) * np.sin(lam)])


def sunlit(sat: EarthSatellite, t) -> np.ndarray:
    """Cylindrical Earth-shadow model: True where the satellite is in sunlight."""
    r = np.atleast_2d(sat.at(t).position.km.T).T  # (3, n)
    s = sun_unit_vector(t)
    proj = np.sum(r * s, axis=0)
    perp = np.linalg.norm(r - proj * s, axis=0)
    return ~((proj < 0) & (perp < EARTH_RADIUS_KM))


@dataclass(frozen=True)
class Pass:
    pass_id: str
    sat_id: str
    station_id: str
    aos: datetime
    los: datetime


def passes(sat: EarthSatellite, sat_id: str, station_id: str, lat: float, lon: float,
           start: datetime, end: datetime, min_elev_deg: float) -> list[Pass]:
    topo = wgs84.latlon(lat, lon)
    t, kinds = sat.find_events(topo, TS.from_datetime(start), TS.from_datetime(end),
                               altitude_degrees=min_elev_deg)
    out, aos = [], None
    for ti, k in zip(t, kinds, strict=True):
        if k == 0:
            aos = ti.utc_datetime()
        elif k == 2 and aos is not None:
            out.append(Pass(f"{sat_id}-{station_id}-{len(out):03d}", sat_id, station_id, aos, ti.utc_datetime()))
            aos = None
    return out
