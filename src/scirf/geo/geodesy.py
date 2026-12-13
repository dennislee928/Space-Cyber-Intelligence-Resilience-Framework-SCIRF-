"""Geodesy and uncertainty-aware geofencing on the WGS84 ellipsoid."""

from __future__ import annotations

import math

import numpy as np
from pyproj import Geod
from scipy.stats import rice

GEOD = Geod(ellps="WGS84")

# For an isotropic 2-D Gaussian, the radius containing 95% of the mass is
# sigma * sqrt(-2 ln 0.05).
R95_PER_SIGMA = math.sqrt(-2.0 * math.log(0.05))


def distance_m(lat1, lon1, lat2, lon2) -> np.ndarray:
    """Geodesic distance in metres (Karney's algorithm, vectorised)."""
    _, _, d = GEOD.inv(np.asarray(lon1, float), np.asarray(lat1, float),
                       np.asarray(lon2, float), np.asarray(lat2, float))
    return np.asarray(d)


def offset(lat, lon, bearing_deg, dist_m) -> tuple[np.ndarray, np.ndarray]:
    """Point reached from (lat, lon) along bearing for dist_m metres."""
    lon2, lat2, _ = GEOD.fwd(np.asarray(lon, float), np.asarray(lat, float),
                             np.asarray(bearing_deg, float), np.asarray(dist_m, float))
    return np.asarray(lat2), np.asarray(lon2)


def sigma_from_r95(r95_m) -> np.ndarray:
    return np.maximum(np.asarray(r95_m, float), 1e-3) / R95_PER_SIGMA


def p_inside(distance_to_center_m, fence_radius_m, uncertainty_r95_m) -> np.ndarray:
    """Probability that the true position lies inside a circular geofence.

    The true position is modelled as reported + N(0, sigma^2 I), with sigma
    derived from the reported 95% uncertainty radius. The distance from the
    fence centre then follows a Rice distribution (nu = reported distance).
    """
    sigma = sigma_from_r95(uncertainty_r95_m)
    nu = np.asarray(distance_to_center_m, float)
    return np.clip(rice.cdf(np.asarray(fence_radius_m, float), b=nu / sigma, scale=sigma), 0.0, 1.0)


def naive_inside(distance_to_center_m, fence_radius_m) -> np.ndarray:
    """Point-in-circle test that ignores uncertainty (the baseline geofence)."""
    return np.asarray(distance_to_center_m, float) <= np.asarray(fence_radius_m, float)
