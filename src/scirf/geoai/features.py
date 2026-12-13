"""Feature construction for the RQ1 model ladder.

Three nested groups, so each step of the ladder adds exactly one kind of
information:
  BASE        telemetry + command context (no geography)
  GEO         spatiotemporal context: visibility, eclipse geometry, distance
  UNCERTAINTY location-uncertainty-aware terms (probabilistic geofence)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, timedelta

import numpy as np

from ..geo import geodesy, orbit
from ..geo.stations import by_id as stations_by_id
from ..scenarios import DANGEROUS_COMMANDS, OPS_COMMANDS, Scenario, satellites

BASE = ["batteryLevel", "batteryVoltage", "temperature", "cpuUsage", "memoryUsage", "solarCurrent",
        "status_code", "d_battery", "d_temp", "cmd_dangerous", "cmd_ops", "actor_agent", "role_admin",
        "approved", "sat_rate_10m"]
GEO = ["elevation_deg", "in_window", "sunlit", "solar_residual", "log_dist_km", "local_hour_sin",
       "local_hour_cos", "station_rate_15m"]
UNCERTAINTY = ["log_uncertainty_m", "p_inside", "z_dist"]

FEATURE_SETS = {
    "ml_base": BASE,
    "ml_geo": BASE + GEO,
    "ml_geo_uncertainty": BASE + GEO + UNCERTAINTY,
}
STATUS = {"nominal": 0, "warning": 1, "critical": 2}


@dataclass
class FeatureTable:
    X: np.ndarray
    names: list[str]
    y: np.ndarray           # 1 = attack
    labels: np.ndarray      # benign / fault / attack
    times: np.ndarray       # datetime64[s]
    event_ids: np.ndarray
    campaigns: np.ndarray
    attack_types: np.ndarray
    extra: dict[str, np.ndarray]

    def select(self, names: list[str]) -> np.ndarray:
        idx = [self.names.index(n) for n in names]
        return self.X[:, idx]

    def column(self, name: str) -> np.ndarray:
        return self.X[:, self.names.index(name)]


def _rate(times: list, keys: list, window: timedelta) -> np.ndarray:
    out = np.zeros(len(times))
    last: dict = {}
    for i, (t, k) in enumerate(zip(times, keys, strict=True)):
        q = last.setdefault(k, [])
        while q and t - q[0] > window:
            q.pop(0)
        out[i] = len(q)
        q.append(t)
    return out


def build(scn: Scenario) -> FeatureTable:
    ev = scn.events
    n = len(ev)
    st = stations_by_id()
    sats = satellites(scn.config)
    times = [e["time"] for e in ev]

    elev = np.zeros(n)
    for sat_id, sat in sats.items():
        for sid, s in st.items():
            idx = [i for i, e in enumerate(ev) if e["satellite_id"] == sat_id and e["station_id"] == sid]
            if idx:
                elev[idx] = orbit.elevation_deg(sat, s.lat, s.lon, orbit.times([times[i] for i in idx]))

    tl = [e["telemetry"] for e in ev]
    f = {k: np.array([t[k] for t in tl], float) for k in
         ("batteryLevel", "batteryVoltage", "temperature", "cpuUsage", "memoryUsage", "solarCurrent")}
    f["status_code"] = np.array([STATUS[t["status"]] for t in tl], float)
    d_batt, d_temp, prev = np.zeros(n), np.zeros(n), {}
    for i, e in enumerate(ev):
        p = prev.get(e["satellite_id"])
        if p is not None:
            d_batt[i] = f["batteryLevel"][i] - f["batteryLevel"][p]
            d_temp[i] = f["temperature"][i] - f["temperature"][p]
        prev[e["satellite_id"]] = i
    f["d_battery"], f["d_temp"] = d_batt, d_temp
    f["cmd_dangerous"] = np.array([e["command"] in DANGEROUS_COMMANDS for e in ev], float)
    f["cmd_ops"] = np.array([e["command"] in OPS_COMMANDS for e in ev], float)
    f["actor_agent"] = np.array([e["actor_type"] == "ai_agent" for e in ev], float)
    f["role_admin"] = np.array([e["role"] == "admin" for e in ev], float)
    f["approved"] = np.array([e["approved"] for e in ev], float)
    f["sat_rate_10m"] = _rate(times, [e["satellite_id"] for e in ev], timedelta(minutes=10))

    sunlit = np.array([e["sunlit"] for e in ev], float)
    st_lat = np.array([st[e["station_id"]].lat for e in ev])
    st_lon = np.array([st[e["station_id"]].lon for e in ev])
    fence = np.array([st[e["station_id"]].fence_radius_m for e in ev])
    min_el = np.array([st[e["station_id"]].min_elevation_deg for e in ev])
    rlat = np.array([e["reported_lat"] for e in ev])
    rlon = np.array([e["reported_lon"] for e in ev])
    unc = np.array([e["uncertainty_m"] for e in ev], float)
    dist = geodesy.distance_m(rlat, rlon, st_lat, st_lon)
    local_hour = np.array([(t.hour + t.minute / 60 + lon / 15) % 24 for t, lon in zip(times, st_lon, strict=True)])

    f["elevation_deg"] = elev
    f["in_window"] = (elev >= min_el).astype(float)
    f["sunlit"] = sunlit
    f["solar_residual"] = f["solarCurrent"] - np.where(sunlit > 0, 1.85, 0.02)
    f["log_dist_km"] = np.log1p(dist / 1000)
    f["local_hour_sin"] = np.sin(2 * np.pi * local_hour / 24)
    f["local_hour_cos"] = np.cos(2 * np.pi * local_hour / 24)
    f["station_rate_15m"] = _rate(times, [e["station_id"] for e in ev], timedelta(minutes=15))
    f["log_uncertainty_m"] = np.log1p(unc)
    f["p_inside"] = geodesy.p_inside(dist, fence, unc)
    f["z_dist"] = dist / geodesy.sigma_from_r95(unc)

    names = BASE + GEO + UNCERTAINTY
    true_dist = geodesy.distance_m(np.array([e["true_lat"] for e in ev]), np.array([e["true_lon"] for e in ev]),
                                   st_lat, st_lon)
    geo_err = geodesy.distance_m(rlat, rlon, np.array([e["true_lat"] for e in ev]),
                                 np.array([e["true_lon"] for e in ev]))
    return FeatureTable(
        X=np.column_stack([f[k] for k in names]),
        names=names,
        y=np.array([e["label"] == "attack" for e in ev], int),
        labels=np.array([e["label"] for e in ev]),
        times=np.array([t.astimezone(UTC).replace(tzinfo=None) for t in times], dtype="datetime64[s]"),
        event_ids=np.array([e["event_id"] for e in ev]),
        campaigns=np.array([e["campaign_id"] or "" for e in ev]),
        attack_types=np.array([e["attack_type"] or "" for e in ev]),
        extra={"dist_m": dist, "true_dist_m": true_dist, "fence_m": fence, "uncertainty_m": unc,
               "geo_error_m": geo_err, "loc_source": np.array([e["loc_source"] for e in ev]),
               "min_elevation_deg": min_el},
    )
