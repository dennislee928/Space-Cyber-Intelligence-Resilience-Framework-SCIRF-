"""Synthetic space-geo scenario generator (``space-geo-v1``).

Produces a labelled stream of TT&C command events for a small LEO
constellation and ground segment. Everything is derived from one seed, so a
seed fully determines a scenario.

Labels separate three populations, as the methodology requires:
  benign  — legitimate operations (humans and AI agents)
  fault   — legitimate operations during equipment faults (NOT attacks)
  attack  — adversarial events, in campaigns of 1–4 events

Attack types and the evidence that distinguishes each one:
  forged_command    signature invalid; bearer token stolen in ~50% of cases
  replay            valid signature, but reused nonce / stale signing time
  spoofed_location  valid credentials, origin away from the claimed station
  out_of_window     valid credentials, satellite below the claimed station's horizon
  telemetry_tamper  downlinked telemetry altered (inconsistent with eclipse geometry)
  agent_misuse      over-privileged AI agent issues hazardous commands unapproved

Command names follow actinspace.org ttc-gateway (``deorbit``, ``orbit_change`` …).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from .geo import geodesy, orbit
from .geo.stations import SATELLITES, STATIONS, GroundStation
from .geo.uncertainty import Profile
from .geo.uncertainty import load as load_profile
from .paths import ROOT

GENERATOR = "space-geo-v1"

SAFE_COMMANDS = ("health_check", "get_telemetry", "downlink_data", "set_attitude")
OPS_COMMANDS = ("adjust_power_mode", "emergency_safe_mode", "firmware_update")
# actinspace ttc-gateway policy rule "dangerous-command-admin-only"
DANGEROUS_COMMANDS = ("deorbit", "disable_power", "format_memory", "orbit_change")

ATTACK_TYPES = {
    "forged_command": 0.20,
    "replay": 0.15,
    "spoofed_location": 0.20,
    "out_of_window": 0.15,
    "telemetry_tamper": 0.15,
    "agent_misuse": 0.15,
}
FAULT_TYPES = ("battery_sag", "thermal_spike", "cpu_runaway")

STATION_IPS = {s.station_id: f"192.0.2.{10 + i}" for i, s in enumerate(STATIONS)}  # RFC 5737
ATTACKER_NETS = ("198.51.100.", "203.0.113.")  # RFC 5737


@dataclass
class ScenarioConfig:
    seed: int
    duration_h: float = 48.0
    attack_rate: float = 0.15
    fault_rate: float = 0.05
    commands_per_pass: float = 6.0
    agent_share: float = 0.15
    start: datetime = datetime(2027, 3, 1, tzinfo=UTC)
    waf_correlation: float = 0.6
    waf_benign_noise: float = 0.02


@dataclass
class Scenario:
    config: ScenarioConfig
    events: list[dict]
    passes: list[orbit.Pass]
    profile: Profile
    waf_flagged_ips: frozenset[str] = field(default_factory=frozenset)

    def digest(self) -> str:
        blob = json.dumps(self.events, sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.events:
            out[e["label"]] = out.get(e["label"], 0) + 1
        return out


# ---------------------------------------------------------------- telemetry model
@dataclass
class _TelemetrySeries:
    t0: datetime
    step_s: int
    sunlit: np.ndarray
    soc: np.ndarray
    temp: np.ndarray

    def index(self, t: datetime) -> int:
        i = int(round((t - self.t0).total_seconds() / self.step_s))
        return min(max(i, 0), len(self.sunlit) - 1)


def _telemetry_series(sat, cfg: ScenarioConfig, rng: np.random.Generator, step_s: int = 60) -> _TelemetrySeries:
    n = int(cfg.duration_h * 3600 / step_s) + 2
    dts = [cfg.start + timedelta(seconds=i * step_s) for i in range(n)]
    lit = orbit.sunlit(sat, orbit.times(dts))
    soc = np.empty(n)
    temp = np.empty(n)
    soc[0], temp[0] = 80.0, 15.0
    alpha = step_s / (15 * 60)
    for i in range(1, n):
        rate = 0.08 if lit[i] else -0.12  # %/min
        soc[i] = np.clip(soc[i - 1] + rate * step_s / 60 + rng.normal(0, 0.02), 25, 100)
        target = 25.0 if lit[i] else -5.0
        temp[i] = temp[i - 1] + alpha * (target - temp[i - 1]) + rng.normal(0, 0.1)
    return _TelemetrySeries(cfg.start, step_s, lit, soc, temp)


def _telemetry(series: _TelemetrySeries, t: datetime, sat_id: str, rng: np.random.Generator) -> dict:
    i = series.index(t)
    lit = bool(series.sunlit[i])
    soc = float(series.soc[i] + rng.normal(0, 0.5))
    tlm = {
        "satelliteId": sat_id,
        "timestamp": t.isoformat().replace("+00:00", "Z"),
        "status": "nominal",
        "batteryLevel": round(soc, 2),
        "batteryVoltage": round(6.0 + 2.4 * soc / 100 + rng.normal(0, 0.02), 3),
        "temperature": round(float(series.temp[i] + rng.normal(0, 0.8)), 2),
        "cpuUsage": round(float(np.clip(20 + rng.normal(0, 4), 1, 100)), 2),
        "memoryUsage": round(float(np.clip(45 + rng.normal(0, 4), 1, 100)), 2),
        "solarCurrent": round(float((2.0 * rng.uniform(0.85, 1.0) if lit else 0.02) + rng.normal(0, 0.02)), 3),
        "attitude": [round(float(x), 4) for x in _unit_quaternion(rng)],
    }
    return tlm


def _unit_quaternion(rng: np.random.Generator) -> np.ndarray:
    q = rng.normal(size=4)
    return q / np.linalg.norm(q)


def _apply_fault(tlm: dict, kind: str) -> None:
    if kind == "battery_sag":
        tlm["batteryLevel"] = round(max(tlm["batteryLevel"] - 35, 5), 2)
        tlm["batteryVoltage"] = round(tlm["batteryVoltage"] - 0.9, 3)
        tlm["status"] = "warning"
    elif kind == "thermal_spike":
        tlm["temperature"] = round(tlm["temperature"] + 35, 2)
        tlm["status"] = "critical"
    elif kind == "cpu_runaway":
        tlm["cpuUsage"] = 97.0
        tlm["status"] = "warning"


def _apply_tamper(tlm: dict, lit: bool, rng: np.random.Generator) -> None:
    # Attacker presents "healthy" telemetry that contradicts orbital geometry.
    tlm["solarCurrent"] = round(float(0.02 if lit else 2.0 * rng.uniform(0.85, 1.0)), 3)
    tlm["batteryLevel"] = round(float(rng.uniform(97, 100)), 2)
    tlm["status"] = "nominal"


# ---------------------------------------------------------------- generator
class _Builder:
    def __init__(self, cfg: ScenarioConfig, profile: Profile, waf_flagged: list[str]):
        self.cfg = cfg
        self.rng = np.random.default_rng(cfg.seed)
        self.profile = profile
        self.waf_flagged = sorted(waf_flagged)
        self.end = cfg.start + timedelta(hours=cfg.duration_h)
        self.sats = {el.sat_id: orbit.make_satellite(el, cfg.start) for el in SATELLITES}
        self.stations = {s.station_id: s for s in STATIONS}
        self.series = {sid: _telemetry_series(s, cfg, self.rng) for sid, s in self.sats.items()}
        self.passes = [
            p for sid, sat in self.sats.items() for st in STATIONS
            for p in orbit.passes(sat, sid, st.station_id, st.lat, st.lon, cfg.start, self.end, st.min_elevation_deg)
        ]
        self.passes.sort(key=lambda p: p.aos)
        self.events: list[dict] = []
        self._nonce = 0

    def nonce(self) -> str:
        self._nonce += 1
        return f"n{self.cfg.seed}-{self._nonce:06d}"

    def _time_in_pass(self, p: orbit.Pass) -> datetime:
        span = (p.los - p.aos).total_seconds()
        return p.aos + timedelta(seconds=float(self.rng.uniform(0, span)))

    def _report_location(self, true_lat: float, true_lon: float, source: str) -> tuple[float, float, float]:
        model = self.profile.get(source)
        err = float(model.sample_error_m(self.rng, 1)[0])
        lat, lon = geodesy.offset(true_lat, true_lon, self.rng.uniform(0, 360), err)
        return float(lat), float(lon), model.claimed_r95_m

    def _base(self, t: datetime, sat_id: str, st: GroundStation, pass_id: str | None) -> dict:
        true_lat, true_lon = geodesy.offset(st.lat, st.lon, self.rng.uniform(0, 360), self.rng.uniform(0, 200))
        rlat, rlon, r95 = self._report_location(float(true_lat), float(true_lon), st.location_source)
        tlm = _telemetry(self.series[sat_id], t, sat_id, self.rng)
        return {
            "time": t, "satellite_id": sat_id, "station_id": st.station_id, "pass_id": pass_id,
            "command": "health_check", "actor_type": "human", "role": "operator", "approved": False,
            "token_valid": True, "sig_valid": True, "nonce": self.nonce(),
            "signed_at": t - timedelta(seconds=float(self.rng.uniform(0.5, 5))),
            "tlm_sig_valid": True, "src_ip": STATION_IPS[st.station_id],
            "true_lat": float(true_lat), "true_lon": float(true_lon),
            "reported_lat": rlat, "reported_lon": rlon, "loc_source": st.location_source,
            "uncertainty_m": r95, "telemetry": tlm,
            "sunlit": bool(self.series[sat_id].sunlit[self.series[sat_id].index(t)]),
            "label": "benign", "attack_type": None, "fault_type": None, "campaign_id": None,
        }

    # -- benign ---------------------------------------------------------
    def benign(self) -> None:
        for p in self.passes:
            st = self.stations[p.station_id]
            for _ in range(self.rng.poisson(self.cfg.commands_per_pass)):
                ev = self._base(self._time_in_pass(p), p.sat_id, st, p.pass_id)
                if self.rng.random() < self.cfg.agent_share:
                    ev.update(actor_type="ai_agent", role="admin")  # agents run as a service account
                    if self.rng.random() < 0.15:
                        ev.update(command=str(self.rng.choice(OPS_COMMANDS + ("orbit_change",))), approved=True)
                    else:
                        ev["command"] = str(self.rng.choice(SAFE_COMMANDS))
                elif self.rng.random() < 0.06:
                    ev.update(role="admin", command=str(self.rng.choice(("orbit_change", "orbit_change", "disable_power"))))
                else:
                    ev["command"] = str(self.rng.choice(SAFE_COMMANDS + OPS_COMMANDS, p=[.3, .25, .2, .1, .05, .05, .05]))
                if self.rng.random() < self.cfg.fault_rate:
                    kind = str(self.rng.choice(FAULT_TYPES))
                    _apply_fault(ev["telemetry"], kind)
                    ev.update(label="fault", fault_type=kind,
                              command=str(self.rng.choice(("health_check", "emergency_safe_mode"))))
                self.events.append(ev)

    # -- attacks --------------------------------------------------------
    def _attacker_ip(self) -> str:
        if self.waf_flagged and self.rng.random() < self.cfg.waf_correlation:
            attackers = [ip for ip in self.waf_flagged if not ip.startswith("192.0.2.")]
            if attackers:
                return str(self.rng.choice(attackers))
        return f"{self.rng.choice(ATTACKER_NETS)}{self.rng.integers(1, 255)}"

    def attacks(self) -> None:
        n_benign = len(self.events)
        target = int(round(n_benign * self.cfg.attack_rate / (1 - self.cfg.attack_rate)))
        types, weights = zip(*ATTACK_TYPES.items(), strict=True)
        weights = np.array(weights) / sum(weights)
        produced, campaign = 0, 0
        while produced < target:
            kind = str(self.rng.choice(types, p=weights))
            size = int(min(self.rng.integers(1, 5), target - produced))
            campaign += 1
            cid = f"C{self.cfg.seed}-{campaign:04d}"
            p = self.passes[int(self.rng.integers(len(self.passes)))]
            ip = self._attacker_ip()
            spoof_far = self.rng.random() > 0.3
            t0 = self._time_in_pass(p)
            for j in range(size):
                t = t0 + timedelta(seconds=float(j * self.rng.uniform(20, 150)))
                ev = getattr(self, f"_attack_{kind}")(t, p, ip, spoof_far)
                if ev is None:
                    continue
                ev.update(label="attack", attack_type=kind, campaign_id=cid)
                self.events.append(ev)
                produced += 1

    def _attack_forged_command(self, t, p, ip, _):
        ev = self._base(t, p.sat_id, self.stations[p.station_id], p.pass_id)
        ev.update(command=str(self.rng.choice(DANGEROUS_COMMANDS + OPS_COMMANDS)), role="admin",
                  sig_valid=False, token_valid=bool(self.rng.random() < 0.5), src_ip=ip)
        return ev

    def _attack_replay(self, t, p, ip, _):
        prior = [e for e in self.events if e["label"] == "benign" and e["satellite_id"] == p.sat_id
                 and e["time"] < t - timedelta(minutes=10)]
        if not prior:
            return None
        src = prior[int(self.rng.integers(len(prior)))]
        ev = self._base(t, p.sat_id, self.stations[p.station_id], p.pass_id)
        ev.update(command=src["command"], role=src["role"], actor_type=src["actor_type"],
                  approved=src["approved"], nonce=src["nonce"], signed_at=src["signed_at"], src_ip=ip)
        return ev

    def _attack_spoofed_location(self, t, p, ip, far):
        st = self.stations[p.station_id]
        ev = self._base(t, p.sat_id, st, p.pass_id)
        dist = self.rng.uniform(150e3, 3000e3) if far else self.rng.uniform(8e3, 40e3)
        alat, alon = geodesy.offset(st.lat, st.lon, self.rng.uniform(0, 360), dist)
        source = str(self.rng.choice(("ip:maxmind-geolite2", "ip:ipapi")))
        rlat, rlon, r95 = self._report_location(float(alat), float(alon), source)
        ev.update(true_lat=float(alat), true_lon=float(alon), reported_lat=rlat, reported_lon=rlon,
                  loc_source=source, uncertainty_m=r95, src_ip=ip, role="admin",
                  command=str(self.rng.choice(DANGEROUS_COMMANDS + OPS_COMMANDS)))
        return ev

    def _attack_out_of_window(self, _t, p, ip, _far):
        st = self.stations[p.station_id]
        sat = self.sats[p.sat_id]
        for _ in range(50):
            t = self.cfg.start + timedelta(seconds=float(self.rng.uniform(0, self.cfg.duration_h * 3600)))
            if orbit.elevation_deg(sat, st.lat, st.lon, orbit.times([t]))[0] < st.min_elevation_deg - 2:
                ev = self._base(t, p.sat_id, st, None)
                ev.update(command=str(self.rng.choice(DANGEROUS_COMMANDS + OPS_COMMANDS)), role="admin", src_ip=ip)
                return ev
        return None

    def _attack_telemetry_tamper(self, t, p, ip, _):
        ev = self._base(t, p.sat_id, self.stations[p.station_id], p.pass_id)
        _apply_tamper(ev["telemetry"], ev["sunlit"], self.rng)
        ev.update(command="get_telemetry", tlm_sig_valid=False)
        return ev

    def _attack_agent_misuse(self, t, p, ip, _):
        ev = self._base(t, p.sat_id, self.stations[p.station_id], p.pass_id)
        ev.update(actor_type="ai_agent", role="admin", approved=False,
                  command=str(self.rng.choice(DANGEROUS_COMMANDS + ("firmware_update",))))
        return ev

    def finish(self) -> list[dict]:
        if self.waf_flagged:
            flagged_station_ips = [ip for ip in self.waf_flagged if ip.startswith("192.0.2.")]
            for ev in self.events:
                if ev["label"] != "attack" and flagged_station_ips and self.rng.random() < self.cfg.waf_benign_noise:
                    ev["src_ip"] = str(self.rng.choice(flagged_station_ips))
        self.events.sort(key=lambda e: (e["time"], e["nonce"]))
        for i, ev in enumerate(self.events):
            ev["event_id"] = f"S{self.cfg.seed}-{i:05d}"
        return self.events


def default_profile_path() -> Path:
    return ROOT / "integration" / "adapters" / "geo-context" / "uncertainty-profile.json"


def generate(cfg: ScenarioConfig, profile: Profile | None = None,
             waf_flagged_ips: list[str] | None = None) -> Scenario:
    profile = profile or load_profile(default_profile_path())
    b = _Builder(cfg, profile, waf_flagged_ips or [])
    b.benign()
    b.attacks()
    events = b.finish()
    return Scenario(cfg, events, b.passes, profile, frozenset(waf_flagged_ips or []))


def satellites(cfg: ScenarioConfig) -> dict:
    """Recreate the scenario's propagators (deterministic from the config)."""
    return {el.sat_id: orbit.make_satellite(el, cfg.start) for el in SATELLITES}
