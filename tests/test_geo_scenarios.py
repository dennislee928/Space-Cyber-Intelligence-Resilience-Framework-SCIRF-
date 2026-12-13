from datetime import UTC, datetime, timedelta

import numpy as np

from scirf.geo import geodesy, orbit
from scirf.geo.stations import SATELLITES, by_id
from scirf.scenarios import ScenarioConfig, generate


def test_geodesic_distance_glasgow_edinburgh():
    d = geodesy.distance_m(55.8642, -4.2518, 55.9533, -3.1883)
    assert 66_000 < d < 69_000


def test_p_inside_behaviour():
    assert geodesy.p_inside(0, 5000, 30) > 0.999
    assert geodesy.p_inside(50_000, 5000, 30) < 1e-6
    # same reported distance just outside the fence: more uncertainty → more plausible inside
    assert geodesy.p_inside(7000, 5000, 5000) > geodesy.p_inside(7000, 5000, 500)


def test_sunlit_fraction_realistic():
    start = datetime(2027, 3, 1, tzinfo=UTC)
    t = orbit.times([start + timedelta(minutes=i) for i in range(0, 1440, 2)])
    for el in SATELLITES:
        frac = orbit.sunlit(orbit.make_satellite(el, start), t).mean()
        assert 0.55 < frac < 0.75, (el.sat_id, frac)


def test_passes_above_min_elevation():
    start = datetime(2027, 3, 1, tzinfo=UTC)
    sat = orbit.make_satellite(SATELLITES[0], start)
    st = by_id()["GS-SVB"]
    ps = orbit.passes(sat, "SAT-1", st.station_id, st.lat, st.lon, start, start + timedelta(hours=24), 10)
    assert ps
    mid = [p.aos + (p.los - p.aos) / 2 for p in ps]
    assert (orbit.elevation_deg(sat, st.lat, st.lon, orbit.times(mid)) >= 10).all()


def test_scenario_deterministic_per_seed(small_scenario):
    again = generate(ScenarioConfig(seed=7, duration_h=12))
    assert small_scenario.digest() == again.digest()
    assert generate(ScenarioConfig(seed=8, duration_h=12)).digest() != small_scenario.digest()


def test_scenario_labels_and_attack_semantics(small_scenario):
    ev = small_scenario.events
    labels = {e["label"] for e in ev}
    assert labels == {"benign", "fault", "attack"}
    assert all(e["attack_type"] is None for e in ev if e["label"] != "attack")
    assert all(e["fault_type"] for e in ev if e["label"] == "fault")
    benign_nonces = {e["nonce"] for e in ev if e["label"] == "benign"}
    for e in ev:
        if e["attack_type"] == "replay":
            assert e["nonce"] in benign_nonces and e["sig_valid"]
        if e["attack_type"] == "forged_command":
            assert not e["sig_valid"]
        if e["attack_type"] == "telemetry_tamper":
            assert not e["tlm_sig_valid"]
        if e["attack_type"] == "agent_misuse":
            assert e["actor_type"] == "ai_agent" and not e["approved"]


def test_out_of_window_attacks_are_below_horizon(small_scenario):
    sats = {el.sat_id: orbit.make_satellite(el, small_scenario.config.start) for el in SATELLITES}
    st = by_id()
    for e in small_scenario.events:
        if e["attack_type"] == "out_of_window":
            s = st[e["station_id"]]
            assert orbit.elevation_deg(sats[e["satellite_id"]], s.lat, s.lon, orbit.times([e["time"]]))[0] < 10


def test_reported_location_error_matches_profile(small_scenario):
    err = {}
    for e in small_scenario.events:
        if e["attack_type"] == "spoofed_location":
            continue
        d = float(geodesy.distance_m(e["reported_lat"], e["reported_lon"], e["true_lat"], e["true_lon"]))
        err.setdefault(e["loc_source"], []).append(d)
    assert np.median(err["gnss"]) < 50
    for src in ("ip:ipapi", "ip:maxmind-geolite2"):
        if src in err:
            assert 300 < np.median(err[src]) < 5000
