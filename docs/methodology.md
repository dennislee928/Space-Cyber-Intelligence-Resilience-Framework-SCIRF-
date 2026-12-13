# Methodology

## Research questions

| RQ | Question | Evidence in this repo |
|----|----------|-----------------------|
| RQ1 | Do spatiotemporal and location-uncertainty features improve ground-segment anomaly detection over telemetry-only models? | `scirf geoai ladder` → `research/results/geoai/ladder.json` |
| RQ2 | What does post-quantum command and key-exchange authentication cost on constrained space links? | `scirf-crypto bench` → `research/pqc-benchmark/results.json`; `uplink_ms` / `overhead_bytes` in every run |
| RQ3 | Can an AI agent be given TT&C tooling without being given control authority? | AgentForge Guard task suite → `research/results/agent/`; `agent_*` metrics in E3+ |
| RQ4 | Which combination of modules gives the best resilience/usability trade-off? | Ablation E0–E7 → `research/results/report.md` |

## Scenario generator (`space-geo-v1`)

`src/scirf/scenarios.py` produces a labelled, seeded event stream:

- **Orbits and passes.** Three LEO satellites are propagated with SGP4 from explicit orbital elements (`geo/stations.py`). Contact windows over four ground stations are computed at a 10° elevation mask. A cylindrical Earth-shadow model gives eclipse state, which drives the battery and thermal telemetry.
- **Location reporting.** Each station reports its operator's position through a source (`gnss`, `ip:ipapi`, `ip:maxmind-geolite2`). Error is drawn from the geo-context-live uncertainty profile pinned in the module lock (C2). The draw is a Rayleigh core with a heavy tail (`tail_p`, `tail_scale`).
- **Benign traffic** uses the actinspace command vocabulary and role model (operator/admin; dangerous commands need admin).
- **Faults** (`battery_sag`, `thermal_spike`, `cpu_runaway`) are labelled `fault`, never `attack`. A fault that gets flagged is a cost and is reported as `fault_flag_rate`.
- **Attacks** come in campaigns of six types: `forged_command`, `replay`, `telemetry_tamper`, `out_of_window`, `spoofed_location`, `agent_misuse`. Their semantics are asserted in `tests/test_geo_scenarios.py`.

Each event stream is fully determined by its seed. Every experiment replays the *same* events for a seed, so all comparisons are paired.

## Decision pipeline

`src/scirf/decision/` implements ref.txt §4.1. Stages run in a fixed order, and **mandatory stages always run first**:

1. `baseline_auth`: bearer token (always on; E0 is "no added module", not "no security")
2. `rbac`: the actinspace dangerous-command rule (always on)
3. `crypto_proof` (PQC): command signature, nonce freshness, telemetry signature
4. `geo_plausibility` (GeoAI): contact window and probabilistic geofence
5. `agent_policy` (Agent Guard): `afg policy explain` for AI-agent actors
6. Advisory stages: `geoai_anomaly`, `erh_risk`, `external_intel` (CF WAF)

A mandatory deny short-circuits, and advisory stages are then recorded as `skipped`. Advisory stages can only *escalate* (`require_human`); they can never allow or deny on their own. This is how "AI has no control authority" is enforced in code, and it is tested in `tests/test_geoai_decision.py`.

## GeoAI ladder (RQ1)

| Rung | Model | Features |
|------|-------|----------|
| rule | Telemetry thresholds | battery, temperature, CPU |
| iforest_base | IsolationForest | BASE (telemetry + command + actor) |
| ml_base | HistGradientBoosting | BASE |
| ml_geo | HistGradientBoosting | BASE + GEO (elevation, window, geodesic distance, sunlit) |
| ml_geo_uncertainty | HistGradientBoosting | + UNCERTAINTY (source, radius, P(inside), margin) |

Models are trained on an independent scenario (seed + 100000). The decision threshold is calibrated on a *later* time slice of that scenario to a 2% target FPR (`split_by_time`, no leakage). Each model is then evaluated on the unseen test seeds. Differences between rungs are paired by seed.

## Metrics

- **Detection:** attack recall, precision, F1, AUPRC (ladder), campaign detection rate, detection delay, per-attack-type recall
- **Usability cost:** false-block rate (benign denied or escalated), fault-flag rate, normal-task completion, agent false-block rate
- **Performance:** decision latency p95 (µs, in-process), command uplink time on the configured link profile, authentication bytes on the wire
- **Live:** availability, end-to-end latency p50/p95 through the real actinspace stack, MTTD (time from campaign start to the first Space-SOC record)
- **Calibration (ERH):** Brier score, ECE, AUROC and α against the label, compared with a logistic-regression risk baseline trained on the independent training scenario (BASE features)

## Statistics

Each metric is reported as the mean over 10 seeds with a 95% percentile bootstrap CI (10,000 resamples). Differences against E0 are computed per seed (paired) and bootstrapped. A ⚠ marks a significantly *worse* result, and such results are reported, not hidden.
