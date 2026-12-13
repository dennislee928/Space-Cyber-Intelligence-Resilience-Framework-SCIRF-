# Research limitations and negative results

The negative results below are stated as they appeared in the current runs and are not tuned away.

## Negative or weak results

1. **Uncertainty features add little over geo features (RQ1).** With 10 seeds, `ml_geo_uncertainty − ml_geo` gives ΔF1 = 0.011 [0.001, 0.022] and ΔAUPRC = 0.002 [−0.003, 0.007]. Almost all of the gain over the telemetry-only model comes from the spatiotemporal features (ΔF1 vs `ml_base` = 0.185 [0.089, 0.302]).
2. **Probabilistic geofence ≈ naive fence on this scenario.** The geofence classification error is 2.06% for the naive point check and for both probabilistic rules (seed 0). The generated location errors rarely fall in the band where uncertainty changes the decision. A scenario with more IP-sourced stations near fence boundaries is needed to test the hypothesis properly.
3. **ERH risk scores carry no signal here.** The ERH engine's lexical oracle does not recognise space-operations vocabulary, so the risk is 0 for every event (AUROC 0.500). A logistic-regression baseline trained on the same context features discriminates well (AUROC 0.923) but is worse calibrated (Brier 0.032 vs 0.016, ECE 0.072 vs 0.016). ERH's better Brier/ECE is an artefact of the low attack base rate (1.6%) among events that reach the stage. E6 is indistinguishable from E5.
4. **Every added control has a usability cost.** E5/E6 block or escalate 3.5% [2.7, 4.3] of benign commands and flag 8.9% of faults. Adding WAF intel (E7) raises false blocks to 16.9%, because flagged IPs include a legitimate station's egress address. All of these are marked ⚠ in the report.
5. **PQC cost is link-dependent and can be prohibitive.** On a 9.6 kbit/s UHF uplink, an ML-DSA-65 signed command takes about 3.2 s, against 0.2 s with Ed25519; an ML-KEM-768 exchange takes about 2.1 s (ML-KEM-512 1.45 s, X-Wing hybrid 2.13 s), against 0.12 s with X25519. On S-band the overhead is 129 ms against 20 ms. These costs come from the link model, not from flight hardware.

## Validity threats

- **Synthetic data.** Detection metrics come from `space-geo-v1`, which we wrote, so the attacker model and the detector were designed by the same people. As an external check, the same telemetry-only learner was run on the public OPSSAT-AD dataset using its own split. HistGradientBoosting reached F1 0.907 / AUPRC 0.974, and IsolationForest F1 0.133, the same ranking as on the synthetic data. Public data has no geo context, so the geo and uncertainty rungs (RQ1's actual claim) are tested only on synthetic data. ESA-ADB (DOI 10.5281/zenodo.12528696, 11.6 GB of raw multichannel telemetry, licence not stated on the record) has not been run. It needs a windowing step to segment-level features, which is not implemented.
- **Link simulator.** The link model is analytic (bandwidth, latency, loss, MTU), not an RF or protocol emulator such as CCSDS SDLS over a real modem.
- **No HSM or flight hardware.** Signing runs on a laptop or container CPU, and the keys are software keys.
- **Live-mode latency** was measured on one laptop with Docker Desktop. In the 300-event E5 run, e2e p95 was about 590 ms, and the in-gateway decision p95 was about 24 ms (versus ~0.2 ms in-process), because each command makes several HTTP calls to `scirf-crypto`. These numbers are indicative only.
- **Agent evaluation** uses a 21-task suite. Perfect scores on it show only that the policy covers those cases, not robustness to adaptive attackers.

## Engineering caveats found during integration

- At the pinned commit, actinspace's own Dockerfiles use `golang:1.23` while its `go.mod` needs Go ≥ 1.24. The live stack builds the unmodified source with an inline Go 1.24 Dockerfile (`deploy/compose.yaml`).
- Mutual-MCP was run from its locked commit with Postgres on an `internal: true` Docker network (`make mcp-validate`). The harness checks it has no egress before running and refuses non-lab targets. Coverage 1.0, reproducibility 1.0 over 3 seeds. The upstream scan and metrics endpoints are stubs (the scan was acknowledged, but `scans_total` stayed 0), so this validates the harness and its integration, not Mutual-MCP findings. The harness image has no `afg`, so it used the builtin guard, which agrees with afg on the 21-task suite; the override is recorded in the output.
- The registry names AgentForge Guard 1.0.0-rc.6, but the local runs used rc.4. Each run's `run.json` records the actual version, and the afg and builtin backends agree on all 21 tasks.
- The CF WAF input is a synthetic fixture, so no claims are made about real Cloudflare traffic.
- At the locked commit, erh-guardian-agent is primarily a Python package, with a TypeScript port of its gate in `mcp-worker/src/gate.ts`. SCIRF can score with either the Python ERH engine (`erh_backend: engine`, the default) or that TypeScript gate run by Node (`erh_backend: node`). The latter is fetched at the locked commit and checked against the commit's git tree, not vendored. The two backends gave identical per-event scores on 414 events, and identical E6 metrics on seed 0.
