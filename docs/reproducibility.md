# Reproducibility

Every number in `research/results/` can be regenerated from three things: **module lock + experiment config + seed**.

## Pinning

- `integration/module-registry.yaml` lists the ten external modules (C1–C2, M1–M8) and how SCIRF talks to each one.
- `integration/module-lock.yaml` (`scirf lock`) pins each module to a 40-hex commit SHA. It also records the SHA-256 of every file SCIRF consumes from that commit: the geo-context uncertainty profile, the AgentForge policy and the CF WAF fixture.
- `scirf lock --verify` fails on registry drift, a changed pinned file or a non-SHA ref. `--remote` also checks that each commit still exists upstream.
- The live stack builds actinspace **from the pinned C1 commit** (`make live-up` exports `C1_COMMIT` from the lock).
- Third-party GitHub Actions are pinned by commit SHA.

## Run records

Each `research/results/<EXP>/seed-<n>/` contains:

| File | Content |
|------|---------|
| `run.json` | resolved experiment config, lock snapshot, environment (Python, packages, Go, afg version, host), scenario digest |
| `metrics.json` | all metrics for this seed |
| `decisions.jsonl` | one schema-valid `risk-decision` per event, with every stage's signal (not committed: ~1 MB per seed and fully determined by config + seed + lock; regenerate with `make ablate`) |

The scenario digest is a SHA-256 of the generated event stream. For a given seed it is identical across experiments and machines, which `tests/test_geo_scenarios.py` checks.

## Commands

```sh
uv sync --extra erh          # Python env (uv.lock)
make go-test py-test lint    # Go + Python tests
make lock-verify             # lock against registry and upstream
make pqc-bench               # RQ2 → research/pqc-benchmark/results.json
make geoai-ladder            # RQ1 → research/results/geoai/ladder.json
make ablate                  # E0–E7 × seeds 0..9 → research/results/report.md
make live-up live-run live-down   # live lab (Docker): scirf run E5 --live
make mcp-validate            # Mutual-MCP on an isolated network → research/results/validation/
make appendix                # build/supporting-evidence.pdf (pandoc, XeLaTeX, DejaVu fonts)
```

The full ablation (8 groups × 10 seeds) took about 30 s on an Apple-silicon laptop.

## Known non-determinism

Latency figures (decision p95, PQC benchmark timings, live e2e/MTTD) depend on hardware and load. They are reported with the run environment and are not expected to match across machines. Detection, usability and size metrics are deterministic.
