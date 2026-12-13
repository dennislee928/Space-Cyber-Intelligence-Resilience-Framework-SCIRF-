"""``scirf`` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import contracts, lock, registry
from .paths import EXPERIMENTS, RESULTS, ROOT, rel


def parse_seeds(spec: str | None, default: list[int]) -> list[int]:
    """'0..4' → [0..4], '1,3,5' → [1,3,5], None → default."""
    if not spec:
        return default
    if ".." in spec:
        a, b = spec.split("..")
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in spec.split(",") if x.strip()]


# ---------------------------------------------------------------- commands
def cmd_registry(_a) -> int:
    for m in registry.load():
        print(f"{m.id:3s} {m.priority} plane {m.plane} {m.role:10s} {m.interface:9s} {m.name}  ({m.repo}@{m.ref})")
    return 0


def cmd_lock(a) -> int:
    if a.verify:
        problems = lock.verify(remote=a.remote)
        for p in problems:
            print(f"✗ {p}", file=sys.stderr)
        if problems:
            return 1
        print(f"✓ {rel(lock.LOCK)} consistent" + (" (commits verified on GitHub)" if a.remote else ""))
        return 0
    doc = lock.build()
    lock.write(doc)
    print(f"wrote {rel(lock.LOCK)}: {len(doc['modules'])} modules, {len(doc['files'])} pinned files")
    return 0


def cmd_validate(_a) -> int:
    from .orchestrator import experiment

    bad = 0
    for p in experiment.all_experiments():
        try:
            experiment.resolve(p)
            print(f"✓ {rel(p)}")
        except Exception as e:  # noqa: BLE001 - report every file
            bad += 1
            print(f"✗ {rel(p)}: {e}", file=sys.stderr)
    for name in contracts.NAMES:
        contracts.validator(name)
    print(f"✓ {len(contracts.NAMES)} contract schemas well-formed")
    from . import plugins

    modules = registry.load()
    print("✓ module registry")
    problems = plugins.check_registry(modules)
    for p in problems:
        print(f"✗ {p}", file=sys.stderr)
    if not problems:
        print(f"✓ {len(plugins.discover())} adapter plugins serve all {len(modules)} registry modules")
    return 1 if bad or problems else 0


def cmd_run(a) -> int:
    from .orchestrator import experiment

    cfg = experiment.resolve(experiment.find(a.experiment))
    if a.live:  # same experiment, replayed through the running stack (deploy/compose.yaml)
        a.seed_list = parse_seeds(a.seeds, [0])
        return cmd_live(a)
    for seed in parse_seeds(a.seeds, cfg["seeds"]):
        r = experiment.run(cfg, seed, require_lock=not a.allow_unlocked)
        m = r.metrics
        print(f"{cfg['id']} seed {seed}: recall={m['attack_recall']:.3f} precision={m['precision']:.3f} "
              f"false_block={m['false_block_rate']:.3f} p95={m['latency_us_p95']:.0f}µs → {rel(r.out_dir)}")
    return 0


def cmd_ablate(a) -> int:
    from .orchestrator import experiment, report

    paths = experiment.all_experiments()
    if a.experiments:
        wanted = set(a.experiments.split(","))
        paths = [p for p in paths if p.stem.split("-")[0] in wanted]
    for p in paths:
        cfg = experiment.resolve(p)
        for seed in parse_seeds(a.seeds, cfg["seeds"]):
            r = experiment.run(cfg, seed, require_lock=not a.allow_unlocked)
            print(f"{cfg['id']} seed {seed}: recall={r.metrics['attack_recall']:.3f} "
                  f"false_block={r.metrics['false_block_rate']:.3f}", flush=True)
    md, js = report.write()
    print(f"report → {rel(md)}, {rel(js)}")
    return 0


def cmd_report(_a) -> int:
    from .orchestrator import report

    md, js = report.write()
    print(md.read_text())
    print(f"→ {rel(md)}, {rel(js)}", file=sys.stderr)
    return 0


def cmd_geoai_ladder(a) -> int:
    import numpy as np

    from .geoai import evaluate

    seeds = parse_seeds(a.seeds, [0, 1, 2, 3, 4])
    runs = [evaluate.run_ladder(s, duration_h=a.duration_h, target_fpr=a.target_fpr) for s in seeds]
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(runs, indent=2, default=float) + "\n")
    print(f"{'model':20s} {'F1':>6s} {'AUPRC':>6s} {'recall':>7s} {'FPR':>6s} {'faults':>7s}")
    for name in runs[0]["models"]:
        col = {k: np.mean([r["models"][name][k] for r in runs]) for k in
               ("f1", "auprc", "recall", "fpr", "fault_flag_rate")}
        print(f"{name:20s} {col['f1']:6.3f} {col['auprc']:6.3f} {col['recall']:7.3f} {col['fpr']:6.3f} "
              f"{col['fault_flag_rate']:7.3f}")
    print(f"→ {rel(out)} ({len(seeds)} seeds)")
    return 0


def cmd_geoai_public(a) -> int:
    from .geoai import datasets
    from .paths import RESULTS

    runs = [datasets.evaluate_public(Path(a.path), a.dataset, label_col=a.label_col, split_col=a.split_col,
                                     seed=seed) for seed in parse_seeds(a.seeds, [a.seed])]
    doc = {"dataset": a.dataset, "source": datasets.SOURCES.get(a.dataset, {}), "runs": runs}
    out = RESULTS / "geoai" / f"public-{a.dataset}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, default=float) + "\n")
    for m in runs[0]["models"]:
        f1 = [r["models"][m]["f1"] for r in runs]
        print(f"{m:14s} F1 mean {sum(f1) / len(f1):.3f} over {len(runs)} seed(s)")
    print(f"→ {rel(out)}")
    return 0


def cmd_scenario(a) -> int:
    from .adapters import space_soc
    from .scenarios import ScenarioConfig, generate

    scn = generate(ScenarioConfig(seed=a.seed, duration_h=a.duration_h))
    out = Path(a.out)
    with out.open("w") as f:
        for ev in scn.events:
            f.write(json.dumps(space_soc.scenario_event_to_security_event(ev), sort_keys=True) + "\n")
    print(f"{len(scn.events)} SecurityEvents → {out}  counts={scn.counts()} digest={scn.digest()[:16]}")
    return 0


def cmd_pqc_bench(a) -> int:
    from .adapters import pqc

    p = pqc.run_bench(iters=a.iters, trials=a.trials, seed=a.seed)
    print(f"→ {rel(p)}")
    return 0


def cmd_geo_context_sync(a) -> int:
    from .adapters import geo_context

    commit = a.commit or lock.load()["modules"]["C2"]["commit"]
    print(f"→ {rel(geo_context.sync(commit))} (geo-context-live@{commit[:12]}); re-run `scirf lock` to pin it")
    return 0


def cmd_supply_chain(a) -> int:
    from .adapters import supply_chain

    print(json.dumps(supply_chain.vuln_ops_metrics(a.repo, a.limit), indent=2))
    return 0


def cmd_sarif(a) -> int:
    from .adapters import supply_chain

    events = supply_chain.sarif_to_events(json.loads(Path(a.path).read_text()), module=a.module)
    for e in events:
        print(json.dumps(e, sort_keys=True))
    return 0


def cmd_agent_eval(a) -> int:
    from .adapters import agentforge_eval

    res = agentforge_eval.run(backend=a.backend)
    print(json.dumps(res["metrics"], indent=2))
    return 0


def cmd_mcp_validate(a) -> int:
    from .adapters import mutual_mcp

    res = mutual_mcp.validate(base_url=a.url, seeds=parse_seeds(a.seeds, [0, 1, 2]), dry_run=a.dry_run)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok", True) else 1


def cmd_gateway(a) -> int:
    from . import gateway

    gateway.serve(a.experiment, host=a.host, port=a.port, seed=a.seed)
    return 0


def cmd_live(a) -> int:
    from . import live
    from .paths import RESULTS

    out = RESULTS / "live"
    out.mkdir(parents=True, exist_ok=True)
    for seed in a.seed_list if hasattr(a, "seed_list") else [a.seed]:
        res = live.run(a.experiment, seed=seed, gateway_url=a.gateway, soc_url=a.soc, limit=a.limit)
        (out / f"{a.experiment}-seed-{seed}.json").write_text(json.dumps({"metrics": res["metrics"]}, indent=2) + "\n")
        print(json.dumps(res["metrics"], indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scirf", description="SCIRF integration hub and research orchestrator")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("registry", help="list registered modules").set_defaults(fn=cmd_registry)
    s = sub.add_parser("lock", help="pin module commits and artifacts (module-lock.yaml)")
    s.add_argument("--verify", action="store_true", help="check the lock instead of regenerating it")
    s.add_argument("--remote", action="store_true", help="with --verify: confirm each commit exists on GitHub")
    s.set_defaults(fn=cmd_lock)
    sub.add_parser("validate", help="validate experiments, contracts and registry").set_defaults(fn=cmd_validate)

    s = sub.add_parser("run", help="run one experiment")
    s.add_argument("experiment", help="experiment id, e.g. E4")
    s.add_argument("--seeds", help="e.g. 0..9 or 1,2,3 (default: from the YAML)")
    s.add_argument("--allow-unlocked", action="store_true", help="exploratory run without a valid lock")
    s.add_argument("--live", action="store_true", help="replay through the live lab (make live-up) instead of in-process")
    s.add_argument("--gateway", default="http://127.0.0.1:18085", help="--live: scirf-gateway URL")
    s.add_argument("--soc", default="http://127.0.0.1:18083", help="--live: Space-SOC URL")
    s.add_argument("--limit", type=int, default=0, help="--live: max events (0 = all)")
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("ablate", help="run the E0–E7 matrix and write the report")
    s.add_argument("--seeds")
    s.add_argument("--experiments", help="comma-separated subset, e.g. E0,E1,E4")
    s.add_argument("--allow-unlocked", action="store_true")
    s.set_defaults(fn=cmd_ablate)
    sub.add_parser("report", help="aggregate results into research/results/report.md").set_defaults(fn=cmd_report)

    g = sub.add_parser("geoai", help="RQ1 GeoAI engine").add_subparsers(dest="geoai_cmd", required=True)
    s = g.add_parser("ladder", help="train/evaluate the RQ1 model ladder")
    s.add_argument("--seeds")
    s.add_argument("--duration-h", type=float, default=48.0)
    s.add_argument("--target-fpr", type=float, default=0.02)
    s.add_argument("--out", default=str(RESULTS / "geoai" / "ladder.json"))
    s.set_defaults(fn=cmd_geoai_ladder)
    s = g.add_parser("public", help="no-geo baseline on a public telemetry dataset (OPSSAT-AD / ESA-ADB CSV)")
    s.add_argument("--dataset", choices=["opssat", "esa-adb"], required=True)
    s.add_argument("--path", required=True)
    s.add_argument("--label-col", default=None)
    s.add_argument("--split-col", default=None)
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--seeds", help="model seeds, e.g. 0..9 (the train/test split is the dataset's own)")
    s.set_defaults(fn=cmd_geoai_public)

    s = sub.add_parser("scenario", help="export a scenario as unified SecurityEvents (JSONL)")
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--duration-h", type=float, default=48.0)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_scenario)

    s = sub.add_parser("pqc-bench", help="run scirf-crypto bench → research/pqc-benchmark/results.json")
    s.add_argument("--iters", type=int, default=300)
    s.add_argument("--trials", type=int, default=2000)
    s.add_argument("--seed", type=int, default=0)
    s.set_defaults(fn=cmd_pqc_bench)

    ad = sub.add_parser("adapter", help="module adapters").add_subparsers(dest="adapter_cmd", required=True)
    s = ad.add_parser("geo-context-sync", help="rebuild the uncertainty profile from geo-context-live")
    s.add_argument("--commit", help="default: C2 commit from module-lock.yaml")
    s.set_defaults(fn=cmd_geo_context_sync)
    s = ad.add_parser("supply-chain-metrics", help="patch-time metrics from vuln-ops tracker issues")
    s.add_argument("--repo", default="dennislee928/vuln-ops")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_supply_chain)
    s = ad.add_parser("sarif", help="convert a SARIF file (ConfigGuard, afg, offensive-security-lab) to SecurityEvents")
    s.add_argument("path")
    s.add_argument("--module", required=True, help="registry id, e.g. M8")
    s.set_defaults(fn=cmd_sarif)
    s = ad.add_parser("agent-eval", help="RQ3: AgentForge-Guard task-suite evaluation")
    s.add_argument("--backend", choices=["afg", "builtin"], default="afg")
    s.set_defaults(fn=cmd_agent_eval)
    s = ad.add_parser("mcp-validate", help="Mutual-MCP controlled validation (isolated lab only)")
    s.add_argument("--url", default="http://127.0.0.1:8000")
    s.add_argument("--seeds")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_mcp_validate)

    s = sub.add_parser("gateway", help="live mode: decision gateway in front of ttc-gateway /command")
    s.add_argument("experiment")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8085)
    s.add_argument("--seed", type=int, default=0, help="seed of the GeoAI training scenario")
    s.set_defaults(fn=cmd_gateway)
    s = sub.add_parser("live", help="replay a scenario through the live stack (deploy/compose.yaml)")
    s.add_argument("experiment")
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--gateway", default="http://127.0.0.1:18085")
    s.add_argument("--soc", default="http://127.0.0.1:18083")
    s.add_argument("--limit", type=int, default=0, help="max events (0 = all)")
    s.set_defaults(fn=cmd_live)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["main", "parse_seeds", "EXPERIMENTS", "ROOT"]
