import shutil

import pytest

from scirf import contracts, lock, registry
from scirf.orchestrator import experiment
from scirf.paths import INTEGRATION, REGISTRY


def test_schemas_well_formed():
    for name in contracts.NAMES:
        contracts.validator(name)


def test_all_experiments_validate_and_mirror_ref_table():
    expected = {  # ref.txt §6: GeoAI, PQC, Agent Guard, ERH
        "E0": (0, 0, 0, 0), "E1": (1, 0, 0, 0), "E2": (0, 1, 0, 0), "E3": (0, 0, 1, 0),
        "E4": (1, 1, 0, 0), "E5": (1, 1, 1, 0), "E6": (1, 1, 1, 1),
    }
    seen = {}
    for p in experiment.all_experiments():
        cfg = experiment.resolve(p)
        m = cfg["modules"]
        seen[cfg["id"]] = (m["geoai"], m["pqc"], m["agent_guard"], m["erh"])
        assert m["supply_chain"] and m["static_validation"], "CI tools must be constant across groups"
    for k, v in expected.items():
        assert tuple(map(bool, v)) == seen[k], k


def test_experiment_schema_rejects_unknown_module():
    bad = {"id": "E9", "name": "x", "modules": {"geoai": True, "pqc": True, "agent_guard": True, "erh": True,
                                                  "quantum_magic": True},
           "scenario": {"generator": "space-geo-v1"}, "seeds": [0]}
    assert contracts.errors("experiment", bad)


def test_registry_has_ten_modules_across_six_planes():
    mods = registry.load()
    assert len(mods) == 10
    assert {m.plane for m in mods} == {"01", "02", "03", "04", "05", "06"}
    assert {m.id for m in mods} == {"C1", "C2", *(f"M{i}" for i in range(1, 9))}


@pytest.fixture
def tmp_registry(tmp_path):
    p = tmp_path / "module-registry.yaml"
    shutil.copy(REGISTRY, p)
    return p


def fake_resolver(repo, ref):
    return ("%040x" % (abs(hash((repo, ref))) % (1 << 160)))[:40]


def test_lock_roundtrip_and_tamper_detection(tmp_path, tmp_registry):
    doc = lock.build(resolver=fake_resolver, registry_path=tmp_registry)
    lp = tmp_path / "module-lock.yaml"
    lock.write(doc, lp)
    assert lock.verify(lp, tmp_registry) == []
    # remote check: a commit that does not exist must be reported
    problems = lock.verify(lp, tmp_registry, remote=True, checker=lambda repo, sha: False)
    assert len(problems) == 10
    # registry drift
    tmp_registry.write_text(tmp_registry.read_text() + "\n# changed\n")
    assert any("registry changed" in p for p in lock.verify(lp, tmp_registry))


def test_lock_detects_non_sha(tmp_path, tmp_registry):
    doc = lock.build(resolver=fake_resolver, registry_path=tmp_registry)
    doc["modules"]["C1"]["commit"] = "main"
    lp = tmp_path / "module-lock.yaml"
    lock.write(doc, lp)
    assert any("40-hex" in p for p in lock.verify(lp, tmp_registry))


def test_repo_lock_is_consistent():
    assert lock.verify() == [], "run `scirf lock`"
    assert (INTEGRATION / "module-lock.yaml").exists()
