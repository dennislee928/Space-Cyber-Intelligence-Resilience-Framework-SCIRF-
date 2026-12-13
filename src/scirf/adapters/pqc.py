"""M1 PQC adapter: the SCIRF Crypto-Agility Adapter (crypto/, ``scirf-crypto``).

Two backends for the crypto_proof decision stage:
  model   — per-command signature validity comes from the scenario; latency,
            byte overhead and link time come from a recorded ``scirf-crypto
            bench`` result (research/pqc-benchmark/results.json). Fast and
            reproducible; the cost numbers are real measurements.
  service — every command is really signed and verified over HTTP by a
            running ``scirf-crypto serve`` (forged commands carry random bytes).
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from ..paths import ROOT
from ..plugins import AdapterPlugin

BENCH = ROOT / "research" / "pqc-benchmark" / "results.json"
CRYPTO_DIR = ROOT / "crypto"


@dataclass(frozen=True)
class SignerCost:
    algorithm: str
    family: str
    sign_us_p50: float
    verify_us_p50: float
    signature_bytes: int
    public_key_bytes: int
    link_ms: dict[str, float]  # profile -> mean exchange time for command+signature


def run_bench(out: Path = BENCH, iters: int = 300, trials: int = 2000, seed: int = 0) -> Path:
    if not shutil.which("go"):
        raise RuntimeError(f"{out} missing and Go is not installed — run `make pqc-bench` where Go is available")
    out.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(["go", "run", "./cmd/scirf-crypto", "bench", "-iters", str(iters), "-trials", str(trials),
                          "-seed", str(seed)], cwd=CRYPTO_DIR, check=True, capture_output=True, text=True)
    out.write_text(res.stdout)
    return out


def load_costs(path: Path = BENCH, build_if_missing: bool = True) -> dict[str, SignerCost]:
    if not path.exists():
        if not build_if_missing:
            raise FileNotFoundError(path)
        run_bench(path)
    doc = json.loads(path.read_text())
    costs = {}
    for r in doc["results"]:
        if r["kind"] != "sig":
            continue
        costs[r["algorithm"]] = SignerCost(
            algorithm=r["algorithm"], family=r["family"],
            sign_us_p50=r["ops"]["sign"]["p50Us"], verify_us_p50=r["ops"]["verify"]["p50Us"],
            signature_bytes=r["sizes"]["signature"], public_key_bytes=r["sizes"]["publicKey"],
            link_ms={lk["link"]: lk["meanMs"] for lk in r.get("links", [])},
        )
    return costs


class CryptoService:
    """Client for ``scirf-crypto serve``."""

    def __init__(self, url: str | None = None, timeout: float = 5.0):
        self.url = (url or os.environ.get("SCIRF_CRYPTO_URL") or "http://127.0.0.1:8090").rstrip("/")
        self.http = httpx.Client(timeout=timeout)

    def health(self) -> bool:
        try:
            return self.http.get(f"{self.url}/health").status_code == 200
        except httpx.HTTPError:
            return False

    def sign(self, algorithm: str, message: bytes) -> bytes:
        r = self.http.post(f"{self.url}/v1/sign",
                           json={"algorithm": algorithm, "message": base64.b64encode(message).decode()})
        r.raise_for_status()
        return base64.b64decode(r.json()["signature"])

    def verify(self, algorithm: str, message: bytes, signature: bytes) -> tuple[bool, float]:
        t = time.perf_counter()
        r = self.http.post(f"{self.url}/v1/verify", json={
            "algorithm": algorithm, "message": base64.b64encode(message).decode(),
            "signature": base64.b64encode(signature).decode()})
        r.raise_for_status()
        return bool(r.json()["valid"]), (time.perf_counter() - t) * 1e6


def command_bytes(ev: dict) -> bytes:
    """Canonical signed payload of a TT&C command (includes nonce + signing time)."""
    body = {"command": ev["command"], "satelliteId": ev["satellite_id"], "station": ev["station_id"],
            "nonce": ev["nonce"], "signedAt": ev["signed_at"].isoformat()}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def command_only_link_ms(path: Path = BENCH) -> dict[str, float]:
    """Mean uplink time of the bare (unsigned) command per link profile."""
    doc = json.loads(path.read_text())
    return {lk["link"]: lk["meanMs"] for lk in doc.get("commandOnlyLinks", [])}


def telemetry_bytes(tlm: dict) -> bytes:
    """Canonical signed encoding of a telemetry record."""
    return json.dumps(tlm, sort_keys=True, separators=(",", ":")).encode()


PLUGIN = AdapterPlugin(name="pqc", module_ids=("M1",), kinds=("stage", "data"),
                       description="PQC crypto-agility costs (scirf-crypto bench) and live sign/verify service",
                       to_security_events=None)
