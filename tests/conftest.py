import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from scirf.scenarios import ScenarioConfig, generate

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def small_scenario():
    return generate(ScenarioConfig(seed=7, duration_h=12))


@pytest.fixture(scope="session")
def crypto_service():
    """A real scirf-crypto server (skips when Go is unavailable)."""
    if not shutil.which("go"):
        pytest.skip("Go not installed")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    binary = ROOT / "build" / "scirf-crypto-test"
    subprocess.run(["go", "build", "-o", str(binary), "./cmd/scirf-crypto"], cwd=ROOT / "crypto", check=True)
    proc = subprocess.Popen([str(binary), "serve", "-addr", f"127.0.0.1:{port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from scirf.adapters.pqc import CryptoService

    svc = CryptoService(f"http://127.0.0.1:{port}")
    for _ in range(100):
        if svc.health():
            break
        time.sleep(0.05)
    yield svc
    proc.terminate()
    proc.wait(timeout=5)
