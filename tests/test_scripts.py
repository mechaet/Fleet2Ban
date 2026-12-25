"""Sanity checks for installer scripts."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_bash_syntax() -> None:
    scripts = sorted((ROOT / "scripts").glob("*.sh"))
    assert scripts, "expected installer scripts"
    for script in scripts:
        completed = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert completed.returncode == 0, f"{script.name}: {completed.stderr}"
