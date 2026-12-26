"""Regression test for the Fail2Ban 1.1.0 fleet2ban filter failure-id group."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILTER = ROOT / "deploy" / "fail2ban" / "filter.d" / "fleet2ban.conf"


def test_fleet2ban_filter_includes_host_group() -> None:
    text = FILTER.read_text(encoding="utf-8")
    assert "failregex = ^fleet2ban-never-match-this-line <HOST>$" in text
    assert "<HOST>" in text


def test_fleet2ban_filter_passes_fail2ban_config_check() -> None:
    if not Path("/usr/bin/fail2ban-client").exists() and not Path("/usr/bin/fail2ban-regex").exists():
        pytest.skip("fail2ban is not installed")
    completed = subprocess.run(
        ["bash", str(ROOT / "scripts" / "e2e-fail2ban.sh")],
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
