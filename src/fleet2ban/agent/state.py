"""Persistent applied_remote state for restart and hub-outage resilience."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class AgentState:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.applied_remote: dict[str, dict[str, Any]] = {}
        self.local_seen: dict[str, list[str]] = {}
        self.last_sync: str | None = None

    def load(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.applied_remote = dict(data.get("applied_remote") or {})
        self.local_seen = {key: list(value) for key, value in (data.get("local_seen") or {}).items()}
        self.last_sync = data.get("last_sync")

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "applied_remote": self.applied_remote,
            "local_seen": self.local_seen,
            "last_sync": self.last_sync,
        }
        fd, tmp_name = tempfile.mkstemp(prefix=".banprop-", suffix=".json", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
