"""Persistent applied_remote state and retry queue for restart resilience."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".banprop-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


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
        atomic_write_json(
            self.path,
            {
                "applied_remote": self.applied_remote,
                "local_seen": self.local_seen,
                "last_sync": self.last_sync,
            },
        )


class RetryQueue:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.items: list[dict[str, Any]] = []

    def load(self) -> None:
        if not self.path.exists():
            self.items = []
            return
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.items = list(data.get("items") or [])

    def save(self) -> None:
        atomic_write_json(self.path, {"items": self.items})

    def enqueue(self, item: dict[str, Any]) -> None:
        key = (item.get("op"), item.get("ip"), item.get("jail"))
        self.items = [existing for existing in self.items if (existing.get("op"), existing.get("ip"), existing.get("jail")) != key]
        self.items.append(item)
        self.save()

    def replace(self, items: list[dict[str, Any]]) -> None:
        self.items = items
        self.save()
