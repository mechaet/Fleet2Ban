"""Persistent applied_remote state and a locked retry queue."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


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


class HubIpStore:
    """Persist last-known hub IPs separately from daemon state."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def load(self) -> list[str]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, list):
            return [str(ip) for ip in data]
        return [str(ip) for ip in (data.get("hub_ips") or [])]

    def save(self, ips: list[str]) -> None:
        atomic_write_json(self.path, {"hub_ips": list(ips)})


class RetryQueue:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.lock_path = Path(str(self.path) + ".lock")
        self.items: list[dict[str, Any]] = []

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _load_unlocked(self) -> None:
        if not self.path.exists():
            self.items = []
            return
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.items = list(data.get("items") or [])

    def _save_unlocked(self) -> None:
        atomic_write_json(self.path, {"items": self.items})

    def load(self) -> None:
        with self.locked():
            self._load_unlocked()

    def save(self) -> None:
        with self.locked():
            self._save_unlocked()

    @staticmethod
    def _pair(item: dict[str, Any]) -> tuple[Any, Any]:
        return (item.get("ip"), item.get("jail"))

    def enqueue(self, item: dict[str, Any]) -> dict[str, Any]:
        queued = dict(item)
        queued.setdefault("id", str(uuid.uuid4()))
        with self.locked():
            self._load_unlocked()
            ip = queued.get("ip")
            jail = queued.get("jail")
            self.items = [
                existing
                for existing in self.items
                if not (existing.get("ip") == ip and (jail is None or existing.get("jail") == jail))
            ]
            self.items.append(queued)
            self._save_unlocked()
        return queued

    def drop_pair(self, ip: str, jail: str | None) -> int:
        with self.locked():
            self._load_unlocked()
            before = len(self.items)
            if jail is None:
                self.items = [item for item in self.items if item.get("ip") != ip]
            else:
                self.items = [item for item in self.items if not (item.get("ip") == ip and item.get("jail") == jail)]
            removed = before - len(self.items)
            if removed:
                self._save_unlocked()
            return removed

    def snapshot(self) -> list[dict[str, Any]]:
        with self.locked():
            self._load_unlocked()
            return [dict(item) for item in self.items]

    def contains_id(self, entry_id: str) -> bool:
        with self.locked():
            self._load_unlocked()
            return any(item.get("id") == entry_id for item in self.items)

    def remove_ids(self, entry_ids: set[str]) -> None:
        if not entry_ids:
            return
        with self.locked():
            self._load_unlocked()
            self.items = [item for item in self.items if item.get("id") not in entry_ids]
            self._save_unlocked()

    def update_ids(self, updates: dict[str, dict[str, Any]]) -> None:
        if not updates:
            return
        with self.locked():
            self._load_unlocked()
            for item in self.items:
                extra = updates.get(str(item.get("id")))
                if extra:
                    item.update(extra)
            self._save_unlocked()

    def replace(self, items: list[dict[str, Any]]) -> None:
        with self.locked():
            self.items = list(items)
            self._save_unlocked()
