"""SQLite persistence for bans, peers, and hashed tokens."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from fleet2ban.common.auth import generate_token, hash_token, hashes_equal
from fleet2ban.common.timeutil import (
    is_expired,
    later_expiry,
    parse_timestamp,
    to_iso,
    utcnow,
)

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bans (
    ip TEXT NOT NULL,
    source_host TEXT NOT NULL,
    jail TEXT NOT NULL,
    banned_at TEXT NOT NULL,
    expires_at TEXT,
    reason TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ip, source_host, jail)
);

CREATE TABLE IF NOT EXISTS peers (
    host_id TEXT PRIMARY KEY,
    registered_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    version TEXT,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    host_id TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bans_expires ON bans(expires_at);
CREATE INDEX IF NOT EXISTS idx_bans_source ON bans(source_host);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash);
"""


@dataclass
class TokenRecord:
    id: int
    name: str
    role: str
    host_id: str | None
    revoked: bool
    created_at: str


@dataclass
class BanRow:
    ip: str
    source_host: str
    jail: str
    banned_at: datetime
    expires_at: datetime | None
    reason: str | None


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(SCHEMA)
            self._migrate_locked()
            self.conn.commit()

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, tuple(params))

    def _table_exists(self, name: str) -> bool:
        row = self._execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        ).fetchone()
        return row is not None

    def _pk_columns(self, table: str) -> list[str]:
        rows = self._execute(f"PRAGMA table_info({table})").fetchall()
        ranked = sorted((row for row in rows if int(row["pk"]) > 0), key=lambda row: int(row["pk"]))
        return [row["name"] for row in ranked]

    def _migrate_locked(self) -> None:
        if not self._table_exists("bans"):
            self._execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            return
        pk = self._pk_columns("bans")
        if pk == ["ip", "source_host"]:
            self._execute(
                """
                CREATE TABLE bans_v2 (
                    ip TEXT NOT NULL,
                    source_host TEXT NOT NULL,
                    jail TEXT NOT NULL,
                    banned_at TEXT NOT NULL,
                    expires_at TEXT,
                    reason TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (ip, source_host, jail)
                )
                """
            )
            self._execute(
                """
                INSERT OR REPLACE INTO bans_v2 (ip, source_host, jail, banned_at, expires_at, reason, updated_at)
                SELECT ip, source_host, jail, banned_at, expires_at, reason, updated_at FROM bans
                """
            )
            self._execute("DROP TABLE bans")
            self._execute("ALTER TABLE bans_v2 RENAME TO bans")
            self._execute("CREATE INDEX IF NOT EXISTS idx_bans_expires ON bans(expires_at)")
            self._execute("CREATE INDEX IF NOT EXISTS idx_bans_source ON bans(source_host)")
        self._execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )

    # --- tokens ---

    def create_token(self, name: str, role: str, host_id: str | None = None, token: str | None = None) -> tuple[TokenRecord, str]:
        plaintext = token or generate_token()
        digest = hash_token(plaintext)
        created = to_iso(utcnow())
        with self._lock:
            cur = self._execute(
                "INSERT INTO tokens (name, token_hash, role, host_id, revoked, created_at) VALUES (?, ?, ?, ?, 0, ?)",
                (name, digest, role, host_id, created),
            )
            self.conn.commit()
            record = TokenRecord(
                id=int(cur.lastrowid),
                name=name,
                role=role,
                host_id=host_id,
                revoked=False,
                created_at=created or "",
            )
        return record, plaintext

    def list_tokens(self, include_revoked: bool = False) -> list[TokenRecord]:
        sql = "SELECT id, name, role, host_id, revoked, created_at FROM tokens"
        if not include_revoked:
            sql += " WHERE revoked = 0"
        sql += " ORDER BY id"
        with self._lock:
            rows = self._execute(sql).fetchall()
        return [
            TokenRecord(
                id=int(row["id"]),
                name=row["name"],
                role=row["role"],
                host_id=row["host_id"],
                revoked=bool(row["revoked"]),
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def revoke_token(self, token_id: int) -> bool:
        with self._lock:
            cur = self._execute("UPDATE tokens SET revoked = 1 WHERE id = ? AND revoked = 0", (token_id,))
            self.conn.commit()
            return cur.rowcount > 0

    def has_admin_token(self) -> bool:
        with self._lock:
            row = self._execute("SELECT 1 FROM tokens WHERE role = 'admin' AND revoked = 0 LIMIT 1").fetchone()
        return row is not None

    def authenticate(self, presented: str) -> TokenRecord | None:
        digest = hash_token(presented)
        matched: TokenRecord | None = None
        with self._lock:
            rows = self._execute(
                "SELECT id, name, token_hash, role, host_id, revoked, created_at FROM tokens WHERE revoked = 0"
            ).fetchall()
        for row in rows:
            if hashes_equal(digest, row["token_hash"]):
                matched = TokenRecord(
                    id=int(row["id"]),
                    name=row["name"],
                    role=row["role"],
                    host_id=row["host_id"],
                    revoked=bool(row["revoked"]),
                    created_at=row["created_at"],
                )
        return matched

    # --- peers ---

    def upsert_peer(self, host_id: str, version: str | None = None, metadata: str | None = None) -> dict[str, Any]:
        now = to_iso(utcnow()) or ""
        with self._lock:
            existing = self._execute("SELECT host_id, registered_at FROM peers WHERE host_id = ?", (host_id,)).fetchone()
            if existing:
                self._execute(
                    "UPDATE peers SET last_seen = ?, version = COALESCE(?, version), metadata = COALESCE(?, metadata) WHERE host_id = ?",
                    (now, version, metadata, host_id),
                )
                registered_at = existing["registered_at"]
            else:
                self._execute(
                    "INSERT INTO peers (host_id, registered_at, last_seen, version, metadata) VALUES (?, ?, ?, ?, ?)",
                    (host_id, now, now, version, metadata),
                )
                registered_at = now
            self.conn.commit()
        return {"host_id": host_id, "registered_at": registered_at, "last_seen": now, "version": version}

    def touch_peer(self, host_id: str) -> None:
        now = to_iso(utcnow()) or ""
        with self._lock:
            existing = self._execute("SELECT 1 FROM peers WHERE host_id = ?", (host_id,)).fetchone()
            if existing:
                self._execute("UPDATE peers SET last_seen = ? WHERE host_id = ?", (now, host_id))
            else:
                self._execute(
                    "INSERT INTO peers (host_id, registered_at, last_seen, version, metadata) VALUES (?, ?, ?, NULL, NULL)",
                    (host_id, now, now),
                )
            self.conn.commit()

    def list_peers(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._execute(
                "SELECT host_id, registered_at, last_seen, version, metadata FROM peers ORDER BY host_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def count_peers(self) -> int:
        with self._lock:
            row = self._execute("SELECT COUNT(*) AS n FROM peers").fetchone()
        return int(row["n"])

    # --- bans ---

    def purge_expired(self, now: datetime | None = None) -> int:
        current = now or utcnow()
        iso_now = to_iso(current)
        with self._lock:
            cur = self._execute(
                "DELETE FROM bans WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (iso_now,),
            )
            self.conn.commit()
            return cur.rowcount

    def ban_exists(self, ip: str, source_host: str, jail: str) -> bool:
        with self._lock:
            row = self._execute(
                "SELECT 1 FROM bans WHERE ip = ? AND source_host = ? AND jail = ?",
                (ip, source_host, jail),
            ).fetchone()
        return row is not None

    def count_peer_bans(self, source_host: str) -> int:
        with self._lock:
            row = self._execute(
                "SELECT COUNT(*) AS n FROM bans WHERE source_host = ?",
                (source_host,),
            ).fetchone()
        return int(row["n"])

    def upsert_ban(
        self,
        ip: str,
        source_host: str,
        jail: str,
        banned_at: datetime,
        expires_at: datetime | None,
        reason: str | None,
    ) -> BanRow:
        now = to_iso(utcnow()) or ""
        with self._lock:
            self._execute(
                """
                INSERT INTO bans (ip, source_host, jail, banned_at, expires_at, reason, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip, source_host, jail) DO UPDATE SET
                    banned_at = excluded.banned_at,
                    expires_at = excluded.expires_at,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (ip, source_host, jail, to_iso(banned_at), to_iso(expires_at), reason, now),
            )
            self.conn.commit()
        return BanRow(ip=ip, source_host=source_host, jail=jail, banned_at=banned_at, expires_at=expires_at, reason=reason)

    def delete_source_ban(self, ip: str, source_host: str, jail: str | None = None) -> int:
        with self._lock:
            if jail:
                cur = self._execute(
                    "DELETE FROM bans WHERE ip = ? AND source_host = ? AND jail = ?",
                    (ip, source_host, jail),
                )
            else:
                cur = self._execute("DELETE FROM bans WHERE ip = ? AND source_host = ?", (ip, source_host))
            self.conn.commit()
            return cur.rowcount

    def delete_ip_all_sources(self, ip: str) -> int:
        with self._lock:
            cur = self._execute("DELETE FROM bans WHERE ip = ?", (ip,))
            self.conn.commit()
            return cur.rowcount

    def count_bans(self) -> int:
        with self._lock:
            row = self._execute("SELECT COUNT(*) AS n FROM bans").fetchone()
        return int(row["n"])

    def count_active_ips(self, now: datetime | None = None) -> int:
        current = now or utcnow()
        iso_now = to_iso(current)
        with self._lock:
            row = self._execute(
                """
                SELECT COUNT(DISTINCT ip) AS n FROM bans
                WHERE expires_at IS NULL OR expires_at > ?
                """,
                (iso_now,),
            ).fetchone()
        return int(row["n"])

    def enforce_cap(self, max_bans: int) -> int:
        """Evict from the heaviest reporter first, preferring that peer's longest bans."""
        evicted = 0
        with self._lock:
            while True:
                count = int(self._execute("SELECT COUNT(*) AS n FROM bans").fetchone()["n"])
                if count <= max_bans:
                    break
                heavy = self._execute(
                    """
                    SELECT source_host, COUNT(*) AS n
                    FROM bans
                    GROUP BY source_host
                    ORDER BY n DESC, source_host ASC
                    LIMIT 1
                    """
                ).fetchone()
                if heavy is None:
                    break
                rows = self._execute(
                    "SELECT ip, source_host, jail, expires_at, banned_at FROM bans WHERE source_host = ?",
                    (heavy["source_host"],),
                ).fetchall()
                if not rows:
                    break
                victim = max(
                    rows,
                    key=lambda row: (
                        1 if row["expires_at"] is None else 0,
                        parse_timestamp(row["expires_at"]).timestamp() if parse_timestamp(row["expires_at"]) else 0.0,
                        -(parse_timestamp(row["banned_at"]).timestamp() if parse_timestamp(row["banned_at"]) else 0.0),
                    ),
                )
                self._execute(
                    "DELETE FROM bans WHERE ip = ? AND source_host = ? AND jail = ?",
                    (victim["ip"], victim["source_host"], victim["jail"]),
                )
                evicted += 1
                self.conn.commit()
        return evicted

    def list_active_rows(self, now: datetime | None = None) -> list[BanRow]:
        current = now or utcnow()
        with self._lock:
            rows = self._execute(
                "SELECT ip, source_host, jail, banned_at, expires_at, reason FROM bans"
            ).fetchall()
        result: list[BanRow] = []
        for row in rows:
            expires = parse_timestamp(row["expires_at"])
            if is_expired(expires, current):
                continue
            banned = parse_timestamp(row["banned_at"]) or current
            result.append(
                BanRow(
                    ip=row["ip"],
                    source_host=row["source_host"],
                    jail=row["jail"],
                    banned_at=banned,
                    expires_at=expires,
                    reason=row["reason"],
                )
            )
        return result

    def aggregate_bans(self, now: datetime | None = None) -> list[dict[str, Any]]:
        grouped: dict[str, list[BanRow]] = {}
        for row in self.list_active_rows(now):
            grouped.setdefault(row.ip, []).append(row)
        aggregated: list[dict[str, Any]] = []
        for ip, rows in grouped.items():
            winner = max(rows, key=lambda item: (item.expires_at is None, item.expires_at or item.banned_at, item.banned_at))
            expires: datetime | None = rows[0].expires_at
            for item in rows[1:]:
                expires = later_expiry(expires, item.expires_at)
            banned_at = min(item.banned_at for item in rows)
            source_hosts = sorted({item.source_host for item in rows})
            jails = sorted({item.jail for item in rows})
            aggregated.append(
                {
                    "ip": ip,
                    "jail": winner.jail,
                    "jails": jails,
                    "source_host": winner.source_host,
                    "source_hosts": source_hosts,
                    "banned_at": to_iso(banned_at),
                    "expires_at": to_iso(expires),
                    "reason": winner.reason,
                }
            )
        aggregated.sort(key=lambda item: item["ip"])
        return aggregated
