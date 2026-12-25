"""Shared fixtures for Fleet2Ban tests."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fleet2ban.common.config import AgentConfig, HubConfig
from fleet2ban.common.timeutil import to_iso, utcnow
from fleet2ban.hub.app import create_app
from fleet2ban.hub.db import Database


@pytest.fixture
def hub_config(tmp_path: Path) -> HubConfig:
    return HubConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        database=str(tmp_path / "banhub.sqlite"),
        tls_cert=None,
        tls_key=None,
        never_ban=[
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "100.64.0.0/10",
        ],
        max_bans=100000,
        rate_limit_posts=60,
        rate_limit_window_seconds=60,
        admin_token_file=None,
    )


@pytest.fixture
def db(hub_config: HubConfig) -> Database:
    database = Database(hub_config.database)
    database.init_schema()
    yield database
    database.close()


@pytest.fixture
def tokens(db: Database) -> dict[str, str]:
    _admin, admin_token = db.create_token("admin", "admin")
    _a, peer_a = db.create_token("peer-a", "peer", "peer-a")
    _b, peer_b = db.create_token("peer-b", "peer", "peer-b")
    return {"admin": admin_token, "peer-a": peer_a, "peer-b": peer_b}


@pytest.fixture
def client(hub_config: HubConfig, db: Database, tokens: dict[str, str]) -> TestClient:
    app = create_app(hub_config, db)
    with TestClient(app) as test_client:
        yield test_client


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def ban_payload(
    ip: str = "203.0.113.10",
    jail: str = "sshd",
    source_host: str = "peer-a",
    ttl_seconds: int | None = 600,
    reason: str | None = "test",
) -> dict:
    now = utcnow()
    expires = None if ttl_seconds is None else to_iso(now + timedelta(seconds=ttl_seconds))
    return {
        "ip": ip,
        "jail": jail,
        "source_host": source_host,
        "banned_at": to_iso(now),
        "expires_at": expires,
        "reason": reason,
    }


class FakeFail2ban:
    def __init__(self) -> None:
        self.bans: dict[str, set[str]] = {}
        self.calls: list[tuple[str, str, str]] = []
        self.fail_ban: set[str] = set()
        self.fail_unban: set[str] = set()

    def banip(self, jail: str, ip: str) -> None:
        self.calls.append(("banip", jail, ip))
        if ip in self.fail_ban:
            raise RuntimeError(f"banip failed for {ip}")
        self.bans.setdefault(jail, set()).add(ip)

    def unbanip(self, jail: str, ip: str) -> None:
        self.calls.append(("unbanip", jail, ip))
        if ip in self.fail_unban:
            raise RuntimeError(f"unbanip failed for {ip}")
        self.bans.setdefault(jail, set()).discard(ip)

    def reload_jail(self, jail: str) -> None:
        """Simulate a fail2ban reload that drops runtime bans."""
        self.bans[jail] = set()

    def list_jails(self) -> list[str]:
        return sorted(self.bans)

    def banned_ips(self, jail: str) -> list[str]:
        return sorted(self.bans.get(jail, set()))


def make_agent_config(tmp_path: Path, host_id: str, token: str, hub_url: str = "http://hub.test") -> AgentConfig:
    return AgentConfig(
        hub_url=hub_url,
        token=token,
        host_id=host_id,
        mode="action",
        propagate_jail="fleet2ban",
        never_ban=["127.0.0.0/8", "::1/128", "10.0.0.0/8", "100.64.0.0/10"],
        state_file=str(tmp_path / f"{host_id}-state.json"),
        tls_insecure=True,
        default_bantime=600,
    )
