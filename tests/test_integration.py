"""Integration tests: live banhub + two simulated banprop peers."""

from __future__ import annotations

import socket
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
import uvicorn

from fleet2ban.agent.client import HubClient
from fleet2ban.agent.daemon import BanPropAgent
from fleet2ban.agent.state import AgentState
from fleet2ban.common.config import AgentConfig, HubConfig
from fleet2ban.common.timeutil import to_iso, utcnow
from fleet2ban.hub.app import create_app
from fleet2ban.hub.db import Database
from tests.conftest import FakeFail2ban


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class LiveHub:
    def __init__(self, tmp_path: Path) -> None:
        self.port = _free_port()
        self.config = HubConfig(
            listen_host="127.0.0.1",
            listen_port=self.port,
            database=str(tmp_path / "live.sqlite"),
            tls_cert=None,
            tls_key=None,
            never_ban=["127.0.0.0/8", "::1/128", "10.0.0.0/8"],
            rate_limit_posts=1000,
            admin_token_file=None,
        )
        self.db = Database(self.config.database)
        self.db.init_schema()
        _admin, self.admin_token = self.db.create_token("admin", "admin")
        _a, self.token_a = self.db.create_token("peer-a", "peer", "peer-a")
        _b, self.token_b = self.db.create_token("peer-b", "peer", "peer-b")
        self.app = create_app(self.config, self.db)
        self.server = uvicorn.Server(
            uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning")
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                response = httpx.get(f"{self.url}/v1/health", timeout=0.2)
                if response.status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError("banhub did not start")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.db.close()


def _peer(tmp_path: Path, hub: LiveHub, host_id: str, token: str) -> tuple[BanPropAgent, FakeFail2ban, HubClient]:
    config = AgentConfig(
        hub_url=hub.url,
        token=token,
        host_id=host_id,
        never_ban=["127.0.0.0/8", "::1/128", "10.0.0.0/8"],
        state_file=str(tmp_path / f"{host_id}.json"),
        tls_insecure=True,
    )
    client = HubClient(config)
    fake = FakeFail2ban()
    agent = BanPropAgent(config, hub=client, fail2ban=fake, state=AgentState(config.state_file))
    agent.state.load()
    return agent, fake, client


@pytest.fixture
def live_hub(tmp_path: Path) -> LiveHub:
    hub = LiveHub(tmp_path)
    hub.start()
    yield hub
    hub.stop()


def test_push_propagate_self_exclusion_and_unban(live_hub: LiveHub, tmp_path: Path) -> None:
    agent_a, fake_a, client_a = _peer(tmp_path, live_hub, "peer-a", live_hub.token_a)
    agent_b, fake_b, client_b = _peer(tmp_path, live_hub, "peer-b", live_hub.token_b)
    try:
        agent_a.push("203.0.113.10", "sshd", "600")
        agent_a.sync_once()
        agent_b.sync_once()
        assert "203.0.113.10" not in fake_a.bans.get("fleet2ban", set())
        assert "203.0.113.10" in fake_b.bans.get("fleet2ban", set())

        agent_b.push("203.0.113.10", "nginx-auth", "1200")
        agent_a.sync_once()
        agent_b.sync_once()
        # Both hosts now source the ban, so each applies the other's contribution.
        assert "203.0.113.10" in fake_a.bans.get("fleet2ban", set())
        assert "203.0.113.10" in fake_b.bans.get("fleet2ban", set())

        listed = httpx.get(
            f"{live_hub.url}/v1/bans",
            headers={"Authorization": f"Bearer {live_hub.admin_token}"},
            timeout=2,
        ).json()["bans"]
        assert len(listed) == 1
        assert listed[0]["source_hosts"] == ["peer-a", "peer-b"]

        agent_a.unban_local("203.0.113.10", "sshd")
        agent_a.sync_once()
        agent_b.sync_once()
        # peer-b still holds the ban, so peer-a must keep it applied.
        assert "203.0.113.10" in fake_a.bans.get("fleet2ban", set())
        # peer-b now sees only its own source and must drop the propagated ban.
        assert "203.0.113.10" not in fake_b.bans.get("fleet2ban", set())

        agent_b.unban_local("203.0.113.10", "nginx-auth")
        agent_a.sync_once()
        agent_b.sync_once()
        assert "203.0.113.10" not in fake_a.bans.get("fleet2ban", set())
        assert "203.0.113.10" not in fake_b.bans.get("fleet2ban", set())
    finally:
        client_a.close()
        client_b.close()


def test_ttl_expiry_across_peers(live_hub: LiveHub, tmp_path: Path) -> None:
    agent_a, fake_a, client_a = _peer(tmp_path, live_hub, "peer-a", live_hub.token_a)
    agent_b, fake_b, client_b = _peer(tmp_path, live_hub, "peer-b", live_hub.token_b)
    try:
        expires = to_iso(utcnow() + timedelta(seconds=1))
        httpx.post(
            f"{live_hub.url}/v1/bans",
            headers={"Authorization": f"Bearer {live_hub.token_a}"},
            json={
                "ip": "198.51.100.20",
                "jail": "sshd",
                "source_host": "peer-a",
                "banned_at": to_iso(utcnow()),
                "expires_at": expires,
                "reason": "ttl",
            },
            timeout=2,
        ).raise_for_status()
        agent_b.sync_once()
        assert "198.51.100.20" in fake_b.bans.get("fleet2ban", set())
        time.sleep(1.2)
        agent_b.expire_local()
        assert "198.51.100.20" not in fake_b.bans.get("fleet2ban", set())
        agent_b.sync_once()
        listed = httpx.get(
            f"{live_hub.url}/v1/bans",
            headers={"Authorization": f"Bearer {live_hub.token_b}"},
            timeout=2,
        ).json()["bans"]
        assert listed == []
    finally:
        client_a.close()
        client_b.close()


def test_outage_recovery_and_bootstrap(live_hub: LiveHub, tmp_path: Path) -> None:
    agent_a, _fake_a, client_a = _peer(tmp_path, live_hub, "peer-a", live_hub.token_a)
    agent_b, fake_b, client_b = _peer(tmp_path, live_hub, "peer-b", live_hub.token_b)
    try:
        agent_a.push("203.0.113.88", "sshd", "600")
        agent_b.bootstrap()
        assert "203.0.113.88" in fake_b.bans.get("fleet2ban", set())

        live_hub.stop()
        result = agent_b.sync_once()
        assert result["ok"] is False
        assert "203.0.113.88" in fake_b.bans.get("fleet2ban", set())

        # Restart hub on the same port / database by constructing a new server
        # against the existing sqlite file.
        restarted = LiveHub.__new__(LiveHub)
        restarted.port = live_hub.port
        restarted.config = live_hub.config
        restarted.db = Database(live_hub.config.database)
        restarted.db.init_schema()
        restarted.admin_token = live_hub.admin_token
        restarted.token_a = live_hub.token_a
        restarted.token_b = live_hub.token_b
        restarted.app = create_app(restarted.config, restarted.db)
        restarted.server = uvicorn.Server(
            uvicorn.Config(restarted.app, host="127.0.0.1", port=restarted.port, log_level="warning")
        )
        restarted.thread = threading.Thread(target=restarted.server.run, daemon=True)
        restarted.url = live_hub.url
        restarted.start()
        try:
            recovered = agent_b.sync_once()
            assert recovered["ok"] is True
            assert "203.0.113.88" in fake_b.bans.get("fleet2ban", set())
        finally:
            restarted.stop()
    finally:
        client_a.close()
        client_b.close()


def test_never_ban_cannot_propagate(live_hub: LiveHub, tmp_path: Path) -> None:
    agent_a, _fake_a, client_a = _peer(tmp_path, live_hub, "peer-a", live_hub.token_a)
    agent_b, fake_b, client_b = _peer(tmp_path, live_hub, "peer-b", live_hub.token_b)
    try:
        assert agent_a.push("10.0.0.9", "sshd", "60") is None
        response = httpx.post(
            f"{live_hub.url}/v1/bans",
            headers={"Authorization": f"Bearer {live_hub.token_a}"},
            json={
                "ip": "10.0.0.9",
                "jail": "sshd",
                "source_host": "peer-a",
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=5)),
            },
            timeout=2,
        )
        assert response.status_code == 403
        agent_b.sync_once()
        assert fake_b.bans.get("fleet2ban", set()) == set()
    finally:
        client_a.close()
        client_b.close()
