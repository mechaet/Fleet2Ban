"""Regression tests for the 0.2.0-alpha review findings."""

from __future__ import annotations

import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fleet2ban.agent.client import HubError
from fleet2ban.agent.daemon import BanPropAgent
from fleet2ban.agent.state import AgentState, RetryQueue
from fleet2ban.common.config import HubConfig
from fleet2ban.common.timeutil import parse_timestamp, to_iso, utcnow
from fleet2ban.hub.app import create_app
from fleet2ban.hub.db import Database
from tests.conftest import FakeFail2ban, auth_header, make_agent_config
from tests.test_agent import StubHub, _agent


def test_unban_drops_queued_push_so_replay_cannot_reban(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    with pytest.raises(HubError):
        agent.push("203.0.113.70", "sshd", "600")
    queue = RetryQueue(agent.config.retry_queue_file)
    assert any(item["op"] == "push" and item["ip"] == "203.0.113.70" for item in queue.snapshot())

    hub.fail = False
    agent.unban_local("203.0.113.70", "sshd")
    assert queue.snapshot() == []

    hub.reported.clear()
    drained = agent.drain_retry_queue()
    assert drained == 0
    assert hub.reported == []
    assert "203.0.113.70" in hub.unbanned


def test_newer_push_supersedes_queued_unban(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    with pytest.raises(HubError):
        agent.unban_local("203.0.113.71", "sshd")
    hub.fail = False
    agent.push("203.0.113.71", "sshd", "120")
    remaining = RetryQueue(agent.config.retry_queue_file).snapshot()
    assert remaining == []
    assert hub.reported and hub.reported[-1]["ip"] == "203.0.113.71"


def test_queued_push_freezes_absolute_expiry_and_drops_expired(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    before = utcnow()
    with pytest.raises(HubError):
        agent.push("203.0.113.72", "sshd", "30")
    item = RetryQueue(agent.config.retry_queue_file).snapshot()[0]
    expires = parse_timestamp(item["expires_at"])
    assert expires is not None
    assert before + timedelta(seconds=20) <= expires <= utcnow() + timedelta(seconds=31)

    # Force the frozen expiry into the past and confirm replay drops it.
    item["expires_at"] = to_iso(utcnow() - timedelta(seconds=1))
    RetryQueue(agent.config.retry_queue_file).replace([item])
    hub.fail = False
    drained = agent.drain_retry_queue()
    assert drained == 0
    assert hub.reported == []
    assert RetryQueue(agent.config.retry_queue_file).snapshot() == []


def test_concurrent_enqueue_during_drain_is_preserved(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    class BlockingHub(StubHub):
        def report_ban(self, body: dict) -> dict:
            if body["ip"] == "203.0.113.80":
                started.set()
                release.wait(timeout=5)
            return super().report_ban(body)

    hub = BlockingHub()
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    queue = RetryQueue(agent.config.retry_queue_file)
    queue.enqueue(
        {
            "op": "push",
            "ip": "203.0.113.80",
            "jail": "sshd",
            "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            "reason": "queued",
            "next_retry_at": to_iso(utcnow()),
        }
    )

    result: dict[str, int] = {}

    def drain() -> None:
        result["drained"] = agent.drain_retry_queue()

    worker = threading.Thread(target=drain)
    worker.start()
    assert started.wait(timeout=5)
    queue.enqueue(
        {
            "op": "push",
            "ip": "203.0.113.81",
            "jail": "sshd",
            "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            "reason": "concurrent",
            "next_retry_at": to_iso(utcnow()),
        }
    )
    release.set()
    worker.join(timeout=5)
    remaining = queue.snapshot()
    assert any(item["ip"] == "203.0.113.81" for item in remaining)
    assert not any(item["ip"] == "203.0.113.80" for item in remaining)


def test_dns_failure_keeps_and_persists_hub_ips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = make_agent_config(tmp_path, "peer-a", "token", hub_url="https://banhub.example.internal:8443")
    config.never_ban = ["10.0.0.0/8"]
    config.__post_init__()
    fake = FakeFail2ban()
    stub = StubHub()

    monkeypatch.setattr(
        "fleet2ban.agent.daemon.resolve_hub_addresses",
        lambda _url: ["203.0.113.10"],
    )
    agent = BanPropAgent(config, hub=stub, fail2ban=fake, state=AgentState(config.state_file))
    assert agent._hub_ips == ["203.0.113.10"]
    assert agent._protected("203.0.113.10")
    from fleet2ban.agent.state import HubIpStore

    assert HubIpStore(config.hub_ips_file).load() == ["203.0.113.10"]

    monkeypatch.setattr("fleet2ban.agent.daemon.resolve_hub_addresses", lambda _url: [])
    agent.refresh_hub_never_ban(force=True)
    assert agent._hub_ips == ["203.0.113.10"]
    assert agent._protected("203.0.113.10")

    monkeypatch.setattr("fleet2ban.agent.daemon.resolve_hub_addresses", lambda _url: [])
    restarted = BanPropAgent(config, hub=stub, fail2ban=fake, state=AgentState(config.state_file))
    assert "203.0.113.10" in restarted._hub_ips
    assert restarted._protected("203.0.113.10")


def test_permanent_rejection_dropped_and_drain_is_bounded(tmp_path: Path) -> None:
    class StatusHub(StubHub):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def report_ban(self, body: dict) -> dict:
            self.calls += 1
            if body["ip"] == "203.0.113.90":
                raise HubError("POST /v1/bans -> 403: never_ban", 403)
            return super().report_ban(body)

    hub = StatusHub()
    config = make_agent_config(tmp_path, "peer-a", "token")
    config.retry_drain_batch = 2
    agent = BanPropAgent(config, hub=hub, fail2ban=FakeFail2ban(), state=AgentState(config.state_file))
    queue = RetryQueue(config.retry_queue_file)
    queue.enqueue(
        {
            "op": "push",
            "ip": "203.0.113.90",
            "jail": "sshd",
            "expires_at": to_iso(utcnow() + timedelta(minutes=5)),
            "next_retry_at": to_iso(utcnow()),
        }
    )
    for idx in range(3):
        queue.enqueue(
            {
                "op": "push",
                "ip": f"203.0.113.{91 + idx}",
                "jail": "sshd",
                "expires_at": to_iso(utcnow() + timedelta(minutes=5)),
                "next_retry_at": to_iso(utcnow()),
            }
        )
    drained = agent.drain_retry_queue()
    remaining = queue.snapshot()
    assert not any(item["ip"] == "203.0.113.90" for item in remaining)
    assert drained == 1
    assert len(remaining) == 2
    # A second drain should not retry the permanent rejection.
    hub.calls = 0
    agent.drain_retry_queue()
    assert hub.calls == 2


def test_chunked_body_without_content_length_is_rejected(tmp_path: Path) -> None:
    config = HubConfig(
        database=str(tmp_path / "chunk.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        max_request_bytes=64,
        admin_token_file=None,
        tls_cert=None,
        tls_key=None,
    )
    db = Database(config.database)
    db.init_schema()
    _peer, token = db.create_token("peer-a", "peer", "peer-a")
    app = create_app(config, db)

    def chunks():
        yield b'{"ip":"203.0.113.10","jail":"sshd","source_host":"peer-a",'
        yield b'"banned_at":"2026-12-25T00:00:00Z","reason":"' + (b"x" * 80) + b'"}'

    with TestClient(app) as client:
        response = client.post(
            "/v1/bans",
            content=chunks(),
            headers={**auth_header(token), "Content-Type": "application/json"},
        )
        assert response.status_code == 413
    db.close()
