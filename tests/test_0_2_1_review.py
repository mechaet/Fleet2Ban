"""Regression tests for the 0.2.1-alpha review findings."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from fleet2ban.agent.client import HubError
from fleet2ban.agent.daemon import BanPropAgent
from fleet2ban.agent.state import AgentState, HubIpStore, RetryQueue
from fleet2ban.common.timeutil import parse_timestamp, to_iso, utcnow
from tests.conftest import FakeFail2ban, make_agent_config
from tests.test_agent import StubHub, _agent


def test_jailless_unban_enqueue_clears_jail_specific_push(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    with pytest.raises(HubError):
        agent.push("203.0.113.40", "sshd", "600")
    queue = RetryQueue(agent.config.retry_queue_file)
    items = queue.snapshot()
    assert len(items) == 1
    items[0]["next_retry_at"] = to_iso(utcnow() + timedelta(minutes=5))
    queue.replace(items)

    with pytest.raises(HubError):
        agent.unban_local("203.0.113.40")
    remaining = queue.snapshot()
    assert len(remaining) == 1
    assert remaining[0]["op"] == "unban"
    assert remaining[0]["ip"] == "203.0.113.40"
    assert remaining[0].get("jail") is None


def test_jailless_unban_success_clears_queued_jail_push(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    with pytest.raises(HubError):
        agent.push("203.0.113.41", "nginx-auth", "600")
    hub.fail = False
    agent.unban_local("203.0.113.41")
    assert RetryQueue(agent.config.retry_queue_file).snapshot() == []
    hub.reported.clear()
    assert agent.drain_retry_queue() == 0
    assert hub.reported == []


def test_poll_queued_push_marked_seen_and_unban_supersedes(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    config = make_agent_config(tmp_path, "peer-a", "token")
    config.mode = "poll"
    config.local_jails = ["sshd"]
    fake = FakeFail2ban()
    fake.bans["sshd"] = {"203.0.113.42"}
    agent = BanPropAgent(config, hub=hub, fail2ban=fake, state=AgentState(config.state_file))
    agent.state.load()
    agent.poll_local_jails()
    assert "203.0.113.42" in (agent.state.local_seen.get("sshd") or [])
    queue = RetryQueue(config.retry_queue_file)
    first = queue.snapshot()
    assert len(first) == 1
    frozen = first[0]["expires_at"]

    agent.poll_local_jails()
    second = queue.snapshot()
    assert len(second) == 1
    assert second[0]["expires_at"] == frozen
    assert second[0]["id"] == first[0]["id"]

    fake.bans["sshd"] = set()
    agent.poll_local_jails()
    remaining = queue.snapshot()
    assert len(remaining) == 1
    assert remaining[0]["op"] == "unban"
    assert remaining[0]["ip"] == "203.0.113.42"


def test_drain_stops_on_first_connection_error(tmp_path: Path) -> None:
    class CountingHub(StubHub):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def report_ban(self, body: dict) -> dict:
            self.calls += 1
            raise HubError("hub request failed: timed out")

    hub = CountingHub()
    config = make_agent_config(tmp_path, "peer-a", "token")
    config.retry_drain_batch = 16
    agent = BanPropAgent(config, hub=hub, fail2ban=FakeFail2ban(), state=AgentState(config.state_file))
    queue = RetryQueue(config.retry_queue_file)
    for idx in range(4):
        queue.enqueue(
            {
                "op": "push",
                "ip": f"203.0.113.{50 + idx}",
                "jail": "sshd",
                "expires_at": to_iso(utcnow() + timedelta(minutes=5)),
                "next_retry_at": to_iso(utcnow()),
            }
        )
    agent.drain_retry_queue()
    assert hub.calls == 1
    assert len(queue.snapshot()) == 4


def test_quota_rejection_retried_until_expiry(tmp_path: Path) -> None:
    class QuotaHub(StubHub):
        def report_ban(self, body: dict) -> dict:
            if body["ip"] == "203.0.113.60":
                raise HubError("POST /v1/bans -> 429: per-peer ban quota exceeded", 429)
            if body["ip"] == "203.0.113.61":
                raise HubError("POST /v1/bans -> 400: invalid jail", 400)
            if body["ip"] == "203.0.113.62":
                raise HubError("POST /v1/bans -> 403: source_host must match", 403)
            return super().report_ban(body)

    hub = QuotaHub()
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    queue = RetryQueue(agent.config.retry_queue_file)
    future = to_iso(utcnow() + timedelta(minutes=10))
    past = to_iso(utcnow() - timedelta(seconds=1))
    queue.enqueue({"op": "push", "ip": "203.0.113.60", "jail": "sshd", "expires_at": future, "next_retry_at": to_iso(utcnow())})
    queue.enqueue({"op": "push", "ip": "203.0.113.61", "jail": "sshd", "expires_at": future, "next_retry_at": to_iso(utcnow())})
    queue.enqueue({"op": "push", "ip": "203.0.113.62", "jail": "sshd", "expires_at": future, "next_retry_at": to_iso(utcnow())})
    agent.drain_retry_queue()
    remaining = {item["ip"]: item for item in queue.snapshot()}
    assert "203.0.113.60" in remaining
    assert remaining["203.0.113.60"]["attempts"] >= 1
    assert parse_timestamp(remaining["203.0.113.60"]["next_retry_at"]) > utcnow()
    assert "203.0.113.61" not in remaining
    assert "203.0.113.62" not in remaining

    remaining["203.0.113.60"]["expires_at"] = past
    remaining["203.0.113.60"]["next_retry_at"] = to_iso(utcnow())
    queue.replace(list(remaining.values()))
    agent.drain_retry_queue()
    assert queue.snapshot() == []


def test_cli_push_persists_hub_ips_without_rewriting_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = make_agent_config(tmp_path, "peer-a", "token", hub_url="https://banhub.example.internal:8443")
    state_path = Path(config.state_file)
    state_path.write_text('{"applied_remote": {"203.0.113.1": {"jail": "sshd"}}, "local_seen": {}, "last_sync": "keep-me"}\n', encoding="utf-8")
    before = state_path.read_text(encoding="utf-8")
    monkeypatch.setattr(
        "fleet2ban.agent.daemon.resolve_hub_addresses",
        lambda _url: ["198.51.100.20"],
    )
    stub = StubHub()
    agent = BanPropAgent(config, hub=stub, fail2ban=FakeFail2ban(), state=AgentState(config.state_file))
    agent.push("203.0.113.77", "sshd", "60")
    assert state_path.read_text(encoding="utf-8") == before
    assert HubIpStore(config.hub_ips_file).load() == ["198.51.100.20"]

    agent.unban_local("203.0.113.77", "sshd")
    assert state_path.read_text(encoding="utf-8") == before
    assert HubIpStore(config.hub_ips_file).load() == ["198.51.100.20"]
