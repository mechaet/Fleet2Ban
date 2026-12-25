"""Unit tests for banprop self-exclusion, TTL, never_ban, and state."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from fleet2ban.agent.client import HubError
from fleet2ban.agent.daemon import BanPropAgent, parse_bantime_or_expires
from fleet2ban.agent.state import AgentState
from fleet2ban.common.timeutil import to_iso, utcnow
from tests.conftest import FakeFail2ban, make_agent_config


class StubHub:
    def __init__(self, bans: list[dict] | None = None) -> None:
        self.bans = bans or []
        self.reported: list[dict] = []
        self.unbanned: list[str] = []
        self.fail = False

    def list_bans(self) -> list[dict]:
        if self.fail:
            raise HubError("hub down")
        return list(self.bans)

    def report_ban(self, body: dict) -> dict:
        if self.fail:
            raise HubError("hub down")
        self.reported.append(body)
        return body

    def unban(self, ip: str, jail: str | None = None) -> dict:
        if self.fail:
            raise HubError("hub down")
        self.unbanned.append(ip)
        return {"ip": ip, "jail": jail, "removed": 1}

    def heartbeat(self) -> dict:
        if self.fail:
            raise HubError("hub down")
        return {"ok": True}

    def health(self) -> dict:
        return {"status": "ok"}


def _agent(tmp_path: Path, host_id: str = "peer-a", hub: StubHub | None = None) -> tuple[BanPropAgent, FakeFail2ban, StubHub]:
    config = make_agent_config(tmp_path, host_id, "token")
    fake = FakeFail2ban()
    stub = hub or StubHub()
    agent = BanPropAgent(config, hub=stub, fail2ban=fake, state=AgentState(config.state_file))
    agent.state.load()
    return agent, fake, stub


def test_self_exclusion_skips_own_only_ban(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.10",
                "jail": "sshd",
                "source_host": "peer-a",
                "source_hosts": ["peer-a"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
                "reason": "local",
            }
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    agent.sync_once()
    assert "203.0.113.10" not in fake.bans.get("fleet2ban", set())
    assert agent.state.applied_remote == {}


def test_applies_ban_from_other_host(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.10",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
                "reason": "remote",
            }
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    agent.sync_once()
    assert "203.0.113.10" in fake.bans["fleet2ban"]
    assert "203.0.113.10" in agent.state.applied_remote


def test_never_ban_on_push_and_apply(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "10.0.0.5",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            },
            {
                "ip": "127.0.0.1",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            },
        ]
    )
    agent, fake, stub = _agent(tmp_path, "peer-a", hub)
    assert agent.push("10.1.2.3", "sshd", "60") is None
    assert stub.reported == []
    agent.sync_once()
    assert fake.bans.get("fleet2ban", set()) == set()


def test_ttl_expiry_unbans_locally(tmp_path: Path) -> None:
    agent, fake, _ = _agent(tmp_path, "peer-a", StubHub())
    fake.banip("fleet2ban", "203.0.113.50")
    agent.state.applied_remote["203.0.113.50"] = {
        "expires_at": to_iso(utcnow() - timedelta(seconds=1)),
        "source_hosts": ["peer-b"],
        "jail": "sshd",
    }
    expired = agent.expire_local()
    assert expired == ["203.0.113.50"]
    assert "203.0.113.50" not in fake.bans["fleet2ban"]
    assert "203.0.113.50" not in agent.state.applied_remote


def test_unapply_when_removed_from_hub(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.10",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            }
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    agent.sync_once()
    hub.bans = []
    agent.sync_once()
    assert "203.0.113.10" not in fake.bans.get("fleet2ban", set())


def test_outage_keeps_last_known_set(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.10",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            }
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    agent.sync_once()
    hub.fail = True
    result = agent.sync_once()
    assert result["ok"] is False
    assert "203.0.113.10" in fake.bans["fleet2ban"]
    assert "203.0.113.10" in agent.state.applied_remote


def test_state_persists_across_restart(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.10",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            }
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    agent.sync_once()
    reloaded = AgentState(agent.config.state_file)
    reloaded.load()
    assert "203.0.113.10" in reloaded.applied_remote


def test_push_skips_propagate_jail(tmp_path: Path) -> None:
    agent, _fake, stub = _agent(tmp_path)
    assert agent.push("203.0.113.10", "fleet2ban", "60") is None
    assert stub.reported == []


def test_parse_bantime_or_expires() -> None:
    assert parse_bantime_or_expires("-1", 600) is None
    iso = parse_bantime_or_expires("120", 600)
    assert iso is not None
    parsed = parse_bantime_or_expires("2030-01-01T00:00:00Z", 600)
    assert parsed is not None
    assert parsed.startswith("2030-01-01")


def test_invalid_ip_push_raises(tmp_path: Path) -> None:
    agent, _fake, _stub = _agent(tmp_path)
    with pytest.raises(Exception):
        agent.push("not-an-ip", "sshd", "60")
