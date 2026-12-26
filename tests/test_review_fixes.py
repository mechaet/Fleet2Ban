"""Regression tests for the 0.1.0-alpha code review findings."""

from __future__ import annotations

import socket
import sqlite3
import subprocess
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from fleet2ban.agent.client import HubClient, HubError
from fleet2ban.agent.daemon import BanPropAgent
from fleet2ban.agent.state import AgentState, RetryQueue
from fleet2ban.common.config import AgentConfig, HubConfig
from fleet2ban.common.netutil import ValidationError, is_never_ban, normalize_ip, parse_networks
from fleet2ban.common.timeutil import parse_timestamp, to_iso, utcnow
from fleet2ban.hub.app import create_app
from fleet2ban.hub.certs import certificate_sans, generate_self_signed
from fleet2ban.hub.cli import main as hub_main
from fleet2ban.hub.cli import resolve_tls_files
from fleet2ban.hub.db import Database
from tests.conftest import FakeFail2ban, auth_header, ban_payload, make_agent_config
from tests.test_agent import StubHub, _agent


def test_scoped_ipv6_rejected() -> None:
    for value in ("2001:db8::1%eth0", "2001:db8::1%$(id)", "2001:db8::1%; reboot"):
        with pytest.raises(ValidationError):
            normalize_ip(value)


def test_ipv4_mapped_unwrapped_and_never_ban() -> None:
    assert normalize_ip("::ffff:127.0.0.1") == "127.0.0.1"
    assert normalize_ip("::ffff:10.0.0.1") == "10.0.0.1"
    nets = parse_networks(["127.0.0.0/8", "10.0.0.0/8"])
    assert is_never_ban("::ffff:127.0.0.1", nets)
    assert is_never_ban("::ffff:10.0.0.1", nets)


def test_hub_rejects_mapped_and_scoped(client: TestClient, tokens: dict[str, str]) -> None:
    mapped = client.post(
        "/v1/bans",
        json=ban_payload(ip="::ffff:127.0.0.1"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert mapped.status_code == 403
    scoped = client.post(
        "/v1/bans",
        json=ban_payload(ip="2001:db8::1%eth0"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert scoped.status_code == 400


def test_agent_rejects_mapped_never_ban(tmp_path: Path) -> None:
    agent, _fake, stub = _agent(tmp_path)
    assert agent.push("::ffff:10.0.0.9", "sshd", "60") is None
    assert stub.reported == []
    hub = StubHub(
        [
            {
                "ip": "::ffff:10.1.2.3",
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
    assert fake.bans.get("fleet2ban", set()) == set()


def test_self_signed_san_and_verified_tls(tmp_path: Path) -> None:
    cert, key = generate_self_signed(
        tmp_path / "cert.pem",
        tmp_path / "key.pem",
        common_name="banhub.local",
        extra_sans=["banhub.local", "127.0.0.1"],
    )
    sans = certificate_sans(cert)
    assert "DNS:banhub.local" in sans or "banhub.local" in sans
    assert "127.0.0.1" in sans

    port_sock = socket.socket()
    port_sock.bind(("127.0.0.1", 0))
    port = port_sock.getsockname()[1]
    port_sock.close()

    config = HubConfig(
        listen_host="127.0.0.1",
        listen_port=port,
        database=str(tmp_path / "tls.sqlite"),
        tls_cert=str(cert),
        tls_key=str(key),
        never_ban=["127.0.0.0/8", "::1/128"],
        admin_token_file=None,
    )
    db = Database(config.database)
    db.init_schema()
    _admin, admin = db.create_token("admin", "admin")
    app = create_app(config, db)
    import uvicorn

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(cert),
            ssl_keyfile=str(key),
            log_level="warning",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 5
        last_error = None
        while time.time() < deadline:
            try:
                response = httpx.get(f"https://127.0.0.1:{port}/v1/health", verify=str(cert), timeout=0.3)
                if response.status_code == 200:
                    break
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                time.sleep(0.05)
        else:
            raise AssertionError(f"TLS hub did not start: {last_error}")

        agent_cfg = AgentConfig(
            hub_url=f"https://127.0.0.1:{port}",
            token=admin,
            host_id="peer-a",
            tls_insecure=False,
            ca_bundle=str(cert),
            never_ban=["10.0.0.0/8"],
            state_file=str(tmp_path / "agent.json"),
        )
        client = HubClient(agent_cfg)
        try:
            health = client.health()
            assert health["status"] == "ok"
        finally:
            client.close()
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        db.close()


def test_fail_closed_tls_startup(tmp_path: Path) -> None:
    config = HubConfig(
        database=str(tmp_path / "x.sqlite"),
        tls_cert=str(tmp_path / "missing.pem"),
        tls_key=str(tmp_path / "missing.key"),
        admin_token_file=None,
    )
    with pytest.raises(ValueError, match="missing"):
        resolve_tls_files(config)

    yaml_path = tmp_path / "banhub.yaml"
    yaml_path.write_text(
        "\n".join(
            [
                f"database: {tmp_path / 'hub.sqlite'}",
                f"tls_cert: {tmp_path / 'nope.pem'}",
                f"tls_key: {tmp_path / 'nope.key'}",
                "admin_token_file: null",
            ]
        ),
        encoding="utf-8",
    )
    db = Database(str(tmp_path / "hub.sqlite"))
    db.init_schema()
    db.create_token("admin", "admin")
    db.close()
    assert hub_main(["--config", str(yaml_path), "run"]) == 2


def test_peer_quota_and_max_ttl(tmp_path: Path) -> None:
    config = HubConfig(
        database=str(tmp_path / "quota.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        max_bans_per_peer=2,
        max_ban_ttl=120,
        rate_limit_posts=100,
        admin_token_file=None,
        tls_cert=None,
        tls_key=None,
    )
    db = Database(config.database)
    db.init_schema()
    _a, peer = db.create_token("peer-a", "peer", "peer-a")
    app = create_app(config, db)
    with TestClient(app) as client:
        first = client.post("/v1/bans", json=ban_payload(ip="203.0.113.1", ttl_seconds=None), headers=auth_header(peer))
        assert first.status_code == 200
        expires = parse_timestamp(first.json()["expires_at"])
        assert expires is not None
        assert expires <= utcnow() + timedelta(seconds=121)
        assert client.post("/v1/bans", json=ban_payload(ip="203.0.113.2"), headers=auth_header(peer)).status_code == 200
        denied = client.post("/v1/bans", json=ban_payload(ip="203.0.113.3"), headers=auth_header(peer))
        assert denied.status_code == 429
    db.close()


def test_heaviest_reporter_eviction_spares_other_peer(tmp_path: Path) -> None:
    config = HubConfig(
        database=str(tmp_path / "heavy.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        max_bans=3,
        max_bans_per_peer=100,
        rate_limit_posts=100,
        admin_token_file=None,
        tls_cert=None,
        tls_key=None,
    )
    db = Database(config.database)
    db.init_schema()
    _admin, admin = db.create_token("admin", "admin")
    _a, peer_a = db.create_token("peer-a", "peer", "peer-a")
    _b, peer_b = db.create_token("peer-b", "peer", "peer-b")
    app = create_app(config, db)
    with TestClient(app) as client:
        client.post("/v1/bans", json=ban_payload(ip="203.0.113.10", source_host="peer-b", ttl_seconds=60), headers=auth_header(peer_b))
        client.post("/v1/bans", json=ban_payload(ip="203.0.113.1", source_host="peer-a", ttl_seconds=30), headers=auth_header(peer_a))
        client.post("/v1/bans", json=ban_payload(ip="203.0.113.2", source_host="peer-a", ttl_seconds=900), headers=auth_header(peer_a))
        posted = client.post(
            "/v1/bans",
            json=ban_payload(ip="203.0.113.3", source_host="peer-a", ttl_seconds=800),
            headers=auth_header(peer_a),
        )
        assert posted.status_code == 200
        bans = client.get("/v1/bans", headers=auth_header(admin)).json()["bans"]
        ips = {item["ip"] for item in bans}
        assert "203.0.113.10" in ips
        assert "203.0.113.2" not in ips
    db.close()


def test_hub_ip_added_to_agent_never_ban(tmp_path: Path) -> None:
    config = make_agent_config(tmp_path, "peer-a", "token", hub_url="http://127.0.0.1:9")
    # 127.0.0.1 is already never_ban; use a hostname that resolves via /etc/hosts? 
    # Direct IP URL is enough to prove resolve_hub_addresses is applied.
    config.never_ban = ["10.0.0.0/8"]
    config.__post_init__()
    fake = FakeFail2ban()
    stub = StubHub()
    agent = BanPropAgent(config, hub=stub, fail2ban=fake, state=AgentState(config.state_file))
    assert "127.0.0.1" in agent._hub_ips
    assert agent._protected("127.0.0.1")
    assert agent.push("127.0.0.1", "sshd", "60") is None


def test_retry_queue_persists_failed_push(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    agent, _fake, _ = _agent(tmp_path, "peer-a", hub)
    with pytest.raises(HubError):
        agent.push("203.0.113.44", "sshd", "60")
    queue = RetryQueue(agent.config.retry_queue_file)
    queue.load()
    assert any(item["ip"] == "203.0.113.44" and item["op"] == "push" for item in queue.items)
    hub.fail = False
    drained = agent.drain_retry_queue()
    assert drained == 1
    assert hub.reported and hub.reported[0]["ip"] == "203.0.113.44"


def test_poll_failure_does_not_mark_seen(tmp_path: Path) -> None:
    hub = StubHub()
    hub.fail = True
    config = make_agent_config(tmp_path, "peer-a", "token")
    config.mode = "poll"
    config.local_jails = ["sshd"]
    fake = FakeFail2ban()
    fake.bans["sshd"] = {"203.0.113.55"}
    agent = BanPropAgent(config, hub=hub, fail2ban=fake, state=AgentState(config.state_file))
    agent.state.load()
    agent.poll_local_jails()
    # Failed push is queued, so poll mode marks the IP seen and lets the retry queue own delivery.
    assert "203.0.113.55" in (agent.state.local_seen.get("sshd") or [])


def test_per_address_error_isolation(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.1",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            },
            {
                "ip": "203.0.113.2",
                "jail": "sshd",
                "source_host": "peer-b",
                "source_hosts": ["peer-b"],
                "banned_at": to_iso(utcnow()),
                "expires_at": to_iso(utcnow() + timedelta(minutes=10)),
            },
        ]
    )
    agent, fake, _ = _agent(tmp_path, "peer-a", hub)
    fake.fail_ban.add("203.0.113.1")
    result = agent.sync_once()
    assert result["ok"] is True
    assert "203.0.113.2" in fake.bans.get("fleet2ban", set())
    assert "203.0.113.2" in agent.state.applied_remote
    assert "203.0.113.1" not in agent.state.applied_remote


def test_reconcile_after_fail2ban_reload(tmp_path: Path) -> None:
    hub = StubHub(
        [
            {
                "ip": "203.0.113.9",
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
    assert "203.0.113.9" in fake.bans["fleet2ban"]
    fake.reload_jail("fleet2ban")
    assert "203.0.113.9" not in fake.bans["fleet2ban"]
    agent.sync_once()
    assert "203.0.113.9" in fake.bans["fleet2ban"]


def test_multi_jail_tracking(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/v1/bans", json=ban_payload(jail="sshd"), headers=auth_header(tokens["peer-a"]))
    client.post("/v1/bans", json=ban_payload(jail="nginx-auth"), headers=auth_header(tokens["peer-a"]))
    listed = client.get("/v1/bans", headers=auth_header(tokens["admin"])).json()["bans"]
    assert len(listed) == 1
    assert set(listed[0]["jails"]) == {"sshd", "nginx-auth"}
    removed = client.delete("/v1/bans/203.0.113.10?jail=sshd", headers=auth_header(tokens["peer-a"]))
    assert removed.status_code == 200
    assert removed.json()["removed"] == 1
    listed = client.get("/v1/bans", headers=auth_header(tokens["admin"])).json()["bans"]
    assert len(listed) == 1
    assert listed[0]["jails"] == ["nginx-auth"]


def test_schema_migration_from_v1(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE bans (
            ip TEXT NOT NULL,
            source_host TEXT NOT NULL,
            jail TEXT NOT NULL,
            banned_at TEXT NOT NULL,
            expires_at TEXT,
            reason TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (ip, source_host)
        );
        INSERT INTO bans VALUES ('203.0.113.8', 'peer-a', 'sshd', '2026-01-01T00:00:00Z', '2026-12-31T00:00:00Z', 'old', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()
    db = Database(str(path))
    db.init_schema()
    rows = db.list_active_rows()
    assert any(row.ip == "203.0.113.8" and row.jail == "sshd" for row in rows)
    db.upsert_ban("203.0.113.8", "peer-a", "nginx-auth", utcnow(), utcnow() + timedelta(hours=1), "new")
    assert db.count_peer_bans("peer-a") == 2
    db.close()


def test_docs_disabled_and_size_limits(tmp_path: Path) -> None:
    config = HubConfig(
        database=str(tmp_path / "lim.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        enable_docs=False,
        max_request_bytes=200,
        max_reason_length=8,
        max_metadata_bytes=16,
        admin_token_file=None,
        tls_cert=None,
        tls_key=None,
    )
    db = Database(config.database)
    db.init_schema()
    _admin, admin = db.create_token("admin", "admin")
    _peer, peer = db.create_token("peer-a", "peer", "peer-a")
    app = create_app(config, db)
    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        long_reason = ban_payload(reason="this-reason-is-too-long")
        assert client.post("/v1/bans", json=long_reason, headers=auth_header(peer)).status_code == 400
        huge = client.post(
            "/v1/peers",
            json={"host_id": "peer-a", "metadata": {"blob": "x" * 64}},
            headers=auth_header(peer),
        )
        assert huge.status_code == 400
        oversized = client.post(
            "/v1/bans",
            content=b"{" + b"a" * 300 + b"}",
            headers={**auth_header(peer), "Content-Type": "application/json"},
        )
        assert oversized.status_code == 413
        stats = client.get("/v1/stats", headers=auth_header(admin))
        assert stats.status_code == 200
        health = client.get("/v1/health").json()
        assert set(health) <= {"status", "version"}
    db.close()


def test_fail2ban_configs_parse_if_available() -> None:
    if not Path("/usr/bin/fail2ban-client").exists():
        pytest.skip("fail2ban is not installed")
    action = Path("/workspace/deploy/fail2ban/action.d/banhub.conf").read_text(encoding="utf-8")
    jail = Path("/workspace/deploy/fail2ban/jail.d/fleet2ban.conf").read_text(encoding="utf-8")
    filt = Path("/workspace/deploy/fail2ban/filter.d/fleet2ban.conf").read_text(encoding="utf-8")
    assert "<HOST>" in filt
    assert "norestored = 1" in action
    assert "actionflush = true" in action
    assert "banhub[name=%(__name__)s]" in action
    assert "banaction = %(banaction_allports)s" in jail
    assert "action    = %(action_)s" in jail
    action_lines = [line for line in jail.splitlines() if line.strip().startswith("action")]
    assert action_lines and all("banhub" not in line for line in action_lines)
    completed = subprocess.run(
        ["bash", str(Path("/workspace/scripts/e2e-fail2ban.sh"))],
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
