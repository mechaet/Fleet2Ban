"""Unit tests for banhub storage, aggregation, auth, limits, and validation."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from fleet2ban.common.config import HubConfig
from fleet2ban.common.timeutil import to_iso, utcnow
from fleet2ban.hub.app import create_app
from fleet2ban.hub.db import Database
from fleet2ban.hub.ratelimit import RateLimiter
from tests.conftest import auth_header, ban_payload


def test_health_unauthenticated(client: TestClient) -> None:
    response = client.get("/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body
    assert "active_bans" not in body
    assert "registered_peers" not in body


def test_auth_required(client: TestClient) -> None:
    assert client.get("/v1/bans").status_code == 401
    assert client.get("/v1/bans", headers=auth_header("nope")).status_code == 401


def test_post_and_get_ban(client: TestClient, tokens: dict[str, str]) -> None:
    payload = ban_payload()
    posted = client.post("/v1/bans", json=payload, headers=auth_header(tokens["peer-a"]))
    assert posted.status_code == 200, posted.text
    listed = client.get("/v1/bans", headers=auth_header(tokens["peer-b"]))
    assert listed.status_code == 200
    bans = listed.json()["bans"]
    assert len(bans) == 1
    item = bans[0]
    assert item["ip"] == "203.0.113.10"
    assert item["jail"] == "sshd"
    assert item["source_host"] == "peer-a"
    assert item["source_hosts"] == ["peer-a"]
    assert item["expires_at"]
    assert item["banned_at"]
    assert item["reason"] == "test"


def test_multi_source_dedup_max_expires(client: TestClient, tokens: dict[str, str]) -> None:
    first = ban_payload(source_host="peer-a", ttl_seconds=60)
    second = ban_payload(source_host="peer-b", ttl_seconds=600, jail="nginx-auth")
    assert client.post("/v1/bans", json=first, headers=auth_header(tokens["peer-a"])).status_code == 200
    assert client.post("/v1/bans", json=second, headers=auth_header(tokens["peer-b"])).status_code == 200
    bans = client.get("/v1/bans", headers=auth_header(tokens["admin"])).json()["bans"]
    assert len(bans) == 1
    item = bans[0]
    assert item["source_hosts"] == ["peer-a", "peer-b"]
    assert item["expires_at"] == second["expires_at"]
    assert item["jail"] == "nginx-auth"


def test_per_source_unban_does_not_clear_other_host(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/v1/bans", json=ban_payload(source_host="peer-a"), headers=auth_header(tokens["peer-a"]))
    client.post("/v1/bans", json=ban_payload(source_host="peer-b"), headers=auth_header(tokens["peer-b"]))
    deleted = client.delete("/v1/bans/203.0.113.10", headers=auth_header(tokens["peer-a"]))
    assert deleted.status_code == 200
    assert deleted.json()["removed"] == 1
    bans = client.get("/v1/bans", headers=auth_header(tokens["peer-b"])).json()["bans"]
    assert len(bans) == 1
    assert bans[0]["source_hosts"] == ["peer-b"]


def test_global_unban_requires_admin(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/v1/bans", json=ban_payload(source_host="peer-a"), headers=auth_header(tokens["peer-a"]))
    client.post("/v1/bans", json=ban_payload(source_host="peer-b"), headers=auth_header(tokens["peer-b"]))
    denied = client.delete("/v1/bans/203.0.113.10?global=true", headers=auth_header(tokens["peer-a"]))
    assert denied.status_code == 403
    cleared = client.delete("/v1/bans/203.0.113.10?global=true", headers=auth_header(tokens["admin"]))
    assert cleared.status_code == 200
    assert cleared.json()["removed"] == 2
    bans = client.get("/v1/bans", headers=auth_header(tokens["admin"])).json()["bans"]
    assert bans == []


def test_never_ban_rejected_on_post_and_filtered_on_get(
    client: TestClient, tokens: dict[str, str], db: Database
) -> None:
    for ip in ("127.0.0.1", "::1", "10.1.2.3", "192.168.1.9", "100.64.1.2"):
        response = client.post(
            "/v1/bans",
            json=ban_payload(ip=ip),
            headers=auth_header(tokens["peer-a"]),
        )
        assert response.status_code == 403, ip
    # A protected row that somehow landed in storage must not be returned.
    db.upsert_ban(
        "10.9.9.9",
        "peer-a",
        "sshd",
        utcnow(),
        utcnow() + timedelta(hours=1),
        "sneaky",
    )
    bans = client.get("/v1/bans", headers=auth_header(tokens["peer-a"])).json()["bans"]
    assert bans == []


def test_ip_and_jail_validation(client: TestClient, tokens: dict[str, str]) -> None:
    bad_ip = client.post(
        "/v1/bans",
        json=ban_payload(ip="not-an-ip"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert bad_ip.status_code == 400
    bad_jail = client.post(
        "/v1/bans",
        json=ban_payload(jail="bad jail!"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert bad_jail.status_code == 400
    ipv6 = client.post(
        "/v1/bans",
        json=ban_payload(ip="2001:db8::1"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert ipv6.status_code == 200
    assert ipv6.json()["ip"] == "2001:db8::1"


def test_source_host_must_match_peer_token(client: TestClient, tokens: dict[str, str]) -> None:
    response = client.post(
        "/v1/bans",
        json=ban_payload(source_host="peer-b"),
        headers=auth_header(tokens["peer-a"]),
    )
    assert response.status_code == 403


def test_rate_limiting(tmp_path, tokens) -> None:
    config = HubConfig(
        database=str(tmp_path / "rl.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        rate_limit_posts=2,
        rate_limit_window_seconds=60,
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
        for i in range(2):
            response = client.post(
                "/v1/bans",
                json=ban_payload(ip=f"203.0.113.{10+i}"),
                headers=auth_header(peer),
            )
            assert response.status_code == 200
        limited = client.post(
            "/v1/bans",
            json=ban_payload(ip="203.0.113.20"),
            headers=auth_header(peer),
        )
        assert limited.status_code == 429
    db.close()


def test_ban_cap_evicts_heaviest_reporter_longest_ban(tmp_path) -> None:
    config = HubConfig(
        database=str(tmp_path / "cap.sqlite"),
        never_ban=["127.0.0.0/8", "::1/128"],
        max_bans=2,
        max_bans_per_peer=100,
        rate_limit_posts=100,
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
        early = ban_payload(ip="203.0.113.1", ttl_seconds=30)
        mid = ban_payload(ip="203.0.113.2", ttl_seconds=300)
        late = ban_payload(ip="203.0.113.3", ttl_seconds=900)
        assert client.post("/v1/bans", json=early, headers=auth_header(peer)).status_code == 200
        assert client.post("/v1/bans", json=mid, headers=auth_header(peer)).status_code == 200
        posted = client.post("/v1/bans", json=late, headers=auth_header(peer))
        assert posted.status_code == 200
        assert posted.json()["evicted"] >= 1
        ips = {item["ip"] for item in client.get("/v1/bans", headers=auth_header(admin)).json()["bans"]}
        # Single reporter: evict that peer's longest remaining ban.
        assert "203.0.113.3" not in ips
        assert "203.0.113.1" in ips
        assert len(ips) == 2
    db.close()


def test_expired_bans_are_purged(client: TestClient, tokens: dict[str, str], db: Database) -> None:
    db.upsert_ban(
        "203.0.113.77",
        "peer-a",
        "sshd",
        utcnow() - timedelta(hours=2),
        utcnow() - timedelta(seconds=5),
        "stale",
    )
    bans = client.get("/v1/bans", headers=auth_header(tokens["peer-a"])).json()["bans"]
    assert bans == []


def test_peer_register_and_list(client: TestClient, tokens: dict[str, str]) -> None:
    registered = client.post(
        "/v1/peers",
        json={"host_id": "peer-a", "version": "0.1.0"},
        headers=auth_header(tokens["peer-a"]),
    )
    assert registered.status_code == 200
    listed = client.get("/v1/peers", headers=auth_header(tokens["admin"]))
    assert listed.status_code == 200
    hosts = {peer["host_id"] for peer in listed.json()["peers"]}
    assert "peer-a" in hosts
    health = client.get("/v1/health").json()
    assert health["status"] == "ok"
    stats = client.get("/v1/stats", headers=auth_header(tokens["admin"])).json()
    assert stats["registered_peers"] >= 1
    assert stats["online_peers"] >= 1


def test_token_revoke(client: TestClient, tokens: dict[str, str], db: Database) -> None:
    created = client.post(
        "/v1/admin/tokens",
        json={"name": "peer-c", "role": "peer", "host_id": "peer-c"},
        headers=auth_header(tokens["admin"]),
    )
    assert created.status_code == 200
    token_id = created.json()["id"]
    peer_token = created.json()["token"]
    assert client.get("/v1/bans", headers=auth_header(peer_token)).status_code == 200
    revoked = client.delete(f"/v1/admin/tokens/{token_id}", headers=auth_header(tokens["admin"]))
    assert revoked.status_code == 200
    assert client.get("/v1/bans", headers=auth_header(peer_token)).status_code == 401


def test_peer_cannot_manage_tokens(client: TestClient, tokens: dict[str, str]) -> None:
    response = client.get("/v1/admin/tokens", headers=auth_header(tokens["peer-a"]))
    assert response.status_code == 403


def test_rate_limiter_window() -> None:
    limiter = RateLimiter(max_requests=2, window_seconds=10)
    assert limiter.allow("a", now=100.0)
    assert limiter.allow("a", now=101.0)
    assert not limiter.allow("a", now=102.0)
    assert limiter.allow("a", now=111.0)


def test_infinite_expiry_wins_aggregation(client: TestClient, tokens: dict[str, str]) -> None:
    finite = ban_payload(source_host="peer-a", ttl_seconds=60)
    # Admin may store an unbounded ban; peer infinite bans are capped by max_ban_ttl.
    infinite = ban_payload(source_host="peer-b", ttl_seconds=None)
    client.post("/v1/bans", json=finite, headers=auth_header(tokens["peer-a"]))
    client.post("/v1/bans", json=infinite, headers=auth_header(tokens["admin"]))
    item = client.get("/v1/bans", headers=auth_header(tokens["admin"])).json()["bans"][0]
    assert item["expires_at"] is None
    assert set(item["source_hosts"]) == {"peer-a", "peer-b"}
