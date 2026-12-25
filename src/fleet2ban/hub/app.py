"""FastAPI application for the Fleet2Ban orchestrator."""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.types import ASGIApp, Receive, Scope, Send

from fleet2ban import __version__
from fleet2ban.common.config import HubConfig
from fleet2ban.common.logging import log_event
from fleet2ban.common.netutil import (
    ValidationError,
    is_never_ban,
    normalize_ip,
    parse_networks,
    validate_host_id,
    validate_jail,
)
from fleet2ban.common.timeutil import is_expired, parse_timestamp, to_iso, utcnow
from fleet2ban.hub.db import Database, TokenRecord
from fleet2ban.hub.ratelimit import RateLimiter

logger = logging.getLogger("banhub")


class BanReport(BaseModel):
    ip: str
    jail: str
    source_host: str
    banned_at: Any
    expires_at: Any = None
    reason: str | None = None


class PeerHeartbeat(BaseModel):
    host_id: str
    version: str | None = None
    metadata: dict[str, Any] | None = None


class TokenCreate(BaseModel):
    name: str
    role: str = "peer"
    host_id: str | None = None


class HubState:
    def __init__(self, config: HubConfig, db: Database) -> None:
        self.config = config
        self.db = db
        self.networks = parse_networks(config.never_ban)
        self.limiter = RateLimiter(config.rate_limit_posts, config.rate_limit_window_seconds)


async def _send_json(send: Send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """Reject oversized bodies using Content-Length and streamed byte counts."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers") or []}
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                if int(raw_length.decode("latin1")) > self.max_bytes:
                    await _send_json(send, 413, "request body too large")
                    return
            except ValueError:
                await _send_json(send, 400, "invalid Content-Length")
                return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"") or b""
            if len(body) + len(chunk) > self.max_bytes:
                await _send_json(send, 413, "request body too large")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


def _bearer(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="missing Authorization header")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="expected Bearer token")
    return token.strip()


def cap_ban_expiry(expires_at, max_ban_ttl: int, *, allow_unbounded: bool = False):
    """Cap or bound a ban expiry. Peers cannot store infinite bans."""
    now = utcnow()
    if max_ban_ttl <= 0:
        return expires_at
    limit = now + timedelta(seconds=max_ban_ttl)
    if expires_at is None:
        return expires_at if allow_unbounded else limit
    if expires_at > limit and not allow_unbounded:
        return limit
    return expires_at


def create_app(config: HubConfig, db: Database) -> FastAPI:
    state = HubState(config, db)
    docs = "/docs" if config.enable_docs else None
    redoc = "/redoc" if config.enable_docs else None
    openapi = "/openapi.json" if config.enable_docs else None
    app = FastAPI(
        title="Fleet2Ban banhub",
        version=__version__,
        docs_url=docs,
        redoc_url=redoc,
        openapi_url=openapi,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=config.max_request_bytes)
    app.state.hub = state

    def current_principal(authorization: str | None = Header(default=None)) -> TokenRecord:
        token = _bearer(authorization)
        principal = state.db.authenticate(token)
        if principal is None:
            raise HTTPException(status_code=401, detail="invalid or revoked token")
        if principal.role == "peer" and principal.host_id:
            state.db.touch_peer(principal.host_id)
        return principal

    def require_admin(principal: TokenRecord = Depends(current_principal)) -> TokenRecord:
        if principal.role != "admin":
            raise HTTPException(status_code=403, detail="admin token required")
        return principal

    def _validate_ip(raw: str) -> str:
        try:
            ip = normalize_ip(raw)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if is_never_ban(ip, state.networks):
            raise HTTPException(status_code=403, detail=f"IP {ip} is on the never_ban allowlist")
        return ip

    def _peer_online(last_seen: str) -> bool:
        seen = parse_timestamp(last_seen)
        if seen is None:
            return False
        age = (utcnow() - seen).total_seconds()
        return age <= state.config.peer_online_seconds

    def _fleet_stats() -> dict[str, Any]:
        peers = state.db.list_peers()
        online = sum(1 for peer in peers if _peer_online(peer["last_seen"]))
        return {
            "status": "ok",
            "version": __version__,
            "active_bans": state.db.count_active_ips(),
            "stored_bans": state.db.count_bans(),
            "registered_peers": len(peers),
            "online_peers": online,
        }

    @app.exception_handler(ValidationError)
    async def _validation_handler(_request: Request, exc: ValidationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/v1/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/v1/stats")
    def stats(principal: TokenRecord = Depends(current_principal)) -> dict[str, Any]:
        payload = _fleet_stats()
        log_event(logger, "stats", actor=principal.name, active_bans=payload["active_bans"])
        return payload

    @app.get("/v1/bans")
    def list_bans(principal: TokenRecord = Depends(current_principal)) -> dict[str, Any]:
        state.db.purge_expired()
        bans = []
        for item in state.db.aggregate_bans():
            try:
                ip = normalize_ip(item["ip"])
            except ValidationError:
                continue
            if is_never_ban(ip, state.networks):
                continue
            bans.append(item)
        log_event(logger, "list_bans", count=len(bans), actor=principal.name)
        return {"generated_at": to_iso(utcnow()), "bans": bans}

    @app.post("/v1/bans")
    def report_ban(body: BanReport, principal: TokenRecord = Depends(current_principal)) -> dict[str, Any]:
        ip = _validate_ip(body.ip)
        try:
            jail = validate_jail(body.jail, state.config.jail_regex, state.config.jail_allowlist)
            source_host = validate_host_id(body.source_host)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if body.reason is not None and len(body.reason) > state.config.max_reason_length:
            raise HTTPException(status_code=400, detail="reason exceeds maximum length")

        if principal.role == "peer":
            if not principal.host_id:
                raise HTTPException(status_code=403, detail="peer token is missing host_id")
            if source_host != principal.host_id:
                raise HTTPException(status_code=403, detail="source_host must match the authenticated peer")
            if not state.limiter.allow(principal.host_id):
                raise HTTPException(status_code=429, detail="peer POST rate limit exceeded")
        elif principal.role == "admin":
            if not state.limiter.allow(f"admin:{source_host}"):
                raise HTTPException(status_code=429, detail="POST rate limit exceeded")
        else:
            raise HTTPException(status_code=403, detail="unsupported token role")

        try:
            banned_at = parse_timestamp(body.banned_at) or utcnow()
            expires_at = parse_timestamp(body.expires_at)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"invalid timestamp: {exc}") from exc

        allow_unbounded = principal.role == "admin"
        expires_at = cap_ban_expiry(expires_at, state.config.max_ban_ttl, allow_unbounded=allow_unbounded)

        if is_expired(expires_at):
            raise HTTPException(status_code=400, detail="expires_at is already in the past")

        state.db.purge_expired()
        is_update = state.db.ban_exists(ip, source_host, jail)
        if not is_update and state.db.count_peer_bans(source_host) >= state.config.max_bans_per_peer:
            raise HTTPException(status_code=429, detail="per-peer ban quota exceeded")

        row = state.db.upsert_ban(ip, source_host, jail, banned_at, expires_at, body.reason)
        evicted = state.db.enforce_cap(state.config.max_bans)
        state.db.touch_peer(source_host)
        log_event(
            logger,
            "ban_reported",
            ip=ip,
            jail=jail,
            source_host=source_host,
            expires_at=to_iso(expires_at),
            evicted=evicted,
        )
        return {
            "ip": row.ip,
            "jail": row.jail,
            "source_host": row.source_host,
            "banned_at": to_iso(row.banned_at),
            "expires_at": to_iso(row.expires_at),
            "reason": row.reason,
            "evicted": evicted,
        }

    @app.delete("/v1/bans/{ip}")
    def unban_ip(
        ip: str,
        global_unban: bool = Query(default=False, alias="global"),
        source_host: str | None = Query(default=None),
        jail: str | None = Query(default=None),
        principal: TokenRecord = Depends(current_principal),
    ) -> dict[str, Any]:
        normalized = _validate_ip(ip)
        jail_name = None
        if jail:
            try:
                jail_name = validate_jail(jail, state.config.jail_regex, state.config.jail_allowlist)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        if global_unban:
            if principal.role != "admin":
                raise HTTPException(status_code=403, detail="global unban requires an admin token")
            removed = state.db.delete_ip_all_sources(normalized)
            log_event(logger, "global_unban", ip=normalized, removed=removed, actor=principal.name)
            return {"ip": normalized, "global": True, "removed": removed}

        target_host: str | None
        if principal.role == "admin":
            if not source_host:
                raise HTTPException(
                    status_code=400,
                    detail="admin per-source unban requires source_host=... or global=true",
                )
            try:
                target_host = validate_host_id(source_host)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            if not principal.host_id:
                raise HTTPException(status_code=403, detail="peer token is missing host_id")
            target_host = principal.host_id

        removed = state.db.delete_source_ban(normalized, target_host, jail_name)
        log_event(
            logger,
            "source_unban",
            ip=normalized,
            source_host=target_host,
            jail=jail_name,
            removed=removed,
        )
        return {
            "ip": normalized,
            "global": False,
            "source_host": target_host,
            "jail": jail_name,
            "removed": removed,
        }

    @app.get("/v1/peers")
    def list_peers(principal: TokenRecord = Depends(current_principal)) -> dict[str, Any]:
        peers = []
        for peer in state.db.list_peers():
            peers.append({**peer, "online": _peer_online(peer["last_seen"])})
        return {"peers": peers}

    @app.post("/v1/peers")
    def register_peer(body: PeerHeartbeat, principal: TokenRecord = Depends(current_principal)) -> dict[str, Any]:
        try:
            host_id = validate_host_id(body.host_id)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if principal.role == "peer":
            if principal.host_id and host_id != principal.host_id:
                raise HTTPException(status_code=403, detail="host_id must match the authenticated peer")
        if body.version is not None and len(body.version) > state.config.max_version_length:
            raise HTTPException(status_code=400, detail="version exceeds maximum length")
        metadata = None
        if body.metadata is not None:
            metadata = json.dumps(body.metadata)
            if len(metadata.encode("utf-8")) > state.config.max_metadata_bytes:
                raise HTTPException(status_code=400, detail="metadata exceeds maximum size")
        record = state.db.upsert_peer(host_id, body.version, metadata)
        log_event(logger, "peer_heartbeat", host_id=host_id, actor=principal.name)
        return {**record, "online": True}

    @app.get("/v1/admin/tokens")
    def admin_list_tokens(
        include_revoked: bool = False,
        _admin: TokenRecord = Depends(require_admin),
    ) -> dict[str, Any]:
        tokens = [
            {
                "id": item.id,
                "name": item.name,
                "role": item.role,
                "host_id": item.host_id,
                "revoked": item.revoked,
                "created_at": item.created_at,
            }
            for item in state.db.list_tokens(include_revoked=include_revoked)
        ]
        return {"tokens": tokens}

    @app.post("/v1/admin/tokens")
    def admin_create_token(body: TokenCreate, _admin: TokenRecord = Depends(require_admin)) -> dict[str, Any]:
        role = body.role.strip().lower()
        if role not in {"peer", "admin"}:
            raise HTTPException(status_code=400, detail="role must be peer or admin")
        host_id = body.host_id
        if role == "peer":
            if not host_id:
                raise HTTPException(status_code=400, detail="peer tokens require host_id")
            try:
                host_id = validate_host_id(host_id)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        record, plaintext = state.db.create_token(body.name, role, host_id)
        log_event(logger, "token_created", token_id=record.id, role=role, host_id=host_id)
        return {
            "id": record.id,
            "name": record.name,
            "role": record.role,
            "host_id": record.host_id,
            "token": plaintext,
            "created_at": record.created_at,
        }

    @app.delete("/v1/admin/tokens/{token_id}")
    def admin_revoke_token(token_id: int, _admin: TokenRecord = Depends(require_admin)) -> dict[str, Any]:
        revoked = state.db.revoke_token(token_id)
        if not revoked:
            raise HTTPException(status_code=404, detail="token not found or already revoked")
        log_event(logger, "token_revoked", token_id=token_id)
        return {"id": token_id, "revoked": True}

    return app
