"""banprop push/pull daemon: propagate remote bans and report local ones."""

from __future__ import annotations

import logging
import signal
import threading
import time
from datetime import timedelta
from typing import Any

from fleet2ban.agent.client import HubClient, HubError
from fleet2ban.agent.fail2ban import Fail2banClient, SubprocessFail2ban
from fleet2ban.agent.state import AgentState
from fleet2ban.common.config import AgentConfig
from fleet2ban.common.logging import log_event
from fleet2ban.common.netutil import (
    ValidationError,
    is_never_ban,
    normalize_ip,
    parse_networks,
    validate_jail,
)
from fleet2ban.common.timeutil import is_expired, parse_timestamp, to_iso, utcnow

logger = logging.getLogger("banprop")


def parse_bantime_or_expires(value: str | None, default_bantime: int) -> str | None:
    """Return an ISO expires_at, or None for infinite bans."""
    if value is None or str(value).strip() == "":
        seconds = int(default_bantime)
        if seconds < 0:
            return None
        return to_iso(utcnow() + timedelta(seconds=seconds))
    text = str(value).strip()
    if text in {"-1", "inf", "infinite", "never"}:
        return None
    try:
        seconds = int(float(text))
    except ValueError:
        parsed = parse_timestamp(text)
        return to_iso(parsed)
    if seconds < 0:
        return None
    # Values that look like unix timestamps (year 2001+) are treated as absolute.
    if seconds > 1_000_000_000:
        return to_iso(parse_timestamp(seconds))
    return to_iso(utcnow() + timedelta(seconds=seconds))


class BanPropAgent:
    def __init__(
        self,
        config: AgentConfig,
        hub: HubClient | None = None,
        fail2ban: Fail2banClient | None = None,
        state: AgentState | None = None,
    ) -> None:
        if not config.host_id:
            raise ValueError("host_id is required")
        if not config.token:
            raise ValueError("token is required")
        self.config = config
        self.hub = hub or HubClient(config)
        self.fail2ban = fail2ban or SubprocessFail2ban(config.fail2ban_client)
        self.state = state or AgentState(config.state_file)
        self.networks = parse_networks(config.never_ban)
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self.hub_available = True

    def start(self) -> None:
        self.state.load()
        try:
            self.hub.heartbeat()
            log_event(logger, "heartbeat", host_id=self.config.host_id, source_hosts=[self.config.host_id])
        except HubError as exc:
            self.hub_available = False
            log_event(logger, "heartbeat_failed", level=logging.WARNING, error=str(exc))
        self.bootstrap()

    def bootstrap(self) -> None:
        log_event(logger, "bootstrap_start", host_id=self.config.host_id)
        self.sync_once(bootstrap=True)
        self.expire_local()

    def stop(self) -> None:
        self._stop.set()

    def _protected(self, ip: str) -> bool:
        return is_never_ban(ip, self.networks)

    def push(self, ip: str, jail: str, bantime_or_expires: str | None = None, reason: str | None = None) -> dict[str, Any] | None:
        try:
            normalized = normalize_ip(ip)
            jail_name = validate_jail(jail)
        except ValidationError as exc:
            log_event(logger, "push_rejected", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            raise
        if self._protected(normalized):
            log_event(logger, "push_skipped_never_ban", ip=normalized, jail=jail_name, host_id=self.config.host_id)
            return None
        if jail_name == self.config.propagate_jail:
            log_event(logger, "push_skipped_propagate_jail", ip=normalized, jail=jail_name)
            return None
        expires_at = parse_bantime_or_expires(bantime_or_expires, self.config.default_bantime)
        body = {
            "ip": normalized,
            "jail": jail_name,
            "source_host": self.config.host_id,
            "banned_at": to_iso(utcnow()),
            "expires_at": expires_at,
            "reason": reason or f"fail2ban jail {jail_name}",
        }
        result = self.hub.report_ban(body)
        log_event(
            logger,
            "push",
            ip=normalized,
            jail=jail_name,
            source_host=self.config.host_id,
            expires_at=expires_at,
        )
        return result

    def unban_local(self, ip: str, jail: str | None = None) -> dict[str, Any] | None:
        try:
            normalized = normalize_ip(ip)
        except ValidationError as exc:
            log_event(logger, "unban_rejected", level=logging.WARNING, ip=ip, error=str(exc))
            raise
        if jail:
            try:
                jail_name = validate_jail(jail)
            except ValidationError as exc:
                log_event(logger, "unban_rejected", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
                raise
            if jail_name == self.config.propagate_jail:
                log_event(logger, "unban_skipped_propagate_jail", ip=normalized, jail=jail_name)
                return None
        if self._protected(normalized):
            log_event(logger, "unban_skipped_never_ban", ip=normalized, jail=jail)
            return None
        result = self.hub.unban(normalized)
        log_event(
            logger,
            "unban",
            ip=normalized,
            jail=jail,
            source_host=self.config.host_id,
        )
        return result

    def _desired_remote(self, bans: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        desired: dict[str, dict[str, Any]] = {}
        now = utcnow()
        for item in bans:
            try:
                ip = normalize_ip(item["ip"])
            except (KeyError, ValidationError):
                continue
            if self._protected(ip):
                log_event(logger, "apply_skipped_never_ban", ip=ip, source_hosts=item.get("source_hosts"))
                continue
            expires = parse_timestamp(item.get("expires_at"))
            if is_expired(expires, now):
                continue
            source_hosts = [str(host) for host in (item.get("source_hosts") or [])]
            if not source_hosts and item.get("source_host"):
                source_hosts = [str(item["source_host"])]
            if source_hosts and set(source_hosts) == {self.config.host_id}:
                log_event(
                    logger,
                    "apply_skipped_self",
                    ip=ip,
                    source_hosts=source_hosts,
                    jail=item.get("jail"),
                )
                continue
            desired[ip] = {
                "expires_at": to_iso(expires),
                "source_hosts": source_hosts,
                "jail": item.get("jail"),
                "reason": item.get("reason"),
                "banned_at": item.get("banned_at"),
            }
        return desired

    def _apply(self, ip: str, meta: dict[str, Any]) -> None:
        self.fail2ban.banip(self.config.propagate_jail, ip)
        self.state.applied_remote[ip] = meta
        log_event(
            logger,
            "apply",
            ip=ip,
            jail=self.config.propagate_jail,
            source_jail=meta.get("jail"),
            source_hosts=meta.get("source_hosts"),
            expires_at=meta.get("expires_at"),
        )

    def _unapply(self, ip: str, reason: str) -> None:
        meta = self.state.applied_remote.get(ip) or {}
        try:
            self.fail2ban.unbanip(self.config.propagate_jail, ip)
        except Exception as exc:  # noqa: BLE001
            log_event(logger, "unapply_failed", level=logging.ERROR, ip=ip, error=str(exc), reason=reason)
            raise
        self.state.applied_remote.pop(ip, None)
        log_event(
            logger,
            "unapply",
            ip=ip,
            jail=self.config.propagate_jail,
            source_hosts=meta.get("source_hosts"),
            reason=reason,
            expires_at=meta.get("expires_at"),
        )

    def expire_local(self) -> list[str]:
        expired: list[str] = []
        with self._lock:
            now = utcnow()
            for ip, meta in list(self.state.applied_remote.items()):
                expires = parse_timestamp(meta.get("expires_at"))
                if is_expired(expires, now):
                    self._unapply(ip, "ttl_expired")
                    expired.append(ip)
            if expired:
                self.state.save()
        return expired

    def sync_once(self, bootstrap: bool = False) -> dict[str, Any]:
        with self._lock:
            self.expire_local()
            try:
                bans = self.hub.list_bans()
                self.hub_available = True
            except HubError as exc:
                self.hub_available = False
                log_event(
                    logger,
                    "hub_unreachable",
                    level=logging.WARNING,
                    error=str(exc),
                    kept=len(self.state.applied_remote),
                )
                return {"ok": False, "error": str(exc), "applied": list(self.state.applied_remote)}

            desired = self._desired_remote(bans)
            current = set(self.state.applied_remote)
            wanted = set(desired)

            applied: list[str] = []
            removed: list[str] = []

            for ip in sorted(wanted - current):
                self._apply(ip, desired[ip])
                applied.append(ip)

            for ip in sorted(wanted & current):
                previous = self.state.applied_remote.get(ip) or {}
                incoming = desired[ip]
                if previous.get("expires_at") != incoming.get("expires_at") or previous.get("source_hosts") != incoming.get("source_hosts"):
                    self.state.applied_remote[ip] = incoming
                    log_event(
                        logger,
                        "refresh",
                        ip=ip,
                        jail=self.config.propagate_jail,
                        source_hosts=incoming.get("source_hosts"),
                        expires_at=incoming.get("expires_at"),
                    )
                elif bootstrap:
                    # Re-assert the ban after restart in case fail2ban lost runtime state.
                    self.fail2ban.banip(self.config.propagate_jail, ip)
                    log_event(
                        logger,
                        "reapply",
                        ip=ip,
                        jail=self.config.propagate_jail,
                        source_hosts=incoming.get("source_hosts"),
                    )

            for ip in sorted(current - wanted):
                self._unapply(ip, "removed_from_hub")
                removed.append(ip)

            self.state.last_sync = to_iso(utcnow())
            self.state.save()
            log_event(
                logger,
                "sync",
                applied=applied,
                removed=removed,
                active=len(self.state.applied_remote),
                bootstrap=bootstrap,
            )
            return {"ok": True, "applied": applied, "removed": removed, "active": dict(self.state.applied_remote)}

    def poll_local_jails(self) -> None:
        jails = list(self.config.local_jails)
        if not jails:
            try:
                jails = [name for name in self.fail2ban.list_jails() if name != self.config.propagate_jail]
            except Exception as exc:  # noqa: BLE001
                log_event(logger, "poll_failed", level=logging.WARNING, error=str(exc))
                return
        for jail in jails:
            if jail == self.config.propagate_jail:
                continue
            try:
                current = set()
                for raw in self.fail2ban.banned_ips(jail):
                    try:
                        ip = normalize_ip(raw)
                    except ValidationError:
                        continue
                    current.add(ip)
            except Exception as exc:  # noqa: BLE001
                log_event(logger, "poll_jail_failed", level=logging.WARNING, jail=jail, error=str(exc))
                continue
            previous = set(self.state.local_seen.get(jail) or [])
            for ip in sorted(current - previous):
                try:
                    self.push(ip, jail, str(self.config.default_bantime))
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "poll_push_failed", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            for ip in sorted(previous - current):
                try:
                    self.unban_local(ip, jail)
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "poll_unban_failed", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            self.state.local_seen[jail] = sorted(current)
        self.state.save()

    def heartbeat(self) -> None:
        try:
            self.hub.heartbeat()
            self.hub_available = True
            log_event(logger, "heartbeat", host_id=self.config.host_id, source_hosts=[self.config.host_id])
        except HubError as exc:
            self.hub_available = False
            log_event(logger, "heartbeat_failed", level=logging.WARNING, error=str(exc))

    def run_forever(self) -> None:
        self.start()

        def _handle(signum: int, _frame: Any) -> None:
            log_event(logger, "signal", signum=signum)
            self.stop()

        signal.signal(signal.SIGTERM, _handle)
        signal.signal(signal.SIGINT, _handle)

        next_pull = 0.0
        next_poll = 0.0
        next_heartbeat = 0.0
        next_expire = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            if now >= next_expire:
                try:
                    self.expire_local()
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "expire_failed", level=logging.ERROR, error=str(exc))
                next_expire = now + float(self.config.expire_interval_seconds)
            if now >= next_pull:
                try:
                    self.sync_once()
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "sync_failed", level=logging.ERROR, error=str(exc))
                next_pull = now + float(self.config.pull_interval_seconds)
            if self.config.mode == "poll" and now >= next_poll:
                try:
                    self.poll_local_jails()
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "poll_failed", level=logging.ERROR, error=str(exc))
                next_poll = now + float(self.config.poll_interval_seconds)
            if now >= next_heartbeat:
                self.heartbeat()
                next_heartbeat = now + float(self.config.heartbeat_interval_seconds)
            self._stop.wait(0.5)
        self.state.save()
        log_event(logger, "shutdown", host_id=self.config.host_id)
