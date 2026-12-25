"""banprop push/pull daemon: propagate remote bans and report local ones."""

from __future__ import annotations

import logging
import signal
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from fleet2ban.agent.client import HubClient, HubError
from fleet2ban.agent.fail2ban import Fail2banClient, SubprocessFail2ban
from fleet2ban.agent.state import AgentState, HubIpStore, RetryQueue
from fleet2ban.common.config import AgentConfig
from fleet2ban.common.logging import log_event
from fleet2ban.common.netutil import (
    ValidationError,
    is_never_ban,
    merge_never_ban,
    normalize_ip,
    parse_networks,
    resolve_hub_addresses,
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
        retry_queue: RetryQueue | None = None,
    ) -> None:
        if not config.host_id:
            raise ValueError("host_id is required")
        if not config.token:
            raise ValueError("token is required")
        self.config = config
        self.hub = hub or HubClient(config)
        self.fail2ban = fail2ban or SubprocessFail2ban(config.fail2ban_client)
        self.state = state or AgentState(config.state_file)
        self.retry_queue = retry_queue or RetryQueue(config.retry_queue_file or config.state_file + ".retry")
        self.hub_ip_store = HubIpStore(config.hub_ips_file or str(Path(config.state_file).with_name("hub_ips.json")))
        self._hub_ips: list[str] = []
        self._last_resolve = 0.0
        self.networks = parse_networks(config.never_ban)
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self.hub_available = True
        cached = self.hub_ip_store.load()
        if cached:
            self._hub_ips = list(cached)
            self.networks = parse_networks(merge_never_ban(self.config.never_ban, self._hub_ips))
        self.refresh_hub_never_ban(force=True)

    def refresh_hub_never_ban(self, force: bool = False) -> list[str]:
        now = time.monotonic()
        if not force and (now - self._last_resolve) < float(self.config.hub_resolve_interval_seconds):
            return list(self._hub_ips)
        resolved = resolve_hub_addresses(self.config.hub_url) or list(self._hub_ips)
        if resolved:
            self._hub_ips = list(resolved)
            try:
                self.hub_ip_store.save(self._hub_ips)
            except Exception as exc:  # noqa: BLE001
                log_event(logger, "hub_ips_persist_failed", level=logging.WARNING, error=str(exc))
        self._last_resolve = now
        merged = merge_never_ban(self.config.never_ban, self._hub_ips)
        self.networks = parse_networks(merged)
        if self._hub_ips:
            log_event(logger, "hub_never_ban", hub_ips=self._hub_ips)
        return list(self._hub_ips)

    def start(self) -> None:
        self.state.load()
        cached = self.hub_ip_store.load()
        if cached and not self._hub_ips:
            self._hub_ips = list(cached)
        self.retry_queue.load()
        try:
            self.hub.heartbeat()
            log_event(logger, "heartbeat", host_id=self.config.host_id, source_hosts=[self.config.host_id])
        except HubError as exc:
            self.hub_available = False
            log_event(logger, "heartbeat_failed", level=logging.WARNING, error=str(exc))
        self.drain_retry_queue()
        self.bootstrap()

    def bootstrap(self) -> None:
        log_event(logger, "bootstrap_start", host_id=self.config.host_id)
        self.sync_once(bootstrap=True)
        self.expire_local()

    def stop(self) -> None:
        self._stop.set()

    def _protected(self, ip: str) -> bool:
        return is_never_ban(ip, self.networks)

    def _drop_queued(self, ip: str, jail: str | None) -> None:
        removed = self.retry_queue.drop_pair(ip, jail)
        if removed:
            log_event(logger, "retry_superseded", ip=ip, jail=jail, removed=removed)

    def _enqueue(
        self,
        op: str,
        ip: str,
        jail: str | None,
        bantime_or_expires: str | None = None,
        reason: str | None = None,
        expires_at: str | None = None,
    ) -> None:
        if op == "push" and expires_at is None:
            expires_at = parse_bantime_or_expires(bantime_or_expires, self.config.default_bantime)
        self.retry_queue.enqueue(
            {
                "op": op,
                "ip": ip,
                "jail": jail,
                "bantime_or_expires": bantime_or_expires,
                "expires_at": expires_at,
                "reason": reason,
                "queued_at": to_iso(utcnow()),
                "attempts": 0,
                "next_retry_at": to_iso(utcnow()),
            }
        )
        log_event(logger, "retry_enqueued", op=op, ip=ip, jail=jail, expires_at=expires_at)

    @staticmethod
    def _permanent_hub_error(exc: Exception) -> bool:
        if not isinstance(exc, HubError):
            return False
        if exc.status_code in {400, 403, 404, 422}:
            return True
        detail = str(exc).lower()
        if "quota" in detail:
            return False
        return "validation" in detail or "never_ban" in detail

    @staticmethod
    def _connection_hub_error(exc: Exception) -> bool:
        if not isinstance(exc, HubError):
            return False
        if exc.status_code is None:
            return True
        detail = str(exc).lower()
        return "hub request failed" in detail or "timed out" in detail or "timeout" in detail

    def _retry_due(self, item: dict[str, Any]) -> bool:
        nxt = parse_timestamp(item.get("next_retry_at"))
        return nxt is None or nxt <= utcnow()

    def drain_retry_queue(self) -> int:
        snapshot = self.retry_queue.snapshot()
        batch_limit = max(1, int(self.config.retry_drain_batch))
        due = [item for item in snapshot if self._retry_due(item)]
        batch = due[:batch_limit]
        done_ids: set[str] = set()
        updates: dict[str, dict[str, Any]] = {}
        drained = 0
        for item in batch:
            entry_id = str(item.get("id") or "")
            if not entry_id or not self.retry_queue.contains_id(entry_id):
                continue
            try:
                if item.get("op") == "push":
                    expires = parse_timestamp(item.get("expires_at"))
                    if expires is None and item.get("bantime_or_expires") is not None:
                        # Legacy queued relative durations: freeze them only if still missing.
                        frozen = parse_bantime_or_expires(str(item.get("bantime_or_expires")), self.config.default_bantime)
                        expires = parse_timestamp(frozen)
                    if is_expired(expires):
                        log_event(logger, "retry_dropped_expired", ip=item.get("ip"), jail=item.get("jail"), entry_id=entry_id)
                        done_ids.add(entry_id)
                        continue
                    replay_expiry = item.get("expires_at")
                    if replay_expiry is None:
                        raw = item.get("bantime_or_expires")
                        replay_expiry = "-1" if raw in {None, "", "-1", "inf", "infinite", "never"} else raw
                    self._push_now(
                        item["ip"],
                        item.get("jail") or "sshd",
                        replay_expiry,
                        item.get("reason"),
                        drop_queue=False,
                    )
                elif item.get("op") == "unban":
                    self._unban_now(item["ip"], item.get("jail"), drop_queue=False)
                else:
                    done_ids.add(entry_id)
                    continue
                done_ids.add(entry_id)
                drained += 1
            except Exception as exc:  # noqa: BLE001
                if self._permanent_hub_error(exc):
                    log_event(
                        logger,
                        "retry_dropped_permanent",
                        level=logging.WARNING,
                        item=item,
                        error=str(exc),
                    )
                    done_ids.add(entry_id)
                    continue
                attempts = int(item.get("attempts") or 0) + 1
                delay = min(
                    float(self.config.retry_max_backoff_seconds),
                    float(self.config.retry_backoff_seconds) * (2 ** max(0, attempts - 1)),
                )
                updates[entry_id] = {
                    "attempts": attempts,
                    "next_retry_at": to_iso(utcnow() + timedelta(seconds=delay)),
                }
                log_event(logger, "retry_failed", level=logging.WARNING, item=item, error=str(exc), attempts=attempts)
                if self._connection_hub_error(exc):
                    log_event(logger, "retry_drain_aborted", level=logging.WARNING, error=str(exc))
                    break
        self.retry_queue.remove_ids(done_ids)
        self.retry_queue.update_ids(updates)
        if drained or done_ids:
            remaining = len(self.retry_queue.snapshot())
            log_event(logger, "retry_drained", drained=drained, remaining=remaining)
        return drained

    def _push_now(
        self,
        ip: str,
        jail: str,
        bantime_or_expires: str | None,
        reason: str | None,
        drop_queue: bool = True,
    ) -> dict[str, Any] | None:
        normalized = normalize_ip(ip)
        jail_name = validate_jail(jail)
        if self._protected(normalized):
            log_event(logger, "push_skipped_never_ban", ip=normalized, jail=jail_name, host_id=self.config.host_id)
            if drop_queue:
                self._drop_queued(normalized, jail_name)
            return None
        if jail_name == self.config.propagate_jail:
            log_event(logger, "push_skipped_propagate_jail", ip=normalized, jail=jail_name)
            return None
        expires_at = parse_bantime_or_expires(bantime_or_expires, self.config.default_bantime)
        # Absolute timestamps must be preserved on replay.
        parsed = parse_timestamp(bantime_or_expires) if bantime_or_expires else None
        if parsed is not None and str(bantime_or_expires).strip() not in {"-1"}:
            text = str(bantime_or_expires).strip()
            if "T" in text or text.endswith("Z"):
                expires_at = to_iso(parsed)
        body = {
            "ip": normalized,
            "jail": jail_name,
            "source_host": self.config.host_id,
            "banned_at": to_iso(utcnow()),
            "expires_at": expires_at,
            "reason": reason or f"fail2ban jail {jail_name}",
        }
        result = self.hub.report_ban(body)
        if drop_queue:
            self._drop_queued(normalized, jail_name)
        log_event(
            logger,
            "push",
            ip=normalized,
            jail=jail_name,
            source_host=self.config.host_id,
            expires_at=expires_at,
        )
        return result

    def push(self, ip: str, jail: str, bantime_or_expires: str | None = None, reason: str | None = None) -> dict[str, Any] | None:
        try:
            normalized = normalize_ip(ip)
            jail_name = validate_jail(jail)
        except ValidationError as exc:
            log_event(logger, "push_rejected", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            raise
        self.refresh_hub_never_ban()
        expires_at = parse_bantime_or_expires(bantime_or_expires, self.config.default_bantime)
        try:
            return self._push_now(normalized, jail_name, expires_at if expires_at is not None else bantime_or_expires, reason)
        except HubError as exc:
            if self._permanent_hub_error(exc):
                log_event(logger, "push_rejected_permanent", level=logging.WARNING, ip=normalized, jail=jail_name, error=str(exc))
                raise
            self._enqueue("push", normalized, jail_name, bantime_or_expires, reason, expires_at=expires_at)
            raise

    def _unban_now(self, ip: str, jail: str | None, drop_queue: bool = True) -> dict[str, Any] | None:
        normalized = normalize_ip(ip)
        jail_name = validate_jail(jail) if jail else None
        if jail_name == self.config.propagate_jail:
            log_event(logger, "unban_skipped_propagate_jail", ip=normalized, jail=jail_name)
            return None
        if self._protected(normalized):
            log_event(logger, "unban_skipped_never_ban", ip=normalized, jail=jail)
            return None
        result = self.hub.unban(normalized, jail_name)
        if drop_queue:
            self._drop_queued(normalized, jail_name)
        log_event(logger, "unban", ip=normalized, jail=jail_name, source_host=self.config.host_id)
        return result

    def unban_local(self, ip: str, jail: str | None = None) -> dict[str, Any] | None:
        try:
            normalized = normalize_ip(ip)
            if jail:
                validate_jail(jail)
        except ValidationError as exc:
            log_event(logger, "unban_rejected", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            raise
        self.refresh_hub_never_ban()
        try:
            return self._unban_now(normalized, jail)
        except HubError as exc:
            if self._permanent_hub_error(exc):
                log_event(logger, "unban_rejected_permanent", level=logging.WARNING, ip=normalized, jail=jail, error=str(exc))
                raise
            self._enqueue("unban", normalized, jail)
            raise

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

    def _apply(self, ip: str, meta: dict[str, Any]) -> bool:
        try:
            self.fail2ban.banip(self.config.propagate_jail, ip)
        except Exception as exc:  # noqa: BLE001
            log_event(logger, "apply_failed", level=logging.ERROR, ip=ip, error=str(exc), source_hosts=meta.get("source_hosts"))
            return False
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
        return True

    def _unapply(self, ip: str, reason: str) -> bool:
        meta = self.state.applied_remote.get(ip) or {}
        try:
            self.fail2ban.unbanip(self.config.propagate_jail, ip)
        except Exception as exc:  # noqa: BLE001
            log_event(logger, "unapply_failed", level=logging.ERROR, ip=ip, error=str(exc), reason=reason)
            return False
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
        return True

    def expire_local(self) -> list[str]:
        expired: list[str] = []
        with self._lock:
            now = utcnow()
            for ip, meta in list(self.state.applied_remote.items()):
                expires = parse_timestamp(meta.get("expires_at"))
                if is_expired(expires, now):
                    if self._unapply(ip, "ttl_expired"):
                        expired.append(ip)
            if expired:
                self.state.save()
        return expired

    def _reconcile_fail2ban(self, desired: dict[str, dict[str, Any]]) -> list[str]:
        restored: list[str] = []
        try:
            actual = set()
            for raw in self.fail2ban.banned_ips(self.config.propagate_jail):
                try:
                    actual.add(normalize_ip(raw))
                except ValidationError:
                    continue
        except Exception as exc:  # noqa: BLE001
            log_event(logger, "reconcile_status_failed", level=logging.WARNING, error=str(exc))
            return restored
        for ip, meta in desired.items():
            if ip not in actual:
                if self._apply(ip, meta):
                    restored.append(ip)
                    log_event(logger, "reconcile_reapply", ip=ip, jail=self.config.propagate_jail, source_hosts=meta.get("source_hosts"))
        return restored

    def sync_once(self, bootstrap: bool = False) -> dict[str, Any]:
        with self._lock:
            self.refresh_hub_never_ban()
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
                self._reconcile_fail2ban(dict(self.state.applied_remote))
                self.state.save()
                return {"ok": False, "error": str(exc), "applied": list(self.state.applied_remote)}

            desired = self._desired_remote(bans)
            current = set(self.state.applied_remote)
            wanted = set(desired)

            applied: list[str] = []
            removed: list[str] = []

            for ip in sorted(wanted - current):
                if self._apply(ip, desired[ip]):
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

            restored = self._reconcile_fail2ban({ip: desired[ip] for ip in wanted if ip in self.state.applied_remote or ip in desired})

            for ip in sorted(current - wanted):
                if self._unapply(ip, "removed_from_hub"):
                    removed.append(ip)

            self.state.last_sync = to_iso(utcnow())
            self.state.save()
            log_event(
                logger,
                "sync",
                applied=applied,
                removed=removed,
                restored=restored,
                active=len(self.state.applied_remote),
                bootstrap=bootstrap,
            )
            return {
                "ok": True,
                "applied": applied,
                "removed": removed,
                "restored": restored,
                "active": dict(self.state.applied_remote),
            }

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
            seen = set(previous)
            for ip in sorted(current - previous):
                try:
                    self.push(ip, jail, str(self.config.default_bantime))
                    seen.add(ip)
                except Exception as exc:  # noqa: BLE001
                    queued = any(
                        item.get("ip") == ip and item.get("jail") == jail and item.get("op") == "push"
                        for item in self.retry_queue.snapshot()
                    )
                    if queued:
                        # Retry queue owns delivery; mark seen so later polls do not refresh expiry.
                        seen.add(ip)
                    log_event(logger, "poll_push_failed", level=logging.WARNING, ip=ip, jail=jail, queued=queued, error=str(exc))
            for ip in sorted(previous - current):
                try:
                    self.unban_local(ip, jail)
                    seen.discard(ip)
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "poll_unban_failed", level=logging.WARNING, ip=ip, jail=jail, error=str(exc))
            still = {ip for ip in current if ip in seen}
            still.update(ip for ip in previous - current if ip in seen)
            self.state.local_seen[jail] = sorted(still)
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
        next_retry = 0.0
        next_resolve = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            if now >= next_resolve:
                try:
                    self.refresh_hub_never_ban(force=True)
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "hub_resolve_failed", level=logging.WARNING, error=str(exc))
                next_resolve = now + float(self.config.hub_resolve_interval_seconds)
            if now >= next_expire:
                try:
                    self.expire_local()
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "expire_failed", level=logging.ERROR, error=str(exc))
                next_expire = now + float(self.config.expire_interval_seconds)
            if now >= next_retry:
                try:
                    self.drain_retry_queue()
                except Exception as exc:  # noqa: BLE001
                    log_event(logger, "retry_drain_failed", level=logging.ERROR, error=str(exc))
                next_retry = now + float(self.config.retry_interval_seconds)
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
