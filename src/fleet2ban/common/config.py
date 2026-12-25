"""YAML configuration loading for banhub and banprop."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, TypeVar

import yaml

from fleet2ban.common.netutil import DEFAULT_JAIL_REGEX, DEFAULT_NEVER_BAN, merge_never_ban

T = TypeVar("T")


def load_yaml(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"config file not found: {file_path}")
    with file_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"config root must be a mapping: {file_path}")
    return data


def _coerce(cls: type[T], data: dict[str, Any]) -> T:
    allowed = {item.name for item in fields(cls)}  # type: ignore[arg-type]
    kwargs = {key: value for key, value in data.items() if key in allowed}
    return cls(**kwargs)  # type: ignore[misc]


@dataclass
class HubConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 8443
    database: str = "/var/lib/fleet2ban/banhub.sqlite"
    tls_cert: str | None = None
    tls_key: str | None = None
    never_ban: list[str] = field(default_factory=lambda: list(DEFAULT_NEVER_BAN))
    jail_regex: str = DEFAULT_JAIL_REGEX
    jail_allowlist: list[str] = field(default_factory=list)
    max_bans: int = 100000
    max_bans_per_peer: int = 10000
    max_ban_ttl: int = 604800
    rate_limit_posts: int = 60
    rate_limit_window_seconds: int = 60
    peer_online_seconds: int = 90
    log_level: str = "INFO"
    admin_token_file: str | None = "/etc/fleet2ban/admin.token"
    enable_docs: bool = False
    max_request_bytes: int = 16384
    max_reason_length: int = 256
    max_metadata_bytes: int = 2048
    max_version_length: int = 64

    def __post_init__(self) -> None:
        self.never_ban = merge_never_ban(DEFAULT_NEVER_BAN, self.never_ban)
        self.listen_port = int(self.listen_port)
        self.max_bans = int(self.max_bans)
        self.max_bans_per_peer = int(self.max_bans_per_peer)
        self.max_ban_ttl = int(self.max_ban_ttl)
        self.rate_limit_posts = int(self.rate_limit_posts)
        self.rate_limit_window_seconds = int(self.rate_limit_window_seconds)
        self.peer_online_seconds = int(self.peer_online_seconds)
        self.enable_docs = bool(self.enable_docs)
        self.max_request_bytes = int(self.max_request_bytes)
        self.max_reason_length = int(self.max_reason_length)
        self.max_metadata_bytes = int(self.max_metadata_bytes)
        self.max_version_length = int(self.max_version_length)
        if self.tls_cert in {"", "null", "None"}:
            self.tls_cert = None
        if self.tls_key in {"", "null", "None"}:
            self.tls_key = None


@dataclass
class AgentConfig:
    hub_url: str = "https://127.0.0.1:8443"
    token: str = ""
    host_id: str = ""
    mode: str = "action"
    propagate_jail: str = "fleet2ban"
    local_jails: list[str] = field(default_factory=list)
    never_ban: list[str] = field(default_factory=lambda: list(DEFAULT_NEVER_BAN))
    tls_insecure: bool = False
    ca_bundle: str | None = None
    pull_interval_seconds: float = 10.0
    poll_interval_seconds: float = 15.0
    heartbeat_interval_seconds: float = 30.0
    expire_interval_seconds: float = 5.0
    hub_resolve_interval_seconds: float = 60.0
    retry_interval_seconds: float = 5.0
    retry_drain_batch: int = 16
    retry_backoff_seconds: float = 5.0
    retry_max_backoff_seconds: float = 300.0
    state_file: str = "/var/lib/fleet2ban/banprop-state.json"
    retry_queue_file: str | None = None
    hub_ips_file: str | None = None
    fail2ban_client: str = "fail2ban-client"
    default_bantime: int = 600
    request_timeout_seconds: float = 10.0
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.never_ban = merge_never_ban(DEFAULT_NEVER_BAN, self.never_ban)
        self.mode = str(self.mode).strip().lower()
        if self.mode not in {"action", "poll"}:
            raise ValueError("mode must be 'action' or 'poll'")
        self.hub_url = str(self.hub_url).rstrip("/")
        self.default_bantime = int(self.default_bantime)
        self.retry_drain_batch = int(self.retry_drain_batch)
        self.retry_backoff_seconds = float(self.retry_backoff_seconds)
        self.retry_max_backoff_seconds = float(self.retry_max_backoff_seconds)
        self.tls_insecure = bool(self.tls_insecure)
        if self.ca_bundle in {"", "null", "None"}:
            self.ca_bundle = None
        if not self.retry_queue_file:
            state = Path(self.state_file)
            self.retry_queue_file = str(state.with_name(state.stem + "-retry.json"))
        if not self.hub_ips_file:
            self.hub_ips_file = str(Path(self.state_file).with_name("hub_ips.json"))


def load_hub_config(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> HubConfig:
    data = load_yaml(path) if path else {}
    if overrides:
        data.update({k: v for k, v in overrides.items() if v is not None})
    return _coerce(HubConfig, data)


def load_agent_config(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> AgentConfig:
    data = load_yaml(path) if path else {}
    if overrides:
        data.update({k: v for k, v in overrides.items() if v is not None})
    return _coerce(AgentConfig, data)
