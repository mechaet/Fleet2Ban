"""IP / jail validation and never_ban CIDR enforcement."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable, Sequence
from urllib.parse import urlparse

DEFAULT_NEVER_BAN = ("127.0.0.0/8", "::1/128")
DEFAULT_JAIL_REGEX = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
DEFAULT_HOST_REGEX = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"

RFC1918_AND_TAILSCALE = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
)


class ValidationError(ValueError):
    """Raised when an IP, jail, or host identifier fails validation."""


def normalize_ip(value: str) -> str:
    text = str(value).strip()
    if not text:
        raise ValidationError("IP address is required")
    if "%" in text:
        raise ValidationError(f"scoped or tainted IP address rejected: {value!r}")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValidationError(f"invalid IP address: {value!r}") from exc
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return str(addr)


def parse_networks(cidrs: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    networks: list[ipaddress._BaseNetwork] = []
    for raw in cidrs:
        text = str(raw).strip()
        if not text:
            continue
        if "%" in text:
            raise ValidationError(f"scoped CIDR/IP in never_ban rejected: {raw!r}")
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValidationError(f"invalid CIDR/IP in never_ban: {raw!r}") from exc
    return networks


def ip_in_networks(ip: str, networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    addr = ipaddress.ip_address(normalize_ip(ip))
    for net in networks:
        try:
            if addr in net:
                return True
        except TypeError:
            continue
    return False


def is_never_ban(ip: str, networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    return ip_in_networks(ip, networks)


def validate_jail(name: str, pattern: str = DEFAULT_JAIL_REGEX, allowlist: Sequence[str] | None = None) -> str:
    jail = str(name).strip()
    if not jail:
        raise ValidationError("jail name is required")
    if not re.fullmatch(pattern, jail):
        raise ValidationError(f"invalid jail name: {name!r}")
    if allowlist:
        allowed = {item.strip() for item in allowlist if str(item).strip()}
        if allowed and jail not in allowed:
            raise ValidationError(f"jail {jail!r} is not in the allowlist")
    return jail


def validate_host_id(name: str, pattern: str = DEFAULT_HOST_REGEX) -> str:
    host = str(name).strip()
    if not host:
        raise ValidationError("host id is required")
    if not re.fullmatch(pattern, host):
        raise ValidationError(f"invalid host id: {name!r}")
    return host


def merge_never_ban(*groups: Iterable[str] | None) -> list[str]:
    seen: set[str] = set()
    merged: list[str] = []
    for group in groups:
        if not group:
            continue
        for item in group:
            text = str(item).strip()
            if text and text not in seen:
                seen.add(text)
                merged.append(text)
    if not merged:
        merged.extend(DEFAULT_NEVER_BAN)
    return merged


def resolve_hub_addresses(hub_url: str) -> list[str]:
    """Resolve the hub hostname to IP addresses for never_ban protection."""
    parsed = urlparse(hub_url)
    host = parsed.hostname
    if not host:
        return []
    found: list[str] = []
    try:
        found.append(normalize_ip(host))
        return found
    except ValidationError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    seen: set[str] = set()
    for info in infos:
        raw = info[4][0]
        try:
            ip = normalize_ip(raw)
        except ValidationError:
            continue
        if ip not in seen:
            seen.add(ip)
            found.append(ip)
    return found
