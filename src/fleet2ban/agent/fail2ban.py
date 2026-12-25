"""fail2ban-client wrapper used by banprop to apply and inspect local bans."""

from __future__ import annotations

import logging
import re
import subprocess
from typing import Protocol

logger = logging.getLogger("banprop.fail2ban")

BANNED_LINE = re.compile(r"Banned IP list:\s*(.*)$", re.IGNORECASE)
JAIL_LINE = re.compile(r"Jail list:\s*(.*)$", re.IGNORECASE)


class Fail2banClient(Protocol):
    def banip(self, jail: str, ip: str) -> None: ...
    def unbanip(self, jail: str, ip: str) -> None: ...
    def list_jails(self) -> list[str]: ...
    def banned_ips(self, jail: str) -> list[str]: ...


class SubprocessFail2ban:
    def __init__(self, binary: str = "fail2ban-client", timeout: float = 15.0) -> None:
        self.binary = binary
        self.timeout = timeout

    def _run(self, args: list[str]) -> str:
        cmd = [self.binary, *args]
        try:
            completed = subprocess.run(
                cmd,
                check=True,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"fail2ban client not found: {self.binary}") from exc
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or exc.stdout or "").strip()
            raise RuntimeError(f"{' '.join(cmd)} failed: {stderr}") from exc
        return completed.stdout or ""

    def banip(self, jail: str, ip: str) -> None:
        self._run(["set", jail, "banip", ip])

    def unbanip(self, jail: str, ip: str) -> None:
        try:
            self._run(["set", jail, "unbanip", ip])
        except RuntimeError as exc:
            # Already unbanned / unknown IP is not fatal during reconciliation.
            message = str(exc).lower()
            if "not banned" in message or "is not banned" in message:
                logger.debug("unban skipped; %s not banned in %s", ip, jail)
                return
            raise

    def list_jails(self) -> list[str]:
        output = self._run(["status"])
        for line in output.splitlines():
            match = JAIL_LINE.search(line)
            if match:
                raw = match.group(1).strip()
                if not raw:
                    return []
                return [item.strip() for item in raw.split(",") if item.strip()]
        return []

    def banned_ips(self, jail: str) -> list[str]:
        output = self._run(["status", jail])
        for line in output.splitlines():
            match = BANNED_LINE.search(line)
            if match:
                raw = match.group(1).strip()
                if not raw:
                    return []
                return [item.strip() for item in raw.split() if item.strip()]
        return []
