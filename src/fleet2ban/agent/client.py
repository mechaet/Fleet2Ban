"""HTTP client for talking to banhub."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from fleet2ban import __version__
from fleet2ban.common.config import AgentConfig


class HubError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class HubClient:
    def __init__(self, config: AgentConfig, client: httpx.Client | None = None) -> None:
        self.config = config
        verify: bool | str
        if config.tls_insecure:
            verify = False
        elif config.ca_bundle:
            verify = config.ca_bundle
        else:
            verify = True
        self._owns_client = client is None
        self.client = client or httpx.Client(
            base_url=config.hub_url,
            timeout=config.request_timeout_seconds,
            verify=verify,
            headers={
                "Authorization": f"Bearer {config.token}",
                "User-Agent": f"fleet2ban-banprop/{__version__}",
            },
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self.client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise HubError(f"hub request failed: {exc}") from exc
        if response.status_code >= 400:
            detail = response.text
            try:
                payload = response.json()
                detail = payload.get("detail", detail)
            except Exception:  # noqa: BLE001
                pass
            raise HubError(f"{method} {path} -> {response.status_code}: {detail}", response.status_code)
        if not response.content:
            return None
        return response.json()

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/v1/health")

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/v1/stats")

    def list_bans(self) -> list[dict[str, Any]]:
        payload = self._request("GET", "/v1/bans")
        if isinstance(payload, list):
            return payload
        return list(payload.get("bans") or [])

    def report_ban(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/bans", json=body)

    def unban(self, ip: str, jail: str | None = None) -> dict[str, Any]:
        path = f"/v1/bans/{quote(ip, safe=':.')}"
        params = {"jail": jail} if jail else None
        return self._request("DELETE", path, params=params)

    def heartbeat(self) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/peers",
            json={"host_id": self.config.host_id, "version": __version__},
        )
