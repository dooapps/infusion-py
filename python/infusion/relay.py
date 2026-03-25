"""RelayClient — async HTTP client for Tisane-Relay."""

from __future__ import annotations

from typing import Any

import httpx

from .exceptions import RelayConnectionError, RelayRejectedError
from .types import RelayEvent


class RelayClient:
    """Async HTTP client for the Tisane-Relay ``/relay/*`` endpoints.

    Typical usage::

        async with RelayClient("https://relay.example.com") as relay:
            inserted = await relay.push([event1, event2])

    Or without context manager (call :meth:`close` manually)::

        relay = RelayClient(url)
        await relay.push_one(event)
        await relay.close()
    """

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 10.0,
        peer_token: str | None = None,
        distillery_api_key: str | None = None,
    ) -> None:
        """
        Args:
            url: Base URL of the Tisane-Relay server (e.g. ``"https://relay.example.com"``).
            timeout: HTTP request timeout in seconds.
            peer_token: Optional ``X-Peer-Token`` for scoped endpoints (``/relay/errors``, etc.).
            distillery_api_key: Optional API key for ``/distillery/*`` endpoints.
        """
        self._url = url.rstrip("/")
        self._peer_token = peer_token
        self._distillery_key = distillery_api_key
        self._client = httpx.AsyncClient(timeout=timeout)

    # ── Event push/pull ───────────────────────────────────────────────────────

    async def push(self, events: list[RelayEvent]) -> int:
        """Push a batch of signed events.

        Args:
            events: List of :class:`~infusion.types.RelayEvent` objects.

        Returns:
            Number of events inserted.

        Raises:
            :exc:`~infusion.exceptions.RelayConnectionError`: Network failure.
            :exc:`~infusion.exceptions.RelayRejectedError`: 4xx/5xx from the relay.
        """
        payload = [e.to_dict() for e in events]
        resp = await self._post("/relay/push", payload)
        return resp.get("inserted", len(events))

    async def push_one(self, event: RelayEvent) -> int:
        """Push a single event. Convenience wrapper around :meth:`push`."""
        return await self.push([event])

    async def pull(
        self,
        *,
        since: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Fetch events from the relay ledger.

        Args:
            since: Server sequence cursor to page from.
            limit: Max events to return (default 100).

        Returns:
            ``{"events": [...], "next_cursor": int}``
        """
        return await self._get("/relay/pull", {"since": since, "limit": limit})

    async def pull_errors(
        self,
        *,
        since: int = 0,
        limit: int = 100,
        owner_unit_ref: str | None = None,
        source: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Fetch ``signal.error`` events (requires ``peer_token``).

        Returns:
            ``{"events": [...], "next_cursor": int}``
        """
        params: dict[str, Any] = {"since": since, "limit": limit}
        if owner_unit_ref:
            params["owner_unit_ref"] = owner_unit_ref
        if source:
            params["source"] = source
        if severity:
            params["severity"] = severity
        if status:
            params["status"] = status
        return await self._get("/relay/errors", params, peer_auth=True)

    # ── Distillery ────────────────────────────────────────────────────────────

    async def rank_from_events(
        self,
        *,
        surface: str | None = None,
        account_id: str | None = None,
        channel: str | None = None,
        since_hours: int = 24,
        limit: int = 1000,
    ) -> dict[str, Any]:
        """Rank candidates aggregated from relay events via the Distillery."""
        body: dict[str, Any] = {"since_hours": since_hours, "limit": limit}
        if surface:
            body["surface"] = surface
        if account_id:
            body["account_id"] = account_id
        if channel:
            body["channel"] = channel
        return await self._post("/distillery/rank-from-events", body, distillery_auth=True)

    async def distribute_from_events(
        self,
        *,
        surface: str | None = None,
        slot_count: int = 10,
        max_per_author: int = 3,
        max_per_channel: int = 5,
        since_hours: int = 24,
        limit: int = 1000,
    ) -> dict[str, Any]:
        """Distribute content slots from relay events via the Distillery."""
        body: dict[str, Any] = {
            "slot_count": slot_count,
            "max_per_author": max_per_author,
            "max_per_channel": max_per_channel,
            "since_hours": since_hours,
            "limit": limit,
        }
        if surface:
            body["surface"] = surface
        return await self._post("/distillery/distribute-from-events", body, distillery_auth=True)

    # ── Health ────────────────────────────────────────────────────────────────

    async def health(self) -> bool:
        """Return True if the relay is reachable and healthy."""
        try:
            resp = await self._client.get(f"{self._url}/health")
            return resp.status_code == 200
        except httpx.RequestError:
            return False

    # ── Internal ──────────────────────────────────────────────────────────────

    def _headers(
        self,
        *,
        peer_auth: bool = False,
        distillery_auth: bool = False,
    ) -> dict[str, str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if peer_auth and self._peer_token:
            headers["X-Peer-Token"] = self._peer_token
        if distillery_auth and self._distillery_key:
            headers["X-Distillery-Key"] = self._distillery_key
        return headers

    async def _post(
        self,
        path: str,
        body: Any,
        *,
        peer_auth: bool = False,
        distillery_auth: bool = False,
    ) -> dict[str, Any]:
        try:
            resp = await self._client.post(
                f"{self._url}{path}",
                json=body,
                headers=self._headers(peer_auth=peer_auth, distillery_auth=distillery_auth),
            )
        except httpx.RequestError as exc:
            raise RelayConnectionError(str(exc)) from exc
        if not resp.is_success:
            raise RelayRejectedError(resp.status_code, resp.text)
        return resp.json()

    async def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        peer_auth: bool = False,
    ) -> dict[str, Any]:
        try:
            resp = await self._client.get(
                f"{self._url}{path}",
                params=params,
                headers=self._headers(peer_auth=peer_auth),
            )
        except httpx.RequestError as exc:
            raise RelayConnectionError(str(exc)) from exc
        if not resp.is_success:
            raise RelayRejectedError(resp.status_code, resp.text)
        return resp.json()

    # ── Context manager ───────────────────────────────────────────────────────

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    async def __aenter__(self) -> "RelayClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()
