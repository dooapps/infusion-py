"""EventBuilder — constructs and signs Tisane-Relay events."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4
from typing import Any

from . import _infusion as _core
from .types import EventType, RelayEvent, Severity, ErrorStatus
from .vault import InfusionVault


def _compact_json(payload: dict[str, Any]) -> bytes:
    """Produce compact JSON bytes identical to Rust serde_json Value::to_string()."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _payload_hash(payload: dict[str, Any]) -> str:
    """BLAKE3 hash of compact JSON — matches Tisane-Relay's compute_payload_hash()."""
    return _core.cid(_compact_json(payload)).hex()


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventBuilder:
    """Builds signed events for the Tisane-Relay ``POST /relay/push`` endpoint.

    The relay validates that:
    1. ``signature`` = Ed25519 sign of ``payload_json`` compact bytes
    2. ``payload_hash`` = BLAKE3(``payload_json`` compact bytes) as hex

    Example::

        vault, _ = InfusionVault.generate()
        builder = EventBuilder(vault, author_id="my-service")

        event = builder.asset_processed("asset-uuid", "session-uuid")
        # push via RelayClient
    """

    def __init__(self, vault: InfusionVault, author_id: str) -> None:
        self.vault = vault
        self.author_id = author_id

    # ── Core builder ──────────────────────────────────────────────────────────

    def build(
        self,
        event_type: EventType,
        payload: dict[str, Any],
        *,
        content_id: str | None = None,
        device_id: str | None = None,
        lamport: int = 0,
        occurred_at: str | None = None,
    ) -> RelayEvent:
        """Build and sign a relay event.

        The signature covers the compact JSON representation of *payload*,
        matching the relay's verification logic exactly.

        Args:
            event_type: One of the :class:`~infusion.types.EventType` values.
            payload: Domain payload dict — must satisfy relay schema for the event type.
            content_id: Asset / generation / resource identifier (required for most types).
            device_id: Optional device identifier.
            lamport: Lamport clock value for ordering (optional).
            occurred_at: ISO-8601 UTC timestamp (default: now).

        Returns:
            :class:`~infusion.types.RelayEvent` ready for :meth:`~infusion.relay.RelayClient.push`.
        """
        payload_bytes = _compact_json(payload)
        sig_bytes = self.vault.sign(payload_bytes)

        return RelayEvent(
            event_id=str(uuid4()),
            author_pubkey=self.vault.author_pub_hex,
            signature=sig_bytes.hex(),
            payload_hash=_core.cid(payload_bytes).hex(),
            payload_json=payload,
            event_type=event_type.value,
            occurred_at=occurred_at or _utcnow(),
            author_id=self.author_id,
            content_id=content_id,
            device_id=device_id,
            lamport=lamport,
        )

    # ── Typed event helpers ───────────────────────────────────────────────────

    def asset_processed(
        self,
        asset_id: str,
        session_id: str,
        *,
        extra: dict[str, Any] | None = None,
    ) -> RelayEvent:
        """Emit a ``read.completed`` event when an asset finishes processing."""
        payload: dict[str, Any] = {"content_id": asset_id, "session_id": session_id}
        if extra:
            payload.update(extra)
        return self.build(EventType.READ_COMPLETED, payload, content_id=asset_id)

    def generation_created(
        self,
        generation_id: str,
        *,
        session_id: str,
        template: str,
        source_asset_ids: list[str] | None = None,
    ) -> RelayEvent:
        """Emit a ``derivative.created`` event when AI generates creative content."""
        payload: dict[str, Any] = {
            "content_id": generation_id,
            "template": template,
            "session_id": session_id,
        }
        if source_asset_ids:
            payload["source_assets"] = source_asset_ids
        return self.build(EventType.DERIVATIVE_CREATED, payload, content_id=generation_id)

    def url_cited(
        self,
        asset_id: str,
        *,
        session_id: str,
        source_url: str,
    ) -> RelayEvent:
        """Emit a ``citation.created`` event when a URL is ingested as a source."""
        payload: dict[str, Any] = {
            "content_id": asset_id,
            "source_url": source_url,
            "session_id": session_id,
        }
        return self.build(EventType.CITATION_CREATED, payload, content_id=asset_id)

    def feedback_signal(
        self,
        generation_id: str,
        *,
        session_id: str,
        value: float,
        window_start: str | None = None,
        window_end: str | None = None,
    ) -> RelayEvent:
        """Emit a ``value.snapshot`` event from user feedback (e.g., thumbs up/down).

        Args:
            value: Normalized score (e.g., 1.0 for thumbs up, 0.0 for thumbs down).
        """
        now = _utcnow()
        payload: dict[str, Any] = {
            "content_id": generation_id,
            "value": value,
            "session_id": session_id,
            "window_start": window_start or now,
            "window_end": window_end or now,
        }
        return self.build(EventType.VALUE_SNAPSHOT, payload, content_id=generation_id)

    def pipeline_error(
        self,
        *,
        code: str,
        summary: str,
        source: str,
        owner_unit_ref: str,
        severity: Severity | str = Severity.ERROR,
        status: ErrorStatus | str = ErrorStatus.REPORTED,
        correlation_id: str | None = None,
        subject_ref: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> RelayEvent:
        """Emit a ``signal.error`` event for operational failures.

        This maps to the Tisane error channel spec — use for integration failures,
        auth failures, processing errors, and replication failures.

        Args:
            code: Machine-readable error code (e.g. ``"ENRICHMENT_TIMEOUT"``).
            summary: Human-readable description.
            source: Module path emitting the error (e.g. ``"creativeflow.worker.enrichment"``).
            owner_unit_ref: The session or unit responsible for this error scope.
            severity: One of ``info``, ``warning``, ``error``, ``critical``.
            status: One of ``reported``, ``acknowledged``, ``resolved``.
            correlation_id: Optional trace/correlation ID.
            subject_ref: Optional reference to the affected resource.
            metadata: Optional additional context dict.
        """
        now = _utcnow()
        payload: dict[str, Any] = {
            "signal_id": str(uuid4()),
            "code": code,
            "summary": summary,
            "source": source,
            "owner_unit_ref": owner_unit_ref,
            "severity": severity.value if isinstance(severity, Severity) else severity,
            "status": status.value if isinstance(status, ErrorStatus) else status,
            "occurred_at": now,
        }
        if correlation_id:
            payload["correlation_id"] = correlation_id
        if subject_ref:
            payload["subject_ref"] = subject_ref
        if metadata:
            payload["metadata"] = metadata
        return self.build(EventType.SIGNAL_ERROR, payload)
