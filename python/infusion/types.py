"""Public data types for the Infusion SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EventType(str, Enum):
    """Tisane-Relay event types."""

    SIGNAL_ERROR = "signal.error"
    READ_COMPLETED = "read.completed"
    CITATION_CREATED = "citation.created"
    DERIVATIVE_CREATED = "derivative.created"
    VALUE_SNAPSHOT = "value.snapshot"


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class ErrorStatus(str, Enum):
    REPORTED = "reported"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


@dataclass
class VerifyResult:
    """Result of a frame signature verification."""

    ok: bool
    cid: bytes
    reason: str | None = None

    @property
    def cid_hex(self) -> str:
        return self.cid.hex()


@dataclass
class RelayEvent:
    """A signed event ready to be pushed to Tisane-Relay."""

    event_id: str
    author_pubkey: str          # hex-encoded Ed25519 public key
    signature: str              # hex-encoded 64-byte Ed25519 signature
    payload_hash: str           # hex-encoded BLAKE3 hash of payload_json
    payload_json: dict[str, Any]
    event_type: str             # EventType value
    occurred_at: str            # ISO-8601 UTC timestamp
    author_id: str | None = None
    content_id: str | None = None
    device_id: str | None = None
    lamport: int = 0

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "event_id": self.event_id,
            "author_pubkey": self.author_pubkey,
            "signature": self.signature,
            "payload_hash": self.payload_hash,
            "payload_json": self.payload_json,
            "event_type": self.event_type,
            "occurred_at": self.occurred_at,
            "lamport": self.lamport,
        }
        if self.author_id is not None:
            d["author_id"] = self.author_id
        if self.content_id is not None:
            d["content_id"] = self.content_id
        if self.device_id is not None:
            d["device_id"] = self.device_id
        return d
