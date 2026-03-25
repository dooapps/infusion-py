"""Infusion Python SDK.

Provides cryptographic primitives and a Tisane-Relay client for building
applications on the Infusion protocol.

Quick start::

    from infusion import InfusionVault, EventBuilder, RelayClient

    # Create or restore a vault
    vault, phrase = InfusionVault.generate()

    # Encrypt data
    frame, cid = vault.seal(b"hello world")
    assert vault.open(frame) == b"hello world"

    # Build and sign relay events
    builder = EventBuilder(vault, author_id="my-service")
    event = builder.asset_processed("asset-123", "session-456")

    # Push to Tisane-Relay
    import asyncio
    async def main():
        async with RelayClient("https://relay.example.com") as relay:
            await relay.push_one(event)

    asyncio.run(main())
"""

from . import _infusion as _core

# Re-export low-level functions
from ._infusion import (
    cid,
    derive_pubkey,
    mnemonic_generate,
    mnemonic_validate,
    verify_signature,
)

# High-level classes
from .events import EventBuilder
from .exceptions import (
    CapabilityError,
    InfusionError,
    InvalidMnemonic,
    OpenError,
    RelayConnectionError,
    RelayError,
    RelayRejectedError,
    SealError,
)
from .relay import RelayClient
from .types import (
    ErrorStatus,
    EventType,
    RelayEvent,
    Severity,
    VerifyResult,
)
from .vault import InfusionVault

__version__ = "0.1.0"

__all__ = [
    # Core classes
    "InfusionVault",
    "EventBuilder",
    "RelayClient",
    # Types
    "EventType",
    "Severity",
    "ErrorStatus",
    "RelayEvent",
    "VerifyResult",
    # Exceptions
    "InfusionError",
    "InvalidMnemonic",
    "SealError",
    "OpenError",
    "CapabilityError",
    "RelayError",
    "RelayConnectionError",
    "RelayRejectedError",
    # Low-level functions
    "cid",
    "verify_signature",
    "derive_pubkey",
    "mnemonic_generate",
    "mnemonic_validate",
]
