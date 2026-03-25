"""Infusion SDK exceptions."""


class InfusionError(Exception):
    """Base class for all Infusion errors."""


class InvalidMnemonic(InfusionError):
    """The provided BIP-39 mnemonic is invalid."""


class SealError(InfusionError):
    """Encryption or signing failed during frame seal."""


class OpenError(InfusionError):
    """Decryption or signature verification failed during frame open."""


class CapabilityError(InfusionError):
    """A capability token is required but missing, invalid, or expired."""


class RelayError(Exception):
    """Base class for Tisane-Relay client errors."""


class RelayConnectionError(RelayError):
    """Could not reach the Tisane-Relay server."""


class RelayRejectedError(RelayError):
    """The relay rejected the request (4xx/5xx response)."""

    def __init__(self, status_code: int, body: str) -> None:
        self.status_code = status_code
        self.body = body
        super().__init__(f"relay rejected request [{status_code}]: {body}")
