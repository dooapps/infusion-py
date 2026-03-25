"""InfusionVault — high-level Python wrapper around the native extension."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import _infusion as _core
from .types import VerifyResult

if TYPE_CHECKING:
    pass


class InfusionVault:
    """Cryptographic vault for the Infusion protocol.

    Provides:
    - Frame-based authenticated encryption (ChaCha20-Poly1305 / AES-256-GCM)
    - Ed25519 signing and verification
    - BIP-39 key derivation
    - HKDF-based key derivation
    - Blind index computation for searchable encryption

    Example::

        vault, phrase = InfusionVault.generate()
        print("Save this mnemonic:", phrase)

        frame, cid = vault.seal(b"secret data")
        plaintext = vault.open(frame)

        # Restore from mnemonic later
        vault2 = InfusionVault.from_mnemonic(phrase)
        assert vault2.open(frame) == b"secret data"
    """

    def __init__(self, _inner: _core.InfusionVault) -> None:
        self._v = _inner

    # ── Constructors ──────────────────────────────────────────────────────────

    @classmethod
    def from_mnemonic(cls, phrase: str) -> "InfusionVault":
        """Restore a vault from a BIP-39 mnemonic phrase.

        Args:
            phrase: 12- or 24-word BIP-39 mnemonic.

        Raises:
            ValueError: If the mnemonic is invalid.
        """
        return cls(_core.InfusionVault.from_mnemonic(phrase))

    @classmethod
    def generate(cls) -> tuple["InfusionVault", str]:
        """Generate a new vault with a fresh 12-word BIP-39 mnemonic.

        Returns:
            (vault, mnemonic_phrase) — store the phrase securely.
        """
        inner, phrase = _core.InfusionVault.generate()
        return cls(inner), phrase

    # ── Seal / Open ───────────────────────────────────────────────────────────

    def seal(
        self,
        plaintext: bytes,
        *,
        policy_id: bytes = b"",
        meta: bytes = b"{}",
        alg: str = "chacha20",
        prev_cid: bytes | None = None,
    ) -> tuple[bytes, bytes]:
        """Encrypt and sign plaintext.

        Args:
            plaintext: Data to encrypt.
            policy_id: Optional policy identifier.
            meta: Optional JSON metadata bytes.
            alg: Cipher algorithm — "chacha20" (default) or "aesgcm".
            prev_cid: 32-byte CID of the previous frame for chaining.

        Returns:
            (frame_bytes, cid_bytes) — the sealed Wire v1 frame and its BLAKE3 CID.
        """
        return self._v.seal(plaintext, policy_id, meta, alg, prev_cid)

    def open(self, frame_bytes: bytes, *, cap_token: bytes | None = None) -> bytes:
        """Decrypt and verify a frame.

        Args:
            frame_bytes: Sealed Wire v1 frame produced by :meth:`seal`.
            cap_token: Optional capability token (for access-controlled frames).

        Returns:
            Plaintext bytes.

        Raises:
            RuntimeError: If the signature is invalid or decryption fails.
        """
        return bytes(self._v.open(frame_bytes, cap_token))

    def verify_frame(self, frame_bytes: bytes) -> VerifyResult:
        """Verify a frame's signature without decrypting.

        Returns:
            :class:`VerifyResult` with ``ok``, ``cid``, and optional ``reason``.
        """
        r = self._v.verify_frame(frame_bytes)
        return VerifyResult(ok=r.ok, cid=bytes(r.cid), reason=r.reason)

    # ── Ed25519 signing ───────────────────────────────────────────────────────

    def sign(self, msg: bytes) -> bytes:
        """Sign arbitrary bytes with this vault's Ed25519 key.

        Returns:
            64-byte Ed25519 signature.
        """
        return bytes(self._v.sign(msg))

    # ── Key derivation ────────────────────────────────────────────────────────

    def derive_key(self, context: bytes) -> bytes:
        """Derive a 32-byte sub-key using HKDF-SHA256.

        Args:
            context: Domain-separation context bytes.

        Returns:
            32-byte derived key.
        """
        return bytes(self._v.derive_key(context))

    def blind_index(self, term: str) -> bytes:
        """Compute a deterministic blind index (HMAC-SHA256) for *term*.

        Used for searchable encryption: the same term always produces the
        same output for the same vault, but is opaque without the vault key.

        Returns:
            32-byte HMAC digest.
        """
        return bytes(self._v.blind_index(term))

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def author_pub_hex(self) -> str:
        """Hex-encoded 32-byte Ed25519 public key (author identity)."""
        return self._v.author_pub_hex

    @property
    def owner_pub_hex(self) -> str:
        """Hex-encoded 32-byte Ed25519 public key (owner identity)."""
        return self._v.owner_pub_hex

    @property
    def author_pub_bytes(self) -> bytes:
        """Raw 32-byte Ed25519 public key."""
        return bytes(self._v.author_pub_bytes)

    def __repr__(self) -> str:
        return f"InfusionVault(author={self.author_pub_hex[:16]}...)"
