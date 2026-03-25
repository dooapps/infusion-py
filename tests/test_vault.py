"""Tests for InfusionVault — seal/open, signing, key derivation."""

import pytest
from infusion import InfusionVault, cid, verify_signature, mnemonic_generate, mnemonic_validate


class TestMnemonic:
    def test_generate_12_words(self):
        phrase = mnemonic_generate(12)
        assert len(phrase.split()) == 12
        assert mnemonic_validate(phrase)

    def test_generate_24_words(self):
        phrase = mnemonic_generate(24)
        assert len(phrase.split()) == 24

    def test_invalid_word_count(self):
        with pytest.raises((ValueError, RuntimeError)):
            mnemonic_generate(15)

    def test_validate_invalid(self):
        assert mnemonic_validate("not a valid mnemonic at all") is False


class TestVaultCreate:
    def test_generate_returns_vault_and_phrase(self):
        vault, phrase = InfusionVault.generate()
        assert isinstance(vault, InfusionVault)
        assert len(phrase.split()) == 12

    def test_from_mnemonic_deterministic(self):
        phrase = mnemonic_generate()
        v1 = InfusionVault.from_mnemonic(phrase)
        v2 = InfusionVault.from_mnemonic(phrase)
        assert v1.author_pub_hex == v2.author_pub_hex

    def test_different_mnemonics_different_keys(self):
        v1, _ = InfusionVault.generate()
        v2, _ = InfusionVault.generate()
        assert v1.author_pub_hex != v2.author_pub_hex

    def test_invalid_mnemonic(self):
        with pytest.raises((ValueError, RuntimeError)):
            InfusionVault.from_mnemonic("invalid mnemonic here this is bad")

    def test_author_pub_hex_length(self):
        v, _ = InfusionVault.generate()
        assert len(v.author_pub_hex) == 64

    def test_author_pub_bytes_length(self):
        v, _ = InfusionVault.generate()
        assert len(v.author_pub_bytes) == 32


class TestSealOpen:
    def test_roundtrip(self):
        vault, _ = InfusionVault.generate()
        plaintext = b"hello infusion"
        frame, cid_bytes = vault.seal(plaintext)
        assert vault.open(frame) == plaintext

    def test_cid_is_32_bytes(self):
        vault, _ = InfusionVault.generate()
        _, cid_bytes = vault.seal(b"data")
        assert len(cid_bytes) == 32

    def test_same_plaintext_different_frames(self):
        # Nonce is random → frames differ
        vault, _ = InfusionVault.generate()
        frame1, _ = vault.seal(b"same data")
        frame2, _ = vault.seal(b"same data")
        assert frame1 != frame2

    def test_with_policy_and_meta(self):
        vault, _ = InfusionVault.generate()
        pt = b"policy-protected content"
        frame, _ = vault.seal(pt, policy_id=b"pol:read", meta=b'{"owner":"alice"}')
        assert vault.open(frame) == pt

    def test_aesgcm_roundtrip(self):
        vault, _ = InfusionVault.generate()
        pt = b"aes-gcm content"
        frame, _ = vault.seal(pt, alg="aesgcm")
        assert vault.open(frame) == pt

    def test_wrong_vault_cannot_open(self):
        v1, _ = InfusionVault.generate()
        v2, _ = InfusionVault.generate()
        frame, _ = v1.seal(b"secret")
        with pytest.raises(RuntimeError):
            v2.open(frame)

    def test_empty_plaintext(self):
        vault, _ = InfusionVault.generate()
        frame, _ = vault.seal(b"")
        assert vault.open(frame) == b""

    def test_large_plaintext(self):
        vault, _ = InfusionVault.generate()
        pt = b"x" * 100_000
        frame, _ = vault.seal(pt)
        assert vault.open(frame) == pt

    def test_restore_and_open(self):
        vault, phrase = InfusionVault.generate()
        frame, _ = vault.seal(b"persistent data")
        restored = InfusionVault.from_mnemonic(phrase)
        assert restored.open(frame) == b"persistent data"


class TestVerifyFrame:
    def test_valid_frame(self):
        vault, _ = InfusionVault.generate()
        frame, expected_cid = vault.seal(b"verify me")
        result = vault.verify_frame(frame)
        assert result.ok is True
        assert result.cid == expected_cid
        assert result.reason is None

    def test_tampered_frame_fails(self):
        vault, _ = InfusionVault.generate()
        frame, _ = vault.seal(b"tamper test")
        # Flip a byte in the ciphertext region (after header)
        tampered = bytearray(frame)
        tampered[100] ^= 0xFF
        result = vault.verify_frame(bytes(tampered))
        assert result.ok is False

    def test_cid_hex(self):
        vault, _ = InfusionVault.generate()
        frame, cid_bytes = vault.seal(b"cid test")
        result = vault.verify_frame(frame)
        assert result.cid_hex == cid_bytes.hex()


class TestSigning:
    def test_sign_and_verify(self):
        vault, _ = InfusionVault.generate()
        msg = b"message to sign"
        sig = vault.sign(msg)
        assert len(sig) == 64
        pub = bytes.fromhex(vault.author_pub_hex)
        assert verify_signature(pub, msg, sig) is True

    def test_wrong_message_fails(self):
        vault, _ = InfusionVault.generate()
        sig = vault.sign(b"correct message")
        pub = bytes.fromhex(vault.author_pub_hex)
        assert verify_signature(pub, b"wrong message", sig) is False

    def test_wrong_key_fails(self):
        v1, _ = InfusionVault.generate()
        v2, _ = InfusionVault.generate()
        msg = b"signed by v1"
        sig = v1.sign(msg)
        pub2 = bytes.fromhex(v2.author_pub_hex)
        assert verify_signature(pub2, msg, sig) is False


class TestKeyDerivation:
    def test_derive_key_32_bytes(self):
        vault, _ = InfusionVault.generate()
        key = vault.derive_key(b"my-context")
        assert len(key) == 32

    def test_derive_key_deterministic(self):
        phrase = mnemonic_generate()
        v1 = InfusionVault.from_mnemonic(phrase)
        v2 = InfusionVault.from_mnemonic(phrase)
        assert v1.derive_key(b"ctx") == v2.derive_key(b"ctx")

    def test_different_contexts_different_keys(self):
        vault, _ = InfusionVault.generate()
        k1 = vault.derive_key(b"context-a")
        k2 = vault.derive_key(b"context-b")
        assert k1 != k2

    def test_blind_index_deterministic(self):
        phrase = mnemonic_generate()
        v1 = InfusionVault.from_mnemonic(phrase)
        v2 = InfusionVault.from_mnemonic(phrase)
        assert v1.blind_index("search term") == v2.blind_index("search term")

    def test_blind_index_different_terms(self):
        vault, _ = InfusionVault.generate()
        assert vault.blind_index("foo") != vault.blind_index("bar")


class TestCid:
    def test_cid_32_bytes(self):
        result = cid(b"hello")
        assert len(result) == 32

    def test_cid_deterministic(self):
        assert cid(b"data") == cid(b"data")

    def test_different_data_different_cid(self):
        assert cid(b"a") != cid(b"b")
