# infusion-py

Python SDK for the **Infusion cryptographic protocol** — Ed25519 signing, ChaCha20-Poly1305 / AES-256-GCM authenticated encryption, BIP-39 key derivation, and a ready-to-use client for [Tisane-Relay](https://github.com/FinbBerLink/tisane-relay).

Built with [PyO3](https://pyo3.rs/) + [maturin](https://maturin.rs/). The cryptographic core runs in Rust for correctness and performance.

---

## Installation

```bash
pip install infusion-py
```

Pre-compiled wheels are available for Linux (x86_64, aarch64), macOS (Intel + Apple Silicon), and Windows.

---

## Quick Start

### Vault — encrypt and sign

```python
from infusion import InfusionVault

# Generate a new vault (save the mnemonic somewhere safe!)
vault, phrase = InfusionVault.generate()
print("Mnemonic:", phrase)

# Seal (encrypt + sign) arbitrary bytes
frame, cid = vault.seal(b"hello world")
print("CID:", cid.hex())

# Open (verify + decrypt)
plaintext = vault.open(frame)
assert plaintext == b"hello world"

# Restore the vault later from the mnemonic
vault2 = InfusionVault.from_mnemonic(phrase)
assert vault2.open(frame) == b"hello world"
```

### Ed25519 signing

```python
from infusion import InfusionVault, verify_signature

vault, _ = InfusionVault.generate()

sig = vault.sign(b"my message")                     # 64-byte signature
pub = bytes.fromhex(vault.author_pub_hex)           # 32-byte public key

ok = verify_signature(pub, b"my message", sig)      # True
```

### BLAKE3 CID

```python
from infusion import cid

content_id = cid(b"some content")   # 32-byte BLAKE3 hash
print(content_id.hex())
```

### BIP-39 mnemonics

```python
from infusion import mnemonic_generate, mnemonic_validate

phrase = mnemonic_generate(12)      # or 24
assert mnemonic_validate(phrase)
```

---

## Tisane-Relay Integration

### Build and sign events

```python
from infusion import InfusionVault
from infusion.events import EventBuilder

vault = InfusionVault.from_mnemonic("your twelve word mnemonic here ...")
builder = EventBuilder(vault, author_id="creativeflow-service")

# Asset processed
event = builder.asset_processed("asset-uuid", session_id="session-uuid")

# AI generation created
event = builder.generation_created(
    "gen-uuid",
    session_id="session-uuid",
    template="social_copy",
    source_asset_ids=["asset-1", "asset-2"],
)

# URL cited as source
event = builder.url_cited(
    "asset-uuid",
    session_id="session-uuid",
    source_url="https://example.com/article",
)

# User feedback
event = builder.feedback_signal(
    "gen-uuid",
    session_id="session-uuid",
    value=1.0,   # thumbs up
)

# Operational error
event = builder.pipeline_error(
    code="ENRICHMENT_TIMEOUT",
    summary="Gemini Vision timed out after 30s",
    source="creativeflow.worker.ai_enrichment",
    owner_unit_ref="session-uuid",
    severity="error",
    metadata={"asset_id": "asset-uuid", "stage": 3},
)
```

### Push to Tisane-Relay

```python
import asyncio
from infusion import RelayClient

async def main():
    async with RelayClient("https://relay.example.com") as relay:
        # Single event
        await relay.push_one(event)

        # Batch
        await relay.push([event1, event2, event3])

        # Pull events
        result = await relay.pull(since=0, limit=50)

        # Distillery ranking
        ranked = await relay.rank_from_events(since_hours=24)

asyncio.run(main())
```

---

## API Reference

### `InfusionVault`

| Method | Description |
|---|---|
| `InfusionVault.generate()` | Create new vault, returns `(vault, mnemonic)` |
| `InfusionVault.from_mnemonic(phrase)` | Restore vault from BIP-39 phrase |
| `vault.seal(plaintext, *, policy_id, meta, alg, prev_cid)` | Encrypt + sign → `(frame, cid)` |
| `vault.open(frame_bytes, *, cap_token)` | Verify + decrypt → `plaintext` |
| `vault.verify_frame(frame_bytes)` | Verify signature only → `VerifyResult` |
| `vault.sign(msg)` | Raw Ed25519 sign → 64-byte signature |
| `vault.derive_key(context)` | HKDF-SHA256 derivation → 32 bytes |
| `vault.blind_index(term)` | HMAC-SHA256 blind index → 32 bytes |
| `vault.author_pub_hex` | Hex-encoded 32-byte public key |

### `EventBuilder`

| Method | Event type |
|---|---|
| `builder.asset_processed(asset_id, session_id)` | `read.completed` |
| `builder.generation_created(gen_id, *, session_id, template, ...)` | `derivative.created` |
| `builder.url_cited(asset_id, *, session_id, source_url)` | `citation.created` |
| `builder.feedback_signal(gen_id, *, session_id, value)` | `value.snapshot` |
| `builder.pipeline_error(*, code, summary, source, owner_unit_ref, ...)` | `signal.error` |
| `builder.build(event_type, payload, ...)` | Custom event |

### `RelayClient`

| Method | Description |
|---|---|
| `relay.push(events)` | POST `/relay/push` → `int` (inserted count) |
| `relay.push_one(event)` | Convenience single-event push |
| `relay.pull(*, since, limit)` | GET `/relay/pull` |
| `relay.pull_errors(*, owner_unit_ref, ...)` | GET `/relay/errors` (peer-scoped) |
| `relay.rank_from_events(...)` | POST `/distillery/rank-from-events` |
| `relay.distribute_from_events(...)` | POST `/distillery/distribute-from-events` |
| `relay.health()` | GET `/health` → `bool` |

### Low-level functions

```python
from infusion import cid, verify_signature, derive_pubkey, mnemonic_generate, mnemonic_validate
```

---

## Wire Format Compatibility

`InfusionVault.seal()` produces frames in **Infusion Wire v1** format, fully compatible with the Dart `infusion_ffi` library used in Tisane (Flutter). Frames sealed in Python can be opened in Flutter and vice-versa.

```
[ver:1][alg_id:1][kdf_ver:1][flags:1]
[nonce:12][ts:16]
[author_pub:32][owner_pub:32][prev_cid:32]
[policy_id_len:2][meta_len:2][ct_len:4]
[policy_id...][meta...][ciphertext...][tag:16][sig:64]
```

---

## Development

```bash
# Prerequisites: Rust stable, Python 3.10+
pip install maturin ".[dev]"
maturin develop        # compile and install in-place
pytest                 # run tests
cargo clippy           # lint Rust
```

---

## Publishing a new release

```bash
git tag v0.2.0
git push origin v0.2.0
# GitHub Actions builds wheels for all platforms and publishes to PyPI
```

---

## License

MIT
