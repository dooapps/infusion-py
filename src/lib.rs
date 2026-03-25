use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use bip39::{Language, Mnemonic};
use blake3;
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hmac::digest::KeyInit as HmacKeyInit;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand::RngCore;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

// ── helpers ──────────────────────────────────────────────────────────────────

fn now_ts_bytes() -> [u8; 16] {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut buf = [0u8; 16];
    buf[..16].copy_from_slice(&ns.to_be_bytes());
    buf
}

fn random_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Derive enc_key + sign_seed from a BIP-39 mnemonic.
fn keys_from_mnemonic(phrase: &str) -> PyResult<([u8; 32], [u8; 32])> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| PyValueError::new_err(format!("invalid mnemonic: {e}")))?;
    let seed = mnemonic.to_seed_normalized("");
    let salt = b"infusion_v1";
    let (_, hk) = Hkdf::<Sha256>::extract(Some(salt), &seed);
    let mut enc_key = [0u8; 32];
    let mut sign_seed = [0u8; 32];
    hk.expand(b"encryption", &mut enc_key)
        .map_err(|_| PyRuntimeError::new_err("kdf expand enc failed"))?;
    hk.expand(b"signing", &mut sign_seed)
        .map_err(|_| PyRuntimeError::new_err("kdf expand sign failed"))?;
    Ok((enc_key, sign_seed))
}

// ── Wire v1 frame ─────────────────────────────────────────────────────────────
// [ver:1][alg_id:1][kdf_ver:1][flags:1]
// [nonce:12][ts:16]
// [author_pub:32][owner_pub:32][prev_cid:32]
// [policy_id_len:2][meta_len:2][ct_len:4]
// [policy_id...][meta...][ciphertext...][tag:16][sig:64]

const ALG_CHACHA20: u8 = 2;
const ALG_AESGCM: u8 = 1;

struct Frame {
    ver: u8,
    alg_id: u8,
    kdf_ver: u8,
    flags: u8,
    nonce: [u8; 12],
    ts: [u8; 16],
    author_pub: [u8; 32],
    owner_pub: [u8; 32],
    prev_cid: [u8; 32],
    policy_id: Vec<u8>,
    meta: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: [u8; 16],
    sig: [u8; 64],
}

fn aad_bytes(f: &Frame, ct_len: u32) -> Vec<u8> {
    let mut aad = vec![f.ver, f.alg_id, f.kdf_ver, f.flags];
    aad.extend_from_slice(&f.nonce);
    aad.extend_from_slice(&f.ts);
    aad.extend_from_slice(&f.author_pub);
    aad.extend_from_slice(&f.owner_pub);
    aad.extend_from_slice(&f.prev_cid);
    aad.extend_from_slice(&(f.policy_id.len() as u16).to_be_bytes());
    aad.extend_from_slice(&(f.meta.len() as u16).to_be_bytes());
    aad.extend_from_slice(&ct_len.to_be_bytes());
    aad.extend_from_slice(&f.policy_id);
    aad.extend_from_slice(&f.meta);
    aad
}

fn serialize_frame(f: &Frame) -> Vec<u8> {
    let mut buf = vec![f.ver, f.alg_id, f.kdf_ver, f.flags];
    buf.extend_from_slice(&f.nonce);
    buf.extend_from_slice(&f.ts);
    buf.extend_from_slice(&f.author_pub);
    buf.extend_from_slice(&f.owner_pub);
    buf.extend_from_slice(&f.prev_cid);
    buf.extend_from_slice(&(f.policy_id.len() as u16).to_be_bytes());
    buf.extend_from_slice(&(f.meta.len() as u16).to_be_bytes());
    buf.extend_from_slice(&(f.ciphertext.len() as u32).to_be_bytes());
    buf.extend_from_slice(&f.policy_id);
    buf.extend_from_slice(&f.meta);
    buf.extend_from_slice(&f.ciphertext);
    buf.extend_from_slice(&f.tag);
    buf.extend_from_slice(&f.sig);
    buf
}

fn deserialize_frame(data: &[u8]) -> PyResult<Frame> {
    let min = 1 + 1 + 1 + 1 + 12 + 16 + 32 + 32 + 32 + 2 + 2 + 4;
    if data.len() < min {
        return Err(PyValueError::new_err("frame too short"));
    }
    let ver = data[0];
    let alg_id = data[1];
    let kdf_ver = data[2];
    let flags = data[3];
    let mut idx = 4usize;

    let nonce: [u8; 12] = data[idx..idx + 12]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad nonce"))?;
    idx += 12;
    let ts: [u8; 16] = data[idx..idx + 16]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad ts"))?;
    idx += 16;
    let author_pub: [u8; 32] = data[idx..idx + 32]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad author_pub"))?;
    idx += 32;
    let owner_pub: [u8; 32] = data[idx..idx + 32]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad owner_pub"))?;
    idx += 32;
    let prev_cid: [u8; 32] = data[idx..idx + 32]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad prev_cid"))?;
    idx += 32;
    let pol_len = u16::from_be_bytes(
        data[idx..idx + 2]
            .try_into()
            .map_err(|_| PyValueError::new_err("bad pol_len"))?,
    ) as usize;
    idx += 2;
    let meta_len = u16::from_be_bytes(
        data[idx..idx + 2]
            .try_into()
            .map_err(|_| PyValueError::new_err("bad meta_len"))?,
    ) as usize;
    idx += 2;
    let ct_len = u32::from_be_bytes(
        data[idx..idx + 4]
            .try_into()
            .map_err(|_| PyValueError::new_err("bad ct_len"))?,
    ) as usize;
    idx += 4;

    if data.len() < idx + pol_len + meta_len + ct_len + 16 + 64 {
        return Err(PyValueError::new_err("frame truncated"));
    }
    let policy_id = data[idx..idx + pol_len].to_vec();
    idx += pol_len;
    let meta = data[idx..idx + meta_len].to_vec();
    idx += meta_len;
    let ciphertext = data[idx..idx + ct_len].to_vec();
    idx += ct_len;
    let tag: [u8; 16] = data[idx..idx + 16]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad tag"))?;
    idx += 16;
    let sig: [u8; 64] = data[idx..idx + 64]
        .try_into()
        .map_err(|_| PyValueError::new_err("bad sig"))?;

    Ok(Frame {
        ver,
        alg_id,
        kdf_ver,
        flags,
        nonce,
        ts,
        author_pub,
        owner_pub,
        prev_cid,
        policy_id,
        meta,
        ciphertext,
        tag,
        sig,
    })
}

fn aead_encrypt(alg_id: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> PyResult<(Vec<u8>, [u8; 16])> {
    match alg_id {
        ALG_CHACHA20 => {
            let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
            let n = Nonce::from_slice(nonce);
            let mut ct = cipher
                .encrypt(n, chacha20poly1305::aead::Payload { msg: pt, aad })
                .map_err(|_| PyRuntimeError::new_err("ChaCha20 encrypt failed"))?;
            // Last 16 bytes are tag
            let tag: [u8; 16] = ct[ct.len() - 16..].try_into().unwrap();
            ct.truncate(ct.len() - 16);
            Ok((ct, tag))
        }
        ALG_AESGCM => {
            let cipher = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key));
            let n = aes_gcm::Nonce::from_slice(nonce);
            let mut ct = cipher
                .encrypt(n, aes_gcm::aead::Payload { msg: pt, aad })
                .map_err(|_| PyRuntimeError::new_err("AES-GCM encrypt failed"))?;
            let tag: [u8; 16] = ct[ct.len() - 16..].try_into().unwrap();
            ct.truncate(ct.len() - 16);
            Ok((ct, tag))
        }
        _ => Err(PyValueError::new_err("unknown alg_id")),
    }
}

fn aead_decrypt(alg_id: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16]) -> PyResult<Vec<u8>> {
    // Re-assemble ct+tag as expected by the AEAD trait
    let mut ct_with_tag = ct.to_vec();
    ct_with_tag.extend_from_slice(tag);
    match alg_id {
        ALG_CHACHA20 => {
            let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
            let n = Nonce::from_slice(nonce);
            cipher
                .decrypt(n, chacha20poly1305::aead::Payload { msg: &ct_with_tag, aad })
                .map_err(|_| PyRuntimeError::new_err("ChaCha20 decrypt failed: tag mismatch or corrupted frame"))
        }
        ALG_AESGCM => {
            let cipher = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key));
            let n = aes_gcm::Nonce::from_slice(nonce);
            cipher
                .decrypt(n, aes_gcm::aead::Payload { msg: &ct_with_tag, aad })
                .map_err(|_| PyRuntimeError::new_err("AES-GCM decrypt failed: tag mismatch or corrupted frame"))
        }
        _ => Err(PyValueError::new_err("unknown alg_id")),
    }
}

// ── VerifyResult ─────────────────────────────────────────────────────────────

#[pyclass(get_all)]
pub struct VerifyResult {
    pub ok: bool,
    pub cid: Vec<u8>,
    pub reason: Option<String>,
}

#[pymethods]
impl VerifyResult {
    fn __repr__(&self) -> String {
        format!("VerifyResult(ok={}, cid={})", self.ok, hex::encode(&self.cid))
    }
}

// ── InfusionVault ─────────────────────────────────────────────────────────────

#[pyclass]
pub struct InfusionVault {
    enc_key: [u8; 32],
    sign_seed: [u8; 32],
    author_pub: [u8; 32],
    owner_pub: [u8; 32],
}

#[pymethods]
impl InfusionVault {
    /// Create a vault from a BIP-39 mnemonic phrase.
    #[staticmethod]
    fn from_mnemonic(phrase: &str) -> PyResult<Self> {
        let (enc_key, sign_seed) = keys_from_mnemonic(phrase)?;
        let sk = SigningKey::from_bytes(&sign_seed);
        let author_pub = sk.verifying_key().to_bytes();
        Ok(Self {
            enc_key,
            sign_seed,
            author_pub,
            owner_pub: author_pub,
        })
    }

    /// Generate a new vault and return (vault, mnemonic_phrase).
    #[staticmethod]
    fn generate(py: Python) -> PyResult<PyObject> {
        let mut entropy = [0u8; 16]; // 12 words
        rand::thread_rng().fill_bytes(&mut entropy);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| PyRuntimeError::new_err(format!("mnemonic generation failed: {e}")))?;
        let phrase = mnemonic.to_string();
        let vault = Self::from_mnemonic(&phrase)?;
        Ok((vault, phrase).into_py(py))
    }

    // ── Seal / Open ────────────────────────────────────────────────────────

    /// Encrypt and sign `plaintext`. Returns (frame_bytes, cid_bytes).
    ///
    /// Args:
    ///     plaintext: Data to encrypt.
    ///     policy_id: Optional policy identifier bytes (default b"").
    ///     meta: Optional metadata bytes, typically JSON (default b"{}").
    ///     alg: "chacha20" (default) or "aesgcm".
    ///     prev_cid: Previous frame CID for chaining (default 32 zero bytes).
    #[pyo3(signature = (plaintext, policy_id=None, meta=None, alg=None, prev_cid=None))]
    fn seal<'py>(
        &self,
        py: Python<'py>,
        plaintext: &[u8],
        policy_id: Option<&[u8]>,
        meta: Option<&[u8]>,
        alg: Option<&str>,
        prev_cid: Option<&[u8]>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let alg_id = match alg.unwrap_or("chacha20") {
            "aesgcm" => ALG_AESGCM,
            _ => ALG_CHACHA20,
        };
        let policy_id = policy_id.unwrap_or(b"").to_vec();
        let meta = meta.unwrap_or(b"{}").to_vec();
        let prev_cid_arr: [u8; 32] = prev_cid
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0u8; 32]);
        let nonce = random_nonce();
        let ts = now_ts_bytes();
        let sk = SigningKey::from_bytes(&self.sign_seed);

        let mut frame = Frame {
            ver: 1,
            alg_id,
            kdf_ver: 1,
            flags: 0,
            nonce,
            ts,
            author_pub: self.author_pub,
            owner_pub: self.owner_pub,
            prev_cid: prev_cid_arr,
            policy_id,
            meta,
            ciphertext: Vec::new(),
            tag: [0u8; 16],
            sig: [0u8; 64],
        };

        let ct_len = plaintext.len() as u32;
        let aad = aad_bytes(&frame, ct_len);
        let (ct, tag) = aead_encrypt(alg_id, &self.enc_key, &nonce, &aad, plaintext)?;
        frame.ciphertext = ct;
        frame.tag = tag;

        // Sign over (AAD || ciphertext || tag)
        let mut to_sign = aad_bytes(&frame, frame.ciphertext.len() as u32);
        to_sign.extend_from_slice(&frame.ciphertext);
        to_sign.extend_from_slice(&frame.tag);
        let sig = sk.sign(&to_sign).to_bytes();
        frame.sig.copy_from_slice(&sig);

        let serialized = serialize_frame(&frame);
        let cid = blake3::hash(&serialized);

        Ok((
            PyBytes::new_bound(py, &serialized),
            PyBytes::new_bound(py, cid.as_bytes()),
        ))
    }

    /// Decrypt and verify a frame. Returns plaintext bytes.
    #[pyo3(signature = (frame_bytes, cap_token=None))]
    fn open<'py>(
        &self,
        py: Python<'py>,
        frame_bytes: &[u8],
        cap_token: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let _ = cap_token; // cap token enforcement left to higher layer
        let frame = deserialize_frame(frame_bytes)?;

        // Verify signature first
        let vk = VerifyingKey::from_bytes(&frame.author_pub)
            .map_err(|_| PyValueError::new_err("invalid author_pub in frame"))?;
        let mut msg = aad_bytes(&frame, frame.ciphertext.len() as u32);
        msg.extend_from_slice(&frame.ciphertext);
        msg.extend_from_slice(&frame.tag);
        let sig = Signature::from_bytes(&frame.sig);
        vk.verify(&msg, &sig)
            .map_err(|_| PyRuntimeError::new_err("frame signature invalid"))?;

        let aad = aad_bytes(&frame, frame.ciphertext.len() as u32);
        let pt = aead_decrypt(frame.alg_id, &self.enc_key, &frame.nonce, &aad, &frame.ciphertext, &frame.tag)?;
        Ok(PyBytes::new_bound(py, &pt))
    }

    /// Verify a frame's signature and return VerifyResult.
    fn verify_frame(&self, frame_bytes: &[u8]) -> PyResult<VerifyResult> {
        let frame = deserialize_frame(frame_bytes)?;
        let vk = VerifyingKey::from_bytes(&frame.author_pub)
            .map_err(|_| PyValueError::new_err("invalid author_pub in frame"))?;
        let mut msg = aad_bytes(&frame, frame.ciphertext.len() as u32);
        msg.extend_from_slice(&frame.ciphertext);
        msg.extend_from_slice(&frame.tag);
        let sig = Signature::from_bytes(&frame.sig);
        let ok = vk.verify(&msg, &sig).is_ok();
        let cid = blake3::hash(&serialize_frame(&frame));
        Ok(VerifyResult {
            ok,
            cid: cid.as_bytes().to_vec(),
            reason: if ok { None } else { Some("signature".to_string()) },
        })
    }

    // ── Raw Ed25519 signing ────────────────────────────────────────────────

    /// Sign arbitrary bytes with this vault's Ed25519 signing key.
    /// Returns 64-byte signature.
    fn sign<'py>(&self, py: Python<'py>, msg: &[u8]) -> Bound<'py, PyBytes> {
        let sk = SigningKey::from_bytes(&self.sign_seed);
        let sig = sk.sign(msg).to_bytes();
        PyBytes::new_bound(py, &sig)
    }

    // ── Key derivation ─────────────────────────────────────────────────────

    /// Derive a 32-byte key using HKDF-SHA256 with the given context bytes.
    fn derive_key<'py>(&self, py: Python<'py>, context: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let hk = Hkdf::<Sha256>::new(None, &self.enc_key);
        let mut okm = [0u8; 32];
        hk.expand(context, &mut okm)
            .map_err(|_| PyRuntimeError::new_err("hkdf expand failed"))?;
        Ok(PyBytes::new_bound(py, &okm))
    }

    /// Compute a blind index (HMAC-SHA256) for deterministic searchable encryption.
    fn blind_index<'py>(&self, py: Python<'py>, term: &str) -> PyResult<Bound<'py, PyBytes>> {
        // Derive a stable index key from enc_key
        let hk = Hkdf::<Sha256>::new(None, &self.enc_key);
        let mut index_key = [0u8; 32];
        hk.expand(b"blind_index", &mut index_key)
            .map_err(|_| PyRuntimeError::new_err("hkdf expand failed"))?;
        let mut mac = <Hmac::<Sha256> as HmacKeyInit>::new_from_slice(&index_key)
            .map_err(|_| PyRuntimeError::new_err("hmac key error"))?;
        mac.update(term.as_bytes());
        let result = mac.finalize().into_bytes();
        Ok(PyBytes::new_bound(py, &result))
    }

    // ── Properties ─────────────────────────────────────────────────────────

    #[getter]
    fn author_pub_hex(&self) -> String {
        hex::encode(self.author_pub)
    }

    #[getter]
    fn owner_pub_hex(&self) -> String {
        hex::encode(self.owner_pub)
    }

    #[getter]
    fn author_pub_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.author_pub)
    }

    fn __repr__(&self) -> String {
        format!("InfusionVault(author={}...)", &hex::encode(self.author_pub)[..16])
    }
}

// ── Module-level functions ────────────────────────────────────────────────────

/// Compute a BLAKE3 CID (32 bytes) for any data.
#[pyfunction]
fn cid<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let hash = blake3::hash(data);
    PyBytes::new_bound(py, hash.as_bytes())
}

/// Verify an Ed25519 signature.
///
/// Args:
///     pubkey: 32-byte Ed25519 public key.
///     msg: The signed message bytes.
///     sig: 64-byte signature.
#[pyfunction]
fn verify_signature(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> PyResult<bool> {
    let pk_bytes: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| PyValueError::new_err("pubkey must be 32 bytes"))?;
    let sig_bytes: [u8; 64] = sig
        .try_into()
        .map_err(|_| PyValueError::new_err("sig must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| PyValueError::new_err(format!("invalid pubkey: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    Ok(vk.verify(msg, &signature).is_ok())
}

/// Derive an Ed25519 public key from a 32-byte signing seed.
#[pyfunction]
fn derive_pubkey<'py>(py: Python<'py>, seed: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let seed_arr: [u8; 32] = seed
        .try_into()
        .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?;
    let sk = SigningKey::from_bytes(&seed_arr);
    Ok(PyBytes::new_bound(py, &sk.verifying_key().to_bytes()))
}

/// Generate a new BIP-39 mnemonic phrase.
///
/// Args:
///     word_count: 12 (default) or 24.
#[pyfunction]
#[pyo3(signature = (word_count=12))]
fn mnemonic_generate(word_count: usize) -> PyResult<String> {
    let entropy_len = match word_count {
        12 => 16,
        24 => 32,
        _ => return Err(PyValueError::new_err("word_count must be 12 or 24")),
    };
    let mut entropy = vec![0u8; entropy_len];
    rand::thread_rng().fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| PyRuntimeError::new_err(format!("mnemonic generation failed: {e}")))?;
    Ok(mnemonic.to_string())
}

/// Validate a BIP-39 mnemonic phrase. Returns True if valid.
#[pyfunction]
fn mnemonic_validate(phrase: &str) -> bool {
    Mnemonic::parse_in_normalized(Language::English, phrase).is_ok()
}

// ── Module registration ───────────────────────────────────────────────────────

#[pymodule]
fn _infusion(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<InfusionVault>()?;
    m.add_class::<VerifyResult>()?;
    m.add_function(wrap_pyfunction!(cid, m)?)?;
    m.add_function(wrap_pyfunction!(verify_signature, m)?)?;
    m.add_function(wrap_pyfunction!(derive_pubkey, m)?)?;
    m.add_function(wrap_pyfunction!(mnemonic_generate, m)?)?;
    m.add_function(wrap_pyfunction!(mnemonic_validate, m)?)?;
    Ok(())
}
