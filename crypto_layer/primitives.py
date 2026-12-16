from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass, asdict
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

from crypto_layer.modes import CryptoMode

KEM_VARIANTS = {
    "ML-KEM-512": ML_KEM_512,
    "ML-KEM-768": ML_KEM_768,
    "ML-KEM-1024": ML_KEM_1024,
}


@dataclass(frozen=True)
class CryptoMetrics:
    """Empirical computation and communication measurements for one transaction."""

    mode: str
    suite: str
    keygen_ms: float
    encaps_or_agree_ms: float
    decaps_or_agree_ms: float
    aead_encrypt_ms: float
    aead_decrypt_ms: float
    total_crypto_ms: float
    public_key_bytes: int
    handshake_payload_bytes: int
    aead_payload_bytes: int
    total_comm_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WrappedPayload:
    """Encrypted banking payload and handshake artifacts produced by a CryptoProvider."""

    mode: CryptoMode
    aad: bytes
    nonce: bytes
    ciphertext: bytes
    handshake_artifacts: dict[str, bytes]
    metrics: CryptoMetrics


def _canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(data)).hexdigest()


class GovernanceSigner:
    """Ed25519 authority keypair used to sign agility policies and fallback tickets."""

    def __init__(self, private_key: ed25519.Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @property
    def public_key_b64(self) -> str:
        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def sign_dict(self, payload: dict[str, Any]) -> str:
        sig = self._private_key.sign(_canonical_json(payload))
        return base64.b64encode(sig).decode("ascii")

    def verify_dict(self, payload: dict[str, Any], signature_b64: str) -> bool:
        try:
            sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
            self._public_key.verify(sig, _canonical_json(payload))
            return True
        except Exception:
            return False


def _derive_session_key(
    shared_secrets: list[bytes],
    mode: CryptoMode,
    policy_version: int,
) -> bytes:
    """Combine classical/PQC shared secrets via domain-separated HKDF-SHA256."""
    combined_ikm = b"".join(shared_secrets)
    info = f"bfsi-pqc-agility|mode={mode.value}|v={policy_version}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    )
    return hkdf.derive(combined_ikm)


def _x25519_keygen() -> tuple[x25519.X25519PrivateKey, bytes]:
    priv = x25519.X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub_bytes


def execute_protected_exchange(
    mode: CryptoMode,
    payload: dict[str, Any],
    policy_version: int,
    client_x25519_pub_bytes: bytes | None = None,
    kem_variant: str = "ML-KEM-768",
) -> tuple[dict[str, Any], WrappedPayload]:
    """
    Execute a full key exchange + AES-256-GCM payload protection roundtrip
    for CLASSICAL (X25519), HYBRID (X25519 + ML-KEM), or PQC (ML-KEM).

    Returns (decrypted_payload, WrappedPayload with empirical timing & byte metrics).
    """
    if kem_variant not in KEM_VARIANTS:
        raise ValueError(f"Unsupported ML-KEM variant: {kem_variant!r}")
    kem = KEM_VARIANTS[kem_variant]

    aad = f"{mode.value}|v{policy_version}|{kem_variant}".encode("utf-8")
    plaintext = _canonical_json(payload)

    # 1. Server / Receiver key generation
    t0 = time.perf_counter_ns()
    server_x_priv: x25519.X25519PrivateKey | None = None
    server_x_pub = b""
    mlkem_ek = b""
    mlkem_dk = b""

    if mode in (CryptoMode.CLASSICAL, CryptoMode.HYBRID):
        server_x_priv, server_x_pub = _x25519_keygen()
    if mode in (CryptoMode.HYBRID, CryptoMode.PQC):
        mlkem_ek, mlkem_dk = kem.keygen()
    t1 = time.perf_counter_ns()

    # 2. Client / Sender encapsulation / key agreement
    client_x_priv: x25519.X25519PrivateKey | None = None
    client_x_pub = b""
    mlkem_ct = b""
    client_secrets: list[bytes] = []

    if mode in (CryptoMode.CLASSICAL, CryptoMode.HYBRID):
        if client_x25519_pub_bytes is not None:
            # Server cannot derive client's private key, so when an external client
            # only passes a public key without ciphertext, fall back to a fresh
            # ephemeral sender keypair bound to the session.
            _ = x25519.X25519PublicKey.from_public_bytes(client_x25519_pub_bytes)
        client_x_priv, client_x_pub = _x25519_keygen()
        client_secrets.append(
            client_x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(server_x_pub))
        )
    if mode in (CryptoMode.HYBRID, CryptoMode.PQC):
        mlkem_shared_c, mlkem_ct = kem.encaps(mlkem_ek)
        client_secrets.append(mlkem_shared_c)

    client_aes_key = _derive_session_key(client_secrets, mode, policy_version)
    t2 = time.perf_counter_ns()

    # 3. Authenticated encryption of transaction payload
    nonce = os.urandom(12)
    ciphertext = AESGCM(client_aes_key).encrypt(nonce, plaintext, aad)
    t3 = time.perf_counter_ns()

    # 4. Server / Receiver decapsulation / key agreement
    server_secrets: list[bytes] = []
    if mode in (CryptoMode.CLASSICAL, CryptoMode.HYBRID):
        assert server_x_priv is not None
        server_secrets.append(
            server_x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(client_x_pub))
        )
    if mode in (CryptoMode.HYBRID, CryptoMode.PQC):
        server_secrets.append(kem.decaps(mlkem_dk, mlkem_ct))

    server_aes_key = _derive_session_key(server_secrets, mode, policy_version)
    t4 = time.perf_counter_ns()

    # 5. Authenticated decryption & verification
    decrypted_bytes = AESGCM(server_aes_key).decrypt(nonce, ciphertext, aad)
    decrypted_payload = json.loads(decrypted_bytes.decode("utf-8"))
    t5 = time.perf_counter_ns()

    public_key_bytes = len(server_x_pub) + len(mlkem_ek)
    handshake_payload_bytes = len(client_x_pub) + len(mlkem_ct)
    aead_payload_bytes = len(nonce) + len(ciphertext)
    total_comm_bytes = public_key_bytes + handshake_payload_bytes + aead_payload_bytes

    keygen_ms = (t1 - t0) / 1_000_000.0
    encaps_ms = (t2 - t1) / 1_000_000.0
    aead_enc_ms = (t3 - t2) / 1_000_000.0
    decaps_ms = (t4 - t3) / 1_000_000.0
    aead_dec_ms = (t5 - t4) / 1_000_000.0
    total_crypto_ms = (t5 - t0) / 1_000_000.0

    metrics = CryptoMetrics(
        mode=mode.value,
        suite=mode.suite_name,
        keygen_ms=round(keygen_ms, 4),
        encaps_or_agree_ms=round(encaps_ms, 4),
        decaps_or_agree_ms=round(decaps_ms, 4),
        aead_encrypt_ms=round(aead_enc_ms, 4),
        aead_decrypt_ms=round(aead_dec_ms, 4),
        total_crypto_ms=round(total_crypto_ms, 4),
        public_key_bytes=public_key_bytes,
        handshake_payload_bytes=handshake_payload_bytes,
        aead_payload_bytes=aead_payload_bytes,
        total_comm_bytes=total_comm_bytes,
    )

    wrapped = WrappedPayload(
        mode=mode,
        aad=aad,
        nonce=nonce,
        ciphertext=ciphertext,
        handshake_artifacts={
            "server_x25519_pub": server_x_pub,
            "client_x25519_pub": client_x_pub,
            "mlkem_ek": mlkem_ek,
            "mlkem_ct": mlkem_ct,
        },
        metrics=metrics,
    )
    return decrypted_payload, wrapped
