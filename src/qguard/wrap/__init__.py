# qguard: ignore-file -- X25519 and Ed25519 below are the classical halves of hybrid schemes.
"""Quantum-safe wrappers: one small API over ML-KEM, ML-DSA and liboqs.

    from qguard.wrap import KEM, Signature, HybridKEM, HybridSignature, seal, open_sealed

    # Hybrid public-key encryption (X25519 + ML-KEM-768)
    keys = HybridKEM().keygen()
    blob = seal(keys.public, b"secret")
    assert open_sealed(keys.secret, blob) == b"secret"

    # Post-quantum signatures
    sig = Signature("ML-DSA-65")
    kp = sig.keygen()
    assert sig.verify(kp.public, b"msg", sig.sign(kp.secret, b"msg"))

``HybridKEM`` is X-Wing (draft-connolly-cfrg-xwing-kem) and is checked against
the draft's test vectors. ``HybridSignature`` and ``seal`` use formats defined
in this module (documented on each), not an IETF wire format.
"""

from __future__ import annotations

import hashlib
import os
import ssl
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .backends import BackendUnavailable, available_backends, select_backend

__all__ = [
    "KEM", "Signature", "HybridKEM", "HybridSignature", "KeyPair", "Encapsulation",
    "seal", "open_sealed", "pq_ssl_context", "available_backends", "BackendUnavailable",
    "DecryptionError", "algorithm_kind", "scheme_for",
]


class DecryptionError(ValueError):
    """A sealed message failed authentication or was malformed."""


@dataclass(frozen=True)
class KeyPair:
    public: bytes
    secret: bytes
    algorithm: str
    backend: str

    def __repr__(self) -> str:  # never print secret bytes
        return (f"KeyPair(algorithm={self.algorithm!r}, backend={self.backend!r}, "
                f"public=<{len(self.public)} bytes>, secret=<{len(self.secret)} bytes>)")


@dataclass(frozen=True)
class Encapsulation:
    ciphertext: bytes
    shared_secret: bytes

    def __repr__(self) -> str:
        return f"Encapsulation(ciphertext=<{len(self.ciphertext)} bytes>, shared_secret=<hidden>)"

    def __iter__(self):
        yield self.ciphertext
        yield self.shared_secret


class KEM:
    """A post-quantum key-encapsulation mechanism (default ML-KEM-768, FIPS 203)."""

    def __init__(self, algorithm: str = "ML-KEM-768", backend: str = "auto"):
        self.algorithm = algorithm
        self._backend = select_backend(algorithm, backend, "kem")
        self.backend = self._backend.name

    def keygen(self) -> KeyPair:
        public, secret = self._backend.kem_keygen(self.algorithm)
        return KeyPair(public, secret, self.algorithm, self.backend)

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        ciphertext, shared = self._backend.kem_encaps(self.algorithm, bytes(public_key))
        return Encapsulation(ciphertext, shared)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        return self._backend.kem_decaps(self.algorithm, bytes(secret_key), bytes(ciphertext))


class Signature:
    """A post-quantum signature scheme (default ML-DSA-65, FIPS 204)."""

    def __init__(self, algorithm: str = "ML-DSA-65", backend: str = "auto"):
        self.algorithm = algorithm
        self._backend = select_backend(algorithm, backend, "sig")
        self.backend = self._backend.name

    def keygen(self) -> KeyPair:
        public, secret = self._backend.sig_keygen(self.algorithm)
        return KeyPair(public, secret, self.algorithm, self.backend)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        return self._backend.sig_sign(self.algorithm, bytes(secret_key), bytes(message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        return self._backend.sig_verify(self.algorithm, bytes(public_key), bytes(message),
                                        bytes(signature))


def algorithm_kind(algorithm: str, backend: str = "auto") -> str:
    """``"kem"`` or ``"sig"`` for an algorithm name (including the hybrids)."""
    from .backends import PycaBackend, get_backend

    if algorithm == "X-Wing":
        return "kem"
    if algorithm.startswith("Ed25519+"):
        return "sig"
    if algorithm in PycaBackend._KEMS:
        return "kem"
    if algorithm in PycaBackend._SIGS:
        return "sig"
    if backend == "pyca":
        raise BackendUnavailable(f"pyca backend has no {algorithm}")
    oqs = get_backend("oqs")
    if algorithm in oqs.kem_algorithms():
        return "kem"
    if algorithm in oqs.sig_algorithms():
        return "sig"
    raise BackendUnavailable(f"unknown algorithm {algorithm!r}")


def scheme_for(algorithm: str, backend: str = "auto"):
    """The wrapper object for an algorithm name: KEM, Signature, HybridKEM or HybridSignature."""
    if algorithm == "X-Wing":
        return HybridKEM(backend)
    if algorithm.startswith("Ed25519+"):
        return HybridSignature(algorithm.split("+", 1)[1], backend)
    if algorithm_kind(algorithm, backend) == "kem":
        return KEM(algorithm, backend)
    return Signature(algorithm, backend)


# --------------------------------------------------------------------------- #
# X-Wing: X25519 + ML-KEM-768
# --------------------------------------------------------------------------- #

_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # \.//^\
_MLKEM_PK, _MLKEM_CT = 1184, 1088


class HybridKEM:
    """X-Wing hybrid KEM: secure if either X25519 or ML-KEM-768 holds.

    * public key: 1216 bytes (ML-KEM-768 key || X25519 key)
    * secret key: 32-byte seed
    * ciphertext: 1120 bytes; shared secret: 32 bytes
    """

    algorithm = "X-Wing"
    public_key_size = 1216
    secret_key_size = 32
    ciphertext_size = 1120

    def __init__(self, backend: str = "auto"):
        self._backend = select_backend("ML-KEM-768", backend, "kem")
        self.backend = self._backend.name

    def _expand(self, seed: bytes) -> tuple[bytes, bytes, x25519.X25519PrivateKey, bytes]:
        if len(seed) != 32:
            raise ValueError("X-Wing secret keys are 32-byte seeds")
        expanded = hashlib.shake_256(seed).digest(96)
        pk_m, sk_m = self._backend.kem_keygen("ML-KEM-768", seed=expanded[:64])
        sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:])
        return pk_m, sk_m, sk_x, sk_x.public_key().public_bytes_raw()

    @staticmethod
    def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
        return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()

    def keygen(self, seed: bytes | None = None) -> KeyPair:
        """Generate a key pair, or derive it deterministically from a 32-byte seed."""
        seed = os.urandom(32) if seed is None else bytes(seed)
        pk_m, _sk_m, _sk_x, pk_x = self._expand(seed)
        return KeyPair(pk_m + pk_x, seed, self.algorithm, self.backend)

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        public_key = bytes(public_key)
        if len(public_key) != self.public_key_size:
            raise ValueError(f"X-Wing public keys are {self.public_key_size} bytes")
        pk_m, pk_x = public_key[:_MLKEM_PK], public_key[_MLKEM_PK:]
        eph = x25519.X25519PrivateKey.generate()
        ct_x = eph.public_key().public_bytes_raw()
        ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
        ct_m, ss_m = self._backend.kem_encaps("ML-KEM-768", pk_m)
        return Encapsulation(ct_m + ct_x, self._combine(ss_m, ss_x, ct_x, pk_x))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        ciphertext = bytes(ciphertext)
        if len(ciphertext) != self.ciphertext_size:
            raise ValueError(f"X-Wing ciphertexts are {self.ciphertext_size} bytes")
        _pk_m, sk_m, sk_x, pk_x = self._expand(bytes(secret_key))
        ct_m, ct_x = ciphertext[:_MLKEM_CT], ciphertext[_MLKEM_CT:]
        ss_m = self._backend.kem_decaps("ML-KEM-768", sk_m, ct_m)
        ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        return self._combine(ss_m, ss_x, ct_x, pk_x)


# --------------------------------------------------------------------------- #
# Hybrid signature: Ed25519 + ML-DSA
# --------------------------------------------------------------------------- #

_SIG_DOMAIN = b"qguard hybrid signature v1\x00"


class HybridSignature:
    """Ed25519 + ML-DSA signature; a signature is valid only if **both** verify.

    Format (specific to this library, not the IETF composite-signature encoding):

    * public key = Ed25519 public key (32) || ML-DSA public key
    * secret key = Ed25519 seed (32) || ML-DSA secret key
    * signature  = Ed25519 signature (64) || ML-DSA signature

    Both components sign ``domain || algorithm || 0x00 || message``, so neither
    half can be lifted out and replayed as a stand-alone signature on ``message``.
    """

    def __init__(self, pq_algorithm: str = "ML-DSA-65", backend: str = "auto"):
        self._pq = Signature(pq_algorithm, backend)
        self.algorithm = f"Ed25519+{pq_algorithm}"
        self.backend = self._pq.backend

    def _bound(self, message: bytes) -> bytes:
        return _SIG_DOMAIN + self.algorithm.encode() + b"\x00" + bytes(message)

    def keygen(self) -> KeyPair:
        ed = ed25519.Ed25519PrivateKey.generate()
        pq = self._pq.keygen()
        return KeyPair(ed.public_key().public_bytes_raw() + pq.public,
                       ed.private_bytes_raw() + pq.secret, self.algorithm, self.backend)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        secret_key = bytes(secret_key)
        if len(secret_key) <= 32:
            raise ValueError("malformed hybrid secret key")
        bound = self._bound(message)
        ed_sig = ed25519.Ed25519PrivateKey.from_private_bytes(secret_key[:32]).sign(bound)
        return ed_sig + self._pq.sign(secret_key[32:], bound)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        public_key, signature = bytes(public_key), bytes(signature)
        if len(public_key) <= 32 or len(signature) <= 64:
            return False
        bound = self._bound(message)
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public_key[:32]).verify(
                signature[:64], bound)
        except (InvalidSignature, ValueError):
            return False
        return self._pq.verify(public_key[32:], bound, signature[64:])


# --------------------------------------------------------------------------- #
# Sealed boxes
# --------------------------------------------------------------------------- #

_SEAL_MAGIC = b"QGD1"
_SEAL_INFO = b"qguard seal v1"


def _seal_keys(shared: bytes, kem_ct: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=None,
               info=_SEAL_INFO + hashlib.sha256(kem_ct).digest()).derive(shared)
    return okm[:32], okm[32:]


def seal(public_key: bytes, plaintext: bytes, aad: bytes = b"", backend: str = "auto") -> bytes:
    """Encrypt ``plaintext`` to an X-Wing public key (anonymous sender).

    Output = ``b"QGD1"`` || X-Wing ciphertext (1120) || ChaCha20-Poly1305 ciphertext.
    The AEAD key and nonce come from HKDF-SHA256 over the X-Wing shared secret;
    ``aad`` is authenticated but not stored.
    """
    enc = HybridKEM(backend).encapsulate(public_key)
    key, nonce = _seal_keys(enc.shared_secret, enc.ciphertext)
    body = ChaCha20Poly1305(key).encrypt(nonce, bytes(plaintext), _SEAL_MAGIC + bytes(aad))
    return _SEAL_MAGIC + enc.ciphertext + body


def open_sealed(secret_key: bytes, sealed: bytes, aad: bytes = b"",
                backend: str = "auto") -> bytes:
    """Decrypt a message produced by :func:`seal`. Raises :class:`DecryptionError`."""
    sealed = bytes(sealed)
    n = HybridKEM.ciphertext_size
    if len(sealed) < 4 + n + 16 or sealed[:4] != _SEAL_MAGIC:
        raise DecryptionError("not a qguard sealed message")
    kem_ct, body = sealed[4:4 + n], sealed[4 + n:]
    try:
        shared = HybridKEM(backend).decapsulate(secret_key, kem_ct)
        key, nonce = _seal_keys(shared, kem_ct)
        return ChaCha20Poly1305(key).decrypt(nonce, body, _SEAL_MAGIC + bytes(aad))
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("sealed message failed authentication") from exc


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #

PQ_TLS_GROUPS = "X25519MLKEM768:X25519:secp384r1"


def pq_ssl_context(context: ssl.SSLContext | None = None, strict: bool = False) -> ssl.SSLContext:
    """Return an SSL context that prefers the X25519MLKEM768 hybrid group.

    Needs Python 3.15+ (``SSLContext.set_groups``) linked against OpenSSL 3.5+.
    On older runtimes the context stays classical (TLS 1.2 minimum) unless
    ``strict=True``, which raises :class:`BackendUnavailable` instead.
    The attribute ``context.qguard_pq`` records whether the hybrid group was set.
    """
    ctx = context or ssl.create_default_context()
    applied = False
    setter = getattr(ctx, "set_groups", None)
    if callable(setter):
        try:
            setter(PQ_TLS_GROUPS)
            applied = True
        except (ssl.SSLError, ValueError):
            applied = False
    if not applied and strict:
        raise BackendUnavailable(
            "This Python/OpenSSL cannot negotiate X25519MLKEM768 "
            f"({ssl.OPENSSL_VERSION}); need Python 3.15+ with OpenSSL 3.5+.")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if applied else max(
        ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
    try:
        ctx.qguard_pq = applied  # type: ignore[attr-defined]
    except AttributeError:
        pass
    return ctx
