"""Key storage: PEM and JWK encodings for every key the wrappers produce.

PEM (the default) looks like::

    -----BEGIN QGUARD PRIVATE KEY-----
    Algorithm: X-Wing
    Backend: pyca

    <base64>
    -----END QGUARD PRIVATE KEY-----

JWK uses the ``AKP`` key type that JOSE defines for ML-DSA
(``{"kty": "AKP", "alg": "ML-DSA-65", "pub": ..., "priv": ...}``). The same
shape is used for the other algorithms, whose ``alg`` names are not registered
with IANA; treat those JWKs as qguard-specific.

Private keys are written unencrypted with mode 0600. Protect them the way you
protect any other secret (a secrets manager, disk encryption, an HSM).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass
from typing import Optional, Union

PUBLIC, PRIVATE = "public", "private"
_PEM = re.compile(
    r"-----BEGIN QGUARD (PUBLIC|PRIVATE) KEY-----\r?\n(.*?)-----END QGUARD \1 KEY-----", re.S)
_HEADER = re.compile(r"^([A-Za-z-]+):[ \t]*(.*)$")


class KeyFormatError(ValueError):
    """The text is not a key this module can read."""


@dataclass(frozen=True)
class Key:
    algorithm: str
    kind: str  # "public" | "private"
    data: bytes
    backend: str = ""  # which backend made a private key ("pyca" | "oqs"); empty for public
    public: Optional[bytes] = None  # the matching public key, when a private key carries it

    def __post_init__(self) -> None:
        if self.kind not in (PUBLIC, PRIVATE):
            raise KeyFormatError(f"key kind must be 'public' or 'private', not {self.kind!r}")
        if not self.algorithm or not isinstance(self.data, (bytes, bytearray)) or not self.data:
            raise KeyFormatError("a key needs an algorithm name and non-empty key bytes")

    def __repr__(self) -> str:  # never print key bytes
        return (f"Key(algorithm={self.algorithm!r}, kind={self.kind!r}, "
                f"backend={self.backend!r}, <{len(self.data)} bytes>)")

    def public_key(self) -> "Key":
        """The public half. Works for public keys and for private keys that carry it."""
        if self.kind == PUBLIC:
            return self
        if self.public is None:
            raise KeyFormatError("this private key file does not include its public key")
        return Key(self.algorithm, PUBLIC, self.public)


def from_keypair(keypair) -> tuple[Key, Key]:
    """(private Key, public Key) from a :class:`qguard.wrap.KeyPair`."""
    private = Key(keypair.algorithm, PRIVATE, keypair.secret, keypair.backend, keypair.public)
    return private, Key(keypair.algorithm, PUBLIC, keypair.public)


# --------------------------------------------------------------------------- #
# PEM
# --------------------------------------------------------------------------- #

def _wrap64(data: bytes) -> str:
    text = base64.b64encode(data).decode("ascii")
    return "\n".join(text[i:i + 64] for i in range(0, len(text), 64))


def to_pem(key: Key) -> str:
    label = key.kind.upper()
    headers = [f"Algorithm: {key.algorithm}"]
    if key.backend:
        headers.append(f"Backend: {key.backend}")
    if key.kind == PRIVATE and key.public is not None:
        headers.append(f"Public: {base64.b64encode(key.public).decode('ascii')}")
    return (f"-----BEGIN QGUARD {label} KEY-----\n" + "\n".join(headers) + "\n\n"
            + _wrap64(key.data) + f"\n-----END QGUARD {label} KEY-----\n")


def from_pem(text: str) -> Key:
    m = _PEM.search(text)
    if not m:
        raise KeyFormatError("no QGUARD PUBLIC/PRIVATE KEY block found")
    kind = m.group(1).lower()
    head, sep, body = m.group(2).replace("\r\n", "\n").partition("\n\n")
    if not sep:
        raise KeyFormatError("PEM block has no header section")
    headers: dict[str, str] = {}
    for line in head.splitlines():
        hm = _HEADER.match(line.strip())
        if not hm:
            raise KeyFormatError(f"malformed PEM header line: {line[:40]!r}")
        headers[hm.group(1).lower()] = hm.group(2).strip()
    if not headers.get("algorithm"):
        raise KeyFormatError("PEM block has no Algorithm header")
    try:
        data = base64.b64decode("".join(body.split()), validate=True)
        public = base64.b64decode(headers["public"], validate=True) if "public" in headers else None
    except (binascii.Error, ValueError) as exc:
        raise KeyFormatError("PEM block is not valid base64") from exc
    return Key(headers["algorithm"], kind, data, headers.get("backend", ""),
               public if kind == PRIVATE else None)


# --------------------------------------------------------------------------- #
# JWK
# --------------------------------------------------------------------------- #

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise KeyFormatError("JWK member is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise KeyFormatError("JWK member is not base64url") from exc


def to_jwk(key: Key) -> dict:
    jwk = {"kty": "AKP", "alg": key.algorithm}
    if key.kind == PUBLIC:
        jwk["pub"] = _b64u(key.data)
    else:
        if key.public is not None:
            jwk["pub"] = _b64u(key.public)
        jwk["priv"] = _b64u(key.data)
        if key.backend:
            jwk["qguard_backend"] = key.backend
    return jwk


def from_jwk(jwk: Union[dict, str]) -> Key:
    if isinstance(jwk, str):
        try:
            jwk = json.loads(jwk)
        except json.JSONDecodeError as exc:
            raise KeyFormatError("JWK is not valid JSON") from exc
    if not isinstance(jwk, dict) or jwk.get("kty") != "AKP" or not isinstance(jwk.get("alg"), str):
        raise KeyFormatError('not an AKP JWK (need "kty": "AKP" and an "alg")')
    if "priv" in jwk:
        public = _unb64u(jwk["pub"]) if "pub" in jwk else None
        return Key(jwk["alg"], PRIVATE, _unb64u(jwk["priv"]), str(jwk.get("qguard_backend", "")),
                   public)
    if "pub" not in jwk:
        raise KeyFormatError('JWK has neither "pub" nor "priv"')
    return Key(jwk["alg"], PUBLIC, _unb64u(jwk["pub"]))


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #

def dumps(key: Key, fmt: str = "pem") -> str:
    if fmt == "pem":
        return to_pem(key)
    if fmt == "jwk":
        return json.dumps(to_jwk(key), indent=2) + "\n"
    raise KeyFormatError(f"unknown key format {fmt!r}; use 'pem' or 'jwk'")


def loads(text: Union[str, bytes]) -> Key:
    """Read a key from PEM or JWK text, detecting which it is."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KeyFormatError("key file is not text") from exc
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return from_jwk(stripped)
    return from_pem(text)


def load_key(path: str) -> Key:
    with open(path, "rb") as fh:
        return loads(fh.read(1_000_000))


def save_key(key: Key, path: str, fmt: str = "pem", overwrite: bool = False) -> None:
    """Write a key file. Private keys are created with mode 0600."""
    text = dumps(key, fmt)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    mode = 0o600 if key.kind == PRIVATE else 0o644
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise FileExistsError(f"{path} already exists (pass overwrite=True / --force)") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    if key.kind == PRIVATE:
        try:
            os.chmod(path, 0o600)  # also when overwriting a file with looser permissions
        except OSError:
            pass
