"""Detached file signatures.

The signature covers ``b"qguard file signature v1\\x00" || SHA-512(file)``, so a
file of any size is read once and the signature cannot be replayed as a
signature over raw bytes. It is stored as::

    -----BEGIN QGUARD SIGNATURE-----
    Algorithm: Ed25519+ML-DSA-65
    Digest: SHA-512

    <base64>
    -----END QGUARD SIGNATURE-----
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

from . import algorithm_kind, scheme_for
from .keys import PRIVATE, Key, KeyFormatError, _wrap64

_DOMAIN = b"qguard file signature v1\x00"
_PEM = re.compile(
    r"-----BEGIN QGUARD SIGNATURE-----\r?\n(.*?)-----END QGUARD SIGNATURE-----", re.S)


def file_digest(path: str) -> bytes:
    h = hashlib.sha512()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.digest()


def sign_file(key: Key, path: str) -> str:
    """Sign a file with a private signing key. Returns the armoured signature text."""
    if key.kind != PRIVATE:
        raise KeyFormatError("signing needs a private key")
    backend = key.backend or "auto"
    if algorithm_kind(key.algorithm, backend) != "sig":
        raise KeyFormatError(f"{key.algorithm} is a key-encapsulation key, not a signing key")
    signature = scheme_for(key.algorithm, backend).sign(key.data, _DOMAIN + file_digest(path))
    return ("-----BEGIN QGUARD SIGNATURE-----\n"
            f"Algorithm: {key.algorithm}\nDigest: SHA-512\n\n"
            + _wrap64(signature) + "\n-----END QGUARD SIGNATURE-----\n")


def parse_signature(text: str) -> tuple[str, bytes]:
    """(algorithm, signature bytes) from armoured signature text."""
    m = _PEM.search(text)
    if not m:
        raise KeyFormatError("no QGUARD SIGNATURE block found")
    head, sep, body = m.group(1).replace("\r\n", "\n").partition("\n\n")
    headers = dict(re.findall(r"^([A-Za-z-]+):[ \t]*(.*)$", head, re.M))
    if not sep or not headers.get("Algorithm"):
        raise KeyFormatError("signature block has no Algorithm header")
    if headers.get("Digest", "SHA-512") != "SHA-512":
        raise KeyFormatError(f"unsupported digest {headers['Digest']!r}")
    try:
        return headers["Algorithm"].strip(), base64.b64decode("".join(body.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyFormatError("signature block is not valid base64") from exc


def verify_file(key: Key, path: str, signature_text: str) -> bool:
    """True only if the signature is valid for this file under this key."""
    algorithm, signature = parse_signature(signature_text)
    public = key.public_key()
    if algorithm != public.algorithm:
        return False
    if algorithm_kind(algorithm) != "sig":
        return False
    return bool(scheme_for(algorithm).verify(public.data, _DOMAIN + file_digest(path), signature))
