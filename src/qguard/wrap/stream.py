"""Streaming hybrid encryption for files of any size.

Format ``QGS1``::

    b"QGS1" || X-Wing ciphertext (1120 bytes) || chunk_0 || chunk_1 || ...

Each chunk is up to 64 KiB of plaintext sealed with ChaCha20-Poly1305. The
nonce is an 11-byte chunk counter followed by one byte that is 1 only for the
last chunk, so removing, reordering, duplicating or truncating chunks fails
authentication. The key comes from HKDF-SHA256 over the X-Wing shared secret
and is unique to the file.

Decryption never leaves partial plaintext behind: :func:`open_file` writes to a
temporary file and renames it only after the last chunk has authenticated.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import DecryptionError, HybridKEM

MAGIC = b"QGS1"
CHUNK = 64 * 1024
TAG = 16
_INFO = b"qguard stream v1"
_MAX_CHUNKS = 1 << 88  # the 11-byte counter


def _key(shared: bytes, kem_ct: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_INFO + hashlib.sha256(kem_ct).digest()).derive(shared)


def _nonce(counter: int, last: bool) -> bytes:
    if counter >= _MAX_CHUNKS:  # unreachable in practice (2^88 chunks)
        raise OverflowError("stream too long")
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _read_exact(src: BinaryIO, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        part = src.read(n - len(buf))
        if not part:
            break
        buf += part
    return buf


def seal_stream(public_key: bytes, src: BinaryIO, dst: BinaryIO, aad: bytes = b"",
                backend: str = "auto") -> int:
    """Encrypt ``src`` to ``dst`` for an X-Wing public key. Returns bytes written."""
    enc = HybridKEM(backend).encapsulate(public_key)
    aead = ChaCha20Poly1305(_key(enc.shared_secret, enc.ciphertext))
    bound = MAGIC + bytes(aad)
    dst.write(MAGIC + enc.ciphertext)
    written = len(MAGIC) + len(enc.ciphertext)
    counter = 0
    current = _read_exact(src, CHUNK)
    while True:
        following = _read_exact(src, CHUNK)
        last = not following
        sealed = aead.encrypt(_nonce(counter, last), current, bound)
        dst.write(sealed)
        written += len(sealed)
        if last:
            return written
        current, counter = following, counter + 1


def open_stream(secret_key: bytes, src: BinaryIO, dst: BinaryIO, aad: bytes = b"",
                backend: str = "auto") -> int:
    """Decrypt a ``QGS1`` stream. Returns plaintext bytes written.

    Chunks are written to ``dst`` as they authenticate; if a later chunk fails,
    :class:`DecryptionError` is raised and what was written must be discarded.
    Use :func:`open_file` to have that handled for you.
    """
    n = HybridKEM.ciphertext_size
    header = _read_exact(src, len(MAGIC) + n)
    if len(header) != len(MAGIC) + n or header[:4] != MAGIC:
        raise DecryptionError("not a qguard encrypted stream")
    kem_ct = header[4:]
    try:
        shared = HybridKEM(backend).decapsulate(secret_key, kem_ct)
    except ValueError as exc:
        raise DecryptionError("cannot decapsulate with this key") from exc
    aead = ChaCha20Poly1305(_key(shared, kem_ct))
    bound = MAGIC + bytes(aad)
    written = counter = 0
    current = _read_exact(src, CHUNK + TAG)
    if len(current) < TAG:
        raise DecryptionError("encrypted stream is truncated")
    while True:
        following = _read_exact(src, CHUNK + TAG)
        last = not following
        try:
            plain = aead.decrypt(_nonce(counter, last), current, bound)
        except InvalidTag as exc:
            raise DecryptionError("encrypted stream failed authentication "
                                  "(wrong key, corrupted or truncated)") from exc
        dst.write(plain)
        written += len(plain)
        if last:
            return written
        current, counter = following, counter + 1


def seal_file(public_key: bytes, in_path: str, out_path: str, aad: bytes = b"",
              backend: str = "auto") -> int:
    with open(in_path, "rb") as src:
        return _atomic(out_path, lambda dst: seal_stream(public_key, src, dst, aad, backend))


def open_file(secret_key: bytes, in_path: str, out_path: str, aad: bytes = b"",
              backend: str = "auto") -> int:
    with open(in_path, "rb") as src:
        return _atomic(out_path, lambda dst: open_stream(secret_key, src, dst, aad, backend))


def _atomic(out_path: str, write) -> int:
    """Run ``write(file)`` into a temp file beside ``out_path``; rename only on success."""
    directory = os.path.dirname(os.path.abspath(out_path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".qguard-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as dst:
            count = write(dst)
        os.replace(tmp, out_path)
        return count
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
