"""Keys, certificates and software signatures.

Reads X.509 certificates and CSRs, PEM/DER/OpenSSH keys, OpenPGP keys and
signatures, SSH signatures (git commit signing), minisign, Sigstore/cosign
bundles, PKCS#7 blocks, signed JAR/APK archives and Authenticode-signed
Windows executables, and reports the algorithms protecting them.

Private-key bytes are parsed only to learn the algorithm and are never echoed.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import io
import json
import os
import re
import struct
import warnings
import zipfile
from typing import Iterator, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs7

from ..algorithms import OPENPGP_ALGS, OPENPGP_HASHES, classify_ssh_key, get, make_finding
from ..models import Finding, Severity, Status, Usage

SCANNER = "artifact"
U = Usage

# DSA is deprecated in cryptography 51 and will eventually be removed; keep
# recognising DSA keys for as long as the classes exist, without the warning.
try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
        _DSA_TYPES: tuple = (_dsa.DSAPublicKey, _dsa.DSAPrivateKey)
except Exception:  # pragma: no cover - future cryptography without DSA
    _DSA_TYPES = ()

ARTIFACT_EXTS = {
    ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".p7b", ".p7c", ".p7s", ".asc",
    ".gpg", ".pgp", ".sig", ".minisig", ".sigstore", ".jar", ".apk", ".aar", ".war", ".ear",
    ".exe", ".dll", ".sys", ".efi", ".rpm", ".deb", ".udeb", ".pdf", ".dsc", ".changes",
    ".attestation", ".provenance", ".qsig",
}
ARTIFACT_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                  "inrelease", "release.gpg"}
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024

# NIST IR 8547: quantum-vulnerable public-key algorithms are deprecated after
# 2030 and disallowed after 2035.
DEPRECATED_AFTER = dt.datetime(2031, 1, 1, tzinfo=dt.timezone.utc)
DISALLOWED_AFTER = dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc)

_OID_ALGS = {
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "ML-DSA"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "ML-DSA"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "ML-DSA"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "ML-KEM"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "ML-KEM"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "ML-KEM"),
}
for _n in range(20, 32):  # id-slh-dsa-*
    _OID_ALGS[f"2.16.840.1.101.3.4.3.{_n}"] = ("SLH-DSA", "SLH-DSA")


def is_artifact(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in ARTIFACT_NAMES or re.match(r"ssh_host_\w+_key(\.pub)?$", name):
        return True
    if name.endswith(".sigstore.json") or name.endswith(".bundle"):
        return True
    return os.path.splitext(name)[1] in ARTIFACT_EXTS


# --------------------------------------------------------------------------- #
# Keys
# --------------------------------------------------------------------------- #

def describe_key(key) -> tuple[str, str, int]:
    """(algorithm id, human description, key bits) for a cryptography key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        bits = key.key_size
        return ("RSA-WEAK" if bits < 2048 else "RSA", f"RSA-{bits}", bits)
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return ("ECDSA", f"ECDSA {key.curve.name}", key.curve.key_size)
    if _DSA_TYPES and isinstance(key, _DSA_TYPES):
        return ("DSA", f"DSA-{key.key_size}", key.key_size)
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return ("ED25519", "Ed25519", 256)
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return ("ED448", "Ed448", 456)
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return ("X25519", "X25519", 256)
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return ("X448", "X448", 448)
    name = type(key).__name__
    m = re.match(r"(MLDSA|MLKEM|SLHDSA)(\w*?)(?:Public|Private)Key", name)
    if m:
        family = {"MLDSA": "ML-DSA", "MLKEM": "ML-KEM", "SLHDSA": "SLH-DSA"}[m.group(1)]
        return (family, f"{family}-{m.group(2)}".rstrip("-"), 0)
    return ("UNKNOWN", name, 0)


def _key_finding(key, target: str, what: str, line: int = 0) -> list[Finding]:
    alg, desc, bits = describe_key(key)
    if alg == "UNKNOWN":
        return []
    usage = U.KEY_MATERIAL
    return [make_finding(alg, usage, rule_id="QS-KEY", target=target, line=line,
                         title=f"{what}: {desc}", detail=f"{what} uses {desc}.", scanner=SCANNER,
                         metadata={"key_algorithm": desc, "key_bits": bits})]


# --------------------------------------------------------------------------- #
# X.509
# --------------------------------------------------------------------------- #

def _name(n: x509.Name) -> str:
    try:
        cn = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return str(cn[0].value) if cn else n.rfc4514_string()
    except Exception:  # malformed names should not abort a scan
        return "?"


def _not_after(cert: x509.Certificate) -> dt.datetime:
    try:
        return cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        return cert.not_valid_after.replace(tzinfo=dt.timezone.utc)


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception:
        return False


def _cert_key(cert) -> tuple[str, str, int]:
    try:
        return describe_key(cert.public_key())
    except Exception:
        oid = getattr(getattr(cert, "public_key_algorithm_oid", None), "dotted_string", "")
        if oid in _OID_ALGS:
            desc, alg = _OID_ALGS[oid]
            return (alg, desc, 0)
        return ("UNKNOWN", oid or "unknown", 0)


def _cert_sig(cert) -> tuple[str, str]:
    """(algorithm id, description) of the issuer's signature on this certificate."""
    oid = cert.signature_algorithm_oid
    dotted = oid.dotted_string
    if dotted in _OID_ALGS:
        desc, alg = _OID_ALGS[dotted]
        return alg, desc
    name = (getattr(oid, "_name", "") or dotted).lower()
    for token, alg in (("rsa", "RSA"), ("ecdsa", "ECDSA"), ("dsa", "DSA"), ("ed25519", "ED25519"),
                       ("ed448", "ED448")):
        if token in name:
            return alg, getattr(oid, "_name", dotted)
    return "UNKNOWN", getattr(oid, "_name", dotted)


def analyze_certificate(cert: x509.Certificate, target: str, *, usage: Usage = U.CERTIFICATE,
                        role: str = "Certificate", line: int = 0) -> list[Finding]:
    """Quantum-readiness findings for one X.509 certificate."""
    out: list[Finding] = []
    key_alg, key_desc, bits = _cert_key(cert)
    sig_alg, sig_desc = _cert_sig(cert)
    not_after = _not_after(cert)
    ca = _is_ca(cert)
    subject = _name(cert.subject)
    meta = {
        "subject": subject, "issuer": _name(cert.issuer),
        "not_after": not_after.date().isoformat(), "key_algorithm": key_desc, "key_bits": bits,
        "signature_algorithm": sig_desc, "is_ca": ca,
        "self_signed": cert.subject == cert.issuer,
    }
    alg = get(key_alg)
    kind = "CA certificate" if ca else role

    if alg.status == Status.VULNERABLE:
        # Authentication cannot be attacked retroactively, so the question is
        # whether this certificate will still be trusted when the algorithm
        # is retired.
        if not_after >= DISALLOWED_AFTER:
            sev = Severity.HIGH
            when = (f"It is valid until {not_after.date()}, past the 2035 date after which "
                    "NIST IR 8547 disallows this algorithm.")
        elif not_after >= DEPRECATED_AFTER or ca or usage == U.CODE_SIGNING:
            sev = Severity.MEDIUM
            when = (f"It is valid until {not_after.date()}"
                    + (", past the 2030 deprecation date in NIST IR 8547." if
                       not_after >= DEPRECATED_AFTER else "."))
        else:
            sev = Severity.LOW
            when = (f"It expires {not_after.date()}, before the 2030 deprecation date, so it "
                    "only needs replacing on its normal renewal cycle.")
        out.append(make_finding(
            key_alg, usage, rule_id="QS-CERT-KEY", target=target, line=line, severity=sev,
            title=f"{kind} for {subject}: {key_desc} key, signed with {sig_desc}",
            detail=f"{kind} `{subject}` has a {key_desc} public key. {when}",
            scanner=SCANNER, metadata=meta,
            fix="Track ML-DSA certificate availability from your CA (or issue ML-DSA / composite "
                "certificates from a private CA) and keep lifetimes short so the switch is a "
                "renewal, not a migration." if usage == U.CERTIFICATE else ""))
    elif alg.status == Status.BROKEN:
        out.append(make_finding(
            key_alg, usage, rule_id="QS-CERT-KEY-WEAK", target=target, line=line,
            title=f"{kind} for {subject}: {key_desc} key",
            detail=f"{kind} `{subject}` has a {key_desc} public key.", scanner=SCANNER,
            metadata=meta))
    elif alg.status.is_safe:
        detail = f"{kind} `{subject}` has a {key_desc} public key."
        if get(sig_alg).status == Status.VULNERABLE:
            detail += f" Its issuer still signs with {sig_desc}, so the chain is not yet quantum-safe."
        out.append(make_finding(
            key_alg, usage, rule_id="QS-CERT-KEY-PQ", target=target, line=line,
            title=f"{kind} for {subject}: {key_desc} key", detail=detail, scanner=SCANNER,
            metadata=meta))

    try:
        digest = (cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "").lower()
    except Exception:
        digest = ""
    if digest in ("md5", "sha1") and not meta["self_signed"]:
        out.append(make_finding(
            digest.upper(), U.CERTIFICATE, rule_id="QS-CERT-HASH", target=target, line=line,
            severity=Severity.HIGH, title=f"{kind} for {subject} is signed with {digest.upper()}",
            detail=f"Signature algorithm {sig_desc}.", scanner=SCANNER, metadata=meta,
            fix="Reissue with SHA-256 or better."))
    return out


# --------------------------------------------------------------------------- #
# OpenSSH formats
# --------------------------------------------------------------------------- #

def _ssh_string(buf: bytes, pos: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, pos)
    if n > len(buf) - pos - 4:
        raise ValueError("truncated SSH string")
    return buf[pos + 4:pos + 4 + n], pos + 4 + n


def ssh_blob_info(blob: bytes) -> tuple[str, int]:
    """(key type, RSA modulus bits or 0) from an SSH public-key blob."""
    ktype, pos = _ssh_string(blob, 0)
    name = ktype.decode("ascii", "replace")
    bits = 0
    if name == "ssh-rsa":
        _e, pos = _ssh_string(blob, pos)
        n, _ = _ssh_string(blob, pos)
        bits = len(n.lstrip(b"\x00")) * 8
    return name, bits


def _ssh_finding(name: str, bits: int, target: str, what: str, usage: Usage,
                 line: int = 0) -> list[Finding]:
    alg = classify_ssh_key(name)
    if alg == "UNKNOWN":
        return []
    if alg == "RSA" and 0 < bits < 2048:
        alg = "RSA-WEAK"
    desc = f"{name}" + (f" ({bits}-bit)" if bits else "")
    return [make_finding(alg, usage, rule_id="QS-SSH-KEY", target=target, line=line,
                         title=f"{what}: {desc}", detail=f"{what} is {desc}.", scanner=SCANNER,
                         metadata={"key_algorithm": name, "key_bits": bits})]


_SSH_PUB_LINE = re.compile(
    rb"((?:sk-)?(?:ssh-[a-z0-9-]+|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?)\s+(AAAA[0-9A-Za-z+/=]+)")


def _scan_ssh_public(data: bytes, target: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    base = os.path.basename(target).lower()
    what = {"authorized_keys": "Authorized SSH key", "known_hosts": "Known SSH host key"}.get(
        base, "SSH host key" if base.startswith("ssh_host_") else "SSH public key")
    for lineno, raw in enumerate(data.splitlines(), 1):
        m = _SSH_PUB_LINE.search(raw)
        if not m:
            continue
        name, bits = m.group(1).decode(), 0
        try:
            name2, bits = ssh_blob_info(base64.b64decode(m.group(2) + b"=" * (-len(m.group(2)) % 4)))
            name = name2 or name
        except (ValueError, binascii.Error, struct.error):
            pass
        if (name, bits) in seen and base == "known_hosts":
            continue
        seen.add((name, bits))
        out.extend(_ssh_finding(name, bits, target, what, U.SIGNATURE, lineno))
    return out


def _openssh_private(body: bytes, target: str) -> list[Finding]:
    magic = b"openssh-key-v1\x00"
    if not body.startswith(magic):
        return []
    pos = len(magic)
    for _ in range(3):  # cipher, kdf, kdf options
        _, pos = _ssh_string(body, pos)
    pos += 4  # number of keys
    blob, _ = _ssh_string(body, pos)
    name, bits = ssh_blob_info(blob)
    return _ssh_finding(name, bits, target, "OpenSSH private key", U.KEY_MATERIAL)


def _ssh_signature(body: bytes, target: str) -> list[Finding]:
    if not body.startswith(b"SSHSIG"):
        return []
    blob, pos = _ssh_string(body, 10)
    namespace, _ = _ssh_string(body, pos)
    name, bits = ssh_blob_info(blob)
    out = _ssh_finding(name, bits, target, "SSH signature", U.CODE_SIGNING)
    for f in out:
        f.metadata["namespace"] = namespace.decode("ascii", "replace")
    return out


# --------------------------------------------------------------------------- #
# OpenPGP
# --------------------------------------------------------------------------- #

def _pgp_packets(data: bytes) -> Iterator[tuple[int, bytes]]:
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if not b & 0x80:
            return
        i += 1
        if b & 0x40:  # new format
            tag = b & 0x3F
            if i >= n:
                return
            first = data[i]
            if first < 192:
                ln, i = first, i + 1
            elif first < 224:
                if i + 1 >= n:
                    return
                ln, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
            elif first == 255:
                ln, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
            else:  # partial body: the header of the first chunk is all we need
                yield tag, data[i + 1:i + 1 + (1 << (first & 0x1F))]
                return
        else:  # old format
            tag, lt = (b >> 2) & 0x0F, b & 0x03
            if lt == 0:
                ln, i = data[i] if i < n else 0, i + 1
            elif lt == 1:
                ln, i = int.from_bytes(data[i:i + 2], "big"), i + 2
            elif lt == 2:
                ln, i = int.from_bytes(data[i:i + 4], "big"), i + 4
            else:
                ln = n - i
        yield tag, data[i:i + ln]
        i += ln


def _dearmor(text: bytes) -> Optional[bytes]:
    # A clearsigned document (InRelease, .dsc, .changes) carries its signature
    # in a SIGNATURE block after the text; that block is what we want.
    m = re.search(rb"-----BEGIN PGP SIGNATURE-----\r?\n(.*?)-----END PGP", text, re.S) \
        if b"-----BEGIN PGP SIGNED MESSAGE-----" in text else None
    m = m or re.search(rb"-----BEGIN PGP (?!SIGNED MESSAGE)[A-Z ]+-----\r?\n(.*?)-----END PGP",
                       text, re.S)
    if not m:
        return None
    block = m.group(1)
    # armor headers end at the first blank line
    parts = re.split(rb"\r?\n\r?\n", block, maxsplit=1)
    body = parts[1] if len(parts) == 2 else parts[0]
    lines = [l.strip() for l in body.splitlines() if l.strip() and not l.startswith(b"=")]
    try:
        return base64.b64decode(b"".join(lines))
    except (ValueError, binascii.Error):
        return None


def scan_openpgp(data: bytes, target: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple] = set()

    def emit(alg_no: int, what: str, usage: Usage, extra: str = "", bits: int = 0) -> None:
        if alg_no not in OPENPGP_ALGS:
            return
        desc, alg = OPENPGP_ALGS[alg_no]
        if alg == "RSA" and 0 < bits < 2048:
            alg = "RSA-WEAK"
        label = desc + (f"-{bits}" if bits else "")
        if (what, label, extra) in seen:
            return
        seen.add((what, label, extra))
        out.append(make_finding(
            alg, usage, rule_id="QS-PGP", target=target, title=f"{what}: {label}{extra}",
            detail=f"{what} uses {label}.", scanner=SCANNER,
            metadata={"openpgp_algorithm": alg_no, "key_bits": bits},
            fix="GnuPG 2.5+ and RFC 9580 implementations can generate ML-KEM + X25519 "
                "encryption subkeys and (per draft-ietf-openpgp-pqc) ML-DSA / SLH-DSA signing "
                "keys; add those alongside the existing key." if get(alg).status ==
                Status.VULNERABLE else ""))

    for tag, body in _pgp_packets(data):
        if len(body) < 6:
            continue
        if tag in (6, 14, 5, 7):  # public / secret (sub)keys
            ver = body[0]
            off = 7 if ver in (2, 3) else 5
            if off >= len(body):
                continue
            algo = body[off]
            bits = 0
            if algo in (1, 2, 3):
                mpi = off + 1 + (4 if ver == 6 else 0)
                bits = int.from_bytes(body[mpi:mpi + 2], "big")
            kem = get(OPENPGP_ALGS.get(algo, ("", "UNKNOWN"))[1]).kind in ("kem", "hybrid-kem") \
                or algo in (2, 16)
            what = "OpenPGP " + ("subkey" if tag in (14, 7) else "key")
            emit(algo, what, U.ENCRYPTION if kem else U.SIGNATURE, bits=bits)
        elif tag == 2:  # signature
            ver = body[0]
            if ver in (4, 5, 6):
                sigtype, algo, digest = body[1], body[2], body[3]
            elif ver == 3 and len(body) > 16:
                sigtype, algo, digest = body[2], body[15], body[16]
            else:
                continue
            if sigtype in (0x00, 0x01):  # signature over a document / file
                emit(algo, "OpenPGP signature", U.CODE_SIGNING)
                if OPENPGP_HASHES.get(digest) in ("MD5", "SHA1"):
                    out.append(make_finding(
                        OPENPGP_HASHES[digest], U.CODE_SIGNING, rule_id="QS-PGP-HASH",
                        target=target, severity=Severity.HIGH, scanner=SCANNER,
                        title=f"OpenPGP signature uses {OPENPGP_HASHES[digest]}"))
        elif tag == 1 and body[0] == 3 and len(body) > 9:  # PKESK v3
            emit(body[9], "OpenPGP encrypted message", U.ENCRYPTION)
    return out


# --------------------------------------------------------------------------- #
# PKCS#7, archives, executables, Sigstore
# --------------------------------------------------------------------------- #

def _signer_certs(certs: list, target: str, role: str) -> list[Finding]:
    leaves = [c for c in certs if not _is_ca(c)] or certs
    out: list[Finding] = []
    seen: set[str] = set()
    for cert in leaves:
        fp = cert.subject.rfc4514_string()
        if fp in seen:
            continue
        seen.add(fp)
        out.extend(analyze_certificate(cert, target, usage=U.CODE_SIGNING, role=role))
    return out


def _pkcs7(der: bytes, target: str, role: str) -> list[Finding]:
    try:
        certs = pkcs7.load_der_pkcs7_certificates(der)
    except Exception:
        return []
    return _signer_certs(list(certs), target, role)


# APK Signature Scheme block ids
_APK_SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def _lp(buf: bytes, pos: int) -> tuple[bytes, int]:
    """A uint32-length-prefixed slice of ``buf`` (APK signing block encoding)."""
    if pos + 4 > len(buf):
        raise ValueError("truncated length prefix")
    (n,) = struct.unpack_from("<I", buf, pos)
    if n > len(buf) - pos - 4:
        raise ValueError("length prefix runs past the buffer")
    return buf[pos + 4:pos + 4 + n], pos + 4 + n


def _lp_items(buf: bytes) -> list[bytes]:
    items, pos = [], 0
    while pos < len(buf):
        item, pos = _lp(buf, pos)
        items.append(item)
    return items


def apk_signing_certificates(data: bytes) -> list[tuple[str, bytes]]:
    """(scheme, certificate DER) for each signer in an APK Signing Block (v2 / v3)."""
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 20 > len(data):
        return []
    (cd_offset,) = struct.unpack_from("<I", data, eocd + 16)
    if cd_offset < 32 or cd_offset > len(data) or data[cd_offset - 16:cd_offset] != b"APK Sig Block 42":
        return []
    (size,) = struct.unpack_from("<Q", data, cd_offset - 24)
    start = cd_offset - size - 8
    if start < 0 or size < 24:
        return []
    pairs = data[start + 8:cd_offset - 24]
    out: list[tuple[str, bytes]] = []
    pos = 0
    try:
        while pos + 12 <= len(pairs):
            (length,) = struct.unpack_from("<Q", pairs, pos)
            if length < 4 or length > len(pairs) - pos - 8:
                break
            (block_id,) = struct.unpack_from("<I", pairs, pos + 8)
            value = pairs[pos + 12:pos + 8 + length]
            pos += 8 + length
            scheme = _APK_SCHEMES.get(block_id)
            if not scheme:
                continue
            signers, _ = _lp(value, 0)
            for signer in _lp_items(signers):
                signed_data, _ = _lp(signer, 0)
                _digests, after = _lp(signed_data, 0)
                certificates, _ = _lp(signed_data, after)
                certs = _lp_items(certificates)
                if certs:
                    out.append((scheme, certs[0]))  # the first certificate is the signer's
    except (ValueError, struct.error):
        pass
    return out


def _scan_zip(data: bytes, target: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[bytes] = set()
    for scheme, der in apk_signing_certificates(data):
        if der in seen:
            continue
        seen.add(der)
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception:
            continue
        out.extend(analyze_certificate(cert, target, usage=U.CODE_SIGNING,
                                       role=f"APK {scheme} signing certificate"))
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", info.filename, re.I) \
                        and info.file_size < 1_000_000:
                    out.extend(_pkcs7(zf.read(info), f"{target}!{info.filename}",
                                      "JAR/APK signing certificate"))
    except (zipfile.BadZipFile, RuntimeError, OSError):
        pass
    return out


def _relabel(findings: list[Finding], what: str) -> list[Finding]:
    """Rename generic OpenPGP findings after the container they came from."""
    for f in findings:
        f.title = f.title.replace("OpenPGP signature", what)
        f.message = f.message.replace("OpenPGP signature", what)
        f.usage = U.CODE_SIGNING
    return findings


def _scan_rpm(data: bytes, target: str) -> list[Finding]:
    """Header and payload signatures of an RPM package (OpenPGP packets in the signature header)."""
    if len(data) < 112 or data[96:100] != b"\x8e\xad\xe8\x01":
        return []
    count, store_size = struct.unpack_from(">II", data, 104)
    index, store = 112, 112 + 16 * count
    if count > 4096 or store + store_size > len(data):
        return []
    out: list[Finding] = []
    for i in range(count):
        tag, kind, offset, length = struct.unpack_from(">IIII", data, index + 16 * i)
        # RSAHEADER 268, DSAHEADER 267, PGP 1002, GPG 1005: binary OpenPGP signatures
        if tag in (267, 268, 1002, 1005) and kind == 7 and offset + length <= store_size:
            out.extend(scan_openpgp(data[store + offset:store + offset + length], target))
    unique: dict[str, Finding] = {}
    for f in _relabel(out, "RPM package signature"):
        unique.setdefault(f.title, f)
    return list(unique.values())


def ar_members(data: bytes) -> list[tuple[str, bytes]]:
    """(name, content) of each member of a Unix ``ar`` archive (the .deb container)."""
    if not data.startswith(b"!<arch>\n"):
        return []
    out, pos = [], 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        if header[58:60] != b"`\n":
            break
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            break
        name = header[:16].decode("ascii", "replace").strip().rstrip("/")
        start = pos + 60
        if size < 0 or start + size > len(data):
            break
        out.append((name, data[start:start + size]))
        pos = start + size + (size & 1)
    return out


def _scan_deb(data: bytes, target: str) -> list[Finding]:
    """Embedded ``_gpgorigin`` / ``_gpgbuilder`` signatures of a .deb (debsigs)."""
    out: list[Finding] = []
    for name, content in ar_members(data):
        if name.startswith("_gpg"):
            raw = _dearmor(content) if b"-----BEGIN PGP" in content[:200] else content
            if raw:
                out.extend(_relabel(scan_openpgp(raw, f"{target}!{name}"),
                                    "Debian package signature"))
    return out


_PDF_SIG = re.compile(rb"/ByteRange\s*\[[^\]]*\].{0,4096}?/Contents\s*<([0-9A-Fa-f\s]+)>"
                      rb"|/Contents\s*<([0-9A-Fa-f\s]+)>.{0,4096}?/ByteRange\s*\[", re.S)


def _der_length(blob: bytes) -> int:
    """Total length of the DER element at the start of ``blob`` (0 if malformed)."""
    if len(blob) < 2 or blob[0] != 0x30:
        return 0
    if blob[1] < 0x80:
        return 2 + blob[1]
    n = blob[1] & 0x7F
    if n == 0 or n > 4 or len(blob) < 2 + n:
        return 0
    return 2 + n + int.from_bytes(blob[2:2 + n], "big")


def _scan_pdf(data: bytes, target: str) -> list[Finding]:
    """Digital signatures embedded in a PDF (CMS blobs in signature dictionaries)."""
    out: list[Finding] = []
    seen: set[str] = set()
    for m in _PDF_SIG.finditer(data):
        hexed = re.sub(rb"\s", b"", m.group(1) or m.group(2))
        try:
            blob = bytes.fromhex(hexed.decode("ascii"))
        except ValueError:
            continue
        size = _der_length(blob)  # the slot is zero-padded after the CMS structure
        if not size or size > len(blob):
            continue
        for f in _pkcs7(blob[:size], target, "PDF signing certificate"):
            if f.title not in seen:
                seen.add(f.title)
                out.append(f)
    return out


def _authenticode(data: bytes, target: str) -> list[Finding]:
    try:
        (pe,) = struct.unpack_from("<I", data, 0x3C)
        if data[pe:pe + 4] != b"PE\x00\x00":
            return []
        opt = pe + 24
        (magic,) = struct.unpack_from("<H", data, opt)
        dirs = opt + (96 if magic == 0x10B else 112)
        offset, size = struct.unpack_from("<II", data, dirs + 8 * 4)  # security directory
        if not offset or not size or offset + size > len(data):
            return []
        length, _rev, ctype = struct.unpack_from("<IHH", data, offset)
        if ctype != 2:  # WIN_CERT_TYPE_PKCS_SIGNED_DATA
            return []
        return _pkcs7(data[offset + 8:offset + length], target, "Authenticode signing certificate")
    except struct.error:
        return []


def _sigstore(data: bytes, target: str) -> list[Finding]:
    try:
        doc = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return []
    certs: list = []
    seen_keys: set[str] = set()

    def walk(node, key: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                seen_keys.add(str(k).lower())
                walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and (
                key.lower() in ("rawbytes", "cert", "certificate", "content")
                or key.lower().endswith(("/certificate", "/chain"))):
            for candidate in (node,):
                try:
                    raw = base64.b64decode(candidate, validate=True)
                except (ValueError, binascii.Error):
                    raw = candidate.encode()
                for loader in (x509.load_der_x509_certificate, x509.load_pem_x509_certificate):
                    try:
                        certs.append(loader(raw))
                        break
                    except Exception:
                        continue

    walk(doc)
    cosign = any(k.endswith("cosign/signature") for k in seen_keys)
    pep740 = {"verification_material", "envelope"} <= seen_keys
    role = ("Container image signing certificate (cosign)" if cosign
            else "PyPI attestation certificate" if pep740 else "Sigstore signing certificate")
    found = _signer_certs(certs, target, role)
    if cosign and not found:
        # Key-based cosign signatures carry no certificate; cosign's own keys are ECDSA P-256.
        found.append(make_finding(
            "ECDSA", U.CODE_SIGNING, rule_id="QS-COSIGN-KEY", target=target, confidence="low",
            title="Container image signed with a cosign key (ECDSA P-256 unless a KMS key is used)",
            detail="The manifest holds a cosign signature without a certificate.",
            scanner=SCANNER))
    return found


# --------------------------------------------------------------------------- #
# PEM dispatch
# --------------------------------------------------------------------------- #

_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.S)


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def _scan_pem(data: bytes, target: str) -> list[Finding]:
    out: list[Finding] = []
    for m in _PEM.finditer(data):
        label = m.group(1).decode()
        block = m.group(0)
        line = _line_of(data, m.start())
        try:
            if label.startswith("QGUARD "):
                out.extend(_qguard_block(m.group(2), label, target, line))
            elif label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                out.extend(analyze_certificate(x509.load_pem_x509_certificate(block), target,
                                               line=line))
            elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                csr = x509.load_pem_x509_csr(block)
                out.extend(_key_finding(csr.public_key(), target, "Certificate request", line))
            elif label.endswith("PUBLIC KEY"):
                out.extend(_key_finding(serialization.load_pem_public_key(block), target,
                                        "Public key", line))
            elif label == "OPENSSH PRIVATE KEY":
                out.extend(_openssh_private(base64.b64decode(m.group(2)), target))
            elif label == "SSH SIGNATURE":
                out.extend(_ssh_signature(base64.b64decode(m.group(2)), target))
            elif label in ("PKCS7", "CMS"):
                out.extend(_pkcs7(base64.b64decode(m.group(2)), target, "PKCS#7 certificate"))
            elif label.endswith("PRIVATE KEY"):
                out.extend(_private_pem(block, label, target, line))
        except Exception:
            # Unparseable block: fall back to what the label itself tells us.
            out.extend(_label_only(label, target, line))
    return out


def _qguard_block(body: bytes, label: str, target: str, line: int) -> list[Finding]:
    """Keys and signatures written by qguard itself (see qguard.wrap.keys / filesig)."""
    from ..algorithms import lookup

    m = re.search(rb"^Algorithm:[ \t]*(.+?)\s*$", body, re.M)
    if not m:
        return []
    name = m.group(1).decode("ascii", "replace")
    alg = "XWING" if name == "X-Wing" else "COMPOSITE-SIG" if name.startswith("Ed25519+") else None
    if alg is None:
        hit = lookup(name) or lookup(name.split("-")[0])
        alg = hit.id if hit else None
    if alg is None:
        return []
    what = "signature" if "SIGNATURE" in label else label.replace("QGUARD ", "").lower()
    usage = U.CODE_SIGNING if "SIGNATURE" in label else U.KEY_MATERIAL
    return [make_finding(alg, usage, rule_id="QS-QGUARD-KEY", target=target, line=line,
                         title=f"qguard {what}: {name}", detail=f"{name} {what}.",
                         scanner=SCANNER, metadata={"key_algorithm": name})]


def _private_pem(block: bytes, label: str, target: str, line: int) -> list[Finding]:
    try:
        key = serialization.load_pem_private_key(block, password=None)
        return _key_finding(key, target, "Private key", line)
    except Exception:
        return _label_only(label, target, line)


def _label_only(label: str, target: str, line: int) -> list[Finding]:
    alg = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA",
           "RSA PUBLIC KEY": "RSA"}.get(label)
    if not alg:
        return []
    return [make_finding(alg, U.KEY_MATERIAL, rule_id="QS-KEY", target=target, line=line,
                         title=f"{label.title()} ({get(alg).name})",
                         detail="Key is encrypted or unparseable; algorithm taken from the PEM label.",
                         scanner=SCANNER, confidence="medium")]


# --------------------------------------------------------------------------- #

def scan_artifact(path: str, data: bytes) -> list[Finding]:
    """Inspect one key / certificate / signature file."""
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    head = data[:64]

    if head.startswith(b"MZ"):
        return _authenticode(data, path)
    if head.startswith(b"PK\x03\x04"):
        return _scan_zip(data, path)
    if head.startswith(b"\xed\xab\xee\xdb"):
        return _scan_rpm(data, path)
    if head.startswith(b"!<arch>\n"):
        return _scan_deb(data, path)
    if head.startswith(b"%PDF-"):
        return _scan_pdf(data, path)
    if b"-----BEGIN PGP " in data[:4096]:
        raw = _dearmor(data)
        return scan_openpgp(raw, path) if raw else []
    if b"-----BEGIN " in data:
        found = _scan_pem(data, path)
        if found:
            return found
    if head.lstrip().startswith(b"untrusted comment:"):
        return [make_finding("ED25519", U.CODE_SIGNING, rule_id="QS-MINISIGN", target=path,
                             title="minisign / signify signature: Ed25519",
                             detail="minisign and signify signatures are Ed25519.",
                             scanner=SCANNER)]
    if head.lstrip()[:1] == b"{":
        found = _sigstore(data, path)
        if found:
            return found
    if _SSH_PUB_LINE.search(data[:65536]):
        return _scan_ssh_public(data, path)

    # Binary DER / OpenPGP
    if ext in (".der", ".crt", ".cer", ".p7b", ".p7c", ".p7s", ".key", ".csr", ".sig", ".gpg",
               ".pgp", ".rsa", ".dsa", ".ec", ""):
        try:
            return analyze_certificate(x509.load_der_x509_certificate(data), path)
        except Exception:
            pass
        found = _pkcs7(data, path, "PKCS#7 signing certificate")
        if found:
            return found
        for loader, what in ((serialization.load_der_public_key, "Public key"),
                             (lambda d: serialization.load_der_private_key(d, None), "Private key")):
            try:
                return _key_finding(loader(data), path, what)
            except Exception:
                continue
        if head and head[0] & 0x80:
            return scan_openpgp(data, path)
    return []
