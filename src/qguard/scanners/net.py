"""Live endpoint probes: TLS (web, mail, APIs) and SSH (servers, VPS).

The TLS probe does not need a post-quantum TLS stack. For each group it sends
a TLS 1.3 ClientHello that lists only that group and carries an empty
``key_share``. A server that supports the group must answer with a
HelloRetryRequest naming it (RFC 8446 section 4.1.4); a server that does not
answers with a handshake_failure alert. No key material is exchanged.

Only probe hosts you are authorised to test.
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import struct
from typing import Optional
from urllib.parse import urlsplit

from cryptography import x509

from ..algorithms import TLS_GROUPS, make_finding
from ..models import Finding, Severity, Usage
from .artifacts import _ssh_string, analyze_certificate
from .config import report_ssh_kex, report_ssh_sigs

SCANNER = "network"
U = Usage

HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

PROBE_GROUPS = (0x11EC, 0x11EB, 0x11ED, 0x0201, 0x6399)  # PQ / hybrid / draft
CONTROL_GROUP = 0x001D  # x25519: proves the server speaks TLS 1.3 at all

_SIG_ALGS = (0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
             0x0601, 0x0904, 0x0905, 0x0906)


def parse_endpoint(target: str, default_port: int) -> tuple[str, int]:
    """Accept ``host``, ``host:port``, ``[v6]:port`` and URLs."""
    if "://" not in target:
        target = "//" + target
    parts = urlsplit(target)
    host = parts.hostname or ""
    if not host:
        raise ValueError(f"cannot parse endpoint {target!r}")
    return host, parts.port or default_port


def _is_ip(host: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            continue
    return False


def build_client_hello(host: str, group: int, key_share: Optional[bytes] = None,
                       fallback_groups: tuple = ()) -> bytes:
    """TLS 1.3 ClientHello for a probe.

    By default it offers the single named ``group`` with an empty key share.
    With ``key_share`` it carries a real share for ``group`` and may list
    ``fallback_groups`` the server can ask to retry with.
    """
    def ext(etype: int, body: bytes) -> bytes:
        return struct.pack(">HH", etype, len(body)) + body

    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        sni = b"\x00" + struct.pack(">H", len(name)) + name
        exts += ext(0, struct.pack(">H", len(sni)) + sni)
    groups = b"".join(struct.pack(">H", g) for g in (group, *fallback_groups))
    exts += ext(10, struct.pack(">H", len(groups)) + groups)
    sigs = b"".join(struct.pack(">H", s) for s in _SIG_ALGS)
    exts += ext(13, struct.pack(">H", len(sigs)) + sigs)
    exts += ext(43, b"\x02\x03\x04")
    if key_share is None:
        exts += ext(51, b"\x00\x00")
    else:
        entry = struct.pack(">HH", group, len(key_share)) + key_share
        exts += ext(51, struct.pack(">H", len(entry)) + entry)

    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def parse_server_reply(data: bytes) -> tuple[str, Optional[int]]:
    """Interpret the first record of a server's reply to :func:`build_client_hello`.

    Returns ``(verdict, group)`` where verdict is one of ``supported``,
    ``rejected``, ``no-tls13`` or ``unknown``.
    """
    if len(data) < 5:
        return "unknown", None
    rtype = data[0]
    if rtype == 21:  # alert
        desc = data[6] if len(data) > 6 else 0
        return ("no-tls13" if desc == 70 else "rejected"), None
    if rtype != 22 or len(data) < 9 or data[5] != 2:
        return "unknown", None
    p = 9  # record header (5) + handshake header (4)
    try:
        random = data[p + 2:p + 34]
        p += 34
        p += 1 + data[p]  # session id
        p += 3  # cipher suite + compression
        (ext_len,) = struct.unpack_from(">H", data, p)
        p += 2
        end = min(len(data), p + ext_len)
        tls13, group = False, None
        while p + 4 <= end:
            etype, elen = struct.unpack_from(">HH", data, p)
            body = data[p + 4:p + 4 + elen]
            if etype == 43 and body[:2] == b"\x03\x04":
                tls13 = True
            elif etype == 51 and len(body) >= 2:
                group = struct.unpack(">H", body[:2])[0]
            p += 4 + elen
    except (IndexError, struct.error):
        return "unknown", None
    if not tls13:
        return "no-tls13", None
    if group is not None:
        return "supported", group
    return ("unknown" if random == HRR_RANDOM else "rejected"), None


def _recv_record(sock: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 5:
        chunk = sock.recv(5 - len(buf))
        if not chunk:
            return buf
        buf += chunk
    need = 5 + struct.unpack(">H", buf[3:5])[0]
    while len(buf) < need:
        chunk = sock.recv(need - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


class StartTLSError(ConnectionError):
    """The server did not offer, or refused, the STARTTLS upgrade."""


def _read_line(sock: socket.socket, limit: int = 4096) -> str:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limit:
        ch = sock.recv(1)
        if not ch:
            break
        buf += ch
    return buf.decode("ascii", "replace").rstrip("\r\n")


def _smtp_reply(sock: socket.socket) -> tuple[str, list[str]]:
    """Read one (possibly multi-line) SMTP/FTP reply: (code, lines)."""
    lines = []
    for _ in range(64):
        line = _read_line(sock)
        if not line:
            break
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            break
    return (lines[-1][:3] if lines else ""), lines


def _starttls_smtp(sock: socket.socket) -> None:
    code, _ = _smtp_reply(sock)
    if code != "220":
        raise StartTLSError(f"SMTP greeting was {code or 'empty'}")
    sock.sendall(b"EHLO qguard.invalid\r\n")
    code, lines = _smtp_reply(sock)
    if code != "250" or not any("STARTTLS" in line.upper() for line in lines):
        raise StartTLSError("SMTP server does not advertise STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    code, _ = _smtp_reply(sock)
    if code != "220":
        raise StartTLSError(f"SMTP server refused STARTTLS ({code})")


def _starttls_imap(sock: socket.socket) -> None:
    if not _read_line(sock).upper().startswith("* OK"):
        raise StartTLSError("unexpected IMAP greeting")
    sock.sendall(b"a1 STARTTLS\r\n")
    for _ in range(16):
        line = _read_line(sock)
        if line.lower().startswith("a1 "):
            if line.upper().startswith("A1 OK"):
                return
            break
    raise StartTLSError("IMAP server refused STARTTLS")


def _starttls_pop3(sock: socket.socket) -> None:
    if not _read_line(sock).startswith("+OK"):
        raise StartTLSError("unexpected POP3 greeting")
    sock.sendall(b"STLS\r\n")
    if not _read_line(sock).startswith("+OK"):
        raise StartTLSError("POP3 server refused STLS")


def _starttls_ftp(sock: socket.socket) -> None:
    code, _ = _smtp_reply(sock)
    if code != "220":
        raise StartTLSError(f"FTP greeting was {code or 'empty'}")
    sock.sendall(b"AUTH TLS\r\n")
    code, _ = _smtp_reply(sock)
    if code != "234":
        raise StartTLSError(f"FTP server refused AUTH TLS ({code})")


def _starttls_postgres(sock: socket.socket) -> None:
    sock.sendall(struct.pack(">II", 8, 80877103))  # SSLRequest
    if sock.recv(1) != b"S":
        raise StartTLSError("PostgreSQL server does not accept TLS")


# scheme -> (default port, upgrade function)
STARTTLS = {
    "smtp": (25, _starttls_smtp),
    "submission": (587, _starttls_smtp),
    "imap": (143, _starttls_imap),
    "pop3": (110, _starttls_pop3),
    "ftp": (21, _starttls_ftp),
    "postgres": (5432, _starttls_postgres),
    "postgresql": (5432, _starttls_postgres),
}


def _connect(host: str, port: int, timeout: float, starttls: Optional[str]) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    if starttls:
        try:
            STARTTLS[starttls][1](sock)
        except BaseException:
            sock.close()
            raise
    return sock


def probe_tls_group(host: str, port: int, group: int, timeout: float = 8.0,
                    sni: Optional[str] = None, starttls: Optional[str] = None,
                    ) -> tuple[str, Optional[int]]:
    """Ask one server whether it supports one TLS 1.3 key-exchange group."""
    with _connect(host, port, timeout, starttls) as sock:
        sock.sendall(build_client_hello(sni or host, group))
        return parse_server_reply(_recv_record(sock))


def x25519mlkem768_share() -> bytes:
    """A fresh, valid X25519MLKEM768 client key share (ML-KEM-768 key || X25519 key)."""
    from cryptography.hazmat.primitives.asymmetric import x25519

    from ..wrap import KEM

    mlkem_public = KEM("ML-KEM-768").keygen().public
    x_public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    return mlkem_public + x_public


def probe_pq_with_key_share(host: str, port: int, timeout: float = 8.0,
                            sni: Optional[str] = None, starttls: Optional[str] = None,
                            ) -> tuple[str, Optional[int]]:
    """Offer X25519MLKEM768 the way a browser does: with a real key share.

    Some servers never send a HelloRetryRequest *for* a post-quantum group and
    only use it when the client already supplied the share. The reply names
    the group the server chose: X25519MLKEM768, or X25519 via a retry request.
    """
    hello = build_client_hello(sni or host, 0x11EC, key_share=x25519mlkem768_share(),
                               fallback_groups=(CONTROL_GROUP,))
    with _connect(host, port, timeout, starttls) as sock:
        sock.sendall(hello)
        return parse_server_reply(_recv_record(sock))


def _fetch_chain(host: str, port: int, timeout: float,
                 starttls: Optional[str] = None) -> tuple[list, dict]:
    """Complete a normal handshake to collect certificates and session details."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we are inspecting, not trusting
    info: dict = {}
    certs: list = []
    with _connect(host, port, timeout, starttls) as raw:
        with ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host) as tls:
            info["version"] = tls.version()
            cipher = tls.cipher()
            info["cipher"] = cipher[0] if cipher else ""
            group = getattr(tls, "group", None)  # Python 3.15+
            if callable(group):
                try:
                    info["group"] = group()
                except Exception:
                    pass
            ders: list[bytes] = []
            chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
            if callable(chain):
                for item in chain() or []:
                    if isinstance(item, bytes):
                        ders.append(item)
                    else:  # some builds return certificate objects
                        try:
                            ders.append(item.public_bytes(ssl._ssl.ENCODING_DER))
                        except Exception:
                            continue
            if not ders:
                leaf = tls.getpeercert(binary_form=True)
                if leaf:
                    ders.append(leaf)
            for der in ders:
                try:
                    certs.append(x509.load_der_x509_certificate(der))
                except Exception:
                    continue
    return certs, info


def split_starttls(target: str) -> tuple[Optional[str], str, int]:
    """(starttls scheme or None, host, port) for a TLS target such as ``smtp://mx:25``."""
    scheme = target.split("://", 1)[0].lower() if "://" in target else ""
    if scheme in STARTTLS:
        host, port = parse_endpoint(target, STARTTLS[scheme][0])
        return scheme, host, port
    host, port = parse_endpoint(target, 443)
    return None, host, port


def scan_tls(target: str, timeout: float = 8.0,
             starttls: Optional[str] = None) -> tuple[list[Finding], list[str]]:
    """Probe a TLS endpoint, directly or after a STARTTLS upgrade.

    ``target`` may carry the upgrade protocol as its scheme (``smtp://``,
    ``imap://``, ``pop3://``, ``ftp://``, ``postgres://``), or pass ``starttls``.
    Returns (findings, errors).
    """
    scheme, host, port = split_starttls(target)
    if starttls:
        if starttls not in STARTTLS:
            raise ValueError(f"unknown STARTTLS protocol {starttls!r}; "
                             f"choose from {', '.join(sorted(STARTTLS))}")
        if scheme is None and not re.search(r":\d+$", target.split("://")[-1].split("/")[0]):
            port = STARTTLS[starttls][0]
        scheme = starttls
    label = f"{scheme}://{host}:{port}" if scheme else f"{host}:{port}"
    findings: list[Finding] = []
    errors: list[str] = []

    try:
        control, _ = probe_tls_group(host, port, CONTROL_GROUP, timeout, starttls=scheme)
    except OSError as exc:
        return [], [f"{label}: {exc}"]

    supported: list[str] = []
    if control == "supported":
        for code in PROBE_GROUPS:
            try:
                verdict, group = probe_tls_group(host, port, code, timeout, starttls=scheme)
            except OSError as exc:
                errors.append(f"{label}: probe for {TLS_GROUPS[code][0]} failed: {exc}")
                continue
            if verdict == "supported" and group == code:
                supported.append(TLS_GROUPS[code][0])

    # Second opinion with a real key share, as a browser would send it. It settles
    # servers that ignore the empty-share probe or never retry *to* a hybrid group.
    if control != "no-tls13" and TLS_GROUPS[0x11EC][0] not in supported:
        try:
            verdict, group = probe_pq_with_key_share(host, port, timeout, starttls=scheme)
        except OSError as exc:
            verdict, group = "unknown", None
            if control != "supported":
                errors.append(f"{label}: key-share probe failed: {exc}")
        if verdict == "supported" and group == 0x11EC:
            supported.insert(0, TLS_GROUPS[0x11EC][0])
            control = "supported"
        elif verdict == "supported" and group == CONTROL_GROUP:
            control = "supported"  # TLS 1.3 confirmed; the server chose classical X25519
        elif verdict == "no-tls13" and control != "supported":
            control = "no-tls13"
    draft_only = supported == [TLS_GROUPS[0x6399][0]]

    certs, info = [], {}
    try:
        certs, info = _fetch_chain(host, port, timeout, scheme)
    except (OSError, ssl.SSLError) as exc:
        errors.append(f"{label}: handshake failed: {exc}")
    meta = {"tls_version": info.get("version", ""), "cipher": info.get("cipher", ""),
            "pq_groups": supported}

    if control == "no-tls13" or (control != "supported" and info.get("version") in
                                 ("TLSv1.2", "TLSv1.1", "TLSv1")):
        findings.append(make_finding(
            "TLS12", U.PROTOCOL, rule_id="QS-TLS-NO-13", target=label, severity=Severity.HIGH,
            title="Server does not support TLS 1.3",
            detail=f"Negotiated {info.get('version') or 'an older protocol'}; post-quantum key "
                   "exchange is only defined for TLS 1.3.", scanner=SCANNER, metadata=meta))
    elif control != "supported":
        errors.append(f"{label}: could not determine TLS 1.3 support (reply: {control})")
    elif supported and not draft_only:
        best = supported[0]
        findings.append(make_finding(
            TLS_GROUPS[next(c for c in TLS_GROUPS if TLS_GROUPS[c][0] == best)][1],
            U.KEY_EXCHANGE, rule_id="QS-TLS-PQ", target=label,
            title=f"Post-quantum TLS key exchange supported ({', '.join(supported)})",
            detail=f"The server accepts {', '.join(supported)}. Clients that offer it "
                   "(current Chrome, Firefox, Safari, OpenSSL 3.5+) get sessions that resist "
                   "harvest-now-decrypt-later.", scanner=SCANNER, metadata=meta))
    elif draft_only:
        findings.append(make_finding(
            "X25519KYBER768", U.KEY_EXCHANGE, rule_id="QS-TLS-PQ-DRAFT", target=label,
            severity=Severity.MEDIUM, title="Only the draft Kyber hybrid group is supported",
            detail="The server accepts X25519Kyber768Draft00 but not X25519MLKEM768; current "
                   "browsers no longer offer the draft group.", scanner=SCANNER, metadata=meta))
    else:
        findings.append(make_finding(
            "ECDH", U.KEY_EXCHANGE, rule_id="QS-TLS-CLASSICAL", target=label,
            title="TLS key exchange is classical only",
            detail="The server speaks TLS 1.3 but rejected every post-quantum group "
                   "(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768).",
            scanner=SCANNER, metadata=meta,
            fix="Terminate TLS with a stack that supports X25519MLKEM768: OpenSSL 3.5+ "
                "(nginx, Apache, HAProxy), Caddy 2.10+, or a CDN / load balancer with "
                "post-quantum key agreement enabled."))

    for i, cert in enumerate(certs):
        role = "Server certificate" if i == 0 else "Chain certificate"
        findings.extend(analyze_certificate(cert, label, role=role))
    return findings, errors


# --------------------------------------------------------------------------- #
# SSH
# --------------------------------------------------------------------------- #

def parse_kexinit(payload: bytes) -> list[list[str]]:
    """Name-lists of an SSH_MSG_KEXINIT payload (RFC 4253 section 7.1)."""
    if not payload or payload[0] != 20:
        raise ValueError("not a KEXINIT message")
    pos = 17  # message type + 16-byte cookie
    lists: list[list[str]] = []
    for _ in range(10):
        raw, pos = _ssh_string(payload, pos)
        lists.append([n for n in raw.decode("ascii", "replace").split(",") if n])
    return lists


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def fetch_ssh_kexinit(host: str, port: int, timeout: float = 8.0) -> tuple[str, list[list[str]]]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        banner = ""
        buf = b""
        while len(buf) < 8192:
            ch = sock.recv(1)
            if not ch:
                break
            buf += ch
            if ch == b"\n":
                line = buf.decode("ascii", "replace").strip()
                buf = b""
                if line.startswith("SSH-"):
                    banner = line
                    break
        if not banner:
            raise ConnectionError("no SSH banner received")
        sock.sendall(b"SSH-2.0-qguard\r\n")
        (length,) = struct.unpack(">I", _recv_exact(sock, 4))
        if not 2 <= length <= 262144:
            raise ConnectionError("implausible SSH packet length")
        packet = _recv_exact(sock, length)
        pad = packet[0]
        return banner, parse_kexinit(packet[1:len(packet) - pad])


def scan_ssh(target: str, timeout: float = 8.0) -> tuple[list[Finding], list[str]]:
    """Probe an SSH server's advertised algorithms. Returns (findings, errors)."""
    host, port = parse_endpoint(target, 22)
    label = f"ssh://{host}:{port}"
    try:
        banner, lists = fetch_ssh_kexinit(host, port, timeout)
    except (OSError, ValueError, struct.error) as exc:
        return [], [f"{label}: {exc}"]
    findings: list[Finding] = []
    report_ssh_kex(findings, label, lists[0], source=f"{banner} key exchange list")
    report_ssh_sigs(findings, label, lists[1], source="Host key algorithms")
    for name in lists[2]:
        low = name.lower()
        alg = "3DES" if "3des" in low else "RC4" if "arcfour" in low else None
        if alg:
            findings.append(make_finding(
                alg, U.SYMMETRIC, rule_id="QS-SSH-CIPHER-WEAK", target=label,
                title=f"Weak SSH cipher offered ({name})", scanner=SCANNER))
    for f in findings:
        f.scanner = SCANNER
        f.metadata["banner"] = banner
    return findings, []
