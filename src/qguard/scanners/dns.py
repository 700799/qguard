"""DNS checks: DNSSEC algorithms, MX hosts, and subdomain discovery.

A small DNS client (standard library only) fetches DNSKEY, DS and MX records.
Subdomains come from public certificate-transparency logs via crt.sh.

DNSSEC has no standardized post-quantum algorithm yet, so every signed zone is
"quantum-vulnerable" today. That is rated *low*: DNSSEC signatures are
short-lived and cannot be attacked retroactively. What is flagged higher is
cryptography that is weak right now: SHA-1 or MD5 based algorithms and RSA keys
under 2048 bits.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

from ..algorithms import make_finding
from ..models import Finding, Severity, Status, Usage

SCANNER = "dns"
U = Usage

TYPE_MX, TYPE_DS, TYPE_DNSKEY, TYPE_OPT = 15, 43, 48, 41
DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")

# DNSSEC algorithm number -> (name, qguard algorithm id, weak today?)
DNSSEC_ALGS = {
    1: ("RSAMD5", "MD5", True),
    3: ("DSA/SHA-1", "DSA", True),
    5: ("RSASHA1", "SHA1", True),
    6: ("DSA-NSEC3-SHA1", "DSA", True),
    7: ("RSASHA1-NSEC3-SHA1", "SHA1", True),
    8: ("RSASHA256", "RSA", False),
    10: ("RSASHA512", "RSA", False),
    12: ("ECC-GOST", "ECC", True),
    13: ("ECDSAP256SHA256", "ECDSA", False),
    14: ("ECDSAP384SHA384", "ECDSA", False),
    15: ("ED25519", "ED25519", False),
    16: ("ED448", "ED448", False),
}
RCODES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}
DS_DIGESTS = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}


class DNSError(Exception):
    """A DNS query failed or returned something unparseable."""


@dataclass(frozen=True)
class Record:
    name: str
    rtype: int
    ttl: int
    rdata: bytes
    offset: int  # where rdata starts in the message (needed to expand compressed names)


@dataclass(frozen=True)
class Message:
    rcode: int
    truncated: bool
    answers: tuple
    raw: bytes


def valid_hostname(name: str) -> bool:
    return bool(_HOSTNAME.match(name.lower().rstrip(".")))


def encode_name(name: str) -> bytes:
    out = b""
    if name in ("", "."):
        return b"\x00"  # the root zone
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("idna") if label else b""
        except UnicodeError:
            raw = b""
        if not 0 < len(raw) < 64:
            raise DNSError(f"invalid DNS name {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, rtype: int, query_id: Optional[int] = None) -> tuple[int, bytes]:
    """A recursive query with EDNS0 and the DNSSEC-OK bit set."""
    qid = int.from_bytes(os.urandom(2), "big") if query_id is None else query_id
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack(">HH", rtype, 1)
    opt = b"\x00" + struct.pack(">HHIH", TYPE_OPT, 1232, 0x00008000, 0)
    return qid, header + question + opt


def read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name. Returns (name, offset after it)."""
    labels, end, jumps = [], None, 0
    while True:
        if pos >= len(msg):
            raise DNSError("name runs past the end of the message")
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise DNSError("truncated compression pointer")
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            if jumps > 64:
                raise DNSError("compression pointer loop")
            continue
        if length & 0xC0:
            raise DNSError("unsupported label type")
        pos += 1
        if length == 0:
            break
        if pos + length > len(msg):
            raise DNSError("label runs past the end of the message")
        labels.append(msg[pos:pos + length].decode("ascii", "replace"))
        pos += length
        if len(labels) > 127:
            raise DNSError("name too long")
    return ".".join(labels).lower(), (end if end is not None else pos)


def parse_response(msg: bytes, query_id: Optional[int] = None) -> Message:
    if len(msg) < 12:
        raise DNSError("response shorter than a DNS header")
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if query_id is not None and qid != query_id:
        raise DNSError("response id does not match the query")
    if not flags & 0x8000:
        raise DNSError("not a DNS response")
    pos = 12
    for _ in range(qd):
        _, pos = read_name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = read_name(msg, pos)
        if pos + 10 > len(msg):
            raise DNSError("truncated resource record")
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(msg):
            raise DNSError("resource data runs past the end of the message")
        answers.append(Record(name, rtype, ttl, msg[pos:pos + rdlen], pos))
        pos += rdlen
    return Message(flags & 0x000F, bool(flags & 0x0200), tuple(answers), msg)


def system_resolvers(path: str = "/etc/resolv.conf") -> list[str]:
    found = []
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    found.append(parts[1].split("%")[0])
    except OSError:
        pass
    return found or list(DEFAULT_RESOLVERS)


def _exchange_udp(server: tuple, payload: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, server)
        data, _ = sock.recvfrom(4096)
        return data


def _exchange_tcp(server: tuple, payload: bytes, timeout: float) -> bytes:
    with socket.create_connection(server, timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(payload)) + payload)
        head = b""
        while len(head) < 2:
            part = sock.recv(2 - len(head))
            if not part:
                raise DNSError("TCP connection closed early")
            head += part
        need = struct.unpack(">H", head)[0]
        body = b""
        while len(body) < need:
            part = sock.recv(need - len(body))
            if not part:
                raise DNSError("TCP connection closed early")
            body += part
        return body


def query(name: str, rtype: int, resolvers: Optional[list] = None, timeout: float = 5.0,
          port: int = 53) -> Message:
    """Send one query, trying each resolver in turn; falls back to TCP when truncated."""
    qid, payload = build_query(name, rtype)
    last: Exception = DNSError("no resolver available")
    for resolver in resolvers or system_resolvers():
        server = (resolver, port)
        try:
            msg = parse_response(_exchange_udp(server, payload, timeout), qid)
            if msg.truncated:
                msg = parse_response(_exchange_tcp(server, payload, timeout), qid)
            if msg.rcode == 3:
                raise DNSError("domain does not exist (NXDOMAIN)")
            if msg.rcode != 0:
                # SERVFAIL, NOTIMP, REFUSED...: an empty answer here would be read as
                # "no such records", so treat it as a failed lookup instead.
                raise DNSError(f"resolver {resolver} answered {RCODES.get(msg.rcode, msg.rcode)}")
            return msg
        except (OSError, DNSError) as exc:
            last = exc
    raise DNSError(f"{name}: {last}")


# --------------------------------------------------------------------------- #
# Record parsing
# --------------------------------------------------------------------------- #

def rsa_key_bits(public_key: bytes) -> int:
    """Modulus size of an RFC 3110 RSA public key, 0 if malformed."""
    if not public_key:
        return 0
    if public_key[0]:
        exp_len, offset = public_key[0], 1
    else:
        if len(public_key) < 3:
            return 0
        exp_len, offset = struct.unpack(">H", public_key[1:3])[0], 3
    modulus = public_key[offset + exp_len:].lstrip(b"\x00")
    return len(modulus) * 8


def parse_dnskey(rdata: bytes) -> Optional[dict]:
    if len(rdata) < 4:
        return None
    flags, protocol, alg = struct.unpack(">HBB", rdata[:4])
    bits = rsa_key_bits(rdata[4:]) if alg in (1, 5, 7, 8, 10) else 0
    return {"flags": flags, "protocol": protocol, "algorithm": alg, "key_bits": bits,
            "role": "KSK" if flags & 0x0001 else "ZSK"}


def parse_ds(rdata: bytes) -> Optional[dict]:
    if len(rdata) < 4:
        return None
    key_tag, alg, digest_type = struct.unpack(">HBB", rdata[:4])
    return {"key_tag": key_tag, "algorithm": alg, "digest_type": digest_type}


def lookup_mx(domain: str, **kw) -> list[tuple[int, str]]:
    """MX hosts as (preference, hostname), best first. Empty when there are none."""
    msg = query(domain, TYPE_MX, **kw)
    out = []
    for rec in msg.answers:
        if rec.rtype != TYPE_MX or len(rec.rdata) < 3:
            continue
        pref = struct.unpack(">H", rec.rdata[:2])[0]
        host, _ = read_name(msg.raw, rec.offset + 2)
        if host and valid_hostname(host):  # a lone "." means "no mail" (RFC 7505)
            out.append((pref, host))
    return sorted(set(out))


def lookup_dnskey(domain: str, **kw) -> list[dict]:
    msg = query(domain, TYPE_DNSKEY, **kw)
    return [k for k in (parse_dnskey(r.rdata) for r in msg.answers if r.rtype == TYPE_DNSKEY) if k]


def lookup_ds(domain: str, **kw) -> list[dict]:
    msg = query(domain, TYPE_DS, **kw)
    return [d for d in (parse_ds(r.rdata) for r in msg.answers if r.rtype == TYPE_DS) if d]


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

def dnssec_findings(domain: str, keys: list[dict], ds: list[dict]) -> list[Finding]:
    """Findings for a zone's DNSKEY and DS records (pure: no network)."""
    target = f"dns://{domain}"
    out: list[Finding] = []
    if not keys:
        out.append(Finding(
            rule_id="QS-DNS-UNSIGNED", title=f"{domain} is not DNSSEC-signed",
            severity=Severity.INFO, status=Status.UNKNOWN, usage=U.SIGNATURE, target=target,
            message="No DNSKEY records were returned. Unsigned DNS has no signature to break, "
                    "and no protection against forged answers either.",
            scanner=SCANNER, metadata={"domain": domain}))
        return out
    seen: set[tuple] = set()
    for key in sorted(keys, key=lambda k: (k["algorithm"], k["role"], k["key_bits"])):
        number = key["algorithm"]
        name, alg, weak = DNSSEC_ALGS.get(number, (f"algorithm {number}", "UNKNOWN", False))
        bits = key["key_bits"]
        ident = (number, key["role"], bits)
        if ident in seen or alg == "UNKNOWN":
            continue
        seen.add(ident)
        label = f"{name}" + (f", {bits}-bit" if bits else "")
        meta = {"domain": domain, "dnssec_algorithm": number, "key_bits": bits,
                "role": key["role"]}
        if weak:
            out.append(make_finding(
                alg, U.SIGNATURE, rule_id="QS-DNS-ALG-WEAK", target=target,
                severity=Severity.HIGH, scanner=SCANNER, metadata=meta,
                title=f"DNSSEC {key['role']} uses a deprecated algorithm ({label})",
                detail=f"{domain} is signed with {name}, which validators are dropping.",
                fix="Roll the zone to ECDSAP256SHA256 (algorithm 13) or ED25519 (15)."))
        elif alg == "RSA" and 0 < bits < 2048:
            out.append(make_finding(
                "RSA-WEAK", U.SIGNATURE, rule_id="QS-DNS-KEY-SHORT", target=target,
                severity=Severity.HIGH, scanner=SCANNER, metadata=meta,
                title=f"DNSSEC {key['role']} is a {bits}-bit RSA key ({name})",
                detail=f"{domain} has a {bits}-bit RSA {key['role']}.",
                fix="Roll to a 2048-bit RSA key, or to ECDSAP256SHA256 (algorithm 13)."))
        else:
            out.append(make_finding(
                alg, U.SIGNATURE, rule_id="QS-DNS-ALG", target=target, severity=Severity.LOW,
                scanner=SCANNER, metadata=meta,
                title=f"DNSSEC {key['role']} uses {label}",
                detail=f"{domain} is signed with {name}. No post-quantum DNSSEC algorithm is "
                       "standardized yet, and signatures cannot be attacked retroactively.",
                fix="Nothing to change today; keep signature lifetimes short and follow the "
                    "IETF work on post-quantum DNSSEC."))
    digests = {d["digest_type"] for d in ds}
    if digests and digests <= {1}:
        out.append(make_finding(
            "SHA1", U.SIGNATURE, rule_id="QS-DNS-DS-SHA1", target=target,
            severity=Severity.MEDIUM, scanner=SCANNER, metadata={"domain": domain},
            title=f"{domain} is delegated with a SHA-1 DS digest only",
            detail="The parent zone holds only digest type 1 (SHA-1) for this zone.",
            fix="Publish a SHA-256 (digest type 2) DS record at the registrar."))
    return out


def scan_dns(domain: str, timeout: float = 5.0, resolvers: Optional[list] = None,
             port: int = 53) -> tuple[list[Finding], list[str]]:
    """DNSSEC algorithm check for one zone. Returns (findings, errors)."""
    domain = domain.split("://", 1)[-1].strip("/").lower().rstrip(".")
    if not valid_hostname(domain):
        return [], [f"dns: {domain!r} is not a valid domain name"]
    kw = {"timeout": timeout, "resolvers": resolvers, "port": port}
    try:
        keys = lookup_dnskey(domain, **kw)
    except DNSError as exc:
        return [], [f"dns://{domain}: {exc}"]
    errors: list[str] = []
    ds: list[dict] = []
    if not keys:
        # The root zone is always signed. A resolver that shows no keys for it is
        # filtering DNSSEC records, so "no DNSKEY" would be a false "unsigned".
        try:
            filtered = not lookup_dnskey(".", **kw)
        except DNSError:
            filtered = True
        if filtered:
            return [], [f"dns://{domain}: this resolver does not return DNSSEC records; "
                        "retry with --resolver 1.1.1.1"]
    if keys:
        try:
            ds = lookup_ds(domain, **kw)
        except DNSError as exc:
            errors.append(f"dns://{domain}: DS lookup failed: {exc}")
    return dnssec_findings(domain, keys, ds), errors


# --------------------------------------------------------------------------- #
# Subdomain discovery (certificate transparency)
# --------------------------------------------------------------------------- #

def _http_get(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "qguard"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (https only)
        return response.read(20_000_000)


def parse_ct_names(payload: bytes, domain: str, limit: int = 200) -> list[str]:
    """Hostnames under ``domain`` from a crt.sh JSON response. Wildcards are dropped."""
    try:
        entries = json.loads(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DNSError("certificate-transparency response is not JSON") from exc
    if not isinstance(entries, list):
        raise DNSError("unexpected certificate-transparency response")
    domain = domain.lower().rstrip(".")
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for field in ("name_value", "common_name"):
            for name in str(entry.get(field) or "").split("\n"):
                name = name.strip().lower().rstrip(".")
                if name.startswith("*.") or not valid_hostname(name):
                    continue
                if name == domain or name.endswith("." + domain):
                    names.add(name)
    # shortest names first: the apex and main hosts before deep internal ones
    return sorted(names, key=lambda n: (n.count("."), n))[:limit]


def ct_subdomains(domain: str, timeout: float = 20.0, limit: int = 200,
                  fetch: Callable[[str, float], bytes] = _http_get) -> list[str]:
    """Hostnames seen in certificates for ``domain`` (public crt.sh lookup)."""
    domain = domain.lower().rstrip(".")
    if not valid_hostname(domain):
        raise DNSError(f"{domain!r} is not a valid domain name")
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    try:
        return parse_ct_names(fetch(url, timeout), domain, limit)
    except (urllib.error.URLError, OSError) as exc:
        raise DNSError(f"certificate-transparency lookup failed: {exc}") from exc
