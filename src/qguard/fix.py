"""`qguard fix`: propose (and optionally apply) post-quantum settings for server configs.

Only changes that are safe to make mechanically are proposed:

* TLS key-exchange group lists get ``X25519MLKEM768`` put first (nginx, Apache,
  HAProxy, Caddy, OpenSSL, Postfix, Dovecot, OpenVPN);
* deprecated TLS versions are dropped and TLS 1.3 is enabled (nginx, Apache);
* a TLS server with no group list gets one (nginx, Apache);
* SSH ``KexAlgorithms`` gets the hybrid post-quantum algorithms put first, and
  SHA-1 key exchange removed.

Nothing is written unless asked, a ``.bak`` copy is kept, and every fix names the
software version it needs: an older nginx or sshd refuses to start on a group
or algorithm it does not know, so always run ``nginx -t`` / ``sshd -t`` before
reloading.
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass
from typing import Optional

from .algorithms import classify_ssh_kex, classify_tls_group, get
from .models import Status

PQ_GROUP = "X25519MLKEM768"
DEFAULT_GROUPS = "X25519MLKEM768:X25519:secp384r1"
SSH_PQ = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
NEEDS_TLS = "needs OpenSSL 3.5+ (or BoringSSL / AWS-LC); check with `qguard host`"
NEEDS_SSH = "needs OpenSSH 9.9+ on this server and a 9.0+ client; run `sshd -t` before reloading"


@dataclass(frozen=True)
class Fix:
    line: int  # 1-based line the fix applies to
    action: str  # "replace" | "insert-after" | "append"
    new: str  # replacement / inserted line, without a newline
    reason: str
    requires: str


def _split_groups(value: str, sep: str) -> list[str]:
    return [g for g in re.split(r"[\s:,]+" if sep == ":" else r"\s+", value.strip()) if g]


def _has_pq(groups: list[str]) -> bool:
    return any(get(classify_tls_group(g)).status == Status.HYBRID
               or classify_tls_group(g) == "ML-KEM" for g in groups)


def _is_draft(group: str) -> bool:
    return classify_tls_group(group) == "X25519KYBER768"  # qguard: ignore


# (regex with groups: prefix, value, suffix), separator, PQ group spelling, label
_GROUP_DIRECTIVES = [
    (re.compile(r"^(\s*ssl_ecdh_curve\s+)([^;#]+?)(\s*;.*)$", re.I), ":", PQ_GROUP, "nginx ssl_ecdh_curve"),
    (re.compile(r"^(\s*ssl_conf_command\s+(?:Groups|Curves)\s+)([^;#]+?)(\s*;.*)$", re.I), ":",
     PQ_GROUP, "nginx ssl_conf_command Groups"),
    (re.compile(r"^(\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+)([^#]+?)(\s*(?:#.*)?)$", re.I), ":",
     PQ_GROUP, "Apache SSLOpenSSLConfCmd Groups"),
    (re.compile(r"^(\s*ssl-default-(?:bind|server)-curves\s+)([^#]+?)(\s*(?:#.*)?)$", re.I), ":",
     PQ_GROUP, "HAProxy ssl-default-bind-curves"),
    (re.compile(r"^(\s*(?:Groups|Curves)\s*=\s*)([^#]+?)(\s*(?:#.*)?)$", re.I), ":", PQ_GROUP,
     "OpenSSL Groups"),
    (re.compile(r"^(\s*tls_eecdh_auto_curves\s*=\s*)([^#]+?)(\s*(?:#.*)?)$", re.I), " ", PQ_GROUP,
     "Postfix tls_eecdh_auto_curves"),
    (re.compile(r"^(\s*ssl_curve_list\s*=\s*)([^#]+?)(\s*(?:#.*)?)$", re.I), ":", PQ_GROUP,
     "Dovecot ssl_curve_list"),
    (re.compile(r"^(\s*tls-groups\s+)([^#]+?)(\s*(?:#.*)?)$", re.I), ":", PQ_GROUP,
     "OpenVPN tls-groups"),
    (re.compile(r"^(\s*curves\s+)([^#{}]+?)(\s*)$", re.I), " ", "x25519mlkem768", "Caddy curves"),
]
_NGINX_PROTOCOLS = re.compile(r"^(\s*ssl_protocols\s+)([^;#]+?)(\s*;.*)$", re.I)
_APACHE_PROTOCOLS = re.compile(r"^(\s*SSLProtocol\s+)([^#]+?)(\s*(?:#.*)?)$", re.I)
_NGINX_CERT = re.compile(r"^(\s*)ssl_certificate\s+\S", re.I)
_APACHE_ENGINE = re.compile(r"^(\s*)SSLEngine\s+on\b", re.I)
_SSH_KEX = re.compile(r"^(\s*KexAlgorithms\s+)(\S+)(.*)$", re.I)
_OLD_TLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}


def propose_fixes(path: str, text: str) -> list[Fix]:
    """Fixes for one config file. Pure: reads nothing, writes nothing."""
    fixes: list[Fix] = []
    lines = text.splitlines()
    name = os.path.basename(path).lower()
    has_groups = False
    first_nginx_cert: Optional[tuple[int, str]] = None
    first_apache_engine: Optional[tuple[int, str]] = None
    saw_kex = False

    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue

        for regex, sep, pq_name, label in _GROUP_DIRECTIVES:
            m = regex.match(raw)
            if not m:
                continue
            has_groups = True
            groups = _split_groups(m.group(2), sep)
            if groups and not _has_pq(groups):
                kept = [g for g in groups if not _is_draft(g)]
                joiner = ":" if sep == ":" else " "
                fixes.append(Fix(number, "replace",
                                 m.group(1) + joiner.join([pq_name] + kept) + m.group(3),
                                 f"{label}: put {pq_name} first so clients that support it get "
                                 "post-quantum key exchange", NEEDS_TLS))
            break

        m = _NGINX_PROTOCOLS.match(raw)
        if m:
            tokens = {t.lower() for t in m.group(2).split()}
            if tokens & _OLD_TLS or "tlsv1.3" not in tokens:
                fixes.append(Fix(number, "replace", m.group(1) + "TLSv1.2 TLSv1.3" + m.group(3),
                                 "nginx ssl_protocols: drop deprecated versions and enable TLS 1.3 "
                                 "(post-quantum key exchange only exists in TLS 1.3)",
                                 "needs nginx 1.13+ with OpenSSL 1.1.1+"))
        m = _APACHE_PROTOCOLS.match(raw)
        if m:
            enabled = _apache_enabled(m.group(2))
            if enabled & {"sslv3", "tlsv1", "tlsv1.1"} or "tlsv1.3" not in enabled:
                fixes.append(Fix(number, "replace",
                                 m.group(1) + "-all +TLSv1.2 +TLSv1.3" + m.group(3),
                                 "Apache SSLProtocol: drop deprecated versions and enable TLS 1.3",
                                 "needs Apache 2.4.37+ with OpenSSL 1.1.1+"))

        m = _NGINX_CERT.match(raw)
        if m and first_nginx_cert is None and not re.match(r"\s*ssl_certificate_key", raw, re.I):
            first_nginx_cert = (number, m.group(1))
        m = _APACHE_ENGINE.match(raw)
        if m and first_apache_engine is None:
            first_apache_engine = (number, m.group(1))

        m = _SSH_KEX.match(raw)
        if m:
            saw_kex = True
            value = m.group(2)
            if value[0] not in "+-^":
                names = [n for n in value.split(",") if n]
                if not any(get(classify_ssh_kex(n)).status == Status.HYBRID for n in names):
                    kept = [n for n in names if "sha1" not in n.lower()]
                    fixes.append(Fix(number, "replace",
                                     m.group(1) + ",".join(SSH_PQ + kept) + m.group(3),
                                     "sshd KexAlgorithms: put the hybrid post-quantum key "
                                     "exchanges first" + (" and remove SHA-1 key exchange"
                                                          if len(kept) != len(names) else ""),
                                     NEEDS_SSH))

    if not has_groups and first_nginx_cert:
        number, indent = first_nginx_cert
        fixes.append(Fix(number, "insert-after", f"{indent}ssl_ecdh_curve {DEFAULT_GROUPS};",
                         "nginx: pin the TLS key-exchange groups with X25519MLKEM768 first",
                         NEEDS_TLS))
    elif not has_groups and first_apache_engine:
        number, indent = first_apache_engine
        fixes.append(Fix(number, "insert-after",
                         f"{indent}SSLOpenSSLConfCmd Groups {DEFAULT_GROUPS}",
                         "Apache: pin the TLS key-exchange groups with X25519MLKEM768 first",
                         NEEDS_TLS))
    if name == "sshd_config" and not saw_kex:
        fixes.append(Fix(len(lines), "append",
                         "KexAlgorithms " + ",".join(SSH_PQ + ["curve25519-sha256"]),
                         "sshd: set KexAlgorithms explicitly with the hybrid post-quantum key "
                         "exchanges first", NEEDS_SSH))
    return sorted(fixes, key=lambda f: (f.line, f.action != "replace"))


def _apache_enabled(value: str) -> set[str]:
    everything = {"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
    enabled: set[str] = set()
    for token in value.split():
        low = token.lower()
        if low in ("all", "+all"):
            enabled |= everything
        elif low == "-all":
            enabled.clear()
        elif low.startswith("-"):
            enabled.discard(low[1:])
        else:
            enabled.add(low.lstrip("+"))
    return enabled


def apply_fixes(text: str, fixes: list[Fix]) -> str:
    """Return ``text`` with the fixes applied. Line endings and other lines are kept as is."""
    if not fixes:
        return text
    lines = text.splitlines(keepends=True)
    newline = "\r\n" if text.count("\r\n") > text.count("\n") / 2 else "\n"

    def ending(index: int) -> str:
        line = lines[index] if 0 <= index < len(lines) else ""
        return line[len(line.rstrip("\r\n")):] or newline

    # apply from the bottom up so earlier line numbers stay valid
    for fix in sorted(fixes, key=lambda f: (f.line, f.action == "replace"), reverse=True):
        i = fix.line - 1
        if fix.action == "replace":
            lines[i] = fix.new + ending(i)
        elif fix.action == "insert-after":
            if not lines[i].endswith(("\n", "\r")):
                lines[i] += newline
            lines.insert(i + 1, fix.new + newline)
        else:  # append
            if lines and not lines[-1].endswith(("\n", "\r")):
                lines[-1] += newline
            lines.append(fix.new + newline)
    return "".join(lines)


def diff(path: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}"))


def fix_file(path: str, write: bool = False, backup: bool = True) -> tuple[list[Fix], str]:
    """Propose fixes for a file and optionally write them. Returns (fixes, unified diff)."""
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as fh:
        old = fh.read()
    fixes = propose_fixes(path, old)
    if not fixes:
        return [], ""
    new = apply_fixes(old, fixes)
    if write:
        if backup:
            with open(path + ".bak", "w", encoding="utf-8", errors="surrogateescape",
                      newline="") as fh:
                fh.write(old)
        with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
            fh.write(new)
    return fixes, diff(path, old, new)
