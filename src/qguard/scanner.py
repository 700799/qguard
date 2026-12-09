"""Scan orchestration: turn targets (paths, URLs, hosts, tokens) into a ScanResult."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .models import Finding, ScanResult
from .scanners import artifacts, config, deps, dns, host, net, patterns, python_ast

DEFAULT_EXCLUDES = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", ".idea",
    ".vscode", "target", "vendor", ".next", ".nuxt", "coverage", ".terraform",
}
TEXT_EXTS = {
    ".py", ".pyi", *patterns.JS, *patterns.GO, *patterns.JVM, *patterns.C, *patterns.RUST,
    *patterns.CS, *patterns.PHP, *patterns.RUBY, *patterns.SWIFT,
    ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".xml", ".properties", ".tf", ".hcl",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".gradle", ".service", ".html", ".htm",
}
TEXT_NAMES = {"dockerfile", "makefile", "jenkinsfile", "vagrantfile", "procfile", ".env",
              ".gitlab-ci.yml", ".gitconfig"}
DOC_EXTS = {".md", ".rst", ".txt", ".adoc"}
MAX_TEXT_BYTES = 2 * 1024 * 1024

_IGNORE_LINE = re.compile(r"qguard:\s*ignore(?!-file)")
_IGNORE_FILE = re.compile(r"qguard:\s*ignore-file")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


@dataclass
class ScanOptions:
    exclude: list[str] = field(default_factory=list)  # extra glob patterns
    include_docs: bool = False  # also scan .md / .rst / .txt
    timeout: float = 8.0  # network probes
    host_root: str = "/"  # root for `local:` audits
    check_tools: bool = True  # run `openssl version` etc. in `local:` audits
    starttls: Optional[str] = None  # upgrade protocol for TLS probes (smtp, imap, ...)
    resolvers: Optional[list] = None  # DNS servers; default: the system resolvers
    subdomains: bool = False  # `domain://` scans: add hosts from certificate-transparency logs
    max_hosts: int = 20  # cap on hosts probed per domain
    mail: bool = True  # `domain://` scans: probe the MX hosts over SMTP STARTTLS


def _display(path: str) -> str:
    try:
        rel = os.path.relpath(path)
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def _read_ignore_file(root: str) -> list[str]:
    path = os.path.join(root if os.path.isdir(root) else os.path.dirname(root), ".qguardignore")
    try:
        with open(path, encoding="utf-8") as fh:
            return [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def _excluded(rel: str, globs: Iterable[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    parts = rel.split("/")
    for g in globs:
        g = g.rstrip("/")
        if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g + "/*") \
                or any(fnmatch.fnmatch(p, g) for p in parts):
            return True
    return False


def iter_files(root: str, options: ScanOptions) -> Iterable[str]:
    globs = list(options.exclude) + _read_ignore_file(root)
    if os.path.isfile(root):
        # A file named on the command line (or by pre-commit) is still subject to
        # --exclude and to the .qguardignore of the directory the scan runs from.
        rel = _display(root)
        if not _excluded(rel, globs + _read_ignore_file(".")):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in DEFAULT_EXCLUDES
            and not _excluded(os.path.relpath(os.path.join(dirpath, d), root), globs))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if not _excluded(os.path.relpath(full, root), globs) and not os.path.islink(full):
                yield full


def _suppress(findings: list[Finding], text: str) -> list[Finding]:
    lines = text.splitlines()
    if any(_IGNORE_FILE.search(l) for l in lines[:5]):
        return []
    return [f for f in findings
            if not (0 < f.line <= len(lines) and _IGNORE_LINE.search(lines[f.line - 1]))]


def scan_file(path: str, options: Optional[ScanOptions] = None,
              explicit: bool = False) -> list[Finding]:
    """Scan one file. ``explicit`` means the user named it, so try harder to classify it."""
    options = options or ScanOptions()
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    shown = _display(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        return []

    if artifacts.is_artifact(path):
        if size > artifacts.MAX_ARTIFACT_BYTES:
            return []
        with open(path, "rb") as fh:
            return artifacts.scan_artifact(shown, fh.read())

    is_text = (ext in TEXT_EXTS or name in TEXT_NAMES or name.startswith("dockerfile")
               or deps.is_manifest(path) or config.is_config(path)
               or (ext in DOC_EXTS and options.include_docs))
    if not is_text and not explicit and ext:
        return []
    if size > MAX_TEXT_BYTES and not explicit:
        return []
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_TEXT_BYTES if not explicit else artifacts.MAX_ARTIFACT_BYTES)
    except OSError:
        return []
    if b"\x00" in raw[:4096] or not is_text:
        # Extension-less or binary: only worth a look if it carries key material.
        if b"-----BEGIN " in raw or explicit:
            return artifacts.scan_artifact(shown, raw)
        return []

    text = raw.decode("utf-8", "replace")
    findings: list[Finding] = []
    if deps.is_manifest(path):
        findings += deps.scan_manifest(shown, text)
    elif ext in (".py", ".pyi"):
        findings += python_ast.scan_python(shown, text)
        findings += patterns.scan_patterns(shown, text, ext,
                                           skip=("QS-JOSE-ALG", "QS-PQC-NAME"))
    elif config.is_config(path):
        findings += config.scan_config(shown, text)
        findings += patterns.scan_patterns(shown, text, ext,
                                           skip=("QS-PQC-GROUP", "QS-PQC-SSH"))
    else:
        findings += patterns.scan_patterns(shown, text, ext)
    return _suppress(findings, text)


def scan_path(path: str, result: ScanResult, options: Optional[ScanOptions] = None) -> None:
    options = options or ScanOptions()
    explicit = os.path.isfile(path)
    for file in iter_files(path, options):
        try:
            result.extend(scan_file(file, options, explicit=explicit))
            result.files_scanned += 1
        except Exception as exc:  # one bad file must not end the scan
            result.errors.append(f"{_display(file)}: {type(exc).__name__}: {exc}")


def audit_host(result: ScanResult, options: Optional[ScanOptions] = None) -> None:
    """Audit this machine's TLS/SSH/VPN configuration, host keys and crypto tooling."""
    options = options or ScanOptions()
    for file in host.host_files(options.host_root):
        if not os.access(file, os.R_OK):
            result.errors.append(f"{file}: not readable (re-run as root for full coverage)")
            continue
        try:
            result.extend(scan_file(file, options, explicit=True))
            result.files_scanned += 1
        except Exception as exc:
            result.errors.append(f"{file}: {type(exc).__name__}: {exc}")
    if options.check_tools:
        result.extend(host.tool_findings())


def scan_domain(domain: str, result: ScanResult, options: Optional[ScanOptions] = None) -> None:
    """Everything reachable for one domain: DNSSEC, web hosts, and mail servers.

    Probes the apex and ``www``, optionally every host found in certificate
    transparency logs (``options.subdomains``), and the top MX hosts over SMTP
    STARTTLS (``options.mail``).
    """
    from concurrent.futures import ThreadPoolExecutor

    options = options or ScanOptions()
    domain = domain.split("://", 1)[-1].strip("/").lower().rstrip(".")
    if not dns.valid_hostname(domain):
        result.errors.append(f"{domain!r} is not a valid domain name")
        return
    kw = {"timeout": options.timeout, "resolvers": options.resolvers}
    found, errors = dns.scan_dns(domain, **kw)
    result.extend(found)
    result.errors.extend(errors)

    hosts = [domain, "www." + domain]
    if options.subdomains:
        try:
            for name in dns.ct_subdomains(domain, timeout=max(options.timeout, 20.0)):
                if name not in hosts:
                    hosts.append(name)
        except dns.DNSError as exc:
            result.errors.append(f"{domain}: {exc}")
    hosts = hosts[:max(1, options.max_hosts)]
    jobs = [(h, None) for h in hosts]
    if options.mail:
        try:
            jobs += [(mx, "smtp") for _pref, mx in dns.lookup_mx(domain, **kw)[:3]]
        except dns.DNSError as exc:
            result.errors.append(f"{domain}: MX lookup failed: {exc}")

    def probe(job):
        name, proto = job
        try:
            return job, net.scan_tls(f"{proto}://{name}" if proto else name, options.timeout)
        except Exception as exc:  # one host must not end the scan
            return job, ([], [f"{name}: {type(exc).__name__}: {exc}"])

    with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
        for (name, proto), (found, errors) in pool.map(probe, jobs):
            result.extend(found)
            # Guessed and discovered names often do not exist; only report failures
            # for the apex and for mail servers the domain itself names.
            if found or name == domain or proto:
                result.errors.extend(errors)


def scan(targets: Iterable[str], options: Optional[ScanOptions] = None) -> ScanResult:
    """Scan any mix of targets.

    * a file or directory path: source, configs, manifests, keys, certificates, signatures
    * ``https://host[:port]`` / ``tls://host:port`` / a bare hostname: live TLS probe
    * ``smtp://host``, ``imap://``, ``pop3://``, ``ftp://``, ``postgres://``: TLS after STARTTLS
    * ``dns://example.com``: DNSSEC algorithms
    * ``domain://example.com``: DNSSEC, web hosts and mail servers of a domain
    * ``ssh://host[:port]``: live SSH probe
    * ``local:``: audit this machine (VPS) in place
    * ``jwt:<token>`` or a bare compact JWT: token analysis
    """
    options = options or ScanOptions()
    result = ScanResult()
    for target in targets:
        result.targets.append(target if not _JWT.match(target) else "jwt:<token>")
        low = target.lower()
        if low in ("local:", "host:", "localhost:"):
            audit_host(result, options)
        elif low.startswith("jwt:") or _JWT.match(target):
            found = patterns.analyze_jwt(target[4:] if low.startswith("jwt:") else target)
            if not found:
                result.errors.append("jwt: no asymmetric `alg` found in the token header")
            result.extend(found)
        elif low.startswith("ssh://"):
            found, errors = net.scan_ssh(target, options.timeout)
            result.extend(found)
            result.errors.extend(errors)
        elif low.startswith("dns://"):
            found, errors = dns.scan_dns(target, options.timeout, options.resolvers)
            result.extend(found)
            result.errors.extend(errors)
        elif low.startswith("domain://"):
            scan_domain(target, result, options)
        elif low.startswith(("https://", "tls://", "http://")) \
                or low.split("://", 1)[0] in net.STARTTLS:
            found, errors = net.scan_tls(target, options.timeout, options.starttls)
            result.extend(found)
            result.errors.extend(errors)
        elif os.path.exists(target):
            scan_path(target, result, options)
        elif re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:\d+)?$", target) \
                or re.match(r"^[\w.\[\]:-]+:\d+$", target):
            found, errors = net.scan_tls(target, options.timeout)
            result.extend(found)
            result.errors.extend(errors)
        else:
            result.errors.append(f"{target}: no such file, and not a recognisable host or URL")
    result.dedupe()
    result.sort()
    return result
