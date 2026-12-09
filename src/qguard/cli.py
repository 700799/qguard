"""Command line interface: ``qguard`` (also installed as ``qguard``)."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional, Sequence

from . import __version__, cryptocli
from .algorithms import REGISTRY, lookup
from .baseline import BaselineError, compare, load_baseline, save_baseline
from .config import ConfigError, load_config
from .models import ScanResult, Severity
from .report import FORMATS, render
from .scanner import ScanOptions, scan
from .scanners.net import STARTTLS

_EXT_FORMAT = {".md": "md", ".html": "html", ".htm": "html", ".json": "json",
               ".sarif": "sarif", ".txt": "text"}

EPILOG = """\
targets for `qguard scan`:
  PATH                    source, configs, manifests, keys, certificates, signatures
  https://host[:port]     live TLS probe (also: tls://host:port, or a bare hostname)
  smtp://host  imap://host  pop3://host  ftp://host  postgres://host   TLS after STARTTLS
  dns://example.com       DNSSEC algorithms
  domain://example.com    DNSSEC + web hosts + mail servers
  ssh://host[:port]       live SSH probe
  local:                  audit this machine's TLS / SSH / VPN setup
  jwt:<token>             inspect a JSON Web Token

examples:
  qguard scan .                                   scan the current project
  qguard scan . -f md -o quantum-report.md        detailed analysis and recommendations
  qguard scan . -f sarif -o qguard.sarif --fail-on high    CI gate
  qguard web example.com                          does the site do post-quantum TLS?
  qguard ssh my-vps.example.com                   SSH key exchange and host keys
  qguard host                                     audit the server you are logged in to
  qguard sig release.tar.gz.asc app.exe app.jar   software signatures
  qguard scan . https://example.com ssh://example.com -f html -o report.html
"""


def _add_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("-f", "--format", choices=sorted(FORMATS), help="report format (default: text)")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    p.add_argument("--fail-on", choices=[s.value for s in Severity], metavar="SEVERITY",
                   help="exit 1 if any finding is at least this severe "
                        "(critical, high, medium, low, info)")
    p.add_argument("--min-severity", choices=[s.value for s in Severity], default=None,
                   metavar="SEVERITY", help="hide findings below this severity")
    p.add_argument("--exclude", action="append", default=None, metavar="GLOB",
                   help="skip matching paths (repeatable; .qguardignore is also read)")
    p.add_argument("--include-docs", action="store_true", default=None,
                   help="also scan .md / .rst / .txt files")
    p.add_argument("--timeout", type=float, default=None,
                   help="network timeout in seconds (default: 8)")
    p.add_argument("--baseline", metavar="FILE",
                   help="report and fail only on findings that are not in this baseline")
    p.add_argument("--write-baseline", metavar="FILE",
                   help="record the current findings as the accepted baseline and exit")
    p.add_argument("--config", metavar="FILE",
                   help="configuration file (default: nearest .qguard.toml or pyproject.toml)")
    p.add_argument("--no-config", action="store_true", help="ignore configuration files")
    p.add_argument("-v", "--verbose", action="store_true", help="show inventory findings")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qguard", description="Quantum-safe scanner and post-quantum wrappers.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"qguard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = sub.add_parser("scan", help="scan paths, URLs, hosts or tokens (default: .)")
    p.add_argument("targets", nargs="*", default=None)
    _add_output(p)

    p = sub.add_parser("web", help="probe TLS endpoints for post-quantum key exchange")
    p.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    p.add_argument("--starttls", choices=sorted(STARTTLS), metavar="PROTO",
                   help="upgrade with STARTTLS first: " + ", ".join(sorted(STARTTLS)))
    _add_output(p)

    p = sub.add_parser("dns", help="check a zone's DNSSEC algorithms")
    p.add_argument("targets", nargs="+", metavar="DOMAIN")
    p.add_argument("--resolver", action="append", metavar="IP", help="DNS server to ask (repeatable)")
    _add_output(p)

    p = sub.add_parser("domain", help="scan a whole domain: DNSSEC, web hosts, mail servers")
    p.add_argument("targets", nargs="+", metavar="DOMAIN")
    p.add_argument("--subdomains", action="store_true",
                   help="also probe hosts found in certificate-transparency logs (crt.sh)")
    p.add_argument("--max-hosts", type=int, default=20, help="most hosts to probe per domain")
    p.add_argument("--no-mail", action="store_true", help="skip the MX / SMTP STARTTLS probes")
    p.add_argument("--resolver", action="append", metavar="IP", help="DNS server to ask (repeatable)")
    _add_output(p)

    p = sub.add_parser("ssh", help="probe SSH servers' key exchange and host keys")
    p.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    _add_output(p)

    p = sub.add_parser("host", help="audit this machine (VPS): TLS, SSH, VPN, tooling")
    p.add_argument("--root", default="/", help="filesystem root to audit (default: /)")
    _add_output(p)

    p = sub.add_parser("cloud", help="inventory cloud TLS policies, keys and certificates")
    p.add_argument("provider", choices=["aws", "file"],
                   help="aws = live read-only scan with boto3; file = exported CLI JSON")
    p.add_argument("targets", nargs="*", metavar="EXPORT.json",
                   help="for `file`: JSON written by aws / gcloud / az CLI commands")
    p.add_argument("--region", help="AWS region (default: from your AWS configuration)")
    p.add_argument("--profile", help="AWS profile name")
    _add_output(p)

    p = sub.add_parser("sig", help="inspect signatures, certificates and keys")
    p.add_argument("targets", nargs="+", metavar="FILE")
    _add_output(p)

    p = sub.add_parser("jwt", help="inspect a JSON Web Token's algorithm")
    p.add_argument("token")
    _add_output(p)

    p = sub.add_parser("algs", help="list the algorithm knowledge base, or explain one")
    p.add_argument("name", nargs="?")

    sub.add_parser("backends", help="show which post-quantum wrapper backends work here")
    cryptocli.add_parsers(sub)

    p = sub.add_parser("fix", help="propose post-quantum settings for server config files")
    p.add_argument("paths", nargs="+", metavar="PATH", help="config files or directories")
    p.add_argument("--write", action="store_true",
                   help="apply the changes (a .bak copy of each file is kept)")
    p.add_argument("--no-backup", action="store_true", help="with --write: do not keep .bak files")
    p.add_argument("--check", action="store_true",
                   help="exit 1 if any file needs a fix (for CI); changes nothing")
    return parser


def _emit(result: ScanResult, args: argparse.Namespace) -> int:
    fmt = args.format
    if not fmt and args.output:
        name = args.output.lower()
        fmt = "cbom" if name.endswith((".cbom.json", ".cdx.json")) else \
            _EXT_FORMAT.get(os.path.splitext(name)[1])
    fmt = fmt or args.config_values.get("format") or "text"
    minimum = Severity(args.min_severity or "info")

    if args.write_baseline:
        base = save_baseline(result, args.write_baseline)
        print(f"Wrote baseline with {sum(base.counts.values())} finding(s) "
              f"(score {base.score}) to {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        diff = compare(result, load_baseline(args.baseline))
        result.findings = diff.new
        note = f"Baseline {args.baseline}: {diff.summary()}"
        result.errors.insert(0, note)
        print(note, file=sys.stderr)
    if minimum > Severity.INFO and fmt != "text":
        result.findings = result.filtered(minimum)

    use_color = (not args.no_color and not args.output and sys.stdout.isatty()
                 and not os.environ.get("NO_COLOR"))
    text = render(result, fmt, color=use_color, verbose=args.verbose,
                  min_severity=minimum) if fmt == "text" else render(result, fmt)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        from .report import analyze
        a = analyze(result)
        print(f"Wrote {fmt} report to {args.output}  "
              f"(score {a['score']}/100, grade {a['grade']}, {len(result.findings)} findings)",
              file=sys.stderr)
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = Severity(args.fail_on)
        if any(f.severity >= threshold and not f.is_positive for f in result.findings):
            return 1
    return 0


def _cmd_algs(name: Optional[str]) -> int:
    if name:
        alg = lookup(name)
        if not alg:
            print(f"Unknown algorithm: {name}", file=sys.stderr)
            return 2
        print(f"{alg.name}\n  kind    {alg.kind}\n  status  {alg.status.value}\n  note    {alg.note}")
        if alg.fix:
            print(f"  fix     {alg.fix}")
        for ref in alg.references:
            print(f"  ref     {ref}")
        return 0
    width = max(len(a.name) for a in REGISTRY.values())
    for alg in sorted(REGISTRY.values(), key=lambda a: (a.status.value, a.name)):
        print(f"{alg.name:<{width}}  {alg.status.value:<18}  {alg.kind}")
    return 0


def _cmd_backends() -> int:
    from .wrap import available_backends
    for name, info in available_backends().items():
        state = "available" if info.get("available") else "unavailable"
        print(f"{name}: {state}")
        for key in ("kems", "signatures"):
            if info.get(key):
                print(f"  {key}: {', '.join(info[key])}")
        for key in ("reason", "note"):
            if info.get(key):
                print(f"  {info[key]}")
    return 0


def _cloud(args: argparse.Namespace) -> ScanResult:
    from .scanners import cloud

    result = ScanResult()
    if args.provider == "aws":
        result.targets.append("aws" + (f":{args.region}" if args.region else ""))
        found, errors = cloud.scan_aws(region=args.region, profile=args.profile)
        result.extend(found)
        result.errors.extend(errors)
    else:
        if not args.targets:
            result.errors.append("cloud file: give at least one exported JSON file")
        for path in args.targets:
            result.targets.append(path)
            found, errors = cloud.scan_export(path)
            result.extend(found)
            result.errors.extend(errors)
    result.dedupe()
    result.sort()
    return result


def _cmd_fix(args: argparse.Namespace) -> int:
    from .fix import fix_file
    from .scanner import ScanOptions, iter_files
    from .scanners.config import is_config

    files: list[str] = []
    for path in args.paths:
        if not os.path.exists(path):
            print(f"qguard: no such file or directory: {path}", file=sys.stderr)
            return 2
        if os.path.isfile(path):
            files.append(path)
        else:
            files += [f for f in iter_files(path, ScanOptions()) if is_config(f)]
    changed = 0
    for path in files:
        try:
            fixes, patch = fix_file(path, write=args.write and not args.check,
                                    backup=not args.no_backup)
        except OSError as exc:
            print(f"qguard: {path}: {exc.strerror or exc}", file=sys.stderr)
            return 2
        if not fixes:
            continue
        changed += 1
        sys.stdout.write(patch)
        for fix in fixes:
            print(f"# {path}:{fix.line}: {fix.reason}\n#   {fix.requires}")
    if not changed:
        print(f"No fixes to propose in {len(files)} config file(s).")
        return 0
    if args.check:
        print(f"\n{changed} file(s) need fixes.", file=sys.stderr)
        return 1
    if args.write:
        print(f"\nUpdated {changed} file(s)."
              + ("" if args.no_backup else " Originals saved as *.bak.")
              + "\nTest before reloading: `nginx -t`, `apachectl configtest`, `sshd -t`.")
    else:
        print(f"\n{changed} file(s) would change. Re-run with --write to apply.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "algs":
        return _cmd_algs(args.name)
    if args.command == "backends":
        return _cmd_backends()
    if args.command in cryptocli.COMMANDS:
        return cryptocli.run(args)
    if args.command == "fix":
        return _cmd_fix(args)

    try:
        return _run_scan(args)
    except (ConfigError, BaselineError) as exc:
        print(f"qguard: {exc}", file=sys.stderr)
        return 2


def _apply_config(args: argparse.Namespace) -> None:
    """Fill unset options from the configuration file; flags given on the command line win."""
    cfg: dict = {}
    if not args.no_config:
        start = "."
        for target in getattr(args, "targets", None) or []:
            if os.path.exists(target):
                start = target
                break
        cfg = load_config(start, args.config)
    args.config_values = cfg
    for key in ("fail_on", "min_severity", "timeout", "include_docs", "baseline"):
        if getattr(args, key, None) is None and key in cfg:
            setattr(args, key, cfg[key])
    args.exclude = (args.exclude or []) + list(cfg.get("exclude", []))
    if args.timeout is None:
        args.timeout = 8.0
    if args.write_baseline:
        args.baseline = None  # recording a baseline never filters by an older one
    if args.command == "scan" and not args.targets:
        args.targets = list(cfg.get("targets", ["."]))


def _run_scan(args: argparse.Namespace) -> int:
    _apply_config(args)
    options = ScanOptions(exclude=args.exclude, include_docs=bool(args.include_docs),
                          timeout=args.timeout)
    if args.command == "scan":
        targets = args.targets
    elif args.command == "web":
        options.starttls = args.starttls
        targets = [t if "://" in t else f"tls://{t}" for t in args.targets]
    elif args.command == "dns":
        options.resolvers = args.resolver
        targets = [t if t.startswith("dns://") else f"dns://{t}" for t in args.targets]
    elif args.command == "domain":
        options.resolvers = args.resolver
        options.subdomains = args.subdomains
        options.max_hosts = args.max_hosts
        options.mail = not args.no_mail
        targets = [t if t.startswith("domain://") else f"domain://{t}" for t in args.targets]
    elif args.command == "ssh":
        targets = [t if t.startswith("ssh://") else f"ssh://{t}" for t in args.targets]
    elif args.command == "host":
        options.host_root = args.root
        options.check_tools = os.path.abspath(args.root) == os.path.abspath(os.sep)
        targets = ["local:"]
    elif args.command == "cloud":
        return _emit(_cloud(args), args)
    elif args.command == "jwt":
        targets = [f"jwt:{args.token}"]
    else:  # sig
        missing = [t for t in args.targets if not os.path.exists(t)]
        if missing:
            print(f"qguard: no such file: {', '.join(missing)}", file=sys.stderr)
            return 2
        targets = args.targets
    return _emit(scan(targets, options), args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
