"""MCP server: lets an AI agent run qguard scans.

    pip install "qguard[mcp]"
    qguard-mcp --root /path/to/project          # files only
    qguard-mcp --root . --allow-network         # also live TLS / SSH / DNS probes

Two guard rails apply to every tool call, whatever the agent asks for:

* file targets must resolve inside ``--root`` (symlinks and ``..`` included);
* network targets are refused unless the server was started with ``--allow-network``.

The tool functions in this module are plain Python and can be called directly.
"""

from __future__ import annotations

import argparse
import os
from typing import Any, Optional

from . import __version__
from .algorithms import REGISTRY, lookup
from .models import Severity

MAX_FINDINGS = 200
NETWORK_SCHEMES = ("https://", "http://", "tls://", "ssh://", "dns://", "domain://", "smtp://",
                   "submission://", "imap://", "pop3://", "ftp://", "postgres://", "postgresql://")


class ToolError(ValueError):
    """A tool call was refused or had invalid arguments."""


class Policy:
    """What the server is allowed to touch."""

    def __init__(self, root: str = ".", allow_network: bool = False):
        self.root = os.path.realpath(root)
        self.allow_network = allow_network
        if not os.path.isdir(self.root):
            raise ToolError(f"root {root!r} is not a directory")

    def resolve_path(self, path: str) -> str:
        """Absolute path of ``path`` if it lies inside the root; raises otherwise."""
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ToolError("path must be a non-empty string")
        full = os.path.realpath(os.path.join(self.root, path))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise ToolError(f"{path!r} is outside the allowed root")
        if not os.path.exists(full):
            raise ToolError(f"{path!r} does not exist")
        return full

    def check_target(self, target: str) -> str:
        """A scan target the policy permits, normalised for :func:`qguard.scan`."""
        if not isinstance(target, str) or not target.strip():
            raise ToolError("each target must be a non-empty string")
        target = target.strip()
        low = target.lower()
        if low.startswith(NETWORK_SCHEMES):
            if not self.allow_network:
                raise ToolError("network targets are disabled; start the server with "
                                "--allow-network to probe hosts")
            return target
        if low.startswith(("local:", "host:", "jwt:")) or "://" in low:
            raise ToolError(f"target {target!r} is not available through the MCP server")
        return self.resolve_path(target)


def _finding(f, root: str) -> dict:
    target = f.target
    absolute = os.path.realpath(target) if not target.startswith(NETWORK_SCHEMES) else target
    if absolute.startswith(root + os.sep):
        target = os.path.relpath(absolute, root)
    return {"severity": f.severity.value, "status": f.status.value, "title": f.title,
            "location": target + (f":{f.line}" if f.line else ""), "algorithm": f.algorithm,
            "usage": f.usage.value, "rule_id": f.rule_id, "why": f.message,
            "fix": f.recommendation}


def tool_scan(policy: Policy, targets: list, min_severity: str = "low",
              max_findings: int = 50) -> dict:
    """Scan files/directories (and hosts, if enabled) for quantum-vulnerable cryptography."""
    from .report import analyze
    from .scanner import ScanOptions, scan

    if not isinstance(targets, list) or not targets:
        raise ToolError("targets must be a non-empty list")
    if len(targets) > 50:
        raise ToolError("at most 50 targets per call")
    try:
        minimum = Severity(min_severity)
    except ValueError as exc:
        raise ToolError("min_severity must be one of critical, high, medium, low, info") from exc
    limit = max(1, min(int(max_findings), MAX_FINDINGS))
    result = scan([policy.check_target(t) for t in targets], ScanOptions(timeout=8.0))
    summary = analyze(result)
    shown = [f for f in result.findings if f.severity >= minimum]
    return {
        "score": summary["score"], "grade": summary["grade"], "verdict": summary["verdict"],
        "counts": summary["counts"], "files_scanned": result.files_scanned,
        "findings": [_finding(f, policy.root) for f in shown[:limit]],
        "truncated": len(shown) > limit, "total_matching": len(shown),
        "notes": result.errors[:20],
    }


def tool_explain_algorithm(name: str) -> dict:
    """Is this algorithm quantum-safe, why, and what replaces it?"""
    if not isinstance(name, str) or not name.strip():
        raise ToolError("name must be a non-empty string")
    alg = lookup(name)
    if alg is None:
        return {"known": False, "name": name,
                "hint": "Try names such as RSA, ECDH, X25519, Kyber768, ML-KEM-768, ML-DSA-65."}
    return {"known": True, "name": alg.name, "kind": alg.kind, "status": alg.status.value,
            "quantum_safe": alg.status.is_safe, "note": alg.note, "replacement": alg.fix,
            "references": list(alg.references)}


def tool_list_algorithms(status: Optional[str] = None) -> dict:
    """The algorithm knowledge base, optionally filtered by status."""
    statuses = sorted({a.status.value for a in REGISTRY.values()})
    if status is not None and status not in statuses:
        raise ToolError(f"status must be one of {', '.join(statuses)}")
    rows = [{"name": a.name, "kind": a.kind, "status": a.status.value}
            for a in sorted(REGISTRY.values(), key=lambda a: (a.status.value, a.name))
            if status is None or a.status.value == status]
    return {"algorithms": rows, "statuses": statuses}


def tool_propose_fixes(policy: Policy, path: str) -> dict:
    """Post-quantum settings for a server config file, as a unified diff. Writes nothing."""
    from .fix import fix_file

    full = policy.resolve_path(path)
    if not os.path.isfile(full):
        raise ToolError(f"{path!r} is not a file")
    fixes, patch = fix_file(full, write=False)
    rel = os.path.relpath(full, policy.root)
    return {"path": rel, "diff": patch.replace(full, rel),
            "fixes": [{"line": f.line, "reason": f.reason, "requires": f.requires}
                      for f in fixes]}


def tool_compliance(policy: Policy, targets: list) -> dict:
    """Migration deadlines (NIST IR 8547, CNSA 2.0) for the findings in the targets."""
    from .compliance import compliance_rows
    from .scanner import ScanOptions, scan

    if not isinstance(targets, list) or not targets:
        raise ToolError("targets must be a non-empty list")
    result = scan([policy.check_target(t) for t in targets[:50]], ScanOptions(timeout=8.0))
    rows = compliance_rows(result)
    for row in rows:
        loc = row["location"]
        if os.path.realpath(loc.split(":")[0]).startswith(policy.root + os.sep):
            row["location"] = os.path.relpath(os.path.realpath(loc.rsplit(":", 1)[0]), policy.root) \
                + (":" + loc.rsplit(":", 1)[1] if ":" in loc else "")
    return {"rows": rows[:MAX_FINDINGS], "truncated": len(rows) > MAX_FINDINGS}


INSTRUCTIONS = (
    "qguard finds cryptography that a quantum computer will break and says how to replace it. "
    "Call `scan` on a project path first; use `explain_algorithm` for background, "
    "`propose_fixes` for nginx/Apache/HAProxy/sshd configs, and `compliance` for deadlines. "
    "Severity high = key exchange or encryption exposed to record-now-decrypt-later.")


def build_server(root: str = ".", allow_network: bool = False):
    """Create the MCP server (needs the ``mcp`` package)."""
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer as Server
    except ImportError:
        try:  # mcp 1.x
            from mcp.server.fastmcp import FastMCP as Server
        except ImportError as exc:
            raise RuntimeError('the MCP server needs the mcp package: pip install "qguard[mcp]"') \
                from exc

    policy = Policy(root, allow_network)
    server = Server("qguard", instructions=INSTRUCTIONS)

    def answer(work) -> dict[str, Any]:
        # A refused or invalid call is an answer the agent should read, not a crash:
        # SDK versions differ in how much of an exception they pass on.
        try:
            return work()
        except ToolError as exc:
            return {"error": str(exc)}

    @server.tool()
    def scan(targets: list[str], min_severity: str = "low", max_findings: int = 50) -> dict[str, Any]:
        """Scan paths inside the project root (and hosts such as https://example.com or
        ssh://host when the server allows network access) for quantum-vulnerable
        cryptography. Returns a 0-100 score, a verdict and the findings, most severe first."""
        return answer(lambda: tool_scan(policy, targets, min_severity, max_findings))

    @server.tool()
    def explain_algorithm(name: str) -> dict[str, Any]:
        """Explain whether an algorithm (e.g. RSA, X25519, Kyber768, ML-KEM-768) is
        quantum-safe, why, and what to replace it with."""
        return answer(lambda: tool_explain_algorithm(name))

    @server.tool()
    def list_algorithms(status: Optional[str] = None) -> dict[str, Any]:
        """List known algorithms, optionally only those with one status
        (quantum-vulnerable, broken, quantum-safe, hybrid, pre-standard-pqc, quantum-weakened)."""
        return answer(lambda: tool_list_algorithms(status))

    @server.tool()
    def propose_fixes(path: str) -> dict[str, Any]:
        """Propose post-quantum TLS / SSH settings for one server config file inside the
        project root, as a unified diff. Nothing is written."""
        return answer(lambda: tool_propose_fixes(policy, path))

    @server.tool()
    def compliance(targets: list[str]) -> dict[str, Any]:
        """List the NIST IR 8547 and CNSA 2.0 deadlines that apply to the findings in the
        given targets, most urgent first."""
        return answer(lambda: tool_compliance(policy, targets))

    return server


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="qguard-mcp", description="qguard MCP server (stdio).")
    parser.add_argument("--root", default=".", help="directory the agent may scan (default: .)")
    parser.add_argument("--allow-network", action="store_true",
                        help="permit live TLS / SSH / DNS probes of hosts the agent names")
    parser.add_argument("--version", action="version", version=f"qguard-mcp {__version__}")
    args = parser.parse_args(argv)
    try:
        server = build_server(args.root, args.allow_network)
    except (RuntimeError, ToolError) as exc:
        parser.exit(2, f"qguard-mcp: {exc}\n")
    server.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
