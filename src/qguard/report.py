"""Scoring, analysis and report rendering (text, Markdown, HTML, JSON, SARIF, CBOM)."""

from __future__ import annotations

import datetime as dt
import html
import json
import uuid
from collections import Counter, OrderedDict
from typing import Any

from . import __version__
from .algorithms import REF_CNSA2, REF_FIPS203, REF_FIPS204, REF_FIPS205, REF_IR8547, by_name
from .compliance import to_compliance
from .models import Finding, ScanResult, Severity, Status, Usage

TOOL = "qguard"
URL = "https://github.com/700799/qguard"

WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 12, Severity.MEDIUM: 5, Severity.LOW: 1,
           Severity.INFO: 0}
GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


def score(findings: list[Finding]) -> int:
    """Quantum-readiness score, 0-100.

    Each rule costs its severity weight once, and repeats of the same rule add
    1/2, 1/3, ... of that weight, so one systemic problem in a large codebase
    does not drown out everything else.
    """
    per_rule: dict[tuple, int] = Counter((f.rule_id, f.severity) for f in findings)
    total = 0.0
    for (_rule, sev), n in per_rule.items():
        total += WEIGHTS[sev] * sum(1.0 / k for k in range(1, n + 1))
    return max(0, round(100 - total))


def grade(value: int) -> str:
    return next(g for floor, g in GRADES if value >= floor)


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

PHASES = [
    ("now", "Fix now: broken today",
     "These are weak against today's attackers, with or without a quantum computer."),
    ("hndl", "Protect confidentiality: harvest now, decrypt later",
     "Key exchange and public-key encryption that falls to Shor's algorithm. Anything sent "
     "or stored under it today can be recorded and decrypted once a quantum computer exists, "
     "so this is the part of the migration that is already urgent."),
    ("auth", "Plan the signature and certificate migration",
     "Signatures and certificates cannot be attacked retroactively, but they must be replaced "
     "before a quantum computer can forge them. NIST IR 8547 deprecates RSA, ECDSA, EdDSA and "
     "(EC)DH after 2030 and disallows them after 2035."),
    ("hygiene", "Hygiene and crypto-agility",
     "Lower-risk items: pre-standard PQC, reduced symmetric margins, unpinned defaults."),
]


def _phase(f: Finding) -> str:
    if f.is_positive or f.severity == Severity.INFO:
        return "ok" if f.is_positive else "inventory"
    if f.status == Status.BROKEN or f.severity == Severity.CRITICAL:
        return "now"
    if f.severity == Severity.HIGH and f.usage in (
            Usage.KEY_EXCHANGE, Usage.ENCRYPTION, Usage.PROTOCOL, Usage.KEY_MATERIAL,
            Usage.UNKNOWN):
        return "hndl"
    if f.severity in (Severity.HIGH, Severity.MEDIUM):
        return "hndl" if f.usage in (Usage.KEY_EXCHANGE, Usage.ENCRYPTION) else "auth"
    return "hygiene"


def analyze(result: ScanResult) -> dict[str, Any]:
    """Aggregate a scan into the structure every report format is built from."""
    findings = result.findings
    value = score(findings)
    phases: "OrderedDict[str, list[Finding]]" = OrderedDict(
        (key, []) for key in ("now", "hndl", "auth", "hygiene", "ok", "inventory"))
    for f in findings:
        phases[_phase(f)].append(f)

    risky = [f for f in findings if not f.is_positive and f.severity > Severity.INFO]
    algorithms = Counter(f.algorithm for f in risky if f.algorithm)
    usages = Counter(f.usage.value for f in risky)
    safe_algs = Counter(f.algorithm for f in findings
                        if f.is_positive and f.usage != Usage.LIBRARY)

    incomplete = not findings and bool(result.errors)
    if incomplete:
        verdict = "Scan incomplete: nothing could be analysed (see notes)."
    elif not findings:
        verdict = "No cryptography was detected in the scanned targets."
    elif not risky:
        verdict = "No quantum-vulnerable cryptography was found."
    elif phases["now"]:
        verdict = "Not quantum-ready, and some cryptography is weak against classical attacks today."
    elif phases["hndl"]:
        verdict = ("Not quantum-ready: confidentiality depends on key exchange or encryption "
                   "that a quantum computer breaks.")
    elif phases["auth"]:
        verdict = ("Confidentiality looks covered; signatures and certificates still need a "
                   "migration plan.")
    else:
        verdict = "Largely quantum-ready; only hygiene items remain."

    return {
        "score": value,
        "grade": grade(value),
        "verdict": verdict,
        "complete": not incomplete,
        "counts": result.counts(),
        "files_scanned": result.files_scanned,
        "vulnerable_algorithms": dict(algorithms.most_common()),
        "usages": dict(usages.most_common()),
        "quantum_safe_in_use": dict(safe_algs.most_common()),
        "phases": phases,
    }


def _recommendations(items: list[Finding]) -> list[tuple[str, list[Finding]]]:
    """Distinct recommendations with the findings each one resolves."""
    grouped: "OrderedDict[str, list[Finding]]" = OrderedDict()
    for f in items:
        grouped.setdefault(f.recommendation or "Review manually.", []).append(f)
    return sorted(grouped.items(), key=lambda kv: (-max(x.severity.rank for x in kv[1]),
                                                   -len(kv[1])))


def snippets(result: ScanResult) -> list[tuple[str, str, str]]:
    """(title, language, code) migration snippets relevant to what was found."""
    out: list[tuple[str, str, str]] = []
    risky = [f for f in result.findings if not f.is_positive and f.severity > Severity.INFO]
    code = [f for f in risky if f.scanner in ("python", "pattern", "dependency", "jwt")]
    if any(f.usage in (Usage.KEY_EXCHANGE, Usage.ENCRYPTION, Usage.UNKNOWN,
                       Usage.KEY_MATERIAL) for f in code):
        out.append(("Hybrid public-key encryption (X25519 + ML-KEM-768)", "python", (
            "from qguard.wrap import HybridKEM, seal, open_sealed\n\n"
            "keys = HybridKEM().keygen()            # publish keys.public, keep keys.secret\n"
            "blob = seal(keys.public, b\"payload\")   # replaces RSA-OAEP / ECIES / sealed boxes\n"
            "data = open_sealed(keys.secret, blob)\n\n"
            "# Or derive a session key yourself:\n"
            "ct, shared = HybridKEM().encapsulate(keys.public)\n"
            "assert HybridKEM().decapsulate(keys.secret, ct) == shared")))
    if any(f.usage in (Usage.SIGNATURE, Usage.CODE_SIGNING, Usage.UNKNOWN,
                       Usage.KEY_MATERIAL) for f in code):
        out.append(("Hybrid signatures (Ed25519 + ML-DSA-65)", "python", (
            "from qguard.wrap import HybridSignature, Signature\n\n"
            "signer = HybridSignature()             # valid only if both halves verify\n"
            "keys = signer.keygen()\n"
            "sig = signer.sign(keys.secret, message)\n"
            "assert signer.verify(keys.public, message, sig)\n\n"
            "pq_only = Signature(\"ML-DSA-65\")       # or \"SLH_DSA_PURE_SHA2_128S\" via liboqs")))
    rules = {f.rule_id for f in risky}
    if rules & {"QS-TLS-GROUPS-CLASSICAL", "QS-TLS-GROUPS-DEFAULT", "QS-TLS-CLASSICAL",
                "QS-TLS-NO-13", "QS-TLS-GROUPS-LEGACY", "QS-TLS-PQ-DRAFT", "QS-HOST-OPENSSL"}:
        out.append(("TLS: prefer the X25519MLKEM768 hybrid group (OpenSSL 3.5+)", "nginx", (
            "# nginx\n"
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n\n"
            "# Apache httpd\n"
            "# SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1\n\n"
            "# HAProxy (global)\n"
            "# ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1\n\n"
            "# Caddy\n"
            "# tls { curves x25519mlkem768 x25519 }")))
    if rules & {"QS-SSH-KEX-CLASSICAL", "QS-SSH-KEX-WEAK", "QS-SSH-KEX-DEFAULT",
                "QS-HOST-OPENSSH"}:
        out.append(("SSH: hybrid post-quantum key exchange (OpenSSH 9.9+)", "text", (
            "# /etc/ssh/sshd_config\n"
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n\n"
            "# then: sshd -t && systemctl reload ssh\n"
            "# verify: qguard ssh your-host")))
    if rules & {"QS-WG-NO-PSK"}:
        out.append(("WireGuard: add a pre-shared key to every peer", "ini", (
            "# wg genpsk > peer.psk   (share over a channel you trust)\n"
            "[Peer]\nPublicKey = ...\nPresharedKey = <contents of peer.psk>")))
    return out


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
           "low": "\033[36m", "info": "\033[32m"}
_RESET = "\033[0m"


def to_text(result: ScanResult, color: bool = False, verbose: bool = False,
            min_severity: Severity = Severity.INFO) -> str:
    a = analyze(result)

    def tint(sev: str, text: str) -> str:
        return f"{_COLORS[sev]}{text}{_RESET}" if color else text

    lines = [f"{TOOL} {__version__}  quantum-safe analysis", ""]
    c = a["counts"]
    lines.append(f"Score   {a['score']}/100  (grade {a['grade']})" if a["complete"]
                 else "Score   n/a")
    lines.append(f"Verdict {a['verdict']}")
    lines.append("Found   " + "  ".join(
        tint(s, f"{c[s]} {s}") for s in ("critical", "high", "medium", "low", "info")))
    lines.append(f"Scanned {a['files_scanned']} file(s); targets: {', '.join(result.targets) or '-'}")
    if a["vulnerable_algorithms"]:
        lines.append("At risk " + ", ".join(f"{k} x{v}" for k, v in
                                           list(a["vulnerable_algorithms"].items())[:8]))
    if a["quantum_safe_in_use"]:
        lines.append("PQ used " + ", ".join(f"{k} x{v}" for k, v in
                                           a["quantum_safe_in_use"].items()))

    for key, title, _why in PHASES:
        items = [f for f in a["phases"][key] if f.severity >= min_severity]
        if not items:
            continue
        lines += ["", f"== {title} ({len(items)}) =="]
        for f in items:
            lines.append(f"{tint(f.severity.value, '[' + f.severity.value.upper() + ']')} {f.title}")
            lines.append(f"    at   {f.location}")
            if verbose and f.message:
                lines.append(f"    why  {f.message}")
            if verbose and f.recommendation:
                lines.append(f"    fix  {f.recommendation}")
        if not verbose:
            lines.append("  What to do:")
            for rec, group in _recommendations(items)[:5]:
                lines.append(f"   - {rec}  [{len(group)} finding(s)]")
    good = a["phases"]["ok"]
    if good and min_severity <= Severity.INFO:
        lines += ["", f"== Already quantum-safe ({len(good)}) =="]
        for f in good if verbose else good[:10]:
            lines.append(f"{tint('info', '[OK]')} {f.title}  ({f.location})")
        if not verbose and len(good) > 10:
            lines.append(f"    ... {len(good) - 10} more (use -v)")
    inventory = a["phases"]["inventory"]
    if inventory and min_severity <= Severity.INFO:
        if verbose:
            lines += ["", f"== Inventory ({len(inventory)}) =="]
            lines += [f"[INFO] {f.title}  ({f.location})" for f in inventory]
        else:
            lines += ["", f"{len(inventory)} inventory item(s) not shown (use -v)."]
    if result.errors:
        lines += ["", "== Notes =="] + [f"  ! {e}" for e in result.errors]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #

def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(result: ScanResult) -> str:
    a = analyze(result)
    c = a["counts"]
    out = [
        "# Quantum-safe analysis", "",
        f"*Generated by {TOOL} {__version__} on {result.started}*", "",
        f"**Score: {a['score']}/100 (grade {a['grade']})**  ", f"{a['verdict']}", "",
        "| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
        f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} |", "",
        f"Targets: {', '.join('`' + t + '`' for t in result.targets) or '-'}  ",
        f"Files scanned: {a['files_scanned']}", "",
    ]
    if a["vulnerable_algorithms"]:
        out += ["## What is at risk", "", "| Algorithm | Occurrences | Why |", "|---|---|---|"]
        for name, n in a["vulnerable_algorithms"].items():
            why = by_name(name).note if by_name(name) else ""
            out.append(f"| {_md(name)} | {n} | {_md(why[:160])} |")
        out.append("")
    if a["quantum_safe_in_use"]:
        out += ["## Already quantum-safe", ""]
        out += [f"- **{_md(k)}** in {v} place(s)" for k, v in a["quantum_safe_in_use"].items()]
        out.append("")

    out += ["## Recommendations, in priority order", ""]
    step = 0
    for key, title, why in PHASES:
        items = a["phases"][key]
        if not items:
            continue
        step += 1
        out += [f"### {step}. {title}", "", why, ""]
        for rec, group in _recommendations(items):
            worst = max(group, key=lambda f: f.severity.rank).severity.value.upper()
            out.append(f"- **[{worst}] {_md(rec)}**")
            for f in group[:8]:
                out.append(f"  - `{f.location}`: {_md(f.title)}")
            if len(group) > 8:
                out.append(f"  - ... and {len(group) - 8} more")
        out.append("")
    if step == 0:
        out += ["Nothing to migrate in the scanned targets.", ""]

    snips = snippets(result)
    if snips:
        out += ["## Drop-in replacements", ""]
        for title, lang, code in snips:
            out += [f"### {title}", "", f"```{lang}", code, "```", ""]

    risky = [f for f in result.findings if f.severity > Severity.INFO]
    if risky:
        out += ["## All findings", "", "| Severity | Finding | Location | Algorithm | Use |",
                "|---|---|---|---|---|"]
        for f in risky:
            out.append(f"| {f.severity.value} | {_md(f.title)} | `{_md(f.location)}` | "
                       f"{_md(f.algorithm)} | {f.usage.value} |")
        out.append("")
    if result.errors:
        out += ["## Notes", ""] + [f"- {_md(e)}" for e in result.errors] + [""]
    out += [
        "## References", "",
        f"- NIST IR 8547, Transition to Post-Quantum Cryptography Standards: {REF_IR8547}",
        f"- FIPS 203 (ML-KEM): {REF_FIPS203}", f"- FIPS 204 (ML-DSA): {REF_FIPS204}",
        f"- FIPS 205 (SLH-DSA): {REF_FIPS205}", f"- NSA CNSA 2.0: {REF_CNSA2}", "",
        "*Static and network analysis finds what is visible; it does not prove the absence of "
        "vulnerable cryptography. Treat this as an inventory to verify, not a certification.*",
        "",
    ]
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1a1d21;--mut:#5c6570;--line:#d9dee4;--card:#f6f8fa}
@media(prefers-color-scheme:dark){:root{--bg:#0f1318;--fg:#e6e9ec;--mut:#9aa4af;--line:#2a323b;--card:#171c23}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:860px;margin:0 auto;padding:20px 16px 60px}h1{font-size:1.5rem;margin:.2em 0}
h2{font-size:1.15rem;margin:1.8em 0 .5em;border-bottom:1px solid var(--line);padding-bottom:.3em}
.mut{color:var(--mut);font-size:.9rem}.score{display:flex;gap:16px;align-items:center;margin:16px 0}
.ring{flex:none;width:92px;height:92px;border-radius:50%;display:grid;place-items:center;font-weight:700;font-size:1.5rem;border:6px solid var(--c)}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.pill{padding:3px 10px;border-radius:999px;font-size:.85rem;border:1px solid var(--line)}
.f{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--c);border-radius:8px;padding:10px 12px;margin:10px 0}
.f b{display:block}.f code,.loc{font:13px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.f p{margin:.35em 0}.fix{border-top:1px dashed var(--line);padding-top:.35em}
pre{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;overflow-x:auto;font:13px/1.45 ui-monospace,Menlo,Consolas,monospace}
.critical{--c:#c62828}.high{--c:#e5533d}.medium{--c:#d9a400}.low{--c:#2f8fbf}.info{--c:#2e9e5b}
details{margin:8px 0}summary{cursor:pointer}
"""


def to_html(result: ScanResult) -> str:
    a = analyze(result)
    e = html.escape
    c = a["counts"]
    ring = "info" if a["score"] >= 90 else "medium" if a["score"] >= 60 else "high"
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Quantum-safe analysis</title>", f"<style>{_CSS}</style></head><body><main>",
        "<h1>Quantum-safe analysis</h1>",
        f"<div class='mut'>{TOOL} {e(__version__)} &middot; {e(result.started)} &middot; "
        f"{a['files_scanned']} file(s) &middot; {e(', '.join(result.targets))}</div>",
        f"<div class='score'><div class='ring {ring}'>{a['score']}</div><div>"
        f"<b>Grade {a['grade']}</b><br>{e(a['verdict'])}</div></div>",
        "<div class='counts'>" + "".join(
            f"<span class='pill {s}' style='border-color:var(--c)'>{c[s]} {s}</span>"
            for s in ("critical", "high", "medium", "low", "info")) + "</div>",
    ]

    def card(f: Finding) -> str:
        sev = "info" if f.is_positive else f.severity.value
        body = f"<div class='f {sev}'><b>{e(f.title)}</b><span class='loc'>{e(f.location)}</span>"
        if f.message:
            body += f"<p>{e(f.message)}</p>"
        if f.recommendation:
            body += f"<p class='fix'><b>Recommendation</b>{e(f.recommendation)}</p>"
        return body + "</div>"

    for key, title, why in PHASES:
        items = a["phases"][key]
        if items:
            parts.append(f"<h2>{e(title)} ({len(items)})</h2><p class='mut'>{e(why)}</p>")
            parts += [card(f) for f in items]
    if a["phases"]["ok"]:
        parts.append(f"<h2>Already quantum-safe ({len(a['phases']['ok'])})</h2>")
        parts += [card(f) for f in a["phases"]["ok"]]
    snips = snippets(result)
    if snips:
        parts.append("<h2>Drop-in replacements</h2>")
        for title, _lang, code in snips:
            parts.append(f"<h3>{e(title)}</h3><pre>{e(code)}</pre>")
    if a["phases"]["inventory"]:
        parts.append(f"<details><summary>Inventory ({len(a['phases']['inventory'])})</summary>")
        parts += [card(f) for f in a["phases"]["inventory"]]
        parts.append("</details>")
    if result.errors:
        parts.append("<h2>Notes</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in result.errors)
                     + "</ul>")
    parts.append(
        "<p class='mut'>Timeline per NIST IR 8547: RSA, ECDSA, EdDSA and (EC)DH are deprecated "
        "after 2030 and disallowed after 2035. This report is an inventory to verify, not a "
        "certification.</p></main></body></html>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# JSON / SARIF / CBOM
# --------------------------------------------------------------------------- #

def to_dict(result: ScanResult) -> dict[str, Any]:
    a = analyze(result)
    summary = {k: v for k, v in a.items() if k != "phases"}
    summary["phases"] = {k: len(v) for k, v in a["phases"].items()}
    return {
        "tool": {"name": TOOL, "version": __version__, "url": URL},
        "generated": result.started,
        "targets": result.targets,
        "summary": summary,
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }


def to_json(result: ScanResult) -> str:
    return json.dumps(to_dict(result), indent=2) + "\n"


_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
                Severity.LOW: "note", Severity.INFO: "note"}
_SARIF_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                Severity.LOW: "3.0", Severity.INFO: "0.0"}


def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0 for GitHub code scanning and similar. Positive findings are left out."""
    rules: "OrderedDict[str, dict]" = OrderedDict()
    results = []
    for f in result.findings:
        if f.is_positive or f.severity == Severity.INFO:
            continue
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": f"{f.algorithm or 'Cryptography'}: {f.status.value}"},
                "helpUri": (f.references[0] if f.references else URL),
                "properties": {"tags": ["security", "cryptography", "post-quantum"],
                               "security-severity": _SARIF_SCORE[f.severity]},
            }
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {
            "uri": f.target.replace("\\", "/")}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line,
                                                 "startColumn": max(1, f.column)}
        text = f"{f.title}. {f.message}".strip()
        if f.recommendation:
            text += f" Recommendation: {f.recommendation}"
        results.append({
            "ruleId": f.rule_id, "level": _SARIF_LEVEL[f.severity], "message": {"text": text},
            "locations": [loc],
            "properties": {"algorithm": f.algorithm, "usage": f.usage.value,
                           "status": f.status.value, "confidence": f.confidence},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL, "version": __version__,
                                      "informationUri": URL, "rules": list(rules.values())}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2) + "\n"


_PRIMITIVE = {"kem": "kem", "hybrid-kem": "combiner", "signature": "signature",
              "asymmetric": "pke", "hash": "hash", "symmetric": "block-cipher",
              "protocol": "other", "library": "other", "unknown": "unknown"}


def to_cbom(result: ScanResult) -> str:
    """CycloneDX 1.6 cryptographic bill of materials (CBOM)."""
    components: "OrderedDict[str, dict]" = OrderedDict()
    for f in result.findings:
        if not f.algorithm or f.usage == Usage.LIBRARY:
            continue
        ref = "crypto/algorithm/" + f.algorithm.lower().replace(" ", "-")
        if ref not in components:
            alg = by_name(f.algorithm)
            kind = alg.kind if alg else "unknown"
            primitive = "key-agree" if alg and alg.id in ("DH", "ECDH", "X25519", "X448") \
                else "stream-cipher" if alg and alg.id in ("RC4", "CHACHA20") \
                else _PRIMITIVE.get(kind, "unknown")
            props: dict[str, Any] = {"primitive": primitive}
            if not f.status.is_safe:
                props["nistQuantumSecurityLevel"] = 0
            components[ref] = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": f.algorithm,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "evidence": {"occurrences": []},
                "properties": [{"name": "qguard:status", "value": f.status.value}],
            }
        occ: dict[str, Any] = {"location": f.target}
        if f.line:
            occ["line"] = f.line
        occ["additionalContext"] = f.usage.value
        components[ref]["evidence"]["occurrences"].append(occ)

    for f in result.findings:
        if f.rule_id.startswith("QS-CERT-KEY") and f.metadata.get("subject"):
            m = f.metadata
            ref = f"crypto/certificate/{m['subject']}@{f.target}"
            components.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": str(m["subject"]),
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": str(m["subject"]), "issuerName": str(m.get("issuer", "")),
                    "notValidAfter": str(m.get("not_after", "")) + "T00:00:00Z",
                    "certificateFormat": "X.509"}},
                "properties": [
                    {"name": "qguard:key-algorithm", "value": str(m.get("key_algorithm", ""))},
                    {"name": "qguard:signature-algorithm",
                     "value": str(m.get("signature_algorithm", ""))},
                    {"name": "qguard:status", "value": f.status.value}],
            })

    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": TOOL,
                                      "version": __version__}]},
        },
        "components": list(components.values()),
    }
    return json.dumps(doc, indent=2) + "\n"


FORMATS = {"text": None, "md": to_markdown, "html": to_html, "json": to_json,
           "sarif": to_sarif, "cbom": to_cbom, "compliance": to_compliance}


def render(result: ScanResult, fmt: str, **text_options) -> str:
    if fmt == "text":
        return to_text(result, **text_options)
    return FORMATS[fmt](result)
