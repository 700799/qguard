"""Compliance view: when must each finding be gone?

Two timelines are applied:

* **NIST IR 8547**: quantum-vulnerable public-key algorithms at 112-bit classical
  strength (RSA-2048, 2048-bit DH/DSA) are deprecated after 2030; all of them
  are disallowed after 2035.
* **NSA CNSA 2.0**: binding for US National Security Systems and widely used as
  a benchmark. It sets a "support and prefer" date and an "exclusively use"
  date per product category.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Optional

from .models import Finding, ScanResult, Severity, Status, Usage

NIST_DEPRECATED = dt.date(2030, 12, 31)
NIST_DISALLOWED = dt.date(2035, 12, 31)

# category -> (support-and-prefer year, exclusively-use year)
CNSA_CATEGORIES = {
    "Software and firmware signing": (2025, 2030),
    "Web browsers/servers and cloud services": (2025, 2033),
    "Traditional networking equipment (VPNs, routers)": (2026, 2030),
    "Operating systems": (2027, 2033),
    "Custom applications and legacy equipment": (None, 2033),
}


@dataclass(frozen=True)
class Deadline:
    framework: str
    requirement: str
    due: Optional[dt.date]  # None = already non-compliant, act now

    def state(self, today: dt.date) -> str:
        if self.due is None:
            return "act now"
        days = (self.due - today).days
        if days < 0:
            return "overdue"
        if days <= 365:
            return "due within a year"
        return "on track"


def cnsa_category(f: Finding) -> str:
    rule = f.rule_id
    if f.usage == Usage.CODE_SIGNING:
        return "Software and firmware signing"
    if rule.startswith(("QS-SSH", "QS-WG", "QS-IPSEC")) or f.target.startswith("ssh://"):
        return "Traditional networking equipment (VPNs, routers)"
    if rule.startswith("QS-HOST"):
        return "Operating systems"
    if rule.startswith(("QS-TLS", "QS-CERT", "QS-STARTTLS", "QS-DNS", "QS-CLOUD")) \
            or f.scanner in ("network", "cloud", "dns"):
        return "Web browsers/servers and cloud services"
    return "Custom applications and legacy equipment"


def _is_112_bit(f: Finding) -> bool:
    """RSA / DH / DSA below 3072 bits (or of unknown size) count as 112-bit strength."""
    name = f.algorithm.lower()
    if not any(token in name for token in ("rsa", "diffie", "dsa")) or "ecdsa" in name \
            or "ml-dsa" in name or "slh-dsa" in name:
        return False
    bits = f.metadata.get("key_bits") or 0
    return not bits or bits < 3072


def deadlines(f: Finding) -> list[Deadline]:
    """Every deadline that applies to one finding. Empty for quantum-safe findings."""
    if f.status.is_safe or f.severity == Severity.INFO and f.usage == Usage.LIBRARY:
        return []
    out: list[Deadline] = []
    category = cnsa_category(f)
    prefer, exclusive = CNSA_CATEGORIES[category]

    if f.status == Status.BROKEN:
        out.append(Deadline("NIST SP 800-131A", "Already disallowed or deprecated", None))
        out.append(Deadline("CNSA 2.0", f"{category}: not an approved algorithm", None))
        return out
    if f.status == Status.VULNERABLE:
        if _is_112_bit(f):
            out.append(Deadline("NIST IR 8547", "Deprecated after 2030 (112-bit strength)",
                                NIST_DEPRECATED))
        out.append(Deadline("NIST IR 8547", "Disallowed after 2035", NIST_DISALLOWED))
    if f.status in (Status.VULNERABLE, Status.WEAKENED, Status.LEGACY_PQC):
        need = "AES-256" if f.status == Status.WEAKENED else "CNSA 2.0 algorithms"
        if prefer is not None:
            out.append(Deadline("CNSA 2.0", f"{category}: support and prefer {need}",
                                dt.date(prefer, 12, 31)))
        out.append(Deadline("CNSA 2.0", f"{category}: use {need} exclusively"
                            if prefer is not None else f"{category}: update or replace with {need}",
                            dt.date(exclusive, 12, 31)))
    return out


def compliance_rows(result: ScanResult, today: Optional[dt.date] = None) -> list[dict]:
    """One row per (finding, deadline), soonest first."""
    today = today or dt.date.today()
    rows = []
    for f in result.findings:
        for d in deadlines(f):
            rows.append({
                "location": f.location, "finding": f.title, "algorithm": f.algorithm,
                "severity": f.severity.value, "framework": d.framework,
                "requirement": d.requirement,
                "due": d.due.isoformat() if d.due else "now",
                "days_left": (d.due - today).days if d.due else 0,
                "state": d.state(today),
            })
    order = {"act now": 0, "overdue": 1, "due within a year": 2, "on track": 3}
    rows.sort(key=lambda r: (order[r["state"]], r["days_left"], r["location"], r["framework"]))
    return rows


def next_deadline(f: Finding, today: Optional[dt.date] = None) -> Optional[Deadline]:
    """The most pressing deadline for a finding (None if it has none)."""
    today = today or dt.date.today()
    items = deadlines(f)
    if not items:
        return None
    return min(items, key=lambda d: (d.due is not None, d.due or today))


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_compliance(result: ScanResult, today: Optional[dt.date] = None) -> str:
    """Markdown compliance report."""
    today = today or dt.date.today()
    rows = compliance_rows(result, today)
    out = ["# Quantum-safe compliance view", "",
           f"*As of {today.isoformat()}. Deadlines from NIST IR 8547 and NSA CNSA 2.0 "
           "(CNSA 2.0 binds US National Security Systems; elsewhere it is a benchmark).*", ""]
    if not rows:
        return "\n".join(out + ["No finding carries a migration deadline.", ""])
    states = ["act now", "overdue", "due within a year", "on track"]
    counts = {s: sum(r["state"] == s for r in rows) for s in states}
    out += ["| Act now | Overdue | Due within a year | On track |", "|---|---|---|---|",
            f"| {counts['act now']} | {counts['overdue']} | {counts['due within a year']} | "
            f"{counts['on track']} |", ""]
    for state in states:
        group = [r for r in rows if r["state"] == state]
        if not group:
            continue
        out += [f"## {state.capitalize()} ({len(group)})", "",
                "| Due | Framework | Requirement | Finding | Location |", "|---|---|---|---|---|"]
        for r in group:
            out.append(f"| {r['due']} | {r['framework']} | {_cell(r['requirement'])} | "
                       f"{_cell(r['finding'])} | `{_cell(r['location'])}` |")
        out.append("")
    return "\n".join(out)
