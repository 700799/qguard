"""Baselines: accept today's findings, then report only what is new.

A fingerprint identifies a finding by what it is and where, not by its line
number, so unrelated edits that shift code up or down do not make old findings
look new.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, ScanResult

VERSION = 1


class BaselineError(ValueError):
    """The baseline file is missing, unreadable or not a qguard baseline."""


def fingerprint(f: Finding) -> str:
    """Stable identity of a finding, independent of line and column."""
    anchor = re.sub(r"\s+", " ", f.snippet).strip() or f.title
    parts = [f.rule_id, f.target.replace("\\", "/"), f.algorithm, f.usage.value, anchor]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:24]


@dataclass
class Baseline:
    counts: Counter = field(default_factory=Counter)  # fingerprint -> occurrences
    entries: dict = field(default_factory=dict)  # fingerprint -> {rule_id, target, title, severity}
    score: Optional[int] = None
    created: str = ""


@dataclass
class Diff:
    new: list  # list[Finding]
    unchanged: list  # list[Finding]
    fixed: list  # list[dict]: entries that no longer occur
    baseline_score: Optional[int] = None
    score: Optional[int] = None

    def summary(self) -> str:
        text = f"{len(self.new)} new, {len(self.fixed)} fixed, {len(self.unchanged)} unchanged"
        if self.baseline_score is not None and self.score is not None:
            text += f" (score {self.baseline_score} -> {self.score})"
        return text


def make_baseline(result: ScanResult) -> Baseline:
    from .report import score

    base = Baseline(score=score(result.findings),
                    created=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    for f in result.findings:
        fp = fingerprint(f)
        base.counts[fp] += 1
        base.entries.setdefault(fp, {"rule_id": f.rule_id, "target": f.target, "title": f.title,
                                     "severity": f.severity.value})
    return base


def save_baseline(result: ScanResult, path: str) -> Baseline:
    base = make_baseline(result)
    doc = {
        "tool": "qguard", "baseline_version": VERSION, "created": base.created,
        "score": base.score,
        "findings": [dict(base.entries[fp], fingerprint=fp, count=n)
                     for fp, n in sorted(base.counts.items())],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return base


def load_baseline(path: str) -> Baseline:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise BaselineError(f"{path}: {exc.strerror or exc}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BaselineError(f"{path}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("tool") != "qguard" or "findings" not in doc:
        raise BaselineError(f"{path}: not a qguard baseline file")
    if doc.get("baseline_version") != VERSION:
        raise BaselineError(
            f"{path}: baseline version {doc.get('baseline_version')!r} is not supported; "
            "re-create it with --write-baseline")
    base = Baseline(score=doc.get("score"), created=str(doc.get("created", "")))
    for item in doc["findings"]:
        try:
            fp, count = str(item["fingerprint"]), int(item.get("count", 1))
        except (KeyError, TypeError, ValueError) as exc:
            raise BaselineError(f"{path}: malformed finding entry") from exc
        if count < 1:
            raise BaselineError(f"{path}: malformed finding entry")
        base.counts[fp] += count
        base.entries[fp] = {k: item.get(k, "") for k in ("rule_id", "target", "title", "severity")}
    return base


def compare(result: ScanResult, baseline: Baseline) -> Diff:
    """Split current findings into new and unchanged, and list what was fixed."""
    from .report import score

    remaining = Counter(baseline.counts)
    new, unchanged = [], []
    for f in result.findings:
        fp = fingerprint(f)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            unchanged.append(f)
        else:
            new.append(f)
    fixed = [dict(baseline.entries.get(fp, {}), fingerprint=fp, count=n)
             for fp, n in sorted(remaining.items()) if n > 0]
    return Diff(new=new, unchanged=unchanged, fixed=fixed, baseline_score=baseline.score,
                score=score(result.findings))
