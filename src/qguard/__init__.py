"""qguard: find quantum-vulnerable cryptography and replace it.

Scan source code, dependency manifests, server and VPN configuration, keys,
certificates, software signatures and live TLS/SSH endpoints for post-quantum
readiness, then migrate with the wrappers in :mod:`qguard.wrap`.

    from qguard import scan, to_markdown
    result = scan(["./src", "https://example.com", "ssh://example.com"])
    print(to_markdown(result))
"""

__version__ = "0.2.0"

from .models import Finding, ScanResult, Severity, Status, Usage  # noqa: E402
from .report import (  # noqa: E402
    analyze, grade, score, to_cbom, to_html, to_json, to_markdown, to_sarif, to_text,
)
from .scanner import ScanOptions, scan, scan_file  # noqa: E402

__all__ = [
    "__version__", "scan", "scan_file", "ScanOptions", "ScanResult", "Finding", "Severity",
    "Status", "Usage", "analyze", "score", "grade", "to_text", "to_markdown", "to_html",
    "to_json", "to_sarif", "to_cbom",
]
