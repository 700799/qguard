"""Cloud inventory: TLS policies, managed keys and certificates.

Two ways in:

* **Live AWS** through boto3 (``pip install "qguard[aws]"``): load-balancer
  listeners, KMS keys, ACM certificates and CloudFront distributions.
* **Exported JSON** from any provider's CLI, with no SDK and no credentials
  in qguard's hands::

      aws elbv2 describe-listeners --load-balancer-arn ...  > listeners.json
      aws kms describe-key --key-id ...                      > key.json
      gcloud compute ssl-policies list --format=json         > gcp-ssl.json
      gcloud kms keys list --keyring R --location L --format=json > gcp-kms.json
      az keyvault key show --vault-name V --name K           > az-key.json
      az network application-gateway list                    > az-appgw.json
      qguard cloud file *.json

Only read-only describe/list calls are made. Field names follow each
provider's documented output; unknown shapes are skipped, never guessed at.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from typing import Any, Iterable, Optional

from ..algorithms import make_finding
from ..models import Finding, Severity, Usage
from .artifacts import DEPRECATED_AFTER, DISALLOWED_AFTER

SCANNER = "cloud"
U = Usage
_TLS_FIX = ("Switch the listener to a security policy with post-quantum key exchange "
            "(AWS: a policy whose name contains `PQ`), or front it with a service that has it.")


def _expiry_severity(not_after: Optional[dt.datetime]) -> Severity:
    if not_after is None:
        return Severity.MEDIUM
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=dt.timezone.utc)
    if not_after >= DISALLOWED_AFTER:
        return Severity.HIGH
    return Severity.MEDIUM if not_after >= DEPRECATED_AFTER else Severity.LOW


def _when(value: Any) -> Optional[dt.datetime]:
    if isinstance(value, dt.datetime):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return dt.datetime.fromtimestamp(value, dt.timezone.utc)
    if isinstance(value, str):
        try:
            return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


# --------------------------------------------------------------------------- #
# AWS
# --------------------------------------------------------------------------- #

def aws_listener(listener: dict, where: str = "") -> list[Finding]:
    """One ELBv2 listener (``describe-listeners`` item)."""
    if listener.get("Protocol") not in ("HTTPS", "TLS"):
        return []
    policy = str(listener.get("SslPolicy") or "")
    target = where or str(listener.get("ListenerArn") or listener.get("LoadBalancerArn") or "aws-elb")
    meta = {"provider": "aws", "service": "elbv2", "policy": policy, "port": listener.get("Port")}
    if re.search(r"(^|-)PQ(-|$)", policy):
        return [make_finding("X25519MLKEM768", U.KEY_EXCHANGE, rule_id="QS-CLOUD-TLS-PQ",
                             target=target, scanner=SCANNER, metadata=meta,
                             title=f"Load balancer listener uses a post-quantum TLS policy ({policy})",
                             detail="The security policy name marks it as post-quantum.")]
    out = [make_finding("ECDH", U.KEY_EXCHANGE, rule_id="QS-CLOUD-TLS-CLASSICAL", target=target,
                        scanner=SCANNER, metadata=meta, fix=_TLS_FIX,
                        title=f"Load balancer listener uses a classical TLS policy ({policy or 'default'})",
                        detail="The listener's security policy offers classical key exchange only.")]
    if policy in ("", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-2015-05") \
            or re.search(r"TLS-1-[01]-", policy):
        out.append(make_finding("TLS-OLD", U.PROTOCOL, rule_id="QS-CLOUD-TLS-OLD", target=target,
                                scanner=SCANNER, metadata=meta,
                                title=f"Load balancer listener still accepts TLS 1.0 / 1.1 ({policy or 'default'})",
                                fix="Use a TLS 1.2+ security policy, ideally a TLS 1.3 PQ policy."))
    return out


_KMS_SPECS = [  # (regex, algorithm id)
    (re.compile(r"^RSA_(\d+)$"), "RSA"), (re.compile(r"^ECC_"), "ECC"), (re.compile(r"^SM2$"), "SM2"),
    (re.compile(r"^ML_DSA_"), "ML-DSA"), (re.compile(r"^ML_KEM_"), "ML-KEM"),
]
_KMS_USAGE = {"SIGN_VERIFY": U.SIGNATURE, "ENCRYPT_DECRYPT": U.ENCRYPTION,
              "KEY_AGREEMENT": U.KEY_EXCHANGE}


def aws_kms_key(meta: dict) -> list[Finding]:
    """One KMS key (``describe-key`` -> ``KeyMetadata``). AWS-managed and disabled keys are skipped."""
    if meta.get("KeyManager", "CUSTOMER") != "CUSTOMER" or meta.get("KeyState", "Enabled") != "Enabled":
        return []
    spec = str(meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "")
    for regex, alg in _KMS_SPECS:
        m = regex.match(spec)
        if not m:
            continue
        usage = _KMS_USAGE.get(str(meta.get("KeyUsage")), U.KEY_MATERIAL)
        bits = int(m.group(1)) if alg == "RSA" else 0
        return [make_finding(
            alg, usage, rule_id="QS-CLOUD-KEY", scanner=SCANNER,
            target=str(meta.get("Arn") or meta.get("KeyId") or "aws-kms"),
            title=f"KMS key {spec} ({str(meta.get('KeyUsage', 'unknown')).lower().replace('_', ' ')})",
            detail=f"Customer-managed KMS key with key spec {spec}.",
            metadata={"provider": "aws", "service": "kms", "key_spec": spec, "key_bits": bits})]
    return []  # SYMMETRIC_DEFAULT, HMAC_*: not quantum-vulnerable


def aws_acm_certificate(summary: dict) -> list[Finding]:
    """One ACM certificate (``list-certificates`` summary or ``describe-certificate`` body)."""
    key = str(summary.get("KeyAlgorithm") or "")
    alg = "RSA" if key.upper().startswith("RSA") else "ECDSA" if key.upper().startswith("EC") else \
        "ML-DSA" if "ML-DSA" in key.upper().replace("_", "-") else None
    if alg is None:
        return []
    expires = _when(summary.get("NotAfter"))
    name = str(summary.get("DomainName") or "certificate")
    return [make_finding(
        alg, U.CERTIFICATE, rule_id="QS-CLOUD-CERT", scanner=SCANNER,
        target=str(summary.get("CertificateArn") or "aws-acm"),
        severity=None if alg == "ML-DSA" else _expiry_severity(expires),
        title=f"ACM certificate for {name}: {key}",
        detail=f"Certificate for {name} uses {key}"
               + (f", valid until {expires.date()}." if expires else "."),
        metadata={"provider": "aws", "service": "acm", "key_algorithm": key,
                  "not_after": expires.date().isoformat() if expires else "",
                  "in_use": bool(summary.get("InUse"))})]


def aws_cloudfront_distribution(dist: dict) -> list[Finding]:
    cert = dist.get("ViewerCertificate") or {}
    minimum = str(cert.get("MinimumProtocolVersion") or "")
    if not re.match(r"^(SSLv3|TLSv1(_2016|\.1_2016)?)$", minimum):
        return []
    return [make_finding(
        "TLS-OLD", U.PROTOCOL, rule_id="QS-CLOUD-TLS-OLD", scanner=SCANNER,
        target=str(dist.get("ARN") or dist.get("DomainName") or dist.get("Id") or "aws-cloudfront"),
        title=f"CloudFront distribution accepts {minimum}",
        fix="Set the minimum protocol version to TLSv1.2_2021 or newer.",
        metadata={"provider": "aws", "service": "cloudfront", "minimum_protocol": minimum})]


def _pages(client, method: str, key: str, **kwargs) -> Iterable[dict]:
    """Items of a paginated AWS list call."""
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        for item in page.get(key) or []:
            yield item


def scan_aws(session=None, region: Optional[str] = None, profile: Optional[str] = None,
             ) -> tuple[list[Finding], list[str]]:
    """Read-only inventory of one AWS account/region. Returns (findings, errors)."""
    if session is None:
        try:
            import boto3
        except ImportError:
            return [], ['AWS scanning needs boto3: pip install "qguard[aws]"']
        session = boto3.Session(region_name=region, profile_name=profile)
    findings: list[Finding] = []
    errors: list[str] = []

    def guarded(name: str, work) -> None:
        try:
            work()
        except Exception as exc:  # AccessDenied, no region, endpoint errors: keep going
            errors.append(f"aws {name}: {type(exc).__name__}: {str(exc)[:160]}")

    def elbv2() -> None:
        client = session.client("elbv2")
        for lb in _pages(client, "describe_load_balancers", "LoadBalancers"):
            for listener in _pages(client, "describe_listeners", "Listeners",
                                   LoadBalancerArn=lb["LoadBalancerArn"]):
                findings.extend(aws_listener(
                    listener, f"{lb.get('LoadBalancerName', 'elb')}:{listener.get('Port', '')}"))

    def kms() -> None:
        client = session.client("kms")
        for key in _pages(client, "list_keys", "Keys"):
            findings.extend(aws_kms_key(client.describe_key(KeyId=key["KeyId"])["KeyMetadata"]))

    def acm() -> None:
        client = session.client("acm")
        for cert in _pages(client, "list_certificates", "CertificateSummaryList"):
            findings.extend(aws_acm_certificate(cert))

    def cloudfront() -> None:
        client = session.client("cloudfront")
        for page in client.get_paginator("list_distributions").paginate():
            for dist in (page.get("DistributionList") or {}).get("Items") or []:
                findings.extend(aws_cloudfront_distribution(dist))

    for name, work in (("elbv2", elbv2), ("kms", kms), ("acm", acm), ("cloudfront", cloudfront)):
        guarded(name, work)
    return findings, errors


# --------------------------------------------------------------------------- #
# Google Cloud and Azure (exported JSON)
# --------------------------------------------------------------------------- #

def gcp_ssl_policy(policy: dict) -> list[Finding]:
    minimum = str(policy.get("minTlsVersion") or "")
    if minimum not in ("TLS_1_0", "TLS_1_1"):
        return []
    return [make_finding(
        "TLS-OLD", U.PROTOCOL, rule_id="QS-CLOUD-TLS-OLD", scanner=SCANNER,
        target=str(policy.get("selfLink") or policy.get("name") or "gcp-ssl-policy"),
        title=f"Google Cloud SSL policy {policy.get('name', '')} allows {minimum.replace('_', '.')}",
        fix="Set the policy's minimum TLS version to TLS_1_2 and use the MODERN or RESTRICTED profile.",
        metadata={"provider": "gcp", "service": "compute", "profile": policy.get("profile", "")})]


def gcp_kms_key(key: dict) -> list[Finding]:
    algorithm = str((key.get("versionTemplate") or {}).get("algorithm") or key.get("algorithm") or "")
    upper = algorithm.upper()
    if upper.startswith("PQ_SIGN_ML_DSA"):
        alg, usage = "ML-DSA", U.SIGNATURE
    elif upper.startswith("PQ_SIGN_SLH_DSA"):
        alg, usage = "SLH-DSA", U.SIGNATURE
    elif upper.startswith("ML_KEM") or upper.startswith("KEM_XWING"):
        alg, usage = "ML-KEM", U.KEY_EXCHANGE
    elif upper.startswith("RSA_SIGN"):
        alg, usage = "RSA", U.SIGNATURE
    elif upper.startswith("RSA_DECRYPT"):
        alg, usage = "RSA", U.ENCRYPTION
    elif upper.startswith("EC_SIGN"):
        alg, usage = "ECDSA", U.SIGNATURE
    else:
        return []  # symmetric, HMAC, or unknown
    bits = re.search(r"_(2048|3072|4096)_", upper)
    return [make_finding(
        alg, usage, rule_id="QS-CLOUD-KEY", scanner=SCANNER,
        target=str(key.get("name") or "gcp-kms"),
        title=f"Cloud KMS key {algorithm}", detail=f"Cloud KMS key with algorithm {algorithm}.",
        metadata={"provider": "gcp", "service": "kms", "key_spec": algorithm,
                  "key_bits": int(bits.group(1)) if bits else 0})]


def azure_key(doc: dict) -> list[Finding]:
    """``az keyvault key show`` output."""
    key = doc.get("key") if isinstance(doc.get("key"), dict) else doc
    kty = str(key.get("kty") or "").upper()
    if kty.startswith("RSA"):
        alg, desc = "RSA", kty
    elif kty.startswith("EC"):
        alg, desc = "ECDSA", f"{kty} {key.get('crv', '')}".strip()
    else:
        return []  # oct / oct-HSM: symmetric
    ops = [str(o).lower() for o in key.get("keyOps") or key.get("key_ops") or []]
    usage = U.ENCRYPTION if {"encrypt", "wrapkey", "decrypt", "unwrapkey"} & set(ops) and alg == "RSA" \
        else U.SIGNATURE if {"sign", "verify"} & set(ops) else U.KEY_MATERIAL
    return [make_finding(
        alg, usage, rule_id="QS-CLOUD-KEY", scanner=SCANNER,
        target=str(key.get("kid") or doc.get("name") or "azure-keyvault"),
        title=f"Key Vault key {desc}", detail=f"Azure Key Vault key of type {desc}.",
        metadata={"provider": "azure", "service": "keyvault", "key_spec": desc})]


def azure_app_gateway(gateway: dict) -> list[Finding]:
    policy = gateway.get("sslPolicy") or (gateway.get("properties") or {}).get("sslPolicy") or {}
    minimum = str(policy.get("minProtocolVersion") or "")
    name = str(policy.get("policyName") or "")
    old = minimum in ("TLSv1_0", "TLSv1_1") or name in ("AppGwSslPolicy20150501",
                                                         "AppGwSslPolicy20170401")
    if not old:
        return []
    return [make_finding(
        "TLS-OLD", U.PROTOCOL, rule_id="QS-CLOUD-TLS-OLD", scanner=SCANNER,
        target=str(gateway.get("id") or gateway.get("name") or "azure-appgw"),
        title=f"Application Gateway {gateway.get('name', '')} allows TLS below 1.2 "
              f"({minimum or name})",
        fix="Use a predefined policy from 2022 or later (TLS 1.2 minimum, TLS 1.3 enabled).",
        metadata={"provider": "azure", "service": "application-gateway", "policy": name})]


# --------------------------------------------------------------------------- #
# Export dispatch
# --------------------------------------------------------------------------- #

def analyze_export(doc: Any) -> list[Finding]:
    """Findings from one parsed CLI export, whichever supported shape it has."""
    out: list[Finding] = []
    if isinstance(doc, dict):
        for item in doc.get("Listeners") or []:
            out += aws_listener(item)
        if isinstance(doc.get("KeyMetadata"), dict):
            out += aws_kms_key(doc["KeyMetadata"])
        for item in doc.get("CertificateSummaryList") or []:
            out += aws_acm_certificate(item)
        if isinstance(doc.get("Certificate"), dict):
            out += aws_acm_certificate(doc["Certificate"])
        for item in (doc.get("DistributionList") or {}).get("Items") or []:
            out += aws_cloudfront_distribution(item)
        if "kty" in doc or isinstance(doc.get("key"), dict):
            out += azure_key(doc)
        if "sslPolicy" in doc:
            out += azure_app_gateway(doc)
        if "minTlsVersion" in doc:
            out += gcp_ssl_policy(doc)
        if "versionTemplate" in doc:
            out += gcp_kms_key(doc)
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict):
                out += analyze_export(item)
    return out


def scan_export(path: str) -> tuple[list[Finding], list[str]]:
    """Analyze one exported JSON file. Returns (findings, errors)."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        return [], [f"{path}: {exc.strerror or exc}"]
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [], [f"{path}: not valid JSON ({exc})"]
    findings = analyze_export(doc)
    if not findings:
        return [], [f"{path}: no recognised cloud resources (or nothing to report)"]
    for f in findings:
        f.metadata["export"] = path
    return findings, []
