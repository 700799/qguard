import asyncio
import datetime as dt
import importlib.util
import json
import os

import pytest

from qguard.cli import main
from qguard.mcp_server import (
    Policy, ToolError, build_server, tool_compliance, tool_explain_algorithm,
    tool_list_algorithms, tool_propose_fixes, tool_scan,
)
from qguard.models import Severity, Usage
from qguard.scanners import cloud
from qguard.scanners.patterns import mask_comments, scan_patterns

HAVE_TS = all(importlib.util.find_spec(m) for m in
              ("tree_sitter", "tree_sitter_javascript", "tree_sitter_go", "tree_sitter_java"))
HAVE_MCP = importlib.util.find_spec("mcp") is not None


# ----------------------------------------------------------------------------- comments

JS = '''// const old = crypto.createECDH('prime256v1');
const live = crypto.createECDH('prime256v1'); // createDiffieHellman(2048)
/* crypto.generateKeyPairSync('rsa', {})
   crypto.createHash('md5') */
const s = "// not a comment"; const h = crypto.createHash('md5');
const t = `template with // slashes`; const k = crypto.generateKeyPairSync('rsa', {});
const u = 'it\\'s'; /* x */ const d = crypto.createDiffieHellman(2048);
'''


def lines_of(findings):
    return sorted({(f.line, f.algorithm) for f in findings})


def test_javascript_comments_are_ignored_but_strings_are_not():
    found = lines_of(scan_patterns("a.js", JS, ".js"))
    assert found == [(2, "ECDH"), (5, "MD5"), (6, "RSA"), (7, "Finite-field Diffie-Hellman")]


@pytest.mark.parametrize("engine", ["lexer"] + (["tree-sitter"] if HAVE_TS else []))
def test_masking_preserves_layout(engine):
    masked = mask_comments(JS, ".js", engine=engine)
    assert len(masked) == len(JS) and masked.count("\n") == JS.count("\n")
    assert masked.splitlines()[0].strip() == ""  # whole-line comment blanked
    assert "createDiffieHellman(2048)" not in masked.splitlines()[1]
    assert masked.splitlines()[1].startswith("const live = crypto.createECDH('prime256v1');")
    assert '"// not a comment"' in masked and "`template with // slashes`" in masked
    assert "generateKeyPairSync" not in masked.splitlines()[2]
    assert masked.splitlines()[6].endswith("const d = crypto.createDiffieHellman(2048);")


@pytest.mark.skipif(not HAVE_TS, reason="tree-sitter grammars not installed")
@pytest.mark.parametrize("ext, source", [
    (".js", JS),
    (".go", 'package main\n// import "crypto/rsa"\nimport "crypto/ecdsa" /* "crypto/md5" */\n'
            'var s = "// x"; var r = `raw /* y */`\n'),
    (".java", 'class A {\n  // KeyPairGenerator.getInstance("RSA");\n  /** Cipher.getInstance("DES/x") */\n'
              '  String s = "/* not */"; Object k = KeyPairGenerator.getInstance("EC");\n}\n'),
])
def test_lexer_agrees_with_tree_sitter(ext, source):
    assert mask_comments(source, ext, engine="lexer") == mask_comments(source, ext, engine="tree-sitter")


def test_other_languages():
    go = 'import (\n\t// "crypto/rsa"\n\t"crypto/ecdsa" // "crypto/md5"\n)\n/* "crypto/des" */\n'
    assert lines_of(scan_patterns("m.go", go, ".go")) == [(3, "ECDSA")]
    java = ('// KeyPairGenerator.getInstance("RSA");\n'
            'KeyPairGenerator.getInstance("EC"); /* Cipher.getInstance("DES/CBC") */\n'
            'String t = """\n  // inside a text block\n  """; MessageDigest.getInstance("MD5");\n')
    assert lines_of(scan_patterns("A.java", java, ".java")) == [
        (2, "Elliptic-curve cryptography"), (5, "MD5")]
    rust = ("/* outer /* nested */ use rsa::RsaPrivateKey; */\n"
            "fn f<'a>(x: &'a str) { let c = '\"'; let k = ed25519_dalek::SigningKey::new(); }\n")
    assert lines_of(scan_patterns("l.rs", rust, ".rs")) == [(2, "Ed25519")]
    php = "<?php\n# openssl_public_encrypt($a);\n#[Attr] openssl_public_encrypt($b); // sodium_crypto_box()\n"
    assert lines_of(scan_patterns("x.php", php, ".php")) == [(3, "RSA")]
    ruby = "# OpenSSL::PKey::RSA.new\nk = OpenSSL::PKey::EC.new('prime256v1') # Digest::MD5\ns = '# not a comment'\n"
    assert lines_of(scan_patterns("x.rb", ruby, ".rb")) == [(2, "Elliptic-curve cryptography")]


def test_shell_comments_and_key_material_in_comments():
    sh = ("#!/bin/sh\n# openssl genrsa 2048\nopenssl ecparam -genkey  # ssh-keygen -t rsa\n"
          "echo \"# openssl dhparam\" && openssl gendsa x\nN=${#ARGS}; openssl dhparam 2048\n")
    assert lines_of(scan_patterns("build.sh", sh, ".sh")) == [
        (3, "Elliptic-curve cryptography"), (4, "DSA"),
        (4, "Finite-field Diffie-Hellman"),  # inside quotes: a string, not a comment
        (5, "Finite-field Diffie-Hellman")]  # ${#ARGS} is not a comment either
    docker = "FROM debian\n# RUN openssl genrsa 2048\nRUN ssh-keygen -t ecdsa -f k\n"
    assert lines_of(scan_patterns("Dockerfile", docker, "")) == [(3, "ECDSA")]
    # a private key or SSH key is worth reporting even inside a comment
    leaked = "// -----BEGIN RSA PRIVATE KEY-----\n/* ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBvG8mZ0 */\n"
    assert {f.rule_id for f in scan_patterns("k.js", leaked, ".js")} == {"QS-KEY-PEM", "QS-KEY-SSH"}


def test_masking_edge_cases():
    for text in ("", "/*", "//", '"', "'", "`", "/* unterminated", '"unterminated', "a /* b */ c // d",
                 "/" * 50, "\\" * 9, "'\\", '"\\'):
        for ext in (".js", ".go", ".rs", ".php", ".java", ".sh", ".rb"):
            masked = mask_comments(text, ext)
            assert masked.count("\n") == text.count("\n")
            assert isinstance(scan_patterns("x" + ext, text, ext), list)
    assert mask_comments("# keep\n", ".txt") == "# keep\n"  # unknown type: untouched
    assert mask_comments("a\r\n# c\r\nb\r\n", ".sh") == "a\r\n   \r\nb\r\n"
    assert mask_comments("x = 1 # c", ".unknown", name="Dockerfile") == "x = 1    "


# ----------------------------------------------------------------------------- MCP

@pytest.fixture
def project(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("from cryptography.hazmat.primitives.asymmetric import x25519\n"
                                 "k = x25519.X25519PrivateKey.generate()\n")
    (root / "nginx.conf").write_text("ssl_certificate /c.pem;\nssl_ecdh_curve X25519;\n")
    (tmp_path / "outside.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    return root


def test_policy_confines_paths(project, tmp_path):
    policy = Policy(str(project))
    assert policy.resolve_path("app.py") == os.path.realpath(project / "app.py")
    assert policy.resolve_path(".") == os.path.realpath(project)
    for escape in ("../outside.py", str(tmp_path / "outside.py"), "/etc/passwd", "a/../../outside.py",
                   "", "x\x00y", "missing.py"):
        with pytest.raises(ToolError):
            policy.resolve_path(escape)
    link = project / "link.py"
    try:
        link.symlink_to(tmp_path / "outside.py")
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ToolError):
        policy.resolve_path("link.py")  # a symlink out of the root is still outside
    with pytest.raises(ToolError):
        Policy(str(project / "app.py"))


def test_policy_network_and_special_targets(project):
    closed, opened = Policy(str(project)), Policy(str(project), allow_network=True)
    for target in ("https://example.com", "ssh://example.com", "dns://example.com",
                   "smtp://mx.example.com", "TLS://example.com:8443"):
        with pytest.raises(ToolError):
            closed.check_target(target)
        assert opened.check_target(target) == target
    for target in ("local:", "jwt:abc", "file:///etc/passwd", "gopher://x", "", "   "):
        with pytest.raises(ToolError):
            opened.check_target(target)


def test_tool_scan(project):
    policy = Policy(str(project))
    out = tool_scan(policy, ["."])
    assert out["grade"] in "ABCDF" and 0 <= out["score"] <= 100 and out["files_scanned"] == 2
    locations = {f["location"] for f in out["findings"]}
    assert "app.py:2" in locations and all(not loc.startswith("/") for loc in locations)
    assert out["findings"][0]["severity"] == "high" and out["findings"][0]["fix"]
    assert json.dumps(out)  # JSON-serialisable
    assert tool_scan(policy, ["."], min_severity="critical")["findings"] == []
    limited = tool_scan(policy, ["."], max_findings=1)
    assert len(limited["findings"]) == 1 and limited["truncated"] and limited["total_matching"] > 1
    for bad in ([], "app.py", ["../outside.py"], ["https://example.com"], ["x"] * 51):
        with pytest.raises(ToolError):
            tool_scan(policy, bad)
    with pytest.raises(ToolError):
        tool_scan(policy, ["."], min_severity="urgent")


def test_other_tools(project):
    policy = Policy(str(project))
    rsa = tool_explain_algorithm("rsa")
    assert rsa["known"] and not rsa["quantum_safe"] and rsa["status"] == "quantum-vulnerable"
    assert tool_explain_algorithm("ML-KEM-768")["quantum_safe"]
    assert tool_explain_algorithm("frobnicate")["known"] is False
    with pytest.raises(ToolError):
        tool_explain_algorithm("")
    everything = tool_list_algorithms()
    safe = tool_list_algorithms("quantum-safe")
    assert 0 < len(safe["algorithms"]) < len(everything["algorithms"])
    assert all(a["status"] == "quantum-safe" for a in safe["algorithms"])
    with pytest.raises(ToolError):
        tool_list_algorithms("great")

    fixes = tool_propose_fixes(policy, "nginx.conf")
    assert fixes["path"] == "nginx.conf" and "+ssl_ecdh_curve X25519MLKEM768:X25519;" in fixes["diff"]
    assert str(project) not in fixes["diff"]  # no absolute paths leak to the agent
    assert (project / "nginx.conf").read_text().count("MLKEM") == 0  # nothing written
    assert tool_propose_fixes(policy, "app.py")["fixes"] == []
    with pytest.raises(ToolError):
        tool_propose_fixes(policy, "../outside.py")
    with pytest.raises(ToolError):
        tool_propose_fixes(policy, ".")

    rows = tool_compliance(policy, ["."])["rows"]
    assert rows and {"framework", "due", "state", "location"} <= rows[0].keys()
    assert all(not r["location"].startswith("/") for r in rows)


@pytest.mark.skipif(not HAVE_MCP, reason="mcp package not installed")
def test_mcp_server_exposes_tools(project):
    server = build_server(str(project))
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    assert set(tools) == {"scan", "explain_algorithm", "list_algorithms", "propose_fixes", "compliance"}
    assert all(t.description for t in tools.values())
    result = asyncio.run(server.call_tool("explain_algorithm", {"name": "Kyber768"}))
    assert "pre-standard-pqc" in str(result)
    result = asyncio.run(server.call_tool("scan", {"targets": ["."]}))
    assert "app.py:2" in str(result)
    refused = asyncio.run(server.call_tool("scan", {"targets": ["https://example.com"]}))
    escaped = asyncio.run(server.call_tool("propose_fixes", {"path": "../outside.py"}))
    assert "outside the allowed root" in str(escaped)
    assert "network targets are disabled" in str(refused)


# ----------------------------------------------------------------------------- cloud

def test_aws_listeners():
    pq = cloud.aws_listener({"Protocol": "HTTPS", "Port": 443,
                             "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"}, "web:443")
    assert [f.rule_id for f in pq] == ["QS-CLOUD-TLS-PQ"] and pq[0].is_positive
    modern = cloud.aws_listener({"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                                 "ListenerArn": "arn:l"})
    assert [f.rule_id for f in modern] == ["QS-CLOUD-TLS-CLASSICAL"]
    assert modern[0].severity == Severity.HIGH and modern[0].target == "arn:l"
    old = cloud.aws_listener({"Protocol": "TLS", "SslPolicy": "ELBSecurityPolicy-2016-08"})
    assert {f.rule_id for f in old} == {"QS-CLOUD-TLS-CLASSICAL", "QS-CLOUD-TLS-OLD"}
    assert {f.rule_id for f in cloud.aws_listener(
        {"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS-1-1-2017-01"})} == \
        {"QS-CLOUD-TLS-CLASSICAL", "QS-CLOUD-TLS-OLD"}
    assert cloud.aws_listener({"Protocol": "HTTP", "Port": 80}) == []
    # "PQ" must be a whole name segment, not part of another word
    assert cloud.aws_listener({"Protocol": "HTTPS", "SslPolicy": "MyOPQRPolicy"})[0].rule_id == \
        "QS-CLOUD-TLS-CLASSICAL"


def test_aws_kms_acm_cloudfront():
    key = lambda **kw: dict({"KeyManager": "CUSTOMER", "KeyState": "Enabled", "Arn": "arn:k"}, **kw)
    rsa = cloud.aws_kms_key(key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT"))[0]
    assert rsa.severity == Severity.HIGH and rsa.usage == Usage.ENCRYPTION
    assert rsa.metadata["key_bits"] == 2048
    ecc = cloud.aws_kms_key(key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY"))[0]
    assert ecc.severity == Severity.MEDIUM and ecc.usage == Usage.SIGNATURE
    assert cloud.aws_kms_key(key(KeySpec="ECC_NIST_P256", KeyUsage="KEY_AGREEMENT"))[0].usage == \
        Usage.KEY_EXCHANGE
    assert cloud.aws_kms_key(key(KeySpec="ML_DSA_65", KeyUsage="SIGN_VERIFY"))[0].is_positive
    for skipped in (key(KeySpec="SYMMETRIC_DEFAULT"), key(KeySpec="HMAC_256"),
                    key(KeySpec="RSA_2048", KeyManager="AWS"),
                    key(KeySpec="RSA_2048", KeyState="PendingDeletion"), {}):
        assert cloud.aws_kms_key(skipped) == []

    soon = dt.datetime(2027, 3, 1, tzinfo=dt.timezone.utc)
    cert = cloud.aws_acm_certificate({"DomainName": "example.com", "KeyAlgorithm": "RSA-2048",
                                      "NotAfter": soon, "CertificateArn": "arn:c", "InUse": True})[0]
    assert cert.severity == Severity.LOW and cert.metadata["not_after"] == "2027-03-01"
    late = cloud.aws_acm_certificate({"KeyAlgorithm": "EC-prime256v1", "NotAfter": "2036-06-01T00:00:00Z"})
    assert late[0].severity == Severity.HIGH and late[0].algorithm == "ECDSA"
    naive = cloud.aws_acm_certificate({"KeyAlgorithm": "RSA-2048", "NotAfter": dt.datetime(2032, 1, 1)})
    assert naive[0].severity == Severity.MEDIUM
    assert cloud.aws_acm_certificate({"KeyAlgorithm": "RSA-2048", "NotAfter": 1900000000})[0].severity \
        == Severity.LOW
    assert cloud.aws_acm_certificate({"KeyAlgorithm": "RSA-2048"})[0].severity == Severity.MEDIUM
    assert cloud.aws_acm_certificate({"KeyAlgorithm": "mystery"}) == []

    dist = lambda v: {"Id": "E1", "ViewerCertificate": {"MinimumProtocolVersion": v}}
    assert cloud.aws_cloudfront_distribution(dist("TLSv1"))[0].rule_id == "QS-CLOUD-TLS-OLD"
    assert cloud.aws_cloudfront_distribution(dist("TLSv1.1_2016"))
    assert cloud.aws_cloudfront_distribution(dist("TLSv1.2_2021")) == []
    assert cloud.aws_cloudfront_distribution({}) == []


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return self.pages(kwargs) if callable(self.pages) else self.pages


class FakeClient:
    def __init__(self, paginators, **methods):
        self.paginators = paginators
        self.__dict__.update(methods)

    def get_paginator(self, name):
        if name not in self.paginators:
            raise RuntimeError(f"AccessDenied: {name}")
        return FakePaginator(self.paginators[name])


class FakeSession:
    def __init__(self, clients):
        self.clients = clients

    def client(self, name):
        return self.clients[name]


def test_scan_aws_with_a_fake_account():
    session = FakeSession({
        "elbv2": FakeClient({
            "describe_load_balancers": [{"LoadBalancers": [
                {"LoadBalancerArn": "arn:lb1", "LoadBalancerName": "web"}]}, {"LoadBalancers": []}],
            "describe_listeners": lambda kw: [{"Listeners": [
                {"Protocol": "HTTPS", "Port": 443, "SslPolicy": "ELBSecurityPolicy-2016-08"},
                {"Protocol": "HTTP", "Port": 80}]}] if kw == {"LoadBalancerArn": "arn:lb1"} else []}),
        "kms": FakeClient({"list_keys": [{"Keys": [{"KeyId": "k1"}, {"KeyId": "k2"}]}]},
                          describe_key=lambda KeyId: {"KeyMetadata": {
                              "KeyId": KeyId, "Arn": f"arn:{KeyId}", "KeyManager": "CUSTOMER",
                              "KeyState": "Enabled", "KeyUsage": "SIGN_VERIFY",
                              "KeySpec": "RSA_4096" if KeyId == "k1" else "SYMMETRIC_DEFAULT"}}),
        "acm": FakeClient({}),  # no permission: reported, not fatal
        "cloudfront": FakeClient({"list_distributions": [{"DistributionList": {"Items": [
            {"Id": "E1", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1"}}]}},
            {"DistributionList": {}}]}),
    })
    findings, errors = cloud.scan_aws(session=session)
    assert sorted(f.rule_id for f in findings) == [
        "QS-CLOUD-KEY", "QS-CLOUD-TLS-CLASSICAL", "QS-CLOUD-TLS-OLD", "QS-CLOUD-TLS-OLD"]
    assert any(f.target == "web:443" for f in findings)
    assert len(errors) == 1 and errors[0].startswith("aws acm:") and "AccessDenied" in errors[0]


def test_gcp_and_azure_exports():
    assert cloud.gcp_ssl_policy({"name": "legacy", "minTlsVersion": "TLS_1_0",
                                 "profile": "COMPATIBLE"})[0].rule_id == "QS-CLOUD-TLS-OLD"
    assert cloud.gcp_ssl_policy({"name": "ok", "minTlsVersion": "TLS_1_2"}) == []
    k = lambda a: {"name": "projects/p/locations/l/keyRings/r/cryptoKeys/k",
                   "versionTemplate": {"algorithm": a}}
    assert cloud.gcp_kms_key(k("RSA_SIGN_PSS_2048_SHA256"))[0].metadata["key_bits"] == 2048
    assert cloud.gcp_kms_key(k("RSA_DECRYPT_OAEP_4096_SHA256"))[0].severity == Severity.HIGH
    assert cloud.gcp_kms_key(k("EC_SIGN_P256_SHA256"))[0].algorithm == "ECDSA"
    assert cloud.gcp_kms_key(k("PQ_SIGN_ML_DSA_65"))[0].is_positive
    assert cloud.gcp_kms_key(k("PQ_SIGN_SLH_DSA_SHA2_128S"))[0].is_positive
    assert cloud.gcp_kms_key(k("GOOGLE_SYMMETRIC_ENCRYPTION")) == []
    assert cloud.gcp_kms_key({}) == []

    az = cloud.azure_key({"key": {"kty": "RSA-HSM", "kid": "https://v/keys/k/1",
                                  "keyOps": ["wrapKey", "unwrapKey"]}})[0]
    assert az.algorithm == "RSA" and az.usage == Usage.ENCRYPTION and az.severity == Severity.HIGH
    ec = cloud.azure_key({"kty": "EC", "crv": "P-256", "key_ops": ["sign", "verify"]})[0]
    assert ec.algorithm == "ECDSA" and ec.usage == Usage.SIGNATURE and "P-256" in ec.title
    assert cloud.azure_key({"key": {"kty": "oct"}}) == []
    gw = {"name": "gw", "id": "/subscriptions/s/gw", "sslPolicy": {"minProtocolVersion": "TLSv1_0"}}
    assert cloud.azure_app_gateway(gw)[0].rule_id == "QS-CLOUD-TLS-OLD"
    assert cloud.azure_app_gateway({"properties": {"sslPolicy": {"policyName": "AppGwSslPolicy20150501"}}})
    assert cloud.azure_app_gateway({"sslPolicy": {"minProtocolVersion": "TLSv1_2"}}) == []
    assert cloud.azure_app_gateway({}) == []


def test_export_files_and_cli(tmp_path, capsys):
    listeners = tmp_path / "listeners.json"
    listeners.write_text(json.dumps({"Listeners": [
        {"Protocol": "HTTPS", "ListenerArn": "arn:l1", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]}))
    mixed = tmp_path / "mixed.json"
    mixed.write_text(json.dumps([
        {"name": "legacy", "minTlsVersion": "TLS_1_1"},
        {"name": "k", "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}},
        {"key": {"kty": "RSA", "kid": "https://v/keys/k"}}, "noise", 7,
        {"KeyMetadata": {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "Arn": "arn:k"}},
        {"DistributionList": {"Items": [{"Id": "E", "ViewerCertificate": {
            "MinimumProtocolVersion": "SSLv3"}}]}},
        {"Certificate": {"KeyAlgorithm": "RSA-2048", "DomainName": "a.example"}},
    ]))
    findings, errors = cloud.scan_export(str(mixed))
    assert not errors and len(findings) == 6
    assert all(f.metadata["export"] == str(mixed) for f in findings)
    assert {f.metadata["provider"] for f in findings} == {"aws", "gcp", "azure"}

    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert "no recognised cloud resources" in cloud.scan_export(str(empty))[1][0]
    assert "not valid JSON" in cloud.scan_export(str(broken))[1][0]
    assert cloud.scan_export(str(tmp_path / "missing.json"))[0] == []
    assert cloud.analyze_export("text") == [] and cloud.analyze_export(None) == []

    assert main(["cloud", "file", str(listeners), str(mixed), "--no-config", "-f", "json",
                 "--fail-on", "high"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert len(data["findings"]) == 7 and data["summary"]["score"] < 100
    assert main(["cloud", "file", "--no-config"]) == 0
    assert "at least one exported JSON file" in capsys.readouterr().out


def test_scan_aws_without_boto3(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def no_boto3(name, *args, **kwargs):
        if name == "boto3":
            raise ImportError("no boto3")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_boto3)
    findings, errors = cloud.scan_aws()
    assert findings == [] and "boto3" in errors[0]
