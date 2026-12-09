"""Regex scanner for non-Python source, scripts and embedded key material.

These rules are lexical, so they also match inside comments and strings;
findings carry ``confidence="medium"`` to reflect that.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import Callable, Optional, Union

from ..algorithms import classify_jwt_alg, classify_ssh_key, lookup, make_finding
from ..models import Finding, Usage

SCANNER = "pattern"
U = Usage

JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".vue", ".svelte")
GO = (".go",)
JVM = (".java", ".kt", ".kts", ".scala", ".groovy")
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm")
RUST = (".rs",)
CS = (".cs",)
PHP = (".php",)
RUBY = (".rb",)
SWIFT = (".swift",)

C_FAMILY = JS + GO + JVM + C + RUST + CS + PHP + SWIFT
HASH_COMMENT_EXTS = RUBY + (".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".conf", ".cfg",
                            ".cnf", ".tf", ".hcl", ".env", ".ini", ".properties", ".service")
HASH_COMMENT_NAMES = ("dockerfile", "makefile", "jenkinsfile", "vagrantfile", "procfile", "gemfile")
NESTED_COMMENTS = RUST + SWIFT + (".kt", ".kts", ".scala")
_RUST_CHAR = re.compile(r"'(\\.[^']*|[^\\'])'")

AlgSpec = Union[str, Callable[[re.Match], Optional[str]]]


def _mask_c_family(text: str, ext: str) -> str:
    """Blank out // and /* */ comments, leaving strings and line structure intact."""
    out = list(text)
    n, i = len(text), 0
    nested = ext in NESTED_COMMENTS
    hash_comments = ext in PHP
    backticks = ext in JS or ext in GO or ext in (".kt", ".kts")

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] not in "\r\n":
                out[k] = " "

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/" or (hash_comments and ch == "#" and nxt != "["):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif ch == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                elif nested and text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif ch == '"':
            if text.startswith('"""', i):  # text block / raw string
                end = text.find('"""', i + 3)
                i = n if end < 0 else end + 3
                continue
            j = i + 1
            while j < n and text[j] != '"' and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = min(j + 1, n)
        elif ch == "'":
            if ext in RUST:  # 'a is a lifetime, 'x' a character
                m = _RUST_CHAR.match(text, i)
                i = m.end() if m else i + 1
                continue
            j = i + 1
            while j < n and text[j] != "'" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = min(j + 1, n)
        elif ch == "`" and backticks:
            end = text.find("`", i + 1)
            i = n if end < 0 else end + 1
        else:
            i += 1
    return "".join(out)


def _mask_hash(text: str) -> str:
    """Blank out ``#`` comments (shell, Ruby, YAML, Dockerfile, config files)."""
    lines = []
    for line in text.split("\n"):
        quote = ""
        for i, ch in enumerate(line):
            if quote:
                if ch == "\\" and quote == '"':
                    continue
                if ch == quote and (i == 0 or line[i - 1] != "\\"):
                    quote = ""
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1] in " \t;"):
                keep_cr = "\r" if line.endswith("\r") else ""
                line = line[:i] + " " * (len(line) - i - len(keep_cr)) + keep_cr
                break
        lines.append(line)
    return "\n".join(lines)


_TS_LANGUAGES = {  # extension -> tree-sitter grammar module
    ".js": "tree_sitter_javascript", ".mjs": "tree_sitter_javascript",
    ".cjs": "tree_sitter_javascript", ".jsx": "tree_sitter_javascript",
    ".go": "tree_sitter_go", ".java": "tree_sitter_java",
}
_TS_PARSERS: dict = {}


def _tree_sitter_parser(ext: str):
    """A cached tree-sitter parser for ``ext``, or None when the grammar is not installed."""
    if ext not in _TS_LANGUAGES:
        return None
    if ext not in _TS_PARSERS:
        try:
            import importlib

            import tree_sitter

            grammar = importlib.import_module(_TS_LANGUAGES[ext])
            _TS_PARSERS[ext] = tree_sitter.Parser(tree_sitter.Language(grammar.language()))
        except Exception:  # not installed, or an incompatible grammar version
            _TS_PARSERS[ext] = None
    return _TS_PARSERS[ext]


def _mask_tree_sitter(text: str, ext: str) -> Optional[str]:
    """Comment masking from a real parse tree; None if unavailable or the file has syntax errors."""
    parser = _tree_sitter_parser(ext)
    if parser is None:
        return None
    try:
        data = text.encode("utf-8")
        tree = parser.parse(data)
        if tree.root_node.has_error:
            return None
        buf = bytearray(data)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if "comment" in node.type:
                for k in range(node.start_byte, node.end_byte):
                    if buf[k] not in (10, 13):
                        buf[k] = 32
            else:
                stack.extend(node.children)
        return buf.decode("utf-8", "replace")
    except Exception:
        return None


def mask_comments(text: str, ext: str, name: str = "", engine: str = "auto") -> str:
    """``text`` with comments replaced by spaces, so API rules do not match inside them.

    Line numbers are preserved. ``engine`` is ``auto`` (tree-sitter when its
    grammar is installed and the file parses cleanly, else the built-in lexer),
    ``lexer`` or ``tree-sitter``. Unknown file types are returned unchanged.
    """
    base = name.lower()
    if ext in C_FAMILY:
        if engine != "lexer":
            parsed = _mask_tree_sitter(text, ext)
            if parsed is not None or engine == "tree-sitter":
                return parsed if parsed is not None else text
        return _mask_c_family(text, ext)
    if ext in HASH_COMMENT_EXTS or base in HASH_COMMENT_NAMES or base.startswith("dockerfile"):
        return _mask_hash(text)
    return text


@dataclass(frozen=True)
class Rule:
    id: str
    regex: re.Pattern
    alg: AlgSpec
    usage: Usage
    exts: Optional[tuple]  # None = every text file
    confidence: str = "medium"


def _named(group: int = 1, default: Optional[str] = None, **table: str):
    """Map a captured group (case-insensitive) through ``table`` or the registry."""
    low = {k.lower().replace("_", "-"): v for k, v in table.items()}

    def resolve(m: re.Match) -> Optional[str]:
        raw = (m.group(group) or "").lower()
        if raw in low:
            return low[raw]
        hit = lookup(raw) or lookup(re.sub(r"-?\d+$", "", raw))
        if not hit:
            for prefix in ("slh-dsa", "sphincs", "ml-kem", "ml-dsa", "falcon", "hqc"):
                if raw.startswith(prefix):
                    hit = lookup(prefix)
                    break
        return hit.id if hit else default

    return resolve


def R(rule_id: str, pattern: str, alg: AlgSpec, usage: Usage, exts=None, flags=0, **kw) -> Rule:
    return Rule(rule_id, re.compile(pattern, flags), alg, usage, exts, **kw)


I = re.IGNORECASE

RULES: list[Rule] = [
    # ------------------------------------------------------------------ JS / TS
    R("QS-JS-KEYGEN", r"generateKeyPair(?:Sync)?\(\s*['\"]([\w-]+)['\"]",
      _named(1, rsa="RSA", **{"rsa-pss": "RSA", "ec": "ECC", "dsa": "DSA", "dh": "DH"}),
      U.KEY_MATERIAL, JS),
    R("QS-JS-ECDH", r"\bcreateECDH\(", "ECDH", U.KEY_EXCHANGE, JS),
    R("QS-JS-DH", r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(", "DH",
      U.KEY_EXCHANGE, JS),
    R("QS-JS-RSA-ENC", r"\b(?:publicEncrypt|privateDecrypt)\(", "RSA", U.ENCRYPTION, JS),
    R("QS-JS-WEBCRYPTO", r"['\"](RSA-OAEP)['\"]", "RSA", U.ENCRYPTION, JS),
    R("QS-JS-WEBCRYPTO", r"['\"](RSASSA-PKCS1-v1_5|RSA-PSS)['\"]", "RSA", U.SIGNATURE, JS),
    R("QS-JS-WEBCRYPTO", r"name\s*:\s*['\"](ECDSA|Ed25519|Ed448)['\"]", _named(1),
      U.SIGNATURE, JS),
    R("QS-JS-WEBCRYPTO", r"name\s*:\s*['\"](ECDH|X25519|X448)['\"]", _named(1),
      U.KEY_EXCHANGE, JS),
    R("QS-JS-HASH", r"createHash\(\s*['\"](md5|sha1)['\"]", _named(1), U.HASH, JS),
    R("QS-JS-LIB", r"['\"](node-rsa|jsrsasign)['\"]", "RSA", U.UNKNOWN, JS),
    R("QS-JS-LIB", r"(?:require\(|from\s+)['\"](elliptic|secp256k1)['\"]", "ECC", U.UNKNOWN, JS),
    R("QS-JS-PQC", r"['\"](@noble/post-quantum[\w/.-]*|mlkem|crystals-kyber-js|@openpgp/crystals-kyber-js|liboqs-node)['\"]",
      "PQC-LIB", U.LIBRARY, JS),
    # ------------------------------------------------------------------ Go
    R("QS-GO-IMPORT", r"\"crypto/(rsa|ecdsa|ecdh|elliptic|ed25519|dsa|md5|sha1|des|rc4|mlkem)\"",
      _named(1, elliptic="ECC", mlkem="ML-KEM"), U.UNKNOWN, GO, confidence="high"),
    R("QS-GO-IMPORT", r"\"golang\.org/x/crypto/(curve25519|ed25519|nacl/box)\"",
      _named(1, **{"nacl/box": "X25519"}), U.UNKNOWN, GO, confidence="high"),
    R("QS-GO-PQC", r"\"github\.com/(?:cloudflare/circl/(?:kem|sign|pke)|open-quantum-safe/liboqs-go)[\w/.-]*\"",
      "PQC-LIB", U.LIBRARY, GO, confidence="high"),
    R("QS-GO-TLS", r"\btls\.(?:VersionSSL30|VersionTLS10|VersionTLS11)\b", "TLS-OLD",
      U.PROTOCOL, GO),
    # ------------------------------------------------------------------ JVM
    R("QS-JVM-KEYGEN", r"KeyPairGenerator\s*\.\s*getInstance\(\s*\"([\w-]+)\"",
      _named(1, ec="ECC", diffiehellman="DH", xdh="X25519", eddsa="ED25519"),
      U.KEY_MATERIAL, JVM, confidence="high"),
    R("QS-JVM-KEX", r"KeyAgreement\s*\.\s*getInstance\(\s*\"([\w-]+)\"",
      _named(1, diffiehellman="DH", xdh="X25519"), U.KEY_EXCHANGE, JVM, confidence="high"),
    R("QS-JVM-SIG", r"Signature\s*\.\s*getInstance\(\s*\"\w*?with(RSA|ECDSA|DSA)[\w/]*\"",
      _named(1), U.SIGNATURE, JVM, confidence="high"),
    R("QS-JVM-SIG", r"Signature\s*\.\s*getInstance\(\s*\"(Ed25519|EdDSA|Ed448|RSASSA-PSS|ML-DSA[\w-]*|SLH-DSA[\w-]*)\"",
      _named(1, eddsa="ED25519", **{"rsassa-pss": "RSA"}), U.SIGNATURE, JVM, confidence="high"),
    R("QS-JVM-CIPHER", r"Cipher\s*\.\s*getInstance\(\s*\"(RSA)[/\"]", "RSA", U.ENCRYPTION, JVM,
      confidence="high"),
    R("QS-JVM-CIPHER", r"Cipher\s*\.\s*getInstance\(\s*\"(DES|DESede|RC4|ARCFOUR|Blowfish)[/\"]",
      _named(1, desede="3DES", arcfour="RC4"), U.SYMMETRIC, JVM, confidence="high"),
    R("QS-JVM-HASH", r"MessageDigest\s*\.\s*getInstance\(\s*\"(MD5|SHA-?1)\"", _named(1),
      U.HASH, JVM, confidence="high"),
    R("QS-JVM-PQC", r"\bKEM\s*\.\s*getInstance\(\s*\"(ML-KEM[\w-]*)\"", "ML-KEM",
      U.KEY_EXCHANGE, JVM, confidence="high"),
    R("QS-JVM-PQC", r"org\.bouncycastle\.pqc\b", "PQC-LIB", U.LIBRARY, JVM),
    # ------------------------------------------------------------------ C / C++
    R("QS-C-RSA", r"\b(?:RSA_(?:generate_key\w*|new|public_encrypt|private_decrypt|sign|verify)|EVP_PKEY_RSA|EVP_RSA_gen)\b",
      "RSA", U.UNKNOWN, C),
    R("QS-C-EC", r"\b(?:EC_KEY_\w+|EVP_PKEY_EC|EVP_EC_gen)\b", "ECC", U.UNKNOWN, C),
    R("QS-C-ECDSA", r"\bECDSA_(?:sign|verify|do_sign|do_verify)\w*\b", "ECDSA", U.SIGNATURE, C),
    R("QS-C-ECDH", r"\bECDH_compute_key\b", "ECDH", U.KEY_EXCHANGE, C),
    R("QS-C-DH", r"\b(?:DH_(?:generate_\w+|compute_key|new)|EVP_PKEY_DH)\b", "DH",
      U.KEY_EXCHANGE, C),
    R("QS-C-DSA", r"\b(?:DSA_(?:generate_\w+|sign|new)|EVP_PKEY_DSA)\b", "DSA", U.SIGNATURE, C),
    R("QS-C-CURVE25519", r"\bEVP_PKEY_(ED25519|X25519|ED448|X448)\b", _named(1), U.UNKNOWN, C),
    R("QS-C-HASH", r"\b(?:EVP_(md5|sha1)|(MD5|SHA1)_Init)\b",
      lambda m: (lookup(m.group(1) or m.group(2)) or lookup("md5")).id, U.HASH, C),
    R("QS-C-CIPHER", r"\bEVP_(des|rc4)_?\w*\(", _named(1), U.SYMMETRIC, C),
    R("QS-C-OQS", r"\bOQS_(?:KEM|SIG)_\w+\b", "PQC-LIB", U.LIBRARY, C),
    # ------------------------------------------------------------------ Rust
    R("QS-RS-RSA", r"\b(?:use\s+rsa::|rsa::Rsa(?:Private|Public)Key)", "RSA", U.UNKNOWN, RUST),
    R("QS-RS-EC", r"\b(?:p256|p384|p521|k256)::", "ECC", U.UNKNOWN, RUST),
    R("QS-RS-DALEK", r"\b(ed25519|x25519)_dalek\b", _named(1), U.UNKNOWN, RUST),
    R("QS-RS-RING", r"\bring::(?:signature::(?:RSA|ECDSA|ED25519)|agreement::)", "ECC",
      U.UNKNOWN, RUST),
    R("QS-RS-PQC", r"\b(ml_kem|ml_dsa|fips203|fips204|fips205|slh_dsa)::",
      _named(1, fips203="ML-KEM", fips204="ML-DSA", fips205="SLH-DSA"), U.UNKNOWN, RUST),
    R("QS-RS-PQC", r"\b(?:pqcrypto\w*|oqs|aws_lc_rs::kem)::", "PQC-LIB", U.LIBRARY, RUST),
    # ------------------------------------------------------------------ C#
    R("QS-CS-RSA", r"\b(?:RSA\.Create|RSACryptoServiceProvider|RSACng)\b", "RSA", U.UNKNOWN, CS),
    R("QS-CS-ECDSA", r"\b(?:ECDsa\.Create|ECDsaCng)\b", "ECDSA", U.SIGNATURE, CS),
    R("QS-CS-ECDH", r"\bECDiffieHellman(?:Cng)?\b", "ECDH", U.KEY_EXCHANGE, CS),
    R("QS-CS-DSA", r"\b(?:DSA\.Create|DSACryptoServiceProvider)\b", "DSA", U.SIGNATURE, CS),
    R("QS-CS-HASH", r"\b(MD5|SHA1)(?:\.Create|CryptoServiceProvider|Managed)\b", _named(1),
      U.HASH, CS),
    R("QS-CS-CIPHER", r"\b(TripleDES|DES)(?:\.Create|CryptoServiceProvider)\b",
      _named(1, tripledes="3DES"), U.SYMMETRIC, CS),
    R("QS-CS-PQC", r"\b(MLKem|MLDsa|SlhDsa)\b",
      _named(1, mlkem="ML-KEM", mldsa="ML-DSA", slhdsa="SLH-DSA"), U.UNKNOWN, CS),
    # ------------------------------------------------------------------ PHP / Ruby / Swift
    R("QS-PHP-KEY", r"\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b", _named(1, ec="ECC"),
      U.KEY_MATERIAL, PHP),
    R("QS-PHP-RSA-ENC", r"\bopenssl_(?:public_encrypt|private_decrypt|seal)\(", "RSA",
      U.ENCRYPTION, PHP),
    R("QS-PHP-SODIUM", r"\bsodium_crypto_(box|kx)\w*\(", "X25519", U.KEY_EXCHANGE, PHP),
    R("QS-PHP-SODIUM", r"\bsodium_crypto_sign\w*\(", "ED25519", U.SIGNATURE, PHP),
    R("QS-RB-PKEY", r"\bOpenSSL::PKey::(RSA|EC|DSA|DH)\b", _named(1, ec="ECC"), U.UNKNOWN, RUBY),
    R("QS-RB-HASH", r"\bDigest::(MD5|SHA1)\b", _named(1), U.HASH, RUBY),
    R("QS-SWIFT-CRYPTOKIT", r"\b(P256|P384|P521)\.(Signing|KeyAgreement)\b", "ECC",
      U.UNKNOWN, SWIFT),
    R("QS-SWIFT-CRYPTOKIT", r"\bCurve25519\.(Signing|KeyAgreement)\b", "X25519", U.UNKNOWN, SWIFT),
    R("QS-SWIFT-PQC", r"\b(MLKEM768|MLKEM1024|MLDSA65|MLDSA87|XWingMLKEM768X25519)\b",
      _named(1, xwingmlkem768x25519="XWING"), U.UNKNOWN, SWIFT),
    # ------------------------------------------------------------------ command lines (any file)
    R("QS-CLI-OPENSSL", r"\bopenssl\s+(genrsa|ecparam|dhparam|gendsa)\b",
      _named(1, genrsa="RSA", ecparam="ECC", dhparam="DH", gendsa="DSA"), U.KEY_MATERIAL, None),
    R("QS-CLI-OPENSSL", r"\bopenssl\s+(?:genpkey|req)\b[^\n|;&]*?-(?:algorithm|newkey)\s+([A-Za-z][\w-]*)",
      _named(1, ec="ECC"), U.KEY_MATERIAL, None),
    R("QS-CLI-SSHKEYGEN", r"\bssh-keygen\b[^\n|;&]*?-t\s+([\w-]+)",
      _named(1, **{"ecdsa-sk": "ECDSA", "ed25519-sk": "ED25519"}),
      U.KEY_MATERIAL, None),
    R("QS-CLI-CERTBOT", r"\bcertbot\b[^\n|;&]*?--key-type\s+(rsa|ecdsa)", _named(1),
      U.CERTIFICATE, None),
    R("QS-CLI-COSIGN", r"\bcosign\s+(?:sign|sign-blob|generate-key-pair)\b", "ECDSA",
      U.CODE_SIGNING, None, confidence="low"),
    # ------------------------------------------------------------------ embedded keys (any file)
    R("QS-KEY-PEM", r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----", _named(1, ec="ECC"),
      U.KEY_MATERIAL, None, confidence="high"),
    R("QS-KEY-SSH", r"(?<![\w-])((?:sk-)?(?:ssh-(?:rsa|dss|ed25519|ed448|mldsa\w*)|ecdsa-sha2-nistp\d+)(?:@openssh\.com)?)\s+AAAA[0-9A-Za-z+/]{20,}",
      lambda m: classify_ssh_key(m.group(1)), U.SIGNATURE, None, confidence="high"),
    # ------------------------------------------------------------------ JOSE (any file)
    R("QS-JOSE-ALG", r"[\"']?alg(?:orithm)?s?[\"']?\s*[:=]\s*\[?\s*[\"']((?:RS|ES|PS)(?:256|384|512)K?|EdDSA|RSA-OAEP(?:-256)?|ECDH-ES(?:\+A\d+KW)?|ML-DSA-\d+)[\"']",
      lambda m: classify_jwt_alg(m.group(1)), U.SIGNATURE, None),
    # ------------------------------------------------------------------ PQC names (any file)
    R("QS-PQC-GROUP", r"\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(?:Draft00)?)\b",
      _named(1, x25519kyber768="X25519KYBER768"), U.KEY_EXCHANGE, None, flags=I),
    R("QS-PQC-SSH", r"\b(mlkem768x25519-sha256|sntrup761x25519-sha512)\b", _named(1),
      U.KEY_EXCHANGE, None),
    R("QS-PQC-NAME", r"[\"'](ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA[\w-]*|Kyber(?:512|768|1024)|Dilithium[235]|SPHINCS\+[\w-]*|Falcon-(?:512|1024)|HQC-\d+)[\"']",
      _named(1), U.UNKNOWN, None, flags=I),
]

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def decode_jwt_header(token: str) -> Optional[dict]:
    """Decode the (unverified) JOSE header of a compact JWT/JWS/JWE."""
    try:
        head = token.split(".")[0]
        head += "=" * (-len(head) % 4)
        data = json.loads(base64.urlsafe_b64decode(head))
        return data if isinstance(data, dict) else None
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def analyze_jwt(token: str, target: str = "jwt", line: int = 0) -> list[Finding]:
    """Classify the signature / key-management algorithm of a JWT."""
    header = decode_jwt_header(token.strip())
    if not header or "alg" not in header:
        return []
    alg_name = str(header["alg"])
    alg = classify_jwt_alg(alg_name)
    if alg is None:
        return []  # HS256 etc.: symmetric, not a quantum concern
    usage = U.ENCRYPTION if "enc" in header else U.SIGNATURE
    return [make_finding(
        alg, usage, rule_id="QS-JWT", target=target, line=line,
        title=f"JWT signed with {alg_name}" if usage == U.SIGNATURE
        else f"JWE key management {alg_name}",
        detail=f"Token header declares alg={alg_name}.", scanner="jwt",
        fix="Issue tokens with ML-DSA-65 (JOSE `ML-DSA-65`) once your verifier supports it; "
            "until then keep token lifetimes short so no signature needs to outlive the migration."
        if usage == U.SIGNATURE else "",
        metadata={"jose_alg": alg_name, "kid": header.get("kid", "")})]


def scan_patterns(path: str, text: str, ext: str, skip: tuple = ()) -> list[Finding]:
    """Run every applicable regex rule over a text file.

    ``skip`` lists rule ids to leave out (used for Python files, where the AST
    scanner already covers JOSE algorithm arguments precisely).
    """
    findings: list[Finding] = []
    seen: set[tuple] = set()
    lines = text.splitlines()
    # API and command rules look at code only; key material and tokens are worth
    # reporting even when they sit in a comment.
    code_lines = mask_comments(text, ext, os.path.basename(path)).splitlines()
    if len(code_lines) != len(lines):  # never trust a mask that changed the line structure
        code_lines = lines
    for lineno, line in enumerate(lines, 1):
        if len(line) > 4000:  # minified bundles, data blobs
            line = line[:4000]
        code = code_lines[lineno - 1][:4000]
        for rule in RULES:
            if rule.id in skip or (rule.exts is not None and ext not in rule.exts):
                continue
            code_only = rule.exts is not None or rule.id.startswith("QS-CLI")
            for m in rule.regex.finditer(code if code_only else line):
                alg = rule.alg(m) if callable(rule.alg) else rule.alg
                if not alg or alg == "UNKNOWN":
                    continue
                key = (rule.id, alg, lineno)
                if key in seen:
                    continue
                seen.add(key)
                snippet = line if rule.id != "QS-KEY-SSH" else m.group(1) + " AAAA..."
                findings.append(make_finding(
                    alg, rule.usage, rule_id=rule.id, target=path, line=lineno,
                    column=m.start() + 1, snippet=snippet, detail=f"`{m.group(0)[:60]}` found.",
                    scanner=SCANNER, confidence=rule.confidence))
        for m in _JWT_RE.finditer(line):
            for f in analyze_jwt(m.group(0), path, lineno):
                f.snippet = m.group(0)[:24] + "..."
                findings.append(f)
    return findings
