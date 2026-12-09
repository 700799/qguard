import io
import json
import os
import stat

import pytest

from qguard.cli import main
from qguard.wrap import (
    BackendUnavailable, DecryptionError, HybridKEM, HybridSignature, KEM, Signature,
    algorithm_kind, scheme_for,
)
from qguard.wrap.filesig import parse_signature, sign_file, verify_file
from qguard.wrap.jwt import JWTError, jwt_header, jwt_sign, jwt_verify
from qguard.wrap.keys import (
    Key, KeyFormatError, dumps, from_jwk, from_keypair, from_pem, load_key, loads, save_key,
    to_jwk, to_pem,
)
from qguard.wrap.stream import CHUNK, MAGIC, open_file, open_stream, seal_file, seal_stream


# ----------------------------------------------------------------------------- dispatch

def test_algorithm_kind_and_scheme_for():
    assert algorithm_kind("X-Wing") == "kem" and algorithm_kind("ML-KEM-1024") == "kem"
    assert algorithm_kind("ML-DSA-87") == "sig" and algorithm_kind("Ed25519+ML-DSA-65") == "sig"
    assert isinstance(scheme_for("X-Wing"), HybridKEM)
    assert isinstance(scheme_for("Ed25519+ML-DSA-44"), HybridSignature)
    assert isinstance(scheme_for("ML-KEM-768"), KEM) and isinstance(scheme_for("ML-DSA-65"), Signature)
    with pytest.raises(BackendUnavailable):
        algorithm_kind("Nonexistent-1", backend="pyca")


# ----------------------------------------------------------------------------- keys

@pytest.mark.parametrize("algorithm", ["X-Wing", "ML-KEM-768", "ML-DSA-65", "Ed25519+ML-DSA-65"])
@pytest.mark.parametrize("fmt", ["pem", "jwk"])
def test_key_roundtrip_every_format(algorithm, fmt):
    private, public = from_keypair(scheme_for(algorithm).keygen())
    for key in (private, public):
        back = loads(dumps(key, fmt))
        assert (back.algorithm, back.kind, back.data) == (key.algorithm, key.kind, key.data)
    restored = loads(dumps(private, fmt))
    assert restored.backend == private.backend == "pyca"
    assert restored.public_key().data == public.data  # private files carry the public key
    assert public.public_key() is public


def test_jwk_shape_matches_akp():
    private, public = from_keypair(Signature("ML-DSA-65").keygen())
    jwk = to_jwk(public)
    assert jwk.keys() == {"kty", "alg", "pub"} and jwk["kty"] == "AKP" and jwk["alg"] == "ML-DSA-65"
    assert "=" not in jwk["pub"]
    assert {"priv", "pub"} <= to_jwk(private).keys()
    assert from_jwk(json.dumps(jwk)).data == public.data


def test_key_repr_and_validation():
    private, _ = from_keypair(HybridKEM().keygen())
    assert private.data.hex() not in repr(private) and "32 bytes" in repr(private)
    with pytest.raises(KeyFormatError):
        Key("X-Wing", "secret", b"x")
    with pytest.raises(KeyFormatError):
        Key("X-Wing", "public", b"")
    with pytest.raises(KeyFormatError):
        Key("X-Wing", "private", b"abc").public_key()
    with pytest.raises(KeyFormatError):
        dumps(private, "der")


@pytest.mark.parametrize("text", [
    "", "hello", "-----BEGIN QGUARD PUBLIC KEY-----\nAlgorithm: X\n\n!!!\n-----END QGUARD PUBLIC KEY-----",
    "-----BEGIN QGUARD PUBLIC KEY-----\nAAAA\n-----END QGUARD PUBLIC KEY-----",
    "-----BEGIN QGUARD PUBLIC KEY-----\nBackend: pyca\n\nAAAA\n-----END QGUARD PUBLIC KEY-----",
    "-----BEGIN QGUARD PUBLIC KEY-----\nAlgorithm: X\n\nAAAA\n-----END QGUARD PRIVATE KEY-----",
    "{not json", '{"kty": "RSA", "alg": "ML-DSA-65", "pub": "AA"}', '{"kty": "AKP", "alg": "X"}',
    '{"kty": "AKP", "alg": "X", "pub": "a+b/"}', '{"kty": "AKP", "pub": "AA"}', "[]",
])
def test_malformed_keys_are_rejected(text):
    with pytest.raises(KeyFormatError):
        loads(text)
    with pytest.raises(KeyFormatError):
        loads(b"\xff\xfe\x00")


def test_save_key_permissions_and_overwrite(tmp_path):
    private, public = from_keypair(HybridKEM().keygen())
    path = str(tmp_path / "k.key")
    save_key(private, path)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_key(path).data == private.data
    with pytest.raises(FileExistsError):
        save_key(private, path)
    save_key(public, path, overwrite=True)
    assert load_key(path).kind == "public"
    assert "PRIVATE" not in to_pem(public) and from_pem(to_pem(public)).public is None


# ----------------------------------------------------------------------------- JWT

def test_jwt_roundtrip_and_claims():
    keys = Signature("ML-DSA-65").keygen()
    token = jwt_sign({"sub": "u1", "iss": "me", "aud": ["api", "web"]}, keys.secret,
                     expires_in=60, kid="k1", now=1000)
    assert token.count(".") == 2
    assert jwt_header(token) == {"alg": "ML-DSA-65", "typ": "JWT", "kid": "k1"}
    claims = jwt_verify(token, keys.public, now=1010, issuer="me", audience="api")
    assert claims["sub"] == "u1" and claims["exp"] == 1060 and claims["iat"] == 1000
    assert jwt_verify(token, keys.public, now=1010, audience=["x", "web"])["sub"] == "u1"
    assert jwt_verify(token, keys.public, now=1065, leeway=10)["sub"] == "u1"
    for kwargs in ({"now": 1061}, {"now": 1010, "issuer": "other"}, {"now": 1010, "audience": "nope"},
                   {"now": 1010, "algorithms": ("ML-DSA-87",)}):
        with pytest.raises(JWTError):
            jwt_verify(token, keys.public, **kwargs)
    early = jwt_sign({"nbf": 2000}, keys.secret)
    with pytest.raises(JWTError):
        jwt_verify(early, keys.public, now=1999)
    assert jwt_verify(early, keys.public, now=2000) == {"nbf": 2000}


def test_jwt_rejects_forgery_and_downgrade():
    import base64
    keys, other = Signature("ML-DSA-65").keygen(), Signature("ML-DSA-65").keygen()
    token = jwt_sign({"role": "user"}, keys.secret)
    head, payload, sig = token.split(".")
    b64 = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    forged_payload = f"{head}.{b64({'role': 'admin'})}.{sig}"
    alg_none = f"{b64({'alg': 'none'})}.{payload}."
    alg_hs = f"{b64({'alg': 'HS256'})}.{payload}.{sig}"
    crit = jwt_sign({"a": 1}, keys.secret, headers={"crit": ["x"], "x": 1})
    for bad in (forged_payload, alg_none, alg_hs, crit, "a.b", "a.b.c.d", "", "....", token[:-4] + "AAAA"):
        with pytest.raises(JWTError):
            jwt_verify(bad, keys.public)
    with pytest.raises(JWTError):
        jwt_verify(token, other.public)
    with pytest.raises(JWTError):
        jwt_verify(token, keys.public, algorithms=())
    with pytest.raises(JWTError):
        jwt_verify(token, keys.public, algorithms=("none",))
    with pytest.raises(JWTError):
        jwt_verify(jwt_sign({"exp": "soon"}, keys.secret), keys.public)
    for bad_call in (lambda: jwt_sign({"a": 1}, keys.secret, algorithm="RS256"),
                     lambda: jwt_sign(["a"], keys.secret),
                     lambda: jwt_sign({"a": object()}, keys.secret),
                     lambda: jwt_sign({"a": 1}, keys.secret, expires_in=0),
                     lambda: jwt_sign({"a": 1}, keys.secret, headers={"alg": "none"})):
        with pytest.raises(JWTError):
            bad_call()


# ----------------------------------------------------------------------------- streaming

@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17])
def test_stream_roundtrip_at_chunk_boundaries(size):
    keys = HybridKEM().keygen()
    data = os.urandom(size)
    sealed = io.BytesIO()
    written = seal_stream(keys.public, io.BytesIO(data), sealed, aad=b"ctx")
    blob = sealed.getvalue()
    assert written == len(blob) and blob[:4] == MAGIC
    chunks = max(1, -(-size // CHUNK))
    assert len(blob) == 4 + 1120 + size + 16 * chunks
    out = io.BytesIO()
    assert open_stream(keys.secret, io.BytesIO(blob), out, aad=b"ctx") == size
    assert out.getvalue() == data


def test_stream_detects_every_kind_of_tampering():
    keys = HybridKEM().keygen()
    data = os.urandom(2 * CHUNK + 100)
    buf = io.BytesIO()
    seal_stream(keys.public, io.BytesIO(data), buf)
    blob = buf.getvalue()
    head, body = blob[:1124], blob[1124:]
    c0, c1, c2 = body[:CHUNK + 16], body[CHUNK + 16:2 * (CHUNK + 16)], body[2 * (CHUNK + 16):]
    flipped = bytearray(blob)
    flipped[2000] ^= 1
    cases = {
        "bit flip": bytes(flipped),
        "truncated at chunk boundary": head + c0 + c1,
        "truncated mid chunk": blob[:-5],
        "reordered": head + c1 + c0 + c2,
        "duplicated": head + c0 + c0 + c1 + c2,
        "dropped middle": head + c0 + c2,
        "appended": blob + b"\x00" * 20,
        "header only": head,
        "bad magic": b"XXXX" + blob[4:],
        "empty": b"",
    }
    for name, bad in cases.items():
        with pytest.raises(DecryptionError):
            open_stream(keys.secret, io.BytesIO(bad), io.BytesIO())
    with pytest.raises(DecryptionError):
        open_stream(HybridKEM().keygen().secret, io.BytesIO(blob), io.BytesIO())
    with pytest.raises(DecryptionError):
        open_stream(keys.secret, io.BytesIO(blob), io.BytesIO(), aad=b"other")


def test_open_file_leaves_nothing_behind_on_failure(tmp_path):
    keys = HybridKEM().keygen()
    src, enc, dec = tmp_path / "in.bin", tmp_path / "in.enc", tmp_path / "out.bin"
    src.write_bytes(os.urandom(CHUNK + 5))
    seal_file(keys.public, str(src), str(enc))
    assert open_file(keys.secret, str(enc), str(dec)) == CHUNK + 5
    assert dec.read_bytes() == src.read_bytes()
    dec.unlink()
    enc.write_bytes(enc.read_bytes()[:-1])
    with pytest.raises(DecryptionError):
        open_file(keys.secret, str(enc), str(dec))
    assert not dec.exists()  # no partial plaintext
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.bin", "in.enc"]  # no temp files


# ----------------------------------------------------------------------------- file signatures

def test_file_signature(tmp_path):
    private, public = from_keypair(HybridSignature().keygen())
    doc = tmp_path / "release.tar"
    doc.write_bytes(b"payload" * 1000)
    sig = sign_file(private, str(doc))
    assert parse_signature(sig)[0] == "Ed25519+ML-DSA-65"
    assert verify_file(public, str(doc), sig) and verify_file(private, str(doc), sig)
    doc.write_bytes(b"payload" * 1000 + b"!")
    assert not verify_file(public, str(doc), sig)
    doc.write_bytes(b"payload" * 1000)
    _, other_public = from_keypair(HybridSignature().keygen())
    assert not verify_file(other_public, str(doc), sig)
    _, mldsa_public = from_keypair(Signature("ML-DSA-65").keygen())
    assert not verify_file(mldsa_public, str(doc), sig)  # algorithm mismatch
    kem_private, _ = from_keypair(HybridKEM().keygen())
    with pytest.raises(KeyFormatError):
        sign_file(kem_private, str(doc))
    with pytest.raises(KeyFormatError):
        sign_file(public, str(doc))
    for bad in ("", "-----BEGIN QGUARD SIGNATURE-----\nDigest: SHA-512\n\nAA==\n-----END QGUARD SIGNATURE-----",
                sig.replace("SHA-512", "MD5")):
        with pytest.raises(KeyFormatError):
            verify_file(public, str(doc), bad)


# ----------------------------------------------------------------------------- CLI

def test_cli_encrypt_decrypt_sign_verify(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    doc = tmp_path / "doc.txt"
    doc.write_text("secret plans")
    assert main(["keygen", "-o", "enc"]) == 0
    assert main(["keygen", "-t", "sig", "-o", "sig", "--format", "jwk"]) == 0
    assert json.loads((tmp_path / "sig.pub").read_text())["alg"] == "Ed25519+ML-DSA-65"
    assert main(["keygen", "-o", "enc"]) == 2  # refuses to overwrite
    assert "already exists" in capsys.readouterr().err
    assert main(["keygen", "-o", "enc", "--force"]) == 0

    assert main(["seal", "-k", "enc.pub", "doc.txt", "-o", "doc.enc"]) == 0
    assert b"secret plans" not in (tmp_path / "doc.enc").read_bytes()
    assert main(["open", "-k", "enc.key", "doc.enc", "-o", "out.txt"]) == 0
    assert (tmp_path / "out.txt").read_text() == "secret plans"
    assert main(["open", "-k", "enc.key", "doc.enc", "-o", "out.txt"]) == 2  # exists
    assert main(["open", "-k", "enc.pub", "doc.enc", "-o", "o2.txt"]) == 2  # public key
    assert main(["seal", "-k", "sig.pub", "doc.txt", "-o", "x.enc"]) == 2  # signing key
    assert main(["seal", "-k", "missing.pub", "doc.txt", "-o", "x.enc"]) == 2
    (tmp_path / "bad.enc").write_bytes((tmp_path / "doc.enc").read_bytes()[:-3])
    assert main(["open", "-k", "enc.key", "bad.enc", "-o", "o3.txt"]) == 1
    assert not (tmp_path / "o3.txt").exists()

    assert main(["sign", "-k", "sig.key", "doc.txt"]) == 0
    assert (tmp_path / "doc.txt.qsig").exists()
    capsys.readouterr()
    assert main(["verify", "-k", "sig.pub", "doc.txt"]) == 0
    assert "OK" in capsys.readouterr().out
    doc.write_text("tampered plans")
    assert main(["verify", "-k", "sig.pub", "doc.txt"]) == 1
    assert "FAILED" in capsys.readouterr().err
    assert main(["verify", "-k", "sig.pub", "doc.txt", "nosuch.qsig"]) == 2
    assert main(["sign", "-k", "enc.key", "doc.txt", "-o", "s2"]) == 2  # KEM key cannot sign
    assert main(["keygen", "--alg", "No-Such-Alg", "-o", "zz", "--backend", "pyca"]) == 2


@pytest.mark.skipif(__import__("importlib").util.find_spec("oqs") is None,
                    reason="liboqs-python not installed")
def test_liboqs_keys_through_files_and_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    private, public = from_keypair(Signature("Falcon-512").keygen())
    assert private.backend == "oqs" and loads(dumps(private, "jwk")).backend == "oqs"
    (tmp_path / "f.bin").write_bytes(b"data")
    assert main(["keygen", "--alg", "Falcon-512", "-o", "falcon"]) == 0
    assert main(["sign", "-k", "falcon.key", "f.bin"]) == 0
    assert main(["verify", "-k", "falcon.pub", "f.bin"]) == 0
    assert main(["keygen", "--backend", "oqs", "-o", "xw"]) == 0  # X-Wing over liboqs
    assert main(["seal", "-k", "xw.pub", "f.bin", "-o", "f.enc"]) == 0
    assert main(["open", "-k", "xw.key", "f.enc", "-o", "f.out"]) == 0
    assert (tmp_path / "f.out").read_bytes() == b"data"
