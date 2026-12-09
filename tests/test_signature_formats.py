import base64
import io
import json
import struct
import zipfile

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from qguard.models import Severity, Usage
from qguard.scanners.artifacts import (
    _der_length, apk_signing_certificates, ar_members, is_artifact, scan_artifact,
)
from qguard.wrap import HybridKEM, HybridSignature
from qguard.wrap.filesig import sign_file
from qguard.wrap.keys import dumps, from_keypair

from conftest import make_cert

RSA_KEY = rsa.generate_private_key(65537, 2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
DER = lambda cert: cert.public_bytes(serialization.Encoding.DER)


# ----------------------------------------------------------------------------- APK v2 / v3

def _lp(b):
    return struct.pack("<I", len(b)) + b


def _apk_signer(cert_der):
    signed_data = _lp(_lp(b"digest")) + _lp(_lp(cert_der) + _lp(b"second-cert")) + _lp(b"")
    return _lp(signed_data) + _lp(b"signatures") + _lp(b"public key")


def _apk(pairs):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", b"dex")
    raw = buf.getvalue()
    eocd = raw.rfind(b"PK\x05\x06")
    (cd,) = struct.unpack_from("<I", raw, eocd + 16)
    body = b"".join(struct.pack("<QI", 4 + len(v), bid) + v for bid, v in pairs)
    size = len(body) + 24
    block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + b"APK Sig Block 42"
    out = bytearray(raw[:cd] + block + raw[cd:])
    struct.pack_into("<I", out, eocd + len(block) + 16, cd + len(block))
    return bytes(out)


def test_apk_v2_and_v3_signing_blocks():
    cert_a, cert_b = DER(make_cert(RSA_KEY, cn="App Signer")), DER(make_cert(EC_KEY, cn="Rotated"))
    signers = lambda *certs: _lp(b"".join(_lp(_apk_signer(c)) for c in certs))
    apk = _apk([(0x42726577, b"padding-block"),
                (0x7109871A, signers(cert_a)),
                (0xF05368C0, signers(cert_a)),
                (0x1B93AD61, signers(cert_b))])
    found = apk_signing_certificates(apk)
    assert [s for s, _ in found] == ["v2", "v3", "v3.1"]
    assert found[0][1] == cert_a and found[2][1] == cert_b
    zipfile.ZipFile(io.BytesIO(apk)).testzip()  # still a valid zip

    findings = scan_artifact("app.apk", apk)
    titles = [f.title for f in findings]
    assert len(findings) == 2  # the same certificate under v2 and v3 is reported once
    assert any("APK v2 signing certificate for App Signer: RSA-2048" in t for t in titles)
    assert any("APK v3.1 signing certificate for Rotated: ECDSA secp256r1" in t for t in titles)
    assert all(f.usage == Usage.CODE_SIGNING for f in findings)


def test_apk_block_garbage_is_harmless():
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("a", "b")
    assert apk_signing_certificates(plain.getvalue()) == []
    assert apk_signing_certificates(b"") == [] and apk_signing_certificates(b"PK\x05\x06") == []
    good = _apk([(0x7109871A, _lp(_lp(_apk_signer(DER(make_cert(RSA_KEY))))))])
    assert len(apk_signing_certificates(good)) == 1
    eocd = good.rfind(b"PK\x05\x06")
    (cd,) = struct.unpack_from("<I", good, eocd + 16)
    for bad_value in (b"", b"\xff\xff\xff\xff", _lp(b"\xff\xff\xff\x7f"), _lp(_lp(b"x"))):
        assert isinstance(scan_artifact("x.apk", _apk([(0x7109871A, bad_value)])), list)
    corrupt = bytearray(good)
    struct.pack_into("<Q", corrupt, cd - 24, 1 << 60)  # absurd block size
    assert apk_signing_certificates(bytes(corrupt)) == []
    assert scan_artifact("x.apk", _apk([(0x7109871A, _lp(_lp(_apk_signer(b"not a certificate"))))])) == []


# ----------------------------------------------------------------------------- OpenPGP containers

def _pgp_sig(pubalgo=1, digest=8, sigtype=0x00):
    body = bytes([4, sigtype, pubalgo, digest]) + b"\x00" * 8
    return bytes([0xC0 | 2, len(body)]) + body


def _rpm(entries):
    store, index = b"", b""
    for tag, blob in entries:
        index += struct.pack(">IIII", tag, 7, len(store), len(blob))
        store += blob
    lead = b"\xed\xab\xee\xdb" + b"\x00" * 92
    return lead + b"\x8e\xad\xe8\x01" + b"\x00" * 4 + struct.pack(">II", len(entries), len(store)) \
        + index + store + b"\x00" * 64


def test_rpm_signature_header():
    rpm = _rpm([(1000, b"\x00\x00\x10\x00"), (268, _pgp_sig(1, 8)), (1002, _pgp_sig(1, 8))])
    findings = scan_artifact("pkg.rpm", rpm)
    assert [f.title for f in findings] == ["RPM package signature: RSA"]  # header + payload: once
    assert findings[0].usage == Usage.CODE_SIGNING
    eddsa = scan_artifact("pkg.rpm", _rpm([(268, _pgp_sig(22, 10))]))
    assert eddsa[0].title == "RPM package signature: EdDSA (legacy)"
    sha1 = scan_artifact("old.rpm", _rpm([(1002, _pgp_sig(17, 2))]))
    assert {f.algorithm for f in sha1} == {"DSA", "SHA-1"}
    assert scan_artifact("unsigned.rpm", _rpm([(1000, b"\x00\x00\x10\x00")])) == []
    for bad in (b"\xed\xab\xee\xdb", b"\xed\xab\xee\xdb" + b"\x00" * 200,
                _rpm([(268, _pgp_sig())])[:130]):
        assert scan_artifact("x.rpm", bad) == []
    huge = bytearray(_rpm([(268, _pgp_sig())]))
    struct.pack_into(">I", huge, 104, 1 << 30)
    assert scan_artifact("x.rpm", bytes(huge)) == []


def _ar(members):
    out = b"!<arch>\n"
    for name, content in members:
        out += (f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(content):<10}").encode() + b"`\n"
        out += content + (b"\n" if len(content) & 1 else b"")
    return out


def test_deb_embedded_signature_and_ar_parsing():
    armored = b"-----BEGIN PGP SIGNATURE-----\n\n" + base64.encodebytes(_pgp_sig(1, 8)) \
        + b"-----END PGP SIGNATURE-----\n"
    deb = _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", b"abc"), ("data.tar.xz", b"defg"),
               ("_gpgorigin", armored), ("_gpgbuilder", _pgp_sig(22, 10))])
    assert [n for n, _ in ar_members(deb)] == ["debian-binary", "control.tar.gz", "data.tar.xz",
                                               "_gpgorigin", "_gpgbuilder"]
    assert ar_members(deb)[1][1] == b"abc"  # odd-length member followed by padding
    findings = scan_artifact("pkg.deb", deb)
    assert {(f.target, f.title) for f in findings} == {
        ("pkg.deb!_gpgorigin", "Debian package signature: RSA"),
        ("pkg.deb!_gpgbuilder", "Debian package signature: EdDSA (legacy)")}
    assert scan_artifact("plain.deb", _ar([("debian-binary", b"2.0\n")])) == []
    assert ar_members(b"not an archive") == [] and ar_members(deb[:70]) == []
    assert ar_members(b"!<arch>\n" + b"x" * 58 + b"`\n") == []  # unparseable size


def test_clearsigned_documents():
    release = (b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nSuite: stable\n"
               b"-----BEGIN PGP SIGNATURE-----\n\n" + base64.encodebytes(_pgp_sig(22, 10))
               + b"-----END PGP SIGNATURE-----\n")
    f = scan_artifact("InRelease", release)
    assert len(f) == 1 and f[0].title == "OpenPGP signature: EdDSA (legacy)"
    assert is_artifact("dists/stable/InRelease") and is_artifact("Release.gpg")
    assert scan_artifact("hello.dsc", release)[0].usage == Usage.CODE_SIGNING
    unsigned = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\ntext only\n"
    assert scan_artifact("InRelease", unsigned) == []


# ----------------------------------------------------------------------------- PDF

def _cms(cert, key):
    return (pkcs7.PKCS7SignatureBuilder().set_data(b"pdf bytes")
            .add_signer(cert, key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))


def test_pdf_signature():
    cms = _cms(make_cert(RSA_KEY, cn="Contract Signer", days=400), RSA_KEY)
    slot = cms.hex().encode() + b"0" * 600  # zero-padded signature slot
    pdf = (b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n"
           b"/ByteRange [0 100 2000 300] /Contents <" + slot + b"> >>\nendobj\n%%EOF\n")
    f = scan_artifact("contract.pdf", pdf)
    assert len(f) == 1 and "PDF signing certificate for Contract Signer: RSA-2048" in f[0].title
    assert f[0].usage == Usage.CODE_SIGNING and f[0].severity == Severity.MEDIUM
    reordered = (b"%PDF-1.7\n<< /Contents <" + slot[:len(cms) * 2] + b">\n/ByteRange [0 1 2 3] >>\n")
    assert len(scan_artifact("c.pdf", reordered)) == 1
    two = pdf + pdf.replace(b"%PDF-1.7\n", b"")
    assert len(scan_artifact("twice.pdf", two)) == 1  # the same signer is reported once
    assert scan_artifact("plain.pdf", b"%PDF-1.7\n<< /Contents <48656c6c6f> >>\n") == []
    for bad in (b"<zz>", b"<3082ffff>", b"<30>", b"<>"):
        assert scan_artifact("x.pdf", b"%PDF-1.7 /ByteRange [0 1 2 3] /Contents " + bad) == []


def test_der_length():
    assert _der_length(b"\x30\x03abc") == 5
    assert _der_length(b"\x30\x82\x01\x00" + b"\x00" * 300) == 260
    assert _der_length(b"\x30\x81\x80") == 131
    for bad in (b"", b"\x30", b"\x31\x00", b"\x30\x80", b"\x30\x85\x01\x01\x01\x01\x01", b"\x30\x82\x01"):
        assert _der_length(bad) == 0


# ----------------------------------------------------------------------------- containers + PyPI

def test_cosign_image_manifest():
    cert = make_cert(EC_KEY, cn="sigstore-intermediate")
    pem_text = cert.public_bytes(serialization.Encoding.PEM).decode()
    manifest = {"schemaVersion": 2, "layers": [{
        "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
        "annotations": {"dev.cosignproject.cosign/signature": "MEUCIQ==",
                        "dev.sigstore.cosign/certificate": pem_text}}]}
    f = scan_artifact("image.sigstore.json", json.dumps(manifest).encode())
    assert len(f) == 1 and "Container image signing certificate (cosign)" in f[0].title
    assert f[0].algorithm == "ECDSA" and f[0].usage == Usage.CODE_SIGNING

    keyed = {"layers": [{"annotations": {"dev.cosignproject.cosign/signature": "MEUCIQ=="}}]}
    f = scan_artifact("image.sigstore.json", json.dumps(keyed).encode())
    assert [x.rule_id for x in f] == ["QS-COSIGN-KEY"] and f[0].confidence == "low"


def test_pypi_attestation():
    der = DER(make_cert(EC_KEY, cn="pypi-publisher"))
    attestation = {"version": 1,
                   "verification_material": {"certificate": base64.b64encode(der).decode(),
                                             "transparency_entries": [{"logIndex": "1"}]},
                   "envelope": {"statement": "e30=", "signature": "MEUCIQ=="}}
    f = scan_artifact("pkg-1.0.tar.gz.publish.attestation", json.dumps(attestation).encode())
    assert len(f) == 1 and f[0].title.startswith("PyPI attestation certificate for pypi-publisher")
    assert is_artifact("pkg-1.0-py3-none-any.whl.publish.attestation")
    provenance = {"attestation_bundles": [{"publisher": {"kind": "GitHub"},
                                           "attestations": [attestation]}]}
    assert len(scan_artifact("pkg.provenance", json.dumps(provenance).encode())) == 1


# ----------------------------------------------------------------------------- qguard's own files

def test_qguard_keys_and_signatures_are_recognised(tmp_path):
    kem_private, kem_public = from_keypair(HybridKEM().keygen())
    sig_private, _ = from_keypair(HybridSignature().keygen())
    f = scan_artifact("enc.pub", dumps(kem_public).encode())
    assert len(f) == 1 and f[0].title == "qguard public key: X-Wing" and f[0].is_positive
    f = scan_artifact("enc.key", dumps(kem_private).encode())
    assert f[0].title == "qguard private key: X-Wing" and kem_private.data.hex() not in repr(f)
    doc = tmp_path / "d.bin"
    doc.write_bytes(b"x")
    f = scan_artifact("d.bin.qsig", sign_file(sig_private, str(doc)).encode())
    assert f[0].title == "qguard signature: Ed25519+ML-DSA-65" and f[0].is_positive
    assert f[0].usage == Usage.CODE_SIGNING and is_artifact("d.bin.qsig")
    assert scan_artifact("x.pub", b"-----BEGIN QGUARD PUBLIC KEY-----\nAlgorithm: Mystery-9\n\nAA==\n"
                                  b"-----END QGUARD PUBLIC KEY-----\n") == []


@pytest.mark.parametrize("name", ["x.rpm", "x.deb", "x.pdf", "x.apk", "x.attestation", "InRelease"])
def test_new_formats_survive_garbage(name):
    for blob in (b"", b"\x00" * 300, b"\xed\xab\xee\xdb" + b"\xff" * 300, b"!<arch>\n" + b"\xff" * 300,
                 b"%PDF-" + b"\xff" * 300, b"PK\x03\x04" + b"\xff" * 300, b"{" * 50, b'{"a": [1, 2, {"b": null}]}'):
        assert isinstance(scan_artifact(name, blob), list)
