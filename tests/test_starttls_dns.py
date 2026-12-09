import json
import socket
import ssl
import struct
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from qguard import ScanOptions, scan
from qguard.cli import main
from qguard.models import ScanResult, Severity
from qguard.scanner import scan_domain
from qguard.scanners import dns, net

from conftest import make_cert, pem


# ----------------------------------------------------------------------------- TLS probe pieces

def test_client_hello_with_key_share_and_fallback_group():
    share = b"\x07" * 1216
    hello = net.build_client_hello("example.com", 0x11EC, key_share=share,
                                   fallback_groups=(0x001D,))
    assert b"\x00\x0a\x00\x06\x00\x04\x11\xec\x00\x1d" in hello  # supported_groups: both
    entry = struct.pack(">HH", 0x11EC, 1216) + share
    assert struct.pack(">HH", 51, len(entry) + 2) + struct.pack(">H", len(entry)) + entry in hello
    assert struct.unpack(">H", hello[3:5])[0] == len(hello) - 5
    empty = net.build_client_hello("example.com", 0x11EC)
    assert b"\x00\x33\x00\x02\x00\x00" in empty  # key_share extension with no shares


def test_real_key_share_is_well_formed():
    share = net.x25519mlkem768_share()
    assert len(share) == 1184 + 32 and share != net.x25519mlkem768_share()


def test_split_starttls():
    assert net.split_starttls("smtp://mx.example.com") == ("smtp", "mx.example.com", 25)
    assert net.split_starttls("submission://mx.example.com") == ("submission", "mx.example.com", 587)
    assert net.split_starttls("imap://m.example.com:1143") == ("imap", "m.example.com", 1143)
    assert net.split_starttls("postgres://db.example.com") == ("postgres", "db.example.com", 5432)
    assert net.split_starttls("https://example.com") == (None, "example.com", 443)
    assert net.split_starttls("example.com:8443") == (None, "example.com", 8443)
    with pytest.raises(ValueError):
        net.scan_tls("example.com", starttls="gopher")


# ----------------------------------------------------------------------------- STARTTLS servers

DIALOGS = {
    "smtp": [(None, b"220 mx ESMTP\r\n"), (b"EHLO", b"250-mx\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"),
             (b"STARTTLS", b"220 go ahead\r\n")],
    "imap": [(None, b"* OK IMAP4rev1 ready\r\n"), (b"a1 STARTTLS", b"a1 OK begin TLS\r\n")],
    "pop3": [(None, b"+OK POP3 ready\r\n"), (b"STLS", b"+OK begin TLS\r\n")],
    "ftp": [(None, b"220-welcome\r\n220 ready\r\n"), (b"AUTH TLS", b"234 proceed\r\n")],
    "postgres": [(struct.pack(">II", 8, 80877103), b"S")],
}
REFUSALS = {
    "smtp": [(None, b"220 mx ESMTP\r\n"), (b"EHLO", b"250-mx\r\n250 SIZE 1000\r\n")],
    "imap": [(None, b"* OK ready\r\n"), (b"a1 STARTTLS", b"a1 BAD not supported\r\n")],
    "pop3": [(None, b"+OK ready\r\n"), (b"STLS", b"-ERR no\r\n")],
    "ftp": [(None, b"220 ready\r\n"), (b"AUTH TLS", b"502 not implemented\r\n")],
    "postgres": [(struct.pack(">II", 8, 80877103), b"N")],
}


@pytest.fixture
def starttls_server(tmp_path):
    key = rsa.generate_private_key(65537, 2048)
    (tmp_path / "c.pem").write_bytes(pem(make_cert(key, cn="mail.test", days=30)))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    socks = []

    def start(dialog, upgrade=True):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        socks.append(sock)

        def serve(conn):
            try:
                conn.settimeout(5)
                for expect, reply in dialog:
                    if expect is not None:
                        got = b""
                        while expect not in got and len(got) < 512:
                            part = conn.recv(256)
                            if not part:
                                return
                            got += part
                    conn.sendall(reply)
                if upgrade:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(conn,), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for s in socks:
        s.close()


@pytest.mark.parametrize("proto", sorted(DIALOGS))
def test_starttls_upgrade_then_tls_probe(starttls_server, proto):
    port = starttls_server(DIALOGS[proto])
    # the control group proves the ClientHello reached a TLS stack after the upgrade
    assert net.probe_tls_group("127.0.0.1", port, net.CONTROL_GROUP, starttls=proto) == \
        ("supported", 0x1D)
    findings, errors = net.scan_tls(f"{proto}://127.0.0.1:{port}")
    rules = {f.rule_id for f in findings}
    assert "QS-CERT-KEY" in rules and rules & {"QS-TLS-CLASSICAL", "QS-TLS-PQ"}
    assert all(f.target == f"{proto}://127.0.0.1:{port}" for f in findings)
    via_option = scan([f"tls://127.0.0.1:{port}"], ScanOptions(starttls=proto))
    assert {f.rule_id for f in via_option.findings} == rules


@pytest.mark.parametrize("proto", sorted(REFUSALS))
def test_starttls_refusal_is_reported_not_raised(starttls_server, proto):
    port = starttls_server(REFUSALS[proto], upgrade=False)
    with pytest.raises(net.StartTLSError):
        net.probe_tls_group("127.0.0.1", port, net.CONTROL_GROUP, starttls=proto, timeout=3)
    findings, errors = net.scan_tls(f"{proto}://127.0.0.1:{port}", timeout=3)
    assert findings == [] and errors and proto in errors[0]


# ----------------------------------------------------------------------------- DNS wire format

def _name(n):
    return dns.encode_name(n)


def _response(qid, question, rrs, rcode=0, tc=False):
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    body = struct.pack(">HHHHHH", qid, flags, 1, len(rrs), 0, 0) + question
    for rtype, rdata in rrs:
        body += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata
    return body


def _rsa_key(bits, flags=256, alg=8):
    return struct.pack(">HBB", flags, 3, alg) + b"\x03\x01\x00\x01" + b"\xff" * (bits // 8)


def test_query_and_name_encoding():
    qid, q = dns.build_query("Example.COM.", dns.TYPE_DNSKEY, query_id=0x1234)
    assert qid == 0x1234 and q[:2] == b"\x12\x34"
    assert b"\x07Example\x03COM\x00" in q and q.endswith(b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00")
    assert dns.encode_name(".") == b"\x00" and dns.encode_name("") == b"\x00"
    for bad in ("a..b", "x" * 64 + ".com"):
        with pytest.raises(dns.DNSError):
            dns.encode_name(bad)


def test_parse_response_and_compression():
    question = _name("example.com") + struct.pack(">HH", dns.TYPE_MX, 1)
    mx = struct.pack(">H", 10) + b"\x04mail\xc0\x0c"  # "mail" + pointer to example.com
    msg = dns.parse_response(_response(7, question, [(dns.TYPE_MX, mx)]), 7)
    assert msg.rcode == 0 and len(msg.answers) == 1 and msg.answers[0].name == "example.com"
    assert dns.read_name(msg.raw, msg.answers[0].offset + 2)[0] == "mail.example.com"
    with pytest.raises(dns.DNSError):
        dns.parse_response(_response(7, question, []), 8)  # wrong id
    with pytest.raises(dns.DNSError):
        dns.parse_response(b"\x00" * 5)
    with pytest.raises(dns.DNSError):
        dns.parse_response(struct.pack(">HHHHHH", 7, 0x0100, 0, 0, 0, 0), 7)  # a query, not a reply
    loop = struct.pack(">HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c"
    with pytest.raises(dns.DNSError):
        dns.parse_response(loop, 7)  # pointer to itself
    for cut in range(12, 40, 3):  # truncated messages never crash
        try:
            dns.parse_response(_response(7, question, [(dns.TYPE_MX, mx)])[:cut], 7)
        except dns.DNSError:
            pass


def test_record_parsers():
    assert dns.rsa_key_bits(b"\x03\x01\x00\x01" + b"\xff" * 256) == 2048
    assert dns.rsa_key_bits(b"\x00\x00\x03\x01\x00\x01" + b"\xff" * 128) == 1024  # long exponent form
    assert dns.rsa_key_bits(b"") == 0 and dns.rsa_key_bits(b"\x00\x01") == 0
    key = dns.parse_dnskey(_rsa_key(2048, flags=257))
    assert key == {"flags": 257, "protocol": 3, "algorithm": 8, "key_bits": 2048, "role": "KSK"}
    assert dns.parse_dnskey(struct.pack(">HBB", 256, 3, 13) + b"\x01" * 64)["key_bits"] == 0
    assert dns.parse_dnskey(b"\x01") is None and dns.parse_ds(b"\x01") is None
    assert dns.parse_ds(struct.pack(">HBB", 4242, 13, 2) + b"\x00" * 32) == \
        {"key_tag": 4242, "algorithm": 13, "digest_type": 2}
    assert dns.valid_hostname("a-b.example.co.uk") and not dns.valid_hostname("exa mple.com")
    assert not dns.valid_hostname("localhost") and not dns.valid_hostname("-a.com")


def test_dnssec_findings():
    f = dns.dnssec_findings("example.com", [], [])
    assert [x.rule_id for x in f] == ["QS-DNS-UNSIGNED"] and f[0].severity == Severity.INFO

    keys = [{"flags": 257, "protocol": 3, "algorithm": 13, "key_bits": 0, "role": "KSK"},
            {"flags": 256, "protocol": 3, "algorithm": 13, "key_bits": 0, "role": "ZSK"},
            {"flags": 256, "protocol": 3, "algorithm": 13, "key_bits": 0, "role": "ZSK"}]
    f = dns.dnssec_findings("example.com", keys, [{"digest_type": 2}])
    assert [x.rule_id for x in f] == ["QS-DNS-ALG", "QS-DNS-ALG"]  # duplicates collapse
    assert all(x.severity == Severity.LOW and x.algorithm == "ECDSA" for x in f)

    weak = [{"flags": 256, "protocol": 3, "algorithm": 5, "key_bits": 2048, "role": "ZSK"},
            {"flags": 256, "protocol": 3, "algorithm": 8, "key_bits": 1024, "role": "ZSK"},
            {"flags": 257, "protocol": 3, "algorithm": 8, "key_bits": 2048, "role": "KSK"},
            {"flags": 257, "protocol": 3, "algorithm": 250, "key_bits": 0, "role": "KSK"}]
    by_rule = {x.rule_id: x for x in dns.dnssec_findings("example.com", weak, [{"digest_type": 1}])}
    assert by_rule["QS-DNS-ALG-WEAK"].severity == Severity.HIGH
    assert by_rule["QS-DNS-KEY-SHORT"].severity == Severity.HIGH
    assert "1024-bit" in by_rule["QS-DNS-KEY-SHORT"].title
    assert by_rule["QS-DNS-ALG"].severity == Severity.LOW  # the 2048-bit RSA KSK
    assert by_rule["QS-DNS-DS-SHA1"].severity == Severity.MEDIUM
    mixed = dns.dnssec_findings("example.com", keys, [{"digest_type": 1}, {"digest_type": 2}])
    assert "QS-DNS-DS-SHA1" not in {x.rule_id for x in mixed}  # a SHA-256 DS exists too


# ----------------------------------------------------------------------------- fake resolver

@pytest.fixture
def resolver():
    """A UDP DNS server answering from a {(name, type): [rdata, ...] | rcode} table."""
    table = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            qid = struct.unpack(">H", data[:2])[0]
            name, pos = dns.read_name(data, 12)
            rtype = struct.unpack(">H", data[pos:pos + 2])[0]
            question = data[12:pos + 4]
            entry = table.get((name, rtype), [])
            if isinstance(entry, int):
                sock.sendto(_response(qid, question, [], rcode=entry), addr)
            else:
                sock.sendto(_response(qid, question, [(rtype, r) for r in entry]), addr)

    threading.Thread(target=loop, daemon=True).start()
    yield table, sock.getsockname()[1]
    stop.set()
    sock.close()


ROOT_KEY = struct.pack(">HBB", 257, 3, 8) + b"\x03\x01\x00\x01" + b"\xff" * 256


def test_scan_dns_against_a_resolver(resolver):
    table, port = resolver
    kw = {"resolvers": ["127.0.0.1"], "port": port, "timeout": 2}
    table[("", dns.TYPE_DNSKEY)] = [ROOT_KEY]
    table[("signed.example", dns.TYPE_DNSKEY)] = [
        struct.pack(">HBB", 257, 3, 13) + b"\x01" * 64, _rsa_key(1024)]
    table[("signed.example", dns.TYPE_DS)] = [struct.pack(">HBB", 1, 13, 1) + b"\x00" * 20]
    table[("signed.example", dns.TYPE_MX)] = [
        struct.pack(">H", 20) + dns.encode_name("mx2.signed.example"),
        struct.pack(">H", 10) + dns.encode_name("mx1.signed.example"),
        struct.pack(">H", 0) + b"\x00"]  # null MX is ignored
    findings, errors = dns.scan_dns("dns://Signed.Example", **kw)
    assert not errors
    assert {f.rule_id for f in findings} == {"QS-DNS-ALG", "QS-DNS-KEY-SHORT", "QS-DNS-DS-SHA1"}
    assert all(f.target == "dns://signed.example" for f in findings)
    assert dns.lookup_mx("signed.example", **kw) == [(10, "mx1.signed.example"),
                                                      (20, "mx2.signed.example")]

    findings, errors = dns.scan_dns("unsigned.example", **kw)
    assert [f.rule_id for f in findings] == ["QS-DNS-UNSIGNED"] and not errors

    table[("gone.example", dns.TYPE_DNSKEY)] = 3  # NXDOMAIN
    findings, errors = dns.scan_dns("gone.example", **kw)
    assert findings == [] and "NXDOMAIN" in errors[0]
    table[("broken.example", dns.TYPE_DNSKEY)] = 2  # SERVFAIL
    assert "SERVFAIL" in dns.scan_dns("broken.example", **kw)[1][0]
    assert "not a valid domain" in dns.scan_dns("not a domain", **kw)[1][0]


def test_filtering_resolver_is_not_mistaken_for_unsigned(resolver):
    table, port = resolver  # knows nothing, not even the root keys
    findings, errors = dns.scan_dns("example.com", resolvers=["127.0.0.1"], port=port, timeout=2)
    assert findings == [] and "does not return DNSSEC records" in errors[0]


def test_unreachable_resolver_is_an_error():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    findings, errors = dns.scan_dns("example.com", resolvers=["127.0.0.1"], port=port, timeout=1)
    assert findings == [] and errors


# ----------------------------------------------------------------------------- CT + domain scan

def test_parse_ct_names():
    payload = json.dumps([
        {"name_value": "example.com\n*.example.com\nwww.example.com", "common_name": "example.com"},
        {"name_value": "API.Example.com\nevil.com\nnotexample.com\nx.example.com.evil.com"},
        {"name_value": "a.b.example.com\nbad host.example.com\n"}, "junk", {"name_value": None},
    ]).encode()
    assert dns.parse_ct_names(payload, "Example.com") == [
        "example.com", "api.example.com", "www.example.com", "a.b.example.com"]
    assert dns.parse_ct_names(payload, "example.com", limit=2) == ["example.com", "api.example.com"]
    for bad in (b"<html>", b'{"a": 1}'):
        with pytest.raises(dns.DNSError):
            dns.parse_ct_names(bad, "example.com")


def test_ct_subdomains_uses_fetch_and_handles_failure():
    seen = {}

    def fetch(url, timeout):
        seen["url"] = url
        return json.dumps([{"name_value": "shop.example.com"}]).encode()

    assert dns.ct_subdomains("example.com", fetch=fetch) == ["shop.example.com"]
    assert seen["url"].startswith("https://crt.sh/?") and "%25.example.com" in seen["url"]

    def down(url, timeout):
        raise OSError("network unreachable")

    with pytest.raises(dns.DNSError):
        dns.ct_subdomains("example.com", fetch=down)
    with pytest.raises(dns.DNSError):
        dns.ct_subdomains("not a domain", fetch=fetch)


def test_scan_domain_orchestration(monkeypatch):
    probed = []

    def fake_tls(target, timeout=8.0, starttls=None):
        probed.append(target)
        if target in ("www.example.com", "ghost.example.com"):
            return [], [f"{target}: name not known"]
        return [object.__new__(type("F", (), {}))], []  # one opaque "finding"

    monkeypatch.setattr(net, "scan_tls", fake_tls)
    monkeypatch.setattr(dns, "scan_dns", lambda d, **kw: ([], []))
    monkeypatch.setattr(dns, "lookup_mx", lambda d, **kw: [(10, "mx1.example.com"),
                                                             (20, "mx2.example.com")])
    monkeypatch.setattr(dns, "ct_subdomains",
                        lambda d, **kw: ["example.com", "shop.example.com", "ghost.example.com",
                                         "x1.example.com", "x2.example.com"])
    result = ScanResult()
    scan_domain("domain://Example.com/", result,
                ScanOptions(subdomains=True, max_hosts=4))
    assert sorted(probed) == sorted([  # capped at max_hosts web hosts, plus the MX hosts
        "example.com", "www.example.com", "shop.example.com", "ghost.example.com",
        "smtp://mx1.example.com", "smtp://mx2.example.com"])
    assert len(result.findings) == 4  # apex, shop, two MX
    assert result.errors == []  # guessed hosts that do not exist are not reported

    probed.clear()
    result = ScanResult()
    scan_domain("example.com", result, ScanOptions(mail=False))
    assert sorted(probed) == ["example.com", "www.example.com"]
    result = ScanResult()
    scan_domain("bad domain", result)
    assert result.errors and not result.findings


def test_cli_dns_and_starttls(resolver, starttls_server, capsys, monkeypatch):
    table, port = resolver
    table[("", dns.TYPE_DNSKEY)] = [ROOT_KEY]
    table[("signed.example", dns.TYPE_DNSKEY)] = [struct.pack(">HBB", 257, 3, 13) + b"\x01" * 64]
    real_query = dns.query
    monkeypatch.setattr(dns, "query", lambda name, rtype, resolvers=None, timeout=5.0, port=53:
                        real_query(name, rtype, resolvers=resolvers, timeout=2, port=table_port))
    table_port = port
    assert main(["dns", "signed.example", "--resolver", "127.0.0.1", "--no-config", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in data["findings"]] == ["QS-DNS-ALG"]

    smtp_port = starttls_server(DIALOGS["smtp"])
    assert main(["web", f"127.0.0.1:{smtp_port}", "--starttls", "smtp", "--no-config",
                 "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert any(f["target"] == f"smtp://127.0.0.1:{smtp_port}" for f in data["findings"])
