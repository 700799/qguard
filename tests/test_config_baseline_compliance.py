import datetime as dt
import json

import pytest

from qguard import scan
from qguard.algorithms import make_finding
from qguard.baseline import (
    BaselineError, compare, fingerprint, load_baseline, make_baseline, save_baseline,
)
from qguard.cli import main
from qguard.compliance import (
    CNSA_CATEGORIES, NIST_DEPRECATED, NIST_DISALLOWED, cnsa_category, compliance_rows,
    deadlines, next_deadline, to_compliance,
)
from qguard.config import ConfigError, find_config, load_config
from qguard.models import ScanResult, Usage

X25519 = ("from cryptography.hazmat.primitives.asymmetric import x25519\n"
          "k = x25519.X25519PrivateKey.generate()\n")


# ----------------------------------------------------------------------------- config

def test_config_from_pyproject_and_dedicated_file(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\n\n[tool.qguard]\nexclude = ["tests/*"]\nfail_on = "high"\n'
        'timeout = 3\ninclude_docs = true\nbaseline = "base.json"\n')
    cfg = load_config(str(tmp_path))
    assert cfg["exclude"] == ["tests/*"] and cfg["fail_on"] == "high"
    assert cfg["timeout"] == 3.0 and isinstance(cfg["timeout"], float)
    assert cfg["include_docs"] is True
    assert cfg["baseline"] == str(tmp_path / "base.json")  # resolved next to the file
    assert cfg["_source"].endswith("pyproject.toml")

    (tmp_path / ".qguard.toml").write_text('min_severity = "low"\n')
    assert load_config(str(tmp_path))["min_severity"] == "low"  # dedicated file wins
    assert "fail_on" not in load_config(str(tmp_path))


def test_config_is_found_from_a_subdirectory_and_absent_is_empty(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.qguard]\nfail_on = "low"\n')
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    assert find_config(str(deep)) == str(tmp_path / "pyproject.toml")
    assert load_config(str(deep))["fail_on"] == "low"
    other = tmp_path / "a" / "pyproject.toml"
    other.write_text('[project]\nname = "no-qguard-table"\n')
    assert load_config(str(deep))["fail_on"] == "low"  # skips files without the table
    empty = tmp_path.parent / (tmp_path.name + "-empty")
    empty.mkdir()
    assert load_config(str(empty)) == {} or "_source" in load_config(str(empty))


@pytest.mark.parametrize("body, needle", [
    ('fail_on = "severe"', "fail_on"),
    ("timeout = -1", "timeout"),
    ("timeout = true", "timeout"),
    ('exclude = "tests"', "exclude"),
    ("exclude = [1, 2]", "exclude"),
    ('include_docs = "yes"', "include_docs"),
    ('colour = "blue"', "unknown key"),
    ('format = "pdf"', "format"),
    ("this is not toml", "invalid TOML"),
])
def test_config_rejects_bad_values(tmp_path, body, needle):
    path = tmp_path / ".qguard.toml"
    path.write_text(body + "\n")
    with pytest.raises(ConfigError) as err:
        load_config(str(tmp_path))
    assert needle in str(err.value)


def test_config_explicit_path_errors(tmp_path):
    with pytest.raises(ConfigError):
        load_config(str(tmp_path), str(tmp_path / "missing.toml"))
    plain = tmp_path / "pyproject.toml"
    plain.write_text('[project]\nname = "x"\n')
    with pytest.raises(ConfigError):
        load_config(str(tmp_path), str(plain))


def test_cli_uses_config_and_flags_override(tmp_path, capsys):
    (tmp_path / "a.py").write_text(X25519)
    (tmp_path / "skip").mkdir()
    (tmp_path / "skip" / "b.py").write_text(X25519)
    (tmp_path / ".qguard.toml").write_text('fail_on = "high"\nexclude = ["skip"]\nformat = "json"\n')
    assert main(["scan", str(tmp_path)]) == 1  # fail_on from the file
    data = json.loads(capsys.readouterr().out)  # format from the file
    assert {f["target"].replace("\\", "/").rsplit("/", 1)[-1] for f in data["findings"]} == {"a.py"}
    assert main(["scan", str(tmp_path), "--fail-on", "critical"]) == 0  # flag wins
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--no-config", "-f", "json"]) == 0
    files = {f["target"].replace("\\", "/").rsplit("/", 1)[-1]
             for f in json.loads(capsys.readouterr().out)["findings"]}
    assert files == {"a.py", "b.py"}
    (tmp_path / ".qguard.toml").write_text('fail_on = "nope"\n')
    assert main(["scan", str(tmp_path)]) == 2
    assert "fail_on" in capsys.readouterr().err


# ----------------------------------------------------------------------------- baseline

def _finding(rule="R", target="a.py", line=3, snippet="k = rsa.generate()", alg="RSA"):
    return make_finding(alg, Usage.ENCRYPTION, rule_id=rule, target=target, line=line,
                        snippet=snippet)


def test_fingerprint_ignores_position_but_not_content():
    a = _finding()
    assert fingerprint(a) == fingerprint(_finding(line=99))
    assert fingerprint(a) == fingerprint(_finding(snippet="k  =  rsa.generate()  "))
    assert fingerprint(a) != fingerprint(_finding(snippet="k = rsa.generate(4096)"))
    assert fingerprint(a) != fingerprint(_finding(target="b.py"))
    assert fingerprint(a) != fingerprint(_finding(rule="OTHER"))
    assert fingerprint(a) != fingerprint(_finding(alg="ECDH"))
    assert fingerprint(_finding(target="d\\a.py")) == fingerprint(_finding(target="d/a.py"))


def test_compare_new_fixed_unchanged_and_duplicates(tmp_path):
    before = ScanResult(findings=[_finding(), _finding(line=9), _finding(target="old.py")])
    path = str(tmp_path / "base.json")
    save_baseline(before, path)
    base = load_baseline(path)
    assert sum(base.counts.values()) == 3 and base.score is not None

    same = compare(before, base)
    assert (len(same.new), len(same.fixed), len(same.unchanged)) == (0, 0, 3)

    after = ScanResult(findings=[_finding(line=40), _finding(line=41), _finding(line=42),
                                 _finding(target="new.py")])
    diff = compare(after, base)
    # two identical findings were accepted; the third copy and new.py are new
    assert len(diff.unchanged) == 2 and len(diff.new) == 2
    assert {f.target for f in diff.new} == {"a.py", "new.py"}
    assert [e["target"] for e in diff.fixed] == ["old.py"]
    assert "2 new, 1 fixed, 2 unchanged" in diff.summary() and "score" in diff.summary()
    assert compare(ScanResult(), make_baseline(ScanResult())).new == []


@pytest.mark.parametrize("content", [
    "not json", "[]", '{"tool": "other", "findings": []}',
    '{"tool": "qguard", "baseline_version": 99, "findings": []}',
    '{"tool": "qguard", "baseline_version": 1, "findings": [{"count": 1}]}',
    '{"tool": "qguard", "baseline_version": 1, "findings": [{"fingerprint": "a", "count": 0}]}',
])
def test_load_baseline_rejects_bad_files(tmp_path, content):
    path = tmp_path / "b.json"
    path.write_text(content)
    with pytest.raises(BaselineError):
        load_baseline(str(path))
    with pytest.raises(BaselineError):
        load_baseline(str(tmp_path / "missing.json"))


def test_cli_baseline_workflow(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(X25519)
    base = str(tmp_path / "base.json")
    assert main(["scan", str(src), "--no-config", "--fail-on", "high"]) == 1
    assert main(["scan", str(src), "--no-config", "--write-baseline", base, "--fail-on", "high"]) == 0
    assert "Wrote baseline" in capsys.readouterr().err
    # nothing new: passes even though the old finding is still there
    assert main(["scan", str(src), "--no-config", "--baseline", base, "--fail-on", "high"]) == 0
    assert "0 new, 0 fixed" in capsys.readouterr().err
    # moving the code does not make it new
    (src / "a.py").write_text("\n\n# moved\n" + X25519)
    assert main(["scan", str(src), "--no-config", "--baseline", base, "--fail-on", "high"]) == 0
    capsys.readouterr()
    # a genuinely new finding fails, and only it is reported
    (src / "b.py").write_text("import hashlib\nx = 1\n" + X25519)
    assert main(["scan", str(src), "--no-config", "--baseline", base, "--fail-on", "high",
                 "-f", "json"]) == 1
    out = capsys.readouterr()
    targets = {f["target"].replace("\\", "/").rsplit("/", 1)[-1]
               for f in json.loads(out.out)["findings"]}
    assert targets == {"b.py"}
    (src / "a.py").unlink()
    main(["scan", str(src), "--no-config", "--baseline", base])
    assert "fixed" in capsys.readouterr().err
    assert main(["scan", str(src), "--no-config", "--baseline", str(tmp_path / "nope.json")]) == 2


# ----------------------------------------------------------------------------- compliance

TODAY = dt.date(2026, 12, 9)


def test_deadlines_by_status_and_strength():
    rsa2048 = make_finding("RSA", Usage.SIGNATURE, rule_id="QS-KEY", metadata={"key_bits": 2048})
    rsa4096 = make_finding("RSA", Usage.SIGNATURE, rule_id="QS-KEY", metadata={"key_bits": 4096})
    ecdsa = make_finding("ECDSA", Usage.SIGNATURE, rule_id="QS-KEY")
    md5 = make_finding("MD5", Usage.HASH, rule_id="QS-PY-MD5")
    mlkem = make_finding("ML-KEM", Usage.KEY_EXCHANGE, rule_id="QS-PY-ML-KEM")
    aes = make_finding("AES-128", Usage.SYMMETRIC, rule_id="X")

    nist = lambda f: sorted(d.due for d in deadlines(f) if d.framework == "NIST IR 8547")
    assert nist(rsa2048) == [NIST_DEPRECATED, NIST_DISALLOWED]  # 112-bit: both dates
    assert nist(rsa4096) == [NIST_DISALLOWED]
    assert nist(ecdsa) == [NIST_DISALLOWED]  # ECDSA must not be mistaken for DSA
    assert deadlines(mlkem) == []
    assert all(d.due is None for d in deadlines(md5)) and deadlines(md5)
    assert next_deadline(md5, TODAY).state(TODAY) == "act now"
    assert nist(aes) == [] and any("AES-256" in d.requirement for d in deadlines(aes))
    assert next_deadline(mlkem) is None
    assert next_deadline(rsa2048, TODAY).due == dt.date(2030, 12, 31)


def test_cnsa_categories_and_states():
    signing = make_finding("RSA", Usage.CODE_SIGNING, rule_id="QS-PGP")
    ssh = make_finding("X25519", Usage.KEY_EXCHANGE, rule_id="QS-SSH-KEX-CLASSICAL")
    web = make_finding("ECDH", Usage.KEY_EXCHANGE, rule_id="QS-TLS-CLASSICAL", scanner="network")
    host = make_finding("ECDH", Usage.KEY_EXCHANGE, rule_id="QS-HOST-OPENSSL")
    code = make_finding("RSA", Usage.ENCRYPTION, rule_id="QS-PY-RSA")
    assert cnsa_category(signing) == "Software and firmware signing"
    assert cnsa_category(ssh).startswith("Traditional networking")
    assert cnsa_category(web).startswith("Web browsers")
    assert cnsa_category(host) == "Operating systems"
    assert cnsa_category(code).startswith("Custom applications")
    assert set(CNSA_CATEGORIES) >= {cnsa_category(f) for f in (signing, ssh, web, host, code)}

    cnsa = {d.requirement: d for d in deadlines(signing) if d.framework == "CNSA 2.0"}
    prefer = next(d for r, d in cnsa.items() if "support and prefer" in r)
    exclusive = next(d for r, d in cnsa.items() if "exclusively" in r)
    assert (prefer.due, exclusive.due) == (dt.date(2025, 12, 31), dt.date(2030, 12, 31))
    assert prefer.state(TODAY) == "overdue" and exclusive.state(TODAY) == "on track"
    assert exclusive.state(dt.date(2030, 6, 1)) == "due within a year"
    assert exclusive.state(dt.date(2030, 12, 31)) == "due within a year"  # the day itself
    assert exclusive.state(dt.date(2031, 1, 1)) == "overdue"
    legacy = [d for d in deadlines(code) if d.framework == "CNSA 2.0"]
    assert len(legacy) == 1 and legacy[0].due == dt.date(2033, 12, 31)


def test_compliance_report_and_cli(tmp_path, capsys):
    (tmp_path / "a.py").write_text(X25519 + "import hashlib\nh = hashlib.md5(b'')\n")
    result = scan([str(tmp_path)])
    rows = compliance_rows(result, TODAY)
    assert rows[0]["state"] == "act now" and rows[0]["due"] == "now"  # most urgent first
    assert [r["days_left"] for r in rows] == sorted(r["days_left"] for r in rows) or \
        rows[0]["state"] == "act now"
    text = to_compliance(result, TODAY)
    assert "## Act now" in text and "NIST IR 8547" in text and "CNSA 2.0" in text
    assert "2035-12-31" in text
    assert "No finding carries a migration deadline" in to_compliance(ScanResult(), TODAY)
    assert main(["scan", str(tmp_path), "--no-config", "-f", "compliance"]) == 0
    assert "# Quantum-safe compliance view" in capsys.readouterr().out


# ----------------------------------------------------------------------------- hardening
# Cases added after a mutation-testing run showed the suite would not notice
# these boundaries and string tables being changed.

def test_deadline_state_boundaries():
    from qguard.compliance import Deadline
    due = dt.date(2030, 12, 31)
    d = Deadline("X", "y", due)
    assert d.state(due - dt.timedelta(days=366)) == "on track"
    assert d.state(due - dt.timedelta(days=365)) == "due within a year"
    assert d.state(due - dt.timedelta(days=364)) == "due within a year"
    assert d.state(due) == "due within a year"
    assert d.state(due + dt.timedelta(days=1)) == "overdue"
    assert Deadline("X", "y", None).state(due) == "act now"


@pytest.mark.parametrize("alg, bits, expect_2030", [
    ("RSA", 2048, True), ("RSA", 3071, True), ("RSA", 3072, False), ("RSA", 4096, False),
    ("RSA", None, True), ("RSA", 0, True),
    ("DH", 2048, True), ("DH", 3072, False), ("DH", None, True),
    ("DSA", 2048, True), ("DSA", 3072, False),
    ("ECDSA", 256, False), ("ECDH", None, False), ("X25519", None, False), ("ED25519", None, False),
])
def test_112_bit_strength_rule(alg, bits, expect_2030):
    meta = {} if bits is None else {"key_bits": bits}
    f = make_finding(alg, Usage.SIGNATURE, rule_id="QS-KEY", metadata=meta)
    nist = {d.requirement: d.due for d in deadlines(f) if d.framework == "NIST IR 8547"}
    assert nist["Disallowed after 2035"] == dt.date(2035, 12, 31)
    assert ("Deprecated after 2030 (112-bit strength)" in nist) is expect_2030
    if expect_2030:
        assert nist["Deprecated after 2030 (112-bit strength)"] == dt.date(2030, 12, 31)


@pytest.mark.parametrize("kwargs, category", [
    ({"rule_id": "QS-SSH-KEX-CLASSICAL"}, "Traditional networking equipment (VPNs, routers)"),
    ({"rule_id": "QS-WG-NO-PSK"}, "Traditional networking equipment (VPNs, routers)"),
    ({"rule_id": "QS-IPSEC-CLASSICAL"}, "Traditional networking equipment (VPNs, routers)"),
    ({"rule_id": "QS-KEY", "target": "ssh://host:22"}, "Traditional networking equipment (VPNs, routers)"),
    ({"rule_id": "QS-KEY", "target": "SSH://host:22"}, "Custom applications and legacy equipment"),
    ({"rule_id": "QS-HOST-OPENSSL"}, "Operating systems"),
    ({"rule_id": "QS-TLS-CLASSICAL"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "QS-CERT-KEY"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "QS-STARTTLS-X"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "QS-DNS-ALG"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "QS-CLOUD-KEY"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "X", "scanner": "network"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "X", "scanner": "cloud"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "X", "scanner": "dns"}, "Web browsers/servers and cloud services"),
    ({"rule_id": "X", "scanner": "python"}, "Custom applications and legacy equipment"),
    ({"rule_id": "qs-tls-lowercase"}, "Custom applications and legacy equipment"),
])
def test_every_cnsa_category_rule(kwargs, category):
    assert cnsa_category(make_finding("RSA", Usage.ENCRYPTION, **kwargs)) == category


def test_deadline_text_and_exemptions():
    from qguard.models import Severity as S
    broken = deadlines(make_finding("MD5", Usage.HASH, rule_id="X"))
    assert [(d.framework, d.requirement, d.due) for d in broken] == [
        ("NIST SP 800-131A", "Already disallowed or deprecated", None),
        ("CNSA 2.0", "Custom applications and legacy equipment: not an approved algorithm", None)]
    web = deadlines(make_finding("ECDH", Usage.KEY_EXCHANGE, rule_id="QS-TLS-CLASSICAL"))
    assert [(d.framework, d.requirement) for d in web] == [
        ("NIST IR 8547", "Disallowed after 2035"),
        ("CNSA 2.0", "Web browsers/servers and cloud services: support and prefer CNSA 2.0 algorithms"),
        ("CNSA 2.0", "Web browsers/servers and cloud services: use CNSA 2.0 algorithms exclusively")]
    aes = deadlines(make_finding("AES-128", Usage.SYMMETRIC, rule_id="QS-TLS-X"))
    assert [d.requirement for d in aes] == [
        "Web browsers/servers and cloud services: support and prefer AES-256",
        "Web browsers/servers and cloud services: use AES-256 exclusively"]
    legacy = deadlines(make_finding("KYBER", Usage.KEY_EXCHANGE, rule_id="X"))
    assert [d.requirement for d in legacy] == [
        "Custom applications and legacy equipment: update or replace with CNSA 2.0 algorithms"]

    # only an INFO-level *library* entry is exempt; other combinations keep their deadlines
    lib_info = make_finding("RSA", Usage.LIBRARY, rule_id="QS-DEP-CLASSICAL")
    lib_medium = make_finding("RSA", Usage.LIBRARY, rule_id="QS-DEP-CLASSICAL", severity=S.MEDIUM)
    info_other = make_finding("RSA", Usage.SIGNATURE, rule_id="X", severity=S.INFO)
    assert lib_info.severity == S.INFO and deadlines(lib_info) == []
    assert deadlines(lib_medium) and deadlines(info_other)
    assert deadlines(make_finding("X25519MLKEM768", Usage.KEY_EXCHANGE, rule_id="X")) == []


def test_next_deadline_picks_the_most_urgent_and_defaults_to_today():
    rsa = make_finding("RSA", Usage.SIGNATURE, rule_id="QS-PGP", metadata={"key_bits": 2048})
    signing = make_finding("RSA", Usage.CODE_SIGNING, rule_id="QS-PGP", metadata={"key_bits": 4096})
    assert next_deadline(rsa).due == dt.date(2030, 12, 31)  # no `today` argument needed
    assert next_deadline(signing).due == dt.date(2025, 12, 31)  # CNSA prefer date comes first
    assert next_deadline(make_finding("MD5", Usage.HASH, rule_id="X")).due is None
    result = ScanResult(findings=[rsa, make_finding("MD5", Usage.HASH, rule_id="X", target="m.py")])
    rows = compliance_rows(result)  # defaults to today
    assert rows[0]["due"] == "now" and rows[0]["days_left"] == 0 and rows[0]["state"] == "act now"
    assert [r["state"] for r in rows] == sorted(
        (r["state"] for r in rows),
        key=["act now", "overdue", "due within a year", "on track"].index)
    fixed_day = compliance_rows(result, dt.date(2030, 12, 30))
    dated = [r for r in fixed_day if r["due"] == "2030-12-31"]
    assert dated and all(r["days_left"] == 1 and r["state"] == "due within a year" for r in dated)
    assert "a\\|b" in to_compliance(ScanResult(findings=[
        make_finding("RSA", Usage.SIGNATURE, rule_id="X", title="a|b", target="t|u")]), TODAY)


def test_fingerprint_shape_and_field_separation():
    fp = fingerprint(_finding())
    assert len(fp) == 24 and set(fp) <= set("0123456789abcdef")
    # fields are separated, so moving characters between them changes the identity
    assert fingerprint(_finding(rule="AB", target="C.py")) != fingerprint(_finding(rule="A", target="BC.py"))
    assert fingerprint(_finding(snippet="a  \t b")) == fingerprint(_finding(snippet="a b"))
    assert fingerprint(_finding(snippet="a b")) != fingerprint(_finding(snippet="ab"))
    titled = make_finding("RSA", Usage.ENCRYPTION, rule_id="R", target="a.py", title="One")
    other = make_finding("RSA", Usage.ENCRYPTION, rule_id="R", target="a.py", title="Two")
    assert fingerprint(titled) != fingerprint(other)  # no snippet: the title is the anchor
    usage = make_finding("RSA", Usage.SIGNATURE, rule_id="R", target="a.py", line=3,
                         snippet="k = rsa.generate()")
    assert fingerprint(usage) != fingerprint(_finding())


def test_baseline_file_contents_and_diff_details(tmp_path):
    a, b = _finding(), _finding(target="old.py", snippet="other()")
    result = ScanResult(findings=[a, a, b])
    path = tmp_path / "base.json"
    saved = save_baseline(result, str(path))
    doc = json.loads(path.read_text())
    assert doc["tool"] == "qguard" and doc["baseline_version"] == 1 and doc["score"] == saved.score
    assert dt.datetime.fromisoformat(doc["created"]).tzinfo is not None
    assert path.read_text().endswith("}\n")
    by_fp = {e["fingerprint"]: e for e in doc["findings"]}
    assert [e["fingerprint"] for e in doc["findings"]] == sorted(by_fp)
    entry = by_fp[fingerprint(a)]
    assert entry == {"rule_id": "R", "target": "a.py", "title": a.title, "severity": "high",
                     "fingerprint": fingerprint(a), "count": 2}

    loaded = load_baseline(str(path))
    assert loaded.counts == saved.counts and loaded.created == doc["created"]
    assert loaded.entries[fingerprint(b)] == {"rule_id": "R", "target": "old.py",
                                              "title": b.title, "severity": "high"}
    diff = compare(ScanResult(findings=[a]), loaded)
    assert diff.unchanged == [a] and diff.new == []
    assert diff.fixed == [
        dict(loaded.entries[fp], fingerprint=fp, count=1)
        for fp in sorted([fingerprint(a), fingerprint(b)])]
    assert diff.baseline_score == saved.score and diff.score is not None
    assert diff.summary() == f"0 new, 2 fixed, 1 unchanged (score {saved.score} -> {diff.score})"

    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps({"tool": "qguard", "baseline_version": 1,
                                "findings": [{"fingerprint": "abc"}, {"fingerprint": "abc", "count": 2}]}))
    minimal = load_baseline(str(bare))
    assert minimal.counts["abc"] == 3 and minimal.score is None and minimal.created == ""
    assert minimal.entries["abc"] == {"rule_id": "", "target": "", "title": "", "severity": ""}
    no_scores = compare(ScanResult(), minimal)
    assert no_scores.fixed[0]["count"] == 3
    assert no_scores.summary() == "0 new, 1 fixed, 0 unchanged"  # no baseline score: no arrow
    from qguard.baseline import Diff
    assert Diff([], [], []).summary() == "0 new, 0 fixed, 0 unchanged"
