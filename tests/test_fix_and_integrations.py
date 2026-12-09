import pathlib
import re

import pytest

from qguard.cli import main
from qguard.fix import apply_fixes, diff, fix_file, propose_fixes
from qguard.scanners.config import scan_config

ROOT = pathlib.Path(__file__).parent.parent


def fixed(name, text):
    return apply_fixes(text, propose_fixes(name, text))


def rules(name, text):
    return {f.rule_id for f in scan_config(name, text)}


NGINX = """server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.pem;   # keep me
    ssl_certificate_key /etc/ssl/site.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ecdh_curve X25519:secp384r1;  # tuned
}
"""


def test_nginx_groups_and_protocols():
    out = fixed("nginx.conf", NGINX)
    assert "    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;  # tuned\n" in out
    assert "    ssl_protocols TLSv1.2 TLSv1.3;\n" in out
    assert "ssl_certificate /etc/ssl/site.pem;   # keep me" in out  # untouched lines survive
    assert out.count("\n") == NGINX.count("\n")
    before, after = rules("nginx.conf", NGINX), rules("nginx.conf", out)
    assert {"QS-TLS-GROUPS-CLASSICAL", "QS-TLS-PROTO-OLD", "QS-TLS-NO-13"} <= before
    assert "QS-TLS-GROUPS-PQ" in after and not after & {"QS-TLS-GROUPS-CLASSICAL",
                                                         "QS-TLS-PROTO-OLD", "QS-TLS-NO-13"}
    assert propose_fixes("nginx.conf", out) == []  # idempotent


def test_nginx_without_group_list_gets_one():
    text = "http {\n\tserver {\n\t\tssl_certificate /c.pem;\n\t\tssl_certificate_key /k.pem;\n\t}\n}\n"
    out = fixed("default", text)
    assert out.splitlines()[3] == "\t\tssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;"  # indent kept
    assert out.splitlines()[2] == "\t\tssl_certificate /c.pem;"
    assert propose_fixes("default", out) == [] and "QS-TLS-GROUPS-PQ" in rules("nginx.conf", out)


def test_draft_group_is_replaced_and_pq_lists_are_left_alone():
    out = fixed("nginx.conf", "ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n")
    assert out == "ssl_ecdh_curve X25519MLKEM768:X25519;\n"
    for ok in ("ssl_ecdh_curve X25519MLKEM768:X25519;\n", "ssl_ecdh_curve X25519:X25519MLKEM768;\n",
               "ssl_protocols TLSv1.2 TLSv1.3;\n", "ssl_protocols TLSv1.3;\n",
               "# ssl_ecdh_curve X25519;\n", "listen 80;\n", ""):
        assert propose_fixes("nginx.conf", ok) == []


@pytest.mark.parametrize("name, before, after", [
    ("ssl.conf", "SSLOpenSSLConfCmd Groups X25519:prime256v1\n",
     "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n"),
    ("ssl.conf", "SSLProtocol all -SSLv3\n", "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"),
    ("ssl.conf", "  SSLEngine on\n  SSLCertificateFile /c.pem\n",
     "  SSLEngine on\n  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1\n"
     "  SSLCertificateFile /c.pem\n"),
    ("haproxy.cfg", "global\n    ssl-default-bind-curves X25519:P-256\n",
     "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n"),
    ("Caddyfile", "tls {\n    curves x25519 secp256r1\n}\n",
     "tls {\n    curves x25519mlkem768 x25519 secp256r1\n}\n"),
    ("openssl.cnf", "Groups = x25519:secp256r1  # default\n",
     "Groups = X25519MLKEM768:x25519:secp256r1  # default\n"),
    ("main.cf", "tls_eecdh_auto_curves = X25519 prime256v1\n",
     "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\n"),
    ("client.ovpn", "tls-groups secp384r1\n", "tls-groups X25519MLKEM768:secp384r1\n"),
])
def test_other_servers(name, before, after):
    out = fixed(name, before)
    assert out == after
    assert propose_fixes(name, out) == []


def test_apache_protocol_semantics():
    assert propose_fixes("ssl.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3\n") == []
    assert propose_fixes("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n") == []
    assert propose_fixes("ssl.conf", "SSLProtocol TLSv1.2\n")  # no TLS 1.3
    assert propose_fixes("ssl.conf", "SSLProtocol all\n")  # includes TLS 1.0


def test_sshd_kex():
    text = "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1  # legacy\n"
    out = fixed("sshd_config", text)
    assert out.splitlines()[1] == ("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,"
                                   "curve25519-sha256  # legacy")
    assert "QS-SSH-KEX-PQ" in rules("sshd_config", out)
    assert "QS-SSH-KEX-WEAK" not in rules("sshd_config", out)
    assert propose_fixes("sshd_config", out) == []
    # modifier lists (+ - ^) only adjust the defaults and are left alone
    for keep in ("KexAlgorithms +curve25519-sha256\n", "KexAlgorithms -diffie-hellman-group1-sha1\n",
                 "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"):
        assert propose_fixes("sshd_config", keep) == []
    appended = fixed("sshd_config", "Port 22\nPermitRootLogin no")  # no trailing newline
    assert appended == ("Port 22\nPermitRootLogin no\n"
                        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n")
    assert propose_fixes("ssh_config", "Host *\n") == []  # only sshd_config gets an appended line


def test_line_endings_and_diff():
    crlf = "ssl_protocols TLSv1;\r\nssl_ecdh_curve X25519;\r\n"
    out = fixed("nginx.conf", crlf)
    assert out == "ssl_protocols TLSv1.2 TLSv1.3;\r\nssl_ecdh_curve X25519MLKEM768:X25519;\r\n"
    patch = diff("nginx.conf", NGINX, fixed("nginx.conf", NGINX))
    assert patch.startswith("--- a/nginx.conf\n+++ b/nginx.conf\n")
    assert "-    ssl_ecdh_curve X25519:secp384r1;  # tuned" in patch
    assert "+    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;  # tuned" in patch
    assert apply_fixes("unchanged\n", []) == "unchanged\n"
    for fix in propose_fixes("nginx.conf", NGINX):
        assert fix.reason and fix.requires


def test_fix_file_and_cli(tmp_path, capsys):
    conf = tmp_path / "nginx.conf"
    conf.write_text(NGINX)
    (tmp_path / "app.py").write_text("x = 1\n")
    fixes, patch = fix_file(str(conf))
    assert len(fixes) == 2 and patch and conf.read_text() == NGINX  # dry run changes nothing

    assert main(["fix", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "+    ssl_protocols TLSv1.2 TLSv1.3;" in out and "would change" in out
    assert "OpenSSL 3.5+" in out and conf.read_text() == NGINX
    assert main(["fix", str(tmp_path), "--check"]) == 1
    assert conf.read_text() == NGINX and not (tmp_path / "nginx.conf.bak").exists()
    capsys.readouterr()

    assert main(["fix", str(conf), "--write"]) == 0
    assert "nginx -t" in capsys.readouterr().out
    assert "X25519MLKEM768" in conf.read_text()
    assert (tmp_path / "nginx.conf.bak").read_text() == NGINX
    assert main(["fix", str(tmp_path), "--check"]) == 0  # nothing left
    assert "No fixes to propose" in capsys.readouterr().out
    assert main(["fix", str(tmp_path / "missing.conf")]) == 2

    other = tmp_path / "sshd_config"
    other.write_text("Port 22\n")
    assert main(["fix", str(other), "--write", "--no-backup"]) == 0
    assert "KexAlgorithms mlkem768x25519" in other.read_text()
    assert not (tmp_path / "sshd_config.bak").exists()


def test_explicit_files_honour_excludes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "legacy").mkdir()
    code = ("from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "k = x25519.X25519PrivateKey.generate()\n")
    (tmp_path / "legacy" / "old.py").write_text(code)
    (tmp_path / "new.py").write_text(code)
    assert main(["scan", "legacy/old.py", "new.py", "--no-config", "--fail-on", "high"]) == 1
    (tmp_path / ".qguardignore").write_text("legacy\nnew.py\n")
    assert main(["scan", "legacy/old.py", "new.py", "--no-config", "--fail-on", "high"]) == 0
    assert main(["scan", "new.py", "--no-config", "--fail-on", "high", "--exclude", "x"]) == 0
    (tmp_path / ".qguardignore").unlink()
    assert main(["scan", "new.py", "--no-config", "--fail-on", "high", "--exclude", "new.py"]) == 0


# ----------------------------------------------------------------------------- integrations

yaml = pytest.importorskip("yaml")


def test_pre_commit_hooks_file():
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text())
    by_id = {h["id"]: h for h in hooks}
    assert set(by_id) == {"qguard", "qguard-fix-check"}
    for hook in hooks:
        assert hook["language"] == "python" and hook["entry"].startswith("qguard ")
        assert {"id", "name", "entry", "language"} <= hook.keys()
    pattern = re.compile(by_id["qguard-fix-check"]["files"])
    assert pattern.search("deploy/nginx.conf") and pattern.search("etc/ssh/sshd_config")
    assert not pattern.search("src/app.py")


def test_pre_commit_entries_are_real_commands(capsys):
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text())
    for hook in hooks:
        argv = hook["entry"].split()[1:] + ["--help"]
        with pytest.raises(SystemExit) as stop:
            main(argv)
        assert stop.value.code == 0  # argparse accepts every flag in the entry
    capsys.readouterr()


def test_github_action_definition():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite" and action["branding"]["icon"]
    inputs = action["inputs"]
    assert {"targets", "fail-on", "baseline", "format", "output", "upload-sarif", "version"} <= inputs.keys()
    assert all("description" in v and "default" in v for v in inputs.values())
    script = "\n".join(step.get("run", "") for step in action["runs"]["steps"])
    assert "${{" not in script  # inputs reach the shell through env, never by interpolation
    scan_step = next(s for s in action["runs"]["steps"] if s.get("name") == "Scan")
    assert set(scan_step["env"]) == {"QGUARD_TARGETS", "QGUARD_FAIL_ON", "QGUARD_BASELINE",
                                     "QGUARD_FORMAT", "QGUARD_OUTPUT"}
    for step in action["runs"]["steps"]:
        if "run" in step:
            assert step["shell"] == "bash"  # composite actions require an explicit shell


def test_workflows_do_not_interpolate_inputs_into_shell():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        workflow = yaml.safe_load(path.read_text())
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                assert "${{ inputs." not in step.get("run", ""), f"{path.name}: {step.get('name')}"
                assert "${{ github.event." not in step.get("run", ""), path.name
