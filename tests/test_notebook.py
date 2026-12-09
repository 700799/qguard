"""The live-scan notebook must stay loadable, runnable and safe to commit."""

import ast
import json
import pathlib
import re

import pytest

NOTEBOOK = pathlib.Path(__file__).parent.parent / "notebooks" / "live_site_scan.ipynb"


@pytest.fixture(scope="module")
def nb():
    return json.loads(NOTEBOOK.read_text(encoding="utf-8"))


def _source(cell):
    src = cell["source"]
    return src if isinstance(src, str) else "".join(src)


def _code(nb):
    return [_source(c) for c in nb["cells"] if c["cell_type"] == "code"]


def _python(source):
    """Cell source with IPython magics (``%pip ...``) removed."""
    return "\n".join(l for l in source.splitlines() if not l.lstrip().startswith(("%", "!")))


def _namespace(nb, *names):
    """Execute only the named top-level functions / assignments from the notebook."""
    wanted = []
    for source in _code(nb):
        for node in ast.parse(_python(source)).body:
            if isinstance(node, ast.FunctionDef) and node.name in names:
                wanted.append(node)
            elif (isinstance(node, ast.Assign) and isinstance(node.value, (ast.Constant, ast.List))
                  and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)):
                wanted.append(node)
    ns = {"re": re}
    exec(compile(ast.Module(body=wanted, type_ignores=[]), "<notebook>", "exec"), ns)
    return ns


def test_notebook_is_valid_and_every_cell_compiles(nb):
    assert nb["nbformat"] == 4
    assert nb["metadata"]["kernelspec"]["name"] == "python3"
    code = _code(nb)
    assert len(code) >= 15
    for i, source in enumerate(code):
        compile(_python(source), f"<cell {i}>", "exec")  # SyntaxError fails the test


def test_site_lists_are_plain_lists_of_strings(nb):
    ns = _namespace(nb, "SITES", "SSH_HOSTS", "TIMEOUT", "MAX_WORKERS", "OUTPUT_DIR")
    assert isinstance(ns["SITES"], list) and len(ns["SITES"]) >= 5
    assert all(isinstance(s, str) and s for s in ns["SITES"] + ns["SSH_HOSTS"])
    assert len(set(ns["SITES"])) == len(ns["SITES"])
    assert 0 < ns["TIMEOUT"] <= 60 and 1 <= ns["MAX_WORKERS"] <= 32
    params = [c for c in nb["cells"] if "parameters" in c.get("metadata", {}).get("tags", [])]
    assert len(params) == 1 and "SITES = [" in _source(params[0])  # papermill entry point


def test_target_normalisation(nb):
    ns = _namespace(nb, "normalise", "clean")
    norm = ns["normalise"]
    assert norm("https://Example.COM/path?q=1", 443) == "example.com"
    assert norm("example.com:443", 443) == "example.com"
    assert norm("example.com:8443", 443) == "example.com:8443"
    assert norm("ssh://git.example.com:2222", 22) == "git.example.com:2222"
    assert norm("  tls://example.com  ", 443) == "example.com"
    for bad in ("", "   ", "bad host!", "https://", "exa mple.com", "a;rm -rf /"):
        with pytest.raises(ValueError):
            norm(bad, 443)
    good, problems = ns["clean"](
        ["example.com", "", "https://example.com/", "bad host!", "b.example:8443"], 443)
    assert good == ["example.com", "b.example:8443"]  # blanks and duplicates dropped, order kept
    assert len(problems) == 1 and "bad host!" in problems[0]


def test_notebook_carries_no_secrets_or_local_paths(nb):
    text = NOTEBOOK.read_text(encoding="utf-8")
    for needle in ("/home/", "/tmp/", "127.0.0.1", "BEGIN PRIVATE KEY", "ghp_", "Egress Gateway"):
        assert needle not in text, needle


def test_optional_dependencies_cover_the_notebook_imports(nb):
    pyproject = (NOTEBOOK.parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    extra = pyproject.split("notebook = [", 1)[1].split("]\n", 1)[0]
    imported = set()
    for source in _code(nb):
        for node in ast.walk(ast.parse(_python(source))):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
    third_party = {"bts_pivot": "bts-pivot", "pandas": "pandas", "matplotlib": "matplotlib"}
    for module, dist in third_party.items():
        assert module in imported and dist in extra
    assert "qguard" in imported and "IPython" in imported
