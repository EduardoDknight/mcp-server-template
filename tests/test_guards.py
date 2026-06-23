"""Tests de las compuertas de seguridad. Corren sin `mcp` instalado (guards.py es puro).
    pytest -q
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guards import is_safe_select, safe_path, is_allowed_url  # noqa: E402


# ── is_safe_select ──────────────────────────────────────────────────────────
def test_select_ok():
    assert is_safe_select("SELECT * FROM users WHERE id = 1")
    assert is_safe_select("  select id, created_at from docentes  ")
    assert is_safe_select("WITH t AS (SELECT 1) SELECT * FROM t")
    assert is_safe_select("select deleted_at, updated_at from t")  # columnas no disparan DDL


def test_select_blocks_writes():
    for bad in (
        "DELETE FROM users",
        "UPDATE users SET x=1",
        "INSERT INTO t VALUES (1)",
        "DROP TABLE t",
        "SELECT 1; DROP TABLE t",          # stacked
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",  # CTE de escritura
        "TRUNCATE t",
        "",
        "   ",
    ):
        assert not is_safe_select(bad), bad


# ── safe_path ───────────────────────────────────────────────────────────────
def test_safe_path_within(tmp_path):
    (tmp_path / "a.txt").write_text("hi", encoding="utf-8")
    got = safe_path(tmp_path, "a.txt")
    assert got == (tmp_path / "a.txt").resolve()


def test_safe_path_traversal(tmp_path):
    import pytest
    for bad in ("../secret", "../../etc/passwd", "sub/../../escape"):
        with pytest.raises(ValueError):
            safe_path(tmp_path, bad)


def test_safe_path_absolute(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        safe_path(tmp_path, "/etc/passwd")


# ── is_allowed_url ──────────────────────────────────────────────────────────
def test_url_deny_by_default():
    assert not is_allowed_url("https://example.com", [])      # sin allowlist -> no
    assert not is_allowed_url("https://example.com", None)


def test_url_allowlist():
    al = ["api.github.com", "example.com"]
    assert is_allowed_url("https://api.github.com/repos", al)
    assert is_allowed_url("https://sub.example.com/x", al)    # subdominio permitido
    assert not is_allowed_url("https://evil.com", al)
    assert not is_allowed_url("https://notexample.com", al)   # no es sufijo real


def test_url_scheme():
    assert not is_allowed_url("file:///etc/passwd", ["etc"])
    assert not is_allowed_url("ftp://example.com", ["example.com"])
