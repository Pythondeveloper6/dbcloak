from __future__ import annotations

import sqlite3

import pytest

from dbcloak import cli

POLICY = """
from dbcloak import Policy
from dbcloak import transforms as t

policy = Policy({"customers": {"id": t.keep(), "email": t.token("email")}})
"""


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "cli_demo_policy.py").write_text(POLICY)
    db = tmp_path / "app.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE customers (id INTEGER, email TEXT)")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db}")
    return db


ARGS = ["check", "cli_demo_policy:policy", "customers=customers"]


def test_passes_then_fails_when_a_column_is_added(project, capsys) -> None:
    assert cli.main(ARGS) == 0
    with sqlite3.connect(project) as conn:
        conn.execute("ALTER TABLE customers ADD COLUMN passport TEXT")
    assert cli.main(ARGS) == 1
    assert "passport" in capsys.readouterr().err


def test_bad_url_never_prints_the_password(project, monkeypatch, capsys) -> None:
    monkeypatch.setenv("DATABASE_URL", "nosuchdb://user:hunter2@host/db")
    assert cli.main(ARGS) == 2
    assert "hunter2" not in capsys.readouterr().err


def test_missing_url_is_a_usage_error(project, monkeypatch) -> None:
    monkeypatch.delenv("DATABASE_URL")
    with pytest.raises(SystemExit) as exc:
        cli.main(ARGS)
    assert exc.value.code == 2
