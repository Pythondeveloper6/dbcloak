from __future__ import annotations

import base64
import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet

from dbcloak import Masker, Policy, VaultError
from dbcloak import transforms as t
from dbcloak.exceptions import RowLimitExceeded, UnmappedFieldError
from dbcloak.vault import AESGCMCipher, FernetCipher, _aad
from test_vault_sql import ROW, _mask, _session
from test_vault_sql import make_vault as make_vault


@pytest.mark.parametrize("age", [30, timedelta(seconds=30)])
def test_purge(make_vault, monkeypatch, age):
    clock = [100.0]
    monkeypatch.setattr("dbcloak.vault_sql.time.time", lambda: clock[0])
    vault = make_vault()
    old = _mask(_session(vault, session="old"))
    clock[0] = 130.0
    fresh = _mask(_session(vault, session="fresh"))
    clock[0] = 160.0

    assert vault.purge(older_than=age) == 1
    assert vault.purge(older_than=age) == 0
    assert vault.resolve_token(session_id="old", tenant_id="t1", token=old) is None
    assert _session(vault, session="fresh").unmask(fresh) == ROW["v"]
    with closing(sqlite3.connect(make_vault.path)) as conn:
        assert conn.execute("SELECT count(*) FROM dbcloak_sessions").fetchone() == (1,)
        assert conn.execute("SELECT count(*) FROM dbcloak_tokens").fetchone() == (1,)


@pytest.mark.parametrize("age", [-1, timedelta(seconds=-1), float("nan")])
def test_purge_rejects_invalid_age(make_vault, age):
    with pytest.raises(ValueError, match="nonnegative"):
        make_vault().purge(older_than=age)


@pytest.mark.parametrize("old_algorithm", ["aesgcm", "fernet"])
def test_rewrap(make_vault, old_algorithm):
    old_cipher = (
        AESGCMCipher(AESGCMCipher.generate_key())
        if old_algorithm == "aesgcm"
        else FernetCipher(Fernet.generate_key())
    )
    new_cipher = AESGCMCipher(AESGCMCipher.generate_key())
    vault = make_vault(cipher=old_cipher)
    token = _mask(_session(vault))
    other = _mask(_session(vault, tenant="other"))

    assert vault.rewrap(new_cipher) == 4
    assert _session(vault).unmask(token) == ROW["v"]
    with pytest.raises(VaultError):
        _session(make_vault(cipher=old_cipher)).unmask(token)

    reopened = make_vault(cipher=new_cipher)
    assert _mask(_session(reopened)) == token
    assert _session(reopened, tenant="other").unmask(other) == ROW["v"]
    new_row = {"v": "another@example.test"}
    new_token = _mask(_session(vault), new_row)
    assert _session(reopened).unmask(new_token) == new_row["v"]


def test_rewrap_rejects_plaintext(make_vault):
    vault = make_vault(cipher=None, allow_plaintext=True)
    with pytest.raises(VaultError, match="plaintext"):
        vault.rewrap(AESGCMCipher(AESGCMCipher.generate_key()))


def test_rewrap_rolls_back_with_legacy_payload(make_vault):
    old_cipher = AESGCMCipher(AESGCMCipher.generate_key())
    vault = make_vault(cipher=old_cipher)
    token = _mask(_session(vault))
    with closing(sqlite3.connect(make_vault.path)) as conn, conn:
        stored = conn.execute("SELECT payload FROM dbcloak_tokens").fetchone()[0]
        plain = vault._decrypt(
            stored,
            _aad(
                "1:",
                *conn.execute("SELECT tenant, session FROM dbcloak_tokens").fetchone(),
                "payload",
                token,
            ),
        )
        legacy = old_cipher.encrypt(plain, associated_data=_aad('"t1"', "c1", token))
        conn.execute("UPDATE dbcloak_tokens SET payload = ?", (base64.b64encode(legacy).decode(),))

    with pytest.raises(VaultError, match="legacy"):
        vault.rewrap(AESGCMCipher(AESGCMCipher.generate_key()))

    assert _mask(_session(vault)) == token
    assert _session(vault).unmask(token) == ROW["v"]


class Frame:
    columns = ("email", "extra")

    def __init__(self, size):
        self.size = size
        self.slices = []

    def _slice(self, stop):
        self.slices.append(stop)
        return type(self)(min(self.size, stop))

    def _records(self):
        assert self.size <= 3
        return [{"email": "person@example.test", "extra": "private"}] * self.size


class PandasFrame(Frame):
    @property
    def iloc(self):
        return self

    def __getitem__(self, rows):
        assert rows.start is None and rows.step is None
        return self._slice(rows.stop)

    def to_dict(self, *, orient):
        assert orient == "records"
        return self._records()


class PolarsFrame(Frame):
    def head(self, limit):
        return self._slice(limit)

    def to_dicts(self):
        return self._records()


@pytest.mark.parametrize("frame_type", [PandasFrame, PolarsFrame])
def test_dataframe_masking(frame_type):
    frame = frame_type(1)
    rules = {"rows": {"email": t.token("email")}}
    with pytest.raises(UnmappedFieldError, match="extra"):
        Masker(Policy(rules, unmapped="error")).session().mask(frame, source="rows")

    session = Masker(Policy(rules, unmapped="drop")).session()
    [masked] = session.mask(frame, source="rows").to_dicts()
    assert set(masked) == {"email"}
    assert masked["email"] != "person@example.test"
    assert session.unmask(masked["email"]) == "person@example.test"


@pytest.mark.parametrize("frame_type", [PandasFrame, PolarsFrame])
def test_dataframe_row_limit(frame_type):
    frame = frame_type(1_000_000)
    session = Masker(Policy({"rows": {"email": t.token("email")}})).session()
    with pytest.raises(RowLimitExceeded):
        session.mask(frame, source="rows", max_rows=2)
    assert frame.slices == [3]
