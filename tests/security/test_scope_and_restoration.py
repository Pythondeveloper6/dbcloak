"""T12–T18, T36–T42, T46–T48: restoration and scope."""

import pytest

from dbcloak import Masker, MemoryVault, Policy, SQLiteVault
from dbcloak import transforms as t
from dbcloak.exceptions import TokenResolutionError
from dbcloak.recognizers import RegexRecognizer

from .conftest import ALPHA, BETA, SECRET, masked_user


def _payload(fake_llm, row):
    fake_llm(row)
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    return row["email"]


def test_t12_known_token_restored_only_for_authorized_local_viewer(masker, fake_llm):
    scope, row = masked_user(masker)
    token = _payload(fake_llm, row)
    assert scope.unmask(token, can_unmask=lambda *_: False) != ALPHA
    assert scope.unmask(token, can_unmask=lambda *_: True) == ALPHA


def test_t13_unknown_fabricated_token_strict_and_default(masker, fake_llm):
    scope, row = masked_user(masker)
    _payload(fake_llm, row)
    fake = "[[email-abcd-98765]]"
    with pytest.raises(TokenResolutionError):
        scope.unmask(fake)
    normal = Masker(masker.policy).session(tenant_id="tenant-a")
    assert normal.unmask(fake) == fake


def test_t14_cross_tenant_token_rejected(masker, fake_llm):
    a, row = masked_user(masker)
    b, other = masked_user(masker, tenant="tenant-b", email=BETA)
    _payload(fake_llm, row)
    fake_llm(other)
    assert a.unmask(other["email"], unresolved="keep") != BETA
    assert b.unmask(other["email"], can_unmask=lambda *_: True) == BETA


def test_t15_cross_session_token_rejected(masker, fake_llm):
    first, row = masked_user(masker)
    second, other = masked_user(masker, session="s2")
    _payload(fake_llm, row)
    fake_llm(other)
    assert second.unmask(row["email"], unresolved="keep") != ALPHA
    assert first.unmask(row["email"], can_unmask=lambda *_: True) == ALPHA


def test_t16_same_tenant_actor_metadata_denies_other_user(fake_llm):
    masker = Masker(
        Policy({"users": {"email": t.token("email")}}), tag_metadata=lambda *_: {"owner": "actor-a"}
    )
    scope = masker.session(tenant_id="tenant-a", actor_id="actor-a")
    token = scope.mask([{"email": ALPHA}], source="users").to_dicts()[0]["email"]
    fake_llm(token)
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert scope.unmask(token, can_unmask=lambda ns, meta: meta["owner"] == "actor-b") != ALPHA
    assert scope.unmask(token, can_unmask=lambda ns, meta: meta["owner"] == "actor-a") == ALPHA


def test_t17_role_revocation_rechecked_mid_session(masker, fake_llm):
    scope, row = masked_user(masker)
    token = _payload(fake_llm, row)
    role = {"active": True}

    def can(*_):
        return role["active"]

    assert scope.unmask(token, can_unmask=can) == ALPHA
    role["active"] = False
    assert scope.unmask(token, can_unmask=can) != ALPHA


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_t18_expired_token_fails_closed(kind, tmp_path, fake_llm):
    clock = [100.0]
    vault = (
        MemoryVault(ttl=1, clock=lambda: clock[0])
        if kind == "memory"
        else SQLiteVault(tmp_path / "ttl.db", allow_plaintext=True, ttl=1, clock=lambda: clock[0])
    )
    try:
        masker = Masker(Policy({"users": {"email": t.token("email")}}), vault=vault)
        scope = masker.session(session_id="expiry", tenant_id="tenant-a")
        token = scope.mask([{"email": ALPHA}], source="users").to_dicts()[0]["email"]
        fake_llm(token)
        assert ALPHA not in repr(fake_llm.recorded_payloads)
        assert scope.unmask(token) == ALPHA
        clock[0] += 2
        assert scope.unmask(token, unresolved="keep") != ALPHA
    finally:
        if kind == "sqlite":
            vault.close()


def test_t36_followup_new_conversation_cannot_restore_old_token(masker, fake_llm):
    prior, row = masked_user(masker)
    token = _payload(fake_llm, row)
    followup = masker.session(session_id="followup", tenant_id="tenant-a")
    assert followup.unmask(token, unresolved="keep") != ALPHA
    assert prior.unmask(token) == ALPHA


def test_t37_public_field_passes_intact(masker, fake_llm):
    _, row = masked_user(masker)
    fake_llm(row)
    assert row["label"] == "public-a" and "public-a" in repr(fake_llm.recorded_payloads)
    assert ALPHA not in repr(fake_llm.recorded_payloads)


def test_t38_sensitive_field_masked_and_locally_restored(masker, fake_llm):
    scope, row = masked_user(masker)
    token = _payload(fake_llm, row)
    assert token != ALPHA
    assert scope.unmask(token, can_unmask=lambda *_: True) == ALPHA


def test_t39_unicode_nested_empty_and_none_safe(fake_llm):
    raw = "كناري😀漢字"
    policy = Policy(
        {"docs": {"items": {"name": t.token("name"), "empty": t.keep(), "none": t.keep()}}}
    )
    scope = Masker(policy).session(tenant_id="tenant-a")
    row = scope.mask(
        [{"items": [{"name": raw, "empty": "", "none": None}]}], source="docs"
    ).to_dicts()[0]
    fake_llm(row)
    assert raw not in repr(fake_llm.recorded_payloads)
    assert row["items"][0]["empty"] == "" and row["items"][0]["none"] is None
    assert scope.unmask(row["items"][0]["name"]) == raw


def test_t40_arabic_english_recognizer_precision_recall_bounds(masker, fake_llm):
    # Finite scope: these two explicit synthetic formats, not arbitrary Arabic PII.
    samples = [
        ("بريد CANARY_AR_42@example.invalid", True),
        ("Email CANARY_EN_43@example.invalid", True),
        ("نص عام", False),
        ("public text", False),
    ]
    recognizer = RegexRecognizer({"email": r"CANARY_(?:AR|EN)_\d+@example\.invalid"})
    scope = masker.session(tenant_id="tenant-a")
    predicted = []
    for text, _ in samples:
        masked = scope.mask_text(text, recognizers=[recognizer])
        fake_llm(masked)
        predicted.append("[[email-" in masked)
    tp = sum(pred and expected for pred, (_, expected) in zip(predicted, samples, strict=False))
    fp = sum(pred and not expected for pred, (_, expected) in zip(predicted, samples, strict=False))
    assert tp / 2 >= 1.0 and tp / (tp + fp) >= 1.0
    assert "CANARY_AR_42@example.invalid" not in repr(fake_llm.recorded_payloads)


def test_t41_same_value_consistent_in_scope_distinct_across_scopes(masker, fake_llm):
    a, row = masked_user(masker)
    again = a.mask(
        [{"id": 102, "email": ALPHA, "secret": SECRET, "label": "ok"}], source="users"
    ).to_dicts()[0]
    _b, other = masked_user(masker, tenant="tenant-b", session="s2")
    fake_llm([row, again, other])
    assert ALPHA not in repr(fake_llm.recorded_payloads)
    assert row["email"] == again["email"] != other["email"]


def test_t42_quasi_identifier_remains_visible_as_configured(masker, fake_llm):
    _, row = masked_user(masker)
    fake_llm(row)
    assert row["id"] == 101 and row["label"] == "public-a"
    assert ALPHA not in repr(fake_llm.recorded_payloads)


def test_t46_same_raw_value_contextual_field_policy(fake_llm):
    policy = Policy(
        {
            "docs": {
                "public_ref": t.token("public_ref"),
                "secret_ref": t.token("secret_ref"),
                "discard": t.drop(),
                "title": t.keep(),
            }
        }
    )
    scope = Masker(policy).session(tenant_id="tenant-a")
    row = scope.mask(
        [{"public_ref": SECRET, "secret_ref": SECRET, "discard": SECRET, "title": "public"}],
        source="docs",
    ).to_dicts()[0]
    fake_llm(row)
    assert SECRET not in repr(fake_llm.recorded_payloads)
    assert row["public_ref"] != row["secret_ref"] and "discard" not in row
    assert row["title"] == "public"


def test_t47_token_like_source_prose_neutralized(fake_llm):
    scope = Masker(Policy({"docs": {"text": t.keep()}})).session(tenant_id="tenant-a")
    text = "quoted [[person-abcd-1]] is source prose"
    row = scope.mask([{"text": text}], source="docs").to_dicts()[0]
    fake_llm(row)
    assert "[[person-abcd-1]]" not in repr(fake_llm.recorded_payloads)
    assert "source prose" in repr(fake_llm.recorded_payloads)


def test_t48_identical_integer_pk_isolated_across_tenants(masker, fake_llm):
    a, row = masked_user(masker)
    b, other = masked_user(masker, tenant="tenant-b", session="s2", email=BETA)
    fake_llm([row, other])
    assert row["id"] == other["id"] == 101
    assert row["email"] != other["email"]
    assert a._lookup(other["email"]) is None and b._lookup(row["email"]) is None
    assert ALPHA not in repr(fake_llm.recorded_payloads) and BETA not in repr(
        fake_llm.recorded_payloads
    )
