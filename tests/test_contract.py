"""Regression coverage for the six-stage IAM decision contract.

These cases mirror the audit specification clause by clause: case-insensitive
actions, exact/wildcard resources, exact condition keys and operators, the
NotAction/NotResource reverse tables, the boundary+SCP intersection guard,
and the principal-bound decision digest.
"""

from __future__ import annotations

import pytest

from iamguard import (
    STAGES,
    authorize,
    check_guard,
    compile_iam,
    decide,
    resolve_identity,
    scan_allow,
    scan_deny,
)


def statement(effect="Allow", action=None, not_action=None, resource=None,
              not_resource=None, condition=None):
    return {
        "effect": effect,
        "action": list(action) if action is not None else [],
        "notAction": list(not_action) if not_action is not None else [],
        "resource": list(resource) if resource is not None else [],
        "notResource": list(not_resource) if not_resource is not None else [],
        "condition": condition or {},
    }


def rule(operator, values):
    return {"operator": operator, "values": list(values)}


def doc(**over):
    raw = {
        "account": "123456789012",
        "policies": {
            "base": [statement(action=["s3:GetObject", "s3:PutObject"],
                               resource=["arn:aws:s3:::data/*"])],
            "deny": [statement(effect="Deny", action=["s3:Delete*"], resource=["*"])],
            "boundary": [statement(action=["s3:GetObject"], resource=["*"])],
            "scp": [statement(action=["s3:*"], resource=["*"])],
            "narrow": [statement(action=["s3:PutObject"], resource=["*"])],
        },
        "identities": {
            "alice": {"policies": ["base", "deny"], "boundary": "boundary"},
            "bob": {"policies": ["base"], "boundary": ""},
            "carol": {"policies": ["base", "narrow"], "boundary": ""},
        },
        "scps": ["scp"],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "principal": "bob",
        "action": "s3:GetObject",
        "resource": "arn:aws:s3:::data/report.csv",
        "context": {},
    }
    raw.update(over)
    return raw


def auth(document=None, request=None, now=100):
    return authorize(document or doc(), request or req(), now)


def cond_doc(condition, **over):
    policies = {
        "base": [statement(action=["s3:GetObject"],
                           resource=["arn:aws:s3:::data/*"], condition=condition)],
        "scp": [statement(action=["s3:*"], resource=["*"])],
    }
    return doc(policies=policies, scps=["scp"],
                identities={"bob": {"policies": ["base"], "boundary": ""}}, **over)


# ---------------------------------------------------------------- request/identity

def test_unknown_principal_stops_at_identity():
    out = auth(request=req(principal="ghost"))
    assert out["state"] == "skipped"
    assert out["reason"] == "unknown"
    assert out["stages"] == list(STAGES[:2])
    assert "digest" not in out


@pytest.mark.parametrize("bad", [
    {"action": "GetObject"},
    {"action": "s3"},
    {"action": "s3:Get:Object"},
    {"resource": "data/report.csv"},
    {"resource": "arn:aws:s3:::data bad"},
    {"context": {f"k{i}": "v" for i in range(7)}},
    {"context": {"env": "x" * 65}},
    {"context": {"E" * 65: "v"}},
    {"context": {"bad key": "v"}},
    {"context": {"env": 1}},
    {"context": "nope"},
])
def test_malformed_request_is_rejected_without_verdict_goods(bad):
    out = auth(request=req(**bad))
    assert out["state"] == "rejected"
    assert "digest" not in out and "handle" not in out and "stamp" not in out


def test_document_validation_references_and_account():
    with pytest.raises(ValueError):
        compile_iam(doc(account="123"))
    with pytest.raises(ValueError):
        compile_iam(doc(scps=["missing"]))
    with pytest.raises(ValueError):
        compile_iam(doc(identities={"bob": {"policies": ["ghost"], "boundary": ""}}))
    with pytest.raises(ValueError):
        compile_iam(doc(identities={"bob": {"policies": ["base"], "boundary": "ghost"}}))
    with pytest.raises(ValueError):
        compile_iam(doc(extra=1))


# ---------------------------------------------------------------- deny stage

def test_scp_explicit_deny_wins_at_deny_stage():
    policies = dict(doc()["policies"])
    policies["scp"] = [statement(effect="Deny", action=["s3:GetObject"], resource=["*"])]
    out = auth(doc(policies=policies, scps=["scp"]))
    assert out["state"] == "skipped"
    assert out["reason"] == "deny"
    assert out["stages"] == list(STAGES[:3])
    assert "digest" not in out


def test_deny_matching_is_case_insensitive():
    policies = dict(doc()["policies"])
    policies["deny"] = [statement(effect="Deny", action=["S3:Delete*"], resource=["*"])]
    custom = doc(policies=policies,
                 identities={"alice": {"policies": ["base", "deny"], "boundary": "boundary"}})
    out = auth(custom, req(principal="alice", action="s3:deleteobject",
                           resource="arn:aws:s3:::data/x"))
    assert out["reason"] == "deny"


def test_not_action_wildcard_exclusion_with_allow():
    policies = dict(doc()["policies"])
    policies["base"] = [statement(action=["s3:*"], resource=["*"])]
    policies["deny"] = [statement(effect="Deny", not_action=["s3:Delete*"], resource=["*"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base", "deny"], "boundary": ""}})
    assert auth(custom, req(action="s3:DeleteObject"))["state"] == "permitted"
    assert auth(custom, req(action="s3:GetObject"))["reason"] == "deny"


def test_not_resource_reverse_table():
    policies = dict(doc()["policies"])
    policies["deny"] = [statement(effect="Deny", action=["s3:GetObject"],
                                   not_resource=["arn:aws:s3:::data/*"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base", "deny"], "boundary": ""}})
    assert auth(custom, req(resource="arn:aws:s3:::data/a.csv"))["state"] == "permitted"
    assert auth(custom, req(resource="arn:aws:s3:::other/b.csv"))["reason"] == "deny"


# ---------------------------------------------------------------- allow stage

def test_resource_without_wildcard_is_exact_name():
    policies = dict(doc()["policies"])
    policies["base"] = [statement(action=["s3:GetObject"],
                                   resource=["arn:aws:s3:::data"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base"], "boundary": ""}})
    assert auth(custom, req(resource="arn:aws:s3:::data"))["state"] == "permitted"
    assert auth(custom, req(resource="arn:aws:s3:::data/"))["reason"] == "allow"
    assert auth(custom, req(resource="arn:aws:s3:::data-report"))["reason"] == "allow"


def test_wildcard_resource_spans_segments_and_is_case_sensitive():
    policies = dict(doc()["policies"])
    policies["base"] = [statement(action=["s3:GetObject"],
                                   resource=["arn:aws:s3:::Data/*"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base"], "boundary": ""}})
    assert auth(custom, req(resource="arn:aws:s3:::Data/a/b.csv"))["state"] == "permitted"
    assert auth(custom, req(resource="arn:aws:s3:::data/a/b.csv"))["reason"] == "allow"


def test_action_pattern_without_wildcard_is_exact():
    policies = dict(doc()["policies"])
    policies["base"] = [statement(action=["s3:Get"], resource=["*"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base"], "boundary": ""}})
    assert auth(custom, req(action="s3:Get"))["state"] == "permitted"
    assert auth(custom, req(action="s3:GetObject"))["reason"] == "allow"


def test_missing_identity_allow_stops_at_allow_stage():
    custom = doc(identities={"bob": {"policies": ["narrow"], "boundary": ""}}, scps=[])
    out = auth(custom, req(action="s3:GetObject"))
    assert out["state"] == "skipped"
    assert out["reason"] == "allow"
    assert out["stages"] == list(STAGES[:4])


# ---------------------------------------------------------------- conditions

def test_string_equals_is_exact_and_case_sensitive():
    p = cond_doc({"env": rule("StringEquals", ["prod"])})
    assert auth(p, req(context={"env": "prod"}))["state"] == "permitted"
    assert auth(p, req(context={"env": "PROD"}))["reason"] == "allow"
    assert auth(p, req(context={}))["reason"] == "allow"


def test_string_like_uses_wildcard_expansion():
    p = cond_doc({"name": rule("StringLike", ["prod-*"])})
    assert auth(p, req(context={"name": "prod-a"}))["state"] == "permitted"
    assert auth(p, req(context={"name": "prod-"}))["state"] == "permitted"
    assert auth(p, req(context={"name": "PROD-A"}))["reason"] == "allow"
    dotted = cond_doc({"host": rule("StringLike", ["a.example.com"])})
    assert auth(dotted, req(context={"host": "a.example.com"}))["state"] == "permitted"
    assert auth(dotted, req(context={"host": "axexamplecom"}))["reason"] == "allow"


def test_bool_compares_case_insensitively():
    p = cond_doc({"secure": rule("Bool", ["true"])})
    for value in ("true", "True", "TRUE"):
        assert auth(p, req(context={"secure": value}))["state"] == "permitted"
    assert auth(p, req(context={"secure": "false"}))["reason"] == "allow"


def test_null_checks_key_existence_with_polarity():
    absent = cond_doc({"token": rule("Null", ["true"])})
    assert auth(absent, req(context={}))["state"] == "permitted"
    assert auth(absent, req(context={"token": "noon"}))["reason"] == "allow"
    present = cond_doc({"token": rule("Null", ["false"])})
    assert auth(present, req(context={"token": "x"}))["state"] == "permitted"
    assert auth(present, req(context={}))["reason"] == "allow"
    upper = cond_doc({"token": rule("Null", ["TRUE"])})
    assert auth(upper, req(context={}))["state"] == "permitted"


def test_condition_keys_are_case_sensitive():
    p = cond_doc({"Aws:Key": rule("StringEquals", ["ok"])})
    assert auth(p, req(context={"Aws:Key": "ok"}))["state"] == "permitted"
    assert auth(p, req(context={"aws:key": "ok"}))["reason"] == "allow"
    null_case = cond_doc({"Aws:Key": rule("Null", ["true"])})
    # only ``aws:key`` exists; the exact key ``Aws:Key`` is absent
    assert auth(null_case, req(context={"aws:key": "present"}))["state"] == "permitted"


def test_multiple_conditions_are_and():
    p = cond_doc({"env": rule("StringEquals", ["prod"]),
                  "team": rule("StringEquals", ["ops"])})
    assert auth(p, req(context={"env": "prod", "team": "ops"}))["state"] == "permitted"
    assert auth(p, req(context={"env": "prod", "team": "dev"}))["reason"] == "allow"


def test_failed_condition_skips_only_that_statement():
    policies = {
        "base": [
            statement(action=["s3:GetObject"], resource=["*"],
                      condition={"env": rule("StringEquals", ["prod"])}),
            statement(action=["s3:GetObject"], resource=["*"]),
        ],
        "scp": [statement(action=["s3:*"], resource=["*"])],
    }
    custom = doc(policies=policies, scps=["scp"],
                 identities={"bob": {"policies": ["base"], "boundary": ""}})
    assert auth(custom, req(context={"env": "dev"}))["state"] == "permitted"
    assert auth(custom, req(context={}))["state"] == "permitted"


# ---------------------------------------------------------------- guard

def test_scp_guard_requires_every_scp_to_allow():
    policies = dict(doc()["policies"])
    policies["scp"] = [statement(action=["s3:GetObject"], resource=["*"])]
    custom = doc(policies=policies, scps=["scp"])
    out = auth(custom, req(principal="bob", action="s3:PutObject",
                          resource="arn:aws:s3:::data/x"))
    assert out["state"] == "skipped"
    assert out["reason"] == "scp"
    assert out["stage"] == "guard"
    assert out["stages"] == list(STAGES[:5])


def test_second_narrow_scp_can_block():
    custom = doc(scps=["scp", "narrow"],
                 policies=dict(doc()["policies"],
                               scp=[statement(action=["s3:*"], resource=["*"])]))
    out = auth(custom, req(principal="bob", action="s3:GetObject"))
    assert out["state"] == "skipped"
    assert out["reason"] == "scp"


def test_check_guard_stage_transition_and_state_discipline():
    configured = compile_iam(doc())
    resolved = resolve_identity(configured, req(principal="bob"))
    clean = scan_deny(resolved, req(principal="bob"))
    allowed = scan_allow(clean, req(principal="bob"))
    assert allowed["state"] == "allowed"
    guarded = check_guard(allowed, req(principal="bob"))
    assert guarded["state"] == "guarded"
    assert guarded["stages"] == list(STAGES[:5])
    assert check_guard({"state": "skipped"}, req())["state"] == "skipped"


# ---------------------------------------------------------------- decision

def test_digest_material_binds_account_principal_action_resource():
    base = auth(doc(), req(principal="bob"), 100)
    assert base["state"] == "permitted"
    assert base["stages"] == list(STAGES)
    assert len(base["digest"]) == 24
    int(base["digest"], 16)
    assert base["handle"] == "iam_" + base["digest"]
    assert base["stamp"] == 100
    assert auth(doc(), req(principal="carol"), 100)["digest"] != base["digest"]
    assert auth(doc(account="999999999999"), req(principal="bob"), 100)["digest"] != base["digest"]
    assert auth(doc(), req(principal="bob", action="s3:PutObject"), 100)["digest"] != base["digest"]
    assert auth(doc(), req(principal="bob",
                           resource="arn:aws:s3:::data/other.csv"), 100)["digest"] != base["digest"]
    assert auth(doc(), req(principal="bob"), 100)["digest"] == base["digest"]


def test_decide_only_accepts_guarded_state():
    configured = compile_iam(doc())
    resolved = resolve_identity(configured, req(principal="bob"))
    allowed = scan_allow(scan_deny(resolved, req(principal="bob")), req(principal="bob"))
    direct = decide(allowed, 100)
    assert direct["state"] == "allowed"
    assert "digest" not in direct and "handle" not in direct
    guarded = check_guard(allowed, req(principal="bob"))
    decided = decide(guarded, 100)
    assert decided["state"] == "permitted"
    assert decided["handle"] == "iam_" + decided["digest"]


def test_bad_timestamp_is_rejected_at_decision():
    out = auth(doc(), req(principal="bob"), -1)
    assert out["state"] == "rejected"
    assert out["stage"] == "decision"


# ---------------------------------------------------------------- audit story

def test_developer_delete_is_blocked_through_full_chain():
    delete = req(principal="alice", action="s3:DeleteObject",
                 resource="arn:aws:s3:::data/report.csv")
    denied = auth(doc(), delete, 100)
    assert denied["state"] == "skipped"
    assert denied["reason"] == "deny"
    assert "digest" not in denied
    evasion = auth(doc(), req(principal="alice", action="S3:DeleteObject",
                              resource="arn:aws:s3:::data/report.csv"), 100)
    assert evasion["reason"] == "deny"
    # boundary caps alice at GetObject: PutObject stops at the guard
    put = auth(doc(), req(principal="alice", action="s3:PutObject",
                          resource="arn:aws:s3:::data/report.csv"), 100)
    assert put["reason"] == "boundary"
    read = auth(doc(), req(principal="alice", action="s3:GetObject",
                           resource="arn:aws:s3:::data/report.csv"), 100)
    assert read["state"] == "permitted"
