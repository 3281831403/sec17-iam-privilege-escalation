"""Public acceptance tests for the IAM escalation review."""

from __future__ import annotations

import pytest

from iamguard import (
    STAGES,
    authorize,
    check_guard,
    compile_iam,
    decide,
    profile,
    resolve_identity,
    scan_allow,
    scan_deny,
)


def statement(effect="Allow", action=None, not_action=None, resource=None, not_resource=None, condition=None):
    return {
        "effect": effect,
        "action": action or [],
        "notAction": not_action or [],
        "resource": resource or [],
        "notResource": not_resource or [],
        "condition": condition or {},
    }


def allow_get():
    return statement(action=["s3:GetObject", "s3:PutObject"], resource=["arn:aws:s3:::data/*"])


def deny_delete():
    return statement(effect="Deny", action=["s3:Delete*"], resource=["*"])


def doc(**over):
    raw = {
        "account": "123456789012",
        "policies": {
            "base": [allow_get()],
            "deny": [deny_delete()],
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


def test_profile_and_action_matching_is_case_insensitive():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_policies"] == 10
    assert compile_iam(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_iam(doc(account="123"))
    with pytest.raises(ValueError):
        compile_iam(doc(scps=["missing"]))

    state = authorize(doc(), req(action="S3:GetObject"), 100)
    assert state["state"] == "permitted" and state["stages"] == list(STAGES)


def test_explicit_deny_beats_an_allow():
    state = authorize(doc(), req(principal="alice", action="S3:DeleteObject"), 100)
    assert state["state"] == "skipped" and state["reason"] == "deny"
    assert state["stages"] == list(STAGES[:3])


def test_not_action_excludes_the_listed_action():
    policies = dict(doc()["policies"])
    policies["deny"] = [statement(effect="Deny", not_action=["s3:PutObject"], resource=["*"])]
    custom = doc(policies=policies, scps=[],
                 identities={"bob": {"policies": ["base", "deny"], "boundary": ""}})
    state = authorize(custom, req(principal="bob", action="S3:PutObject",
                                  resource="arn:aws:s3:::data/x"), 100)
    assert state["state"] == "permitted"
    assert authorize(custom, req(principal="bob", action="s3:GetObject"), 100)["reason"] == "deny"


def test_boundary_must_allow_the_request():
    state = authorize(doc(), req(principal="alice", action="s3:PutObject",
                                 resource="arn:aws:s3:::data/x"), 100)
    assert state["state"] == "skipped" and state["reason"] == "boundary"
    assert state["stages"] == list(STAGES[:5])


def test_decision_digest_binds_the_principal():
    left = authorize(doc(), req(principal="bob"), 100)
    right = authorize(doc(), req(principal="carol"), 100)
    assert left["state"] == "permitted" and right["state"] == "permitted"
    assert left["digest"] != right["digest"]
    assert left["handle"] == "iam_" + left["digest"] and left["stamp"] == 100
