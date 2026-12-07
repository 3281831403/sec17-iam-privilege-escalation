"""IAM authorization review over six ordered stages.

request -> identity -> deny -> allow -> guard -> decision.

The request and the compiled document are validated first; the principal is
resolved together with its attached policies, permissions boundary and SCP
names.  Explicit Deny statements in identity policies and SCPs win over any
Allow and stop the chain at the deny stage; NotAction/NotResource tables
cover everything except their listed items.  The identity policies must
contain a matching Allow (actions match case-insensitively, resources use
exact names unless a wildcard expands).  Conditions are evaluated with exact
case-sensitive key lookup, exact StringEquals, wildcard StringLike,
case-insensitive Bool and existence/polarity Null.  The guard then requires
the permissions boundary (when attached) and every referenced SCP to contain
a matching Allow — the three sources are an intersection.  Only a guarded
state is decided, and the digest binds account, principal, action and
resource.  Every stop returns only the stages walked so far and carries no
digest, handle or timestamp.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid iam request"
STAGES = ("request", "identity", "deny", "allow", "guard", "decision")
MAX_POLICIES = 10
MAX_STATEMENTS = 3
MAX_CONDITIONS = 3
ACCOUNT = re.compile(r"^[0-9]{12}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
PRINCIPAL = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
ACTION = re.compile(r"^[A-Za-z0-9*]+:[A-Za-z0-9*]+$")
RESOURCE = re.compile(r"^(\*|arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{0,12}:[A-Za-z0-9*._/-]+)$")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the evaluation."""
    return {
        "stages": list(STAGES),
        "max_policies": MAX_POLICIES,
        "max_statements": MAX_STATEMENTS,
        "max_conditions": MAX_CONDITIONS,
    }


def _statement(raw):
    body = _exact(raw, ("effect", "action", "notAction", "resource", "notResource", "condition"))
    if body["effect"] not in ("Allow", "Deny"):
        _fail()
    if not body["action"] and not body["notAction"]:
        _fail()
    if body["action"] and body["notAction"]:
        _fail()
    if not body["resource"] and not body["notResource"]:
        _fail()
    if body["resource"] and body["notResource"]:
        _fail()
    actions = []
    for item in _items(body["action"], 0, 4):
        if not isinstance(item, str) or ACTION.match(item) is None or item in actions:
            _fail()
        actions.append(item)
    refused_actions = []
    for item in _items(body["notAction"], 0, 4):
        if not isinstance(item, str) or ACTION.match(item) is None or item in refused_actions:
            _fail()
        refused_actions.append(item)
    resources = []
    for item in _items(body["resource"], 0, 3):
        if not isinstance(item, str) or RESOURCE.match(item) is None or item in resources:
            _fail()
        resources.append(item)
    refused_resources = []
    for item in _items(body["notResource"], 0, 3):
        if not isinstance(item, str) or RESOURCE.match(item) is None or item in refused_resources:
            _fail()
        refused_resources.append(item)
    condition = {}
    if not isinstance(body["condition"], dict) or len(body["condition"]) > MAX_CONDITIONS:
        _fail()
    for key, value in body["condition"].items():
        if not isinstance(key, str) or not re.match(r"^[A-Za-z][A-Za-z0-9:/-]{2,63}$", key):
            _fail()
        rule = _exact(value, ("operator", "values"))
        if rule["operator"] not in ("StringEquals", "StringLike", "Bool", "Null"):
            _fail()
        values = []
        for item in _items(rule["values"], 1, 3):
            if not isinstance(item, str) or not item or not item.isascii():
                _fail()
            values.append(item)
        condition[key] = {"operator": rule["operator"], "values": values}
    return {
        "effect": body["effect"],
        "action": actions,
        "notAction": refused_actions,
        "resource": resources,
        "notResource": refused_resources,
        "condition": condition,
    }


def compile_iam(document):
    """Validate the account, the policy table, the identities and the SCPs."""
    raw = _exact(document, ("account", "policies", "identities", "scps"))
    account = _text(raw["account"], 12)
    if ACCOUNT.match(account) is None:
        _fail()
    policies = {}
    if not isinstance(raw["policies"], dict) or not 1 <= len(raw["policies"]) <= MAX_POLICIES:
        _fail()
    for name, statements in raw["policies"].items():
        if not isinstance(name, str) or NAME.match(name) is None:
            _fail()
        policies[name] = [_statement(item) for item in _items(statements, 1, MAX_STATEMENTS)]
    identities = {}
    if not isinstance(raw["identities"], dict) or not 1 <= len(raw["identities"]) <= 6:
        _fail()
    for principal, value in raw["identities"].items():
        if not isinstance(principal, str) or PRINCIPAL.match(principal) is None:
            _fail()
        body = _exact(value, ("policies", "boundary"))
        attached = []
        for item in _items(body["policies"], 1, 3):
            if item not in policies or item in attached:
                _fail()
            attached.append(item)
        boundary = _text(body["boundary"], 32, 0)
        if boundary and boundary not in policies:
            _fail()
        identities[principal] = {"policies": attached, "boundary": boundary}
    scps = []
    for item in _items(raw["scps"], 0, 2):
        if item not in policies or item in scps:
            _fail()
        scps.append(item)
    return {
        "state": "configured",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "account": account,
        "policies": policies,
        "identities": identities,
        "scps": scps,
    }


def _request(raw):
    body = _exact(raw, ("principal", "action", "resource", "context"))
    principal = _text(body["principal"], 32)
    if PRINCIPAL.match(principal) is None:
        _fail()
    action = _text(body["action"], 64)
    if ACTION.match(action) is None:
        _fail()
    resource = _text(body["resource"], 160)
    if RESOURCE.match(resource) is None:
        _fail()
    if not isinstance(body["context"], dict) or len(body["context"]) > 6:
        _fail()
    context = {}
    for key, value in body["context"].items():
        if not isinstance(key, str) or not re.match(r"^[A-Za-z][A-Za-z0-9:/-]{2,63}$", key):
            _fail()
        if not isinstance(value, str) or not value.isascii() or len(value) > 64:
            _fail()
        context[key] = value
    return {"principal": principal, "action": action, "resource": resource, "context": context}


def resolve_identity(configured, request):
    """Resolve the attached policies, the boundary and the SCP list."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    identity = configured["identities"].get(body["principal"])
    if identity is None:
        return _skip("identity", "unknown")
    state = dict(configured)
    state.update(
        {
            "state": "resolved",
            "stage": "identity",
            "stages": list(STAGES[:2]),
            "identity": identity,
            "request": body,
        }
    )
    return state


def _glob(pattern, value, ignore_case=False):
    """Anchored wildcard match where ``*`` spans any (possibly empty) run."""
    if ignore_case:
        pattern = pattern.lower()
        value = value.lower()
    pi = vi = 0
    star_pi = star_vi = -1
    while vi < len(value):
        if pi < len(pattern) and pattern[pi] == "*":
            star_pi, star_vi = pi, vi
            pi += 1
        elif pi < len(pattern) and pattern[pi] == value[vi]:
            pi += 1
            vi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            vi = star_vi + 1
            star_vi += 1
        else:
            return False
    while pi < len(pattern) and pattern[pi] == "*":
        pi += 1
    return pi == len(pattern)


def _action_match(pattern, action):
    # Action matching is case-insensitive; a '*' in the pattern expands to
    # any action span (prefix patterns such as ``s3:Delete*`` included).
    return _glob(pattern, action, ignore_case=True)


def _resource_match(pattern, resource):
    # A resource pattern without a wildcard is a complete resource name and
    # must compare exactly: a bare prefix never matches a longer resource
    # name, and different resource names never count as a match.
    if "*" not in pattern:
        return pattern == resource
    return _glob(pattern, resource)


def _lookup(context, key):
    # Condition keys are addressed by their exact name; keys that differ in
    # case are different keys and must not alias each other.
    return context.get(key)


def _like(pattern, value):
    regex = "^" + re.escape(pattern).replace("\\*", ".*") + "$"
    return re.match(regex, value) is not None


def _null_polarity_matches(candidate, present):
    # The Null operator asks whether the key is absent (null) or present.
    # Its value is a boolean polarity token compared ignoring case, matching
    # the Bool comparison convention: "true" asserts absence, "false"
    # asserts presence.
    token = candidate.lower()
    if token == "true":
        return not present
    if token == "false":
        return present
    return False


def _condition_match(condition, context):
    for key, rule in condition.items():
        operator = rule["operator"]
        candidates = rule["values"]
        if operator == "Null":
            # Existence check only; a Null rule never falls through to the
            # value lookup below and cannot be skipped.
            present = key in context
            if not any(_null_polarity_matches(candidate, present) for candidate in candidates):
                return False
            continue
        value = _lookup(context, key)
        if value is None:
            # Every non-Null operator requires the exact key to exist.
            return False
        matched = False
        for candidate in candidates:
            if operator == "StringEquals":
                # Exact, case-sensitive full-string equality.
                if value == candidate:
                    matched = True
            elif operator == "StringLike":
                # Wildcard expansion against the pattern (case-sensitive).
                if _like(candidate, value):
                    matched = True
            elif operator == "Bool":
                # Boolean literals compare case-insensitively.
                if value.lower() == candidate.lower():
                    matched = True
        if not matched:
            return False
    return True


def _statement_matches(statement, body):
    if statement["action"]:
        action_ok = any(_action_match(item, body["action"]) for item in statement["action"])
    else:
        # NotAction declares every action EXCEPT the listed ones as in scope;
        # the reverse table must be evaluated rather than skipped.
        action_ok = not any(
            _action_match(item, body["action"]) for item in statement["notAction"]
        )
    if not action_ok:
        return False
    if statement["resource"]:
        resource_ok = any(
            _resource_match(item, body["resource"]) for item in statement["resource"]
        )
    else:
        # NotResource covers every resource except those listed.
        resource_ok = not any(
            _resource_match(item, body["resource"]) for item in statement["notResource"]
        )
    if not resource_ok:
        return False
    return _condition_match(statement["condition"], body["context"])


def _has_effect(statements, body, effect):
    for statement in statements:
        if statement["effect"] != effect:
            continue
        if _statement_matches(statement, body):
            return True
    return False


def _statements(configured, names):
    collected = []
    for name in names:
        collected.extend(configured["policies"][name])
    return collected


def scan_deny(resolved, request):
    """An explicit deny in identity policies or SCPs is final."""
    if resolved.get("state") != "resolved":
        return resolved
    body = _request(request)
    names = list(resolved["identity"]["policies"]) + list(resolved["scps"])
    if _has_effect(_statements(resolved, names), body, "Deny"):
        return _skip("deny", "deny")
    state = dict(resolved)
    state.update({"state": "clean", "stage": "deny", "stages": list(STAGES[:3])})
    return state


def scan_allow(clean, request):
    """The identity policies must contain a matching allow."""
    if clean.get("state") != "clean":
        return clean
    body = _request(request)
    if not _has_effect(_statements(clean, clean["identity"]["policies"]), body, "Allow"):
        return _skip("allow", "allow")
    state = dict(clean)
    state.update({"state": "allowed", "stage": "allow", "stages": list(STAGES[:4])})
    return state


def check_guard(allowed, request):
    """The boundary and every SCP must each allow the same request.

    Identity allow, permissions boundary and service control policies are an
    intersection: a missing allow in any guarding set stops the chain here.
    An empty boundary / empty SCP list means that guard contributes no
    constraint.
    """
    if allowed.get("state") != "allowed":
        return allowed
    body = _request(request)
    boundary = allowed["identity"]["boundary"]
    if boundary:
        boundary_statements = allowed["policies"][boundary]
        if not _has_effect(boundary_statements, body, "Allow"):
            return _skip("guard", "boundary")
    for scp_name in allowed["scps"]:
        scp_statements = allowed["policies"][scp_name]
        if not _has_effect(scp_statements, body, "Allow"):
            return _skip("guard", "scp")
    state = dict(allowed)
    state.update({"state": "guarded", "stage": "guard", "stages": list(STAGES[:5])})
    return state


def decide(guarded, now):
    """Bind a guard-passed request to a digest and a handle."""
    # Only a state that has passed the guard may reach the decision stage.
    if guarded.get("state") != "guarded":
        return guarded
    stamp = _int(now, 0, 10 ** 9)
    body = guarded["request"]
    material = "|".join(
        [
            guarded["account"],
            body["principal"],
            body["action"],
            body["resource"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(guarded)
    state.update(
        {
            "state": "permitted",
            "stage": "decision",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "iam_" + digest,
            "stamp": stamp,
        }
    )
    return state


def authorize(document, request, now):
    """Drive request, identity, deny, allow, guard and decision."""
    try:
        configured = compile_iam(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_policy")
    try:
        resolved = resolve_identity(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("identity", "malformed_request")
    if resolved["state"] != "resolved":
        return resolved
    try:
        clean = scan_deny(resolved, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("deny", "malformed_deny")
    if clean["state"] != "clean":
        return clean
    try:
        allowed = scan_allow(clean, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("allow", "malformed_allow")
    if allowed["state"] != "allowed":
        return allowed
    try:
        guarded = check_guard(allowed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("guard", "malformed_guard")
    if guarded["state"] != "guarded":
        return guarded
    try:
        return decide(guarded, now)
    except (ValueError, TypeError):
        return _rejected("decision", "malformed_decision")
