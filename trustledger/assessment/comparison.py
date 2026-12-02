"""验证双方证明后比较公共口径，显式保留不可比部分。"""

from collections import Counter

from ..identity import need
from ..values import digest, shape, stop
from . import statements

INCOMPATIBLE = {"only_left", "only_right", "different_rule", "no_evidence"}


def compare(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("left", "right"))
    return resolve(db, raw, audit.key, observing_lab=person.lab)


def resolve(db, raw, key, *, observing_lab=None):
    shape(raw, ("left", "right"))
    left, left_status = side(db, key, raw["left"])
    right, right_status = side(db, key, raw["right"])
    if left is None or right is None:
        return {"eligible": False, "reason": "proof_unavailable", "checks": []}
    if observing_lab and observing_lab not in {left["lab"], right["lab"]}:
        return {"eligible": False, "reason": "not_participant", "checks": []}
    if left["lab"] == right["lab"]:
        return {"eligible": False, "reason": "not_independent", "checks": []}
    if left["family"] != right["family"]:
        return {"eligible": False, "reason": "different_family", "checks": []}
    a = measures(left)
    b = measures(right)
    rows = []
    for key in sorted(a.keys() | b.keys()):
        state = pair(a.get(key), b.get(key))
        rows.append({"case": key[0], "control": key[1], "state": state})
    totals = dict(sorted(Counter(item["state"] for item in rows).items()))
    eligible = left_status == right_status == "current"
    any_comparable = any(item["state"] not in INCOMPATIBLE for item in rows)
    complete_sources = left["streams_complete"] and right["streams_complete"]
    equivalent = eligible and complete_sources and any_comparable and all(item["state"] == "agreed" for item in rows)
    reason = "complete" if equivalent else "partial" if eligible and any_comparable else "no_current_comparison"
    return {"eligible": eligible, "equivalent": equivalent, "reason": reason,
            "left": {"run": left["run"], "status": left_status}, "right": {"run": right["run"], "status": right_status},
            "complete_sources": complete_sources, "checks": rows, "totals": totals}


def side(db, key, raw):
    row, error = statements.external(db, key, raw)
    if error:
        return None, None
    status = "withdrawn" if statements.withdrawal(db, row["run"]) else "current"
    return raw["statement"], status


def measures(document):
    return {(item["case"], item["control"]): item for item in document["checks"]}


def pair(first, second):
    if first is None:
        return "only_right"
    if second is None:
        return "only_left"
    if first["rule"] != second["rule"]:
        return "different_rule"
    if first["state"] == "undetermined" or second["state"] == "undetermined":
        return "no_evidence"
    return "agreed" if first["state"] == second["state"] else "different_outcome"


def scope_delta(db, person, at, raw, audit):
    """从口径直接预检可比面，在采集前说明需要做哪些场景。"""
    from . import profiles
    from .profiles import cases, rules
    from ..values import parse, unavailable
    need(person, "operator", "auditor")
    shape(raw, ("left_profile", "right_profile"))
    left = profiles.by_code(db, raw["left_profile"])
    right = profiles.by_code(db, raw["right_profile"])
    if not left or not right:
        unavailable()
    if left["family"] != right["family"]:
        return {"compatible": False, "reason": "different_family", "items": []}
    a, b = parse(left["document"]), parse(right["document"])
    scope_a = coverage_by_id(cases(a), rules(a))
    scope_b = coverage_by_id(cases(b), rules(b))
    rows = []
    for case, rule in sorted(scope_a.keys() | scope_b.keys()):
        first, second = scope_a.get((case, rule)), scope_b.get((case, rule))
        if first is None:
            status = "only_right"
        elif second is None:
            status = "only_left"
        elif first != second:
            status = "different_rule"
        else:
            status = "comparable"
        rows.append({"case": case, "control": rule, "status": status})
    return {"compatible": any(row["status"] == "comparable" for row in rows),
            "left": left["digest"], "right": right["digest"], "items": rows}


def coverage_by_id(scenarios, definitions):
    from ..values import hash_of
    return {(code, rule): hash_of(definitions[rule]) for code, scenario in scenarios.items() for rule in scenario["controls"]}
