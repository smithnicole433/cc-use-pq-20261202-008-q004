"""关联握手两侧证据并逐项解释通信安全结果。"""

from collections import Counter

from ..identity import need
from ..intake import runs
from ..values import Fault, canonical, hash_of, parse, shape, stop
from . import profiles

CLOCK_SKEW = 3
CLIENT_ONLY = {"peer-trust", "service-name"}


def linked(client, server):
    if client is None or server is None:
        return "missing_side"
    if client["connection"] != server["connection"] or client["transcript"] != server["transcript"]:
        return "different_connection"
    if abs(client["at"] - server["at"]) > CLOCK_SKEW:
        return "clock_distance"
    return "paired"


def evaluated(rule, alignment, left, right):
    field = rule["field"]
    care = [left.get(field)] if field in CLIENT_ONLY else [left.get(field), right.get(field)]
    if alignment != "paired":
        status, why, seen = "undetermined", alignment, None
    elif None in care:
        status, why, seen = "undetermined", "missing_fact", None
    elif len(set(care)) != 1:
        status, why, seen = "undetermined", "conflicting_fact", None
    elif care[0] not in rule["values"]:
        status, why, seen = "fail", "outside_profile", care[0]
    else:
        status, why, seen = "pass", "confirmed", care[0]
    return {"control": rule["code"], "state": status, "reason": why, "value": seen}


def attachment(db, code):
    results = {}
    for row in db.execute("SELECT * FROM observations WHERE run=? ORDER BY specimen,side", (code,)):
        results.setdefault(row["specimen"], {})[row["side"]] = row
    return results


def findings(db, row):
    doc = runs.profile_document(db, row)
    rule_map = profiles.rules(doc)
    matched = attachment(db, row["code"])
    result = []
    for test in doc["scenarios"]:
        code = test["code"]
        evidence = matched.get(code, {})
        facts = {side: parse(item["body"]) for side, item in evidence.items()}
        left, right = facts.get("client"), facts.get("server")
        paired = linked(left, right)
        decisions = [evaluated(rule_map[control], paired, left["facts"] if left else {}, right["facts"] if right else {})
                     for control in test["controls"]]
        result.append({"specimen": code, "correlation": paired,
                       "evidence": {side: {"sequence": item["sequence"], "digest": item["digest"]} for side, item in evidence.items()},
                       "controls": decisions})
    return result


def summarise(items, streams):
    values = Counter(x["state"] for item in items for x in item["controls"])
    if values["fail"]:
        conclusion = "nonconforming"
    elif values["undetermined"] or not values["pass"] or not all(v["closed"] and not v["staged"] for v in streams.values()):
        conclusion = "inconclusive"
    else:
        conclusion = "conforming"
    return {"pass": values["pass"], "fail": values["fail"], "undetermined": values["undetermined"], "result": conclusion}


def freeze(db, person, at, raw, audit):
    need(person, "operator")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["operator"] != person.code:
        stop("operator", "只能提交本人登记的运行")
    if row["state"] == "frozen":
        return result(db, person, at, raw, audit)
    if row["state"] != "open" or at < row["opens"]:
        stop("run_state", "该运行不能归档")
    stream = runs.stream_status(db, row["code"])
    if at < row["submitted"] and not all(x["closed"] and not x["staged"] for x in stream.values()):
        stop("stream_pending", "尚有采端未确认完整，同时未到送审截止")
    items = findings(db, row)
    db.executemany("INSERT INTO findings VALUES(?,?,?)",
                   [(row["code"], item["specimen"], canonical(item)) for item in items])
    db.execute("UPDATE runs SET state='frozen',frozen=? WHERE code=?", (at, row["code"]))
    evidence = {"findings": hash_of(items), "summary": summarise(items, stream), "heads": {k: v["head"] for k, v in stream.items()}}
    audit.record(db, at, row["lab"], person.code, "run_frozen", row["code"], evidence)
    return result(db, person, at, raw, audit)


def frozen_items(db, run):
    rows = db.execute("SELECT payload FROM findings WHERE run=? ORDER BY specimen", (run,)).fetchall()
    return [parse(row["payload"]) for row in rows]


def result(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "frozen":
        stop("run_state", "尚未形成冻结的合规测试结论")
    items = frozen_items(db, row["code"])
    streams = runs.stream_status(db, row["code"])
    return {"run": row["code"], "profile": row["profile"], "digest": row["profile_digest"],
            "frozen": row["frozen"], "findings": items, "summary": summarise(items, streams),
            "coverage": {side: {"closed": value["closed"], "staged": value["staged"]} for side, value in streams.items()}}


def pending(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    expected = profiles.cases(runs.profile_document(db, row))
    available = attachment(db, row["code"])
    waiting = []
    for code in expected:
        known = sorted(available.get(code, {}))
        if len(known) < 2:
            waiting.append({"specimen": code, "sides_seen": known})
    return {"run": row["code"], "status": runs.phase(row, at), "streams": runs.stream_status(db, row["code"]),
            "missing": waiting}
