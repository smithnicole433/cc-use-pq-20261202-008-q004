"""关联握手两侧证据并逐项解释通信安全结果，含联测的各跳与路径结论。"""

from collections import Counter

from ..identity import need
from ..intake import joints, runs
from ..values import canonical, hash_of, parse, shape, stop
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


def observation_for(db, run, side):
    return db.execute("SELECT * FROM observations WHERE run=? AND side=? ORDER BY specimen LIMIT 1",
                      (run, side)).fetchone()


def transit_pair(db, document, first, second, path=None):
    """核对一条转接两侧提交的实际转接摘要是否同一份。"""
    outgoing = joints.hop_sides(document, first)["server"]
    incoming = joints.hop_sides(document, second)["client"]
    left = observation_for(db, joints.side_run(document, outgoing), outgoing)
    right = observation_for(db, joints.side_run(document, incoming), incoming)
    if not left or not right:
        return {"transit": None, "state": "missing_transit", "hops": [first, second],
                "sides": [outgoing, incoming]}
    left_value = parse(left["body"]).get("transit")
    right_value = parse(right["body"]).get("transit")
    if not left_value or not right_value:
        state = "missing_transit"
    elif left_value != right_value:
        state = "different_transit"
    else:
        state = "paired"
    link = joints.link_code(document, path["code"] if path else None, first, second)
    return {"transit": link, "state": state, "hops": [first, second], "sides": [outgoing, incoming],
            "digest": left_value if state == "paired" else None,
            "values": {outgoing: left_value, incoming: right_value}}


def hop_state(value):
    if value["blocked"]:
        return "undetermined"
    if value["correlation"] != "paired":
        return "undetermined"
    if any(x["state"] == "fail" for x in value["controls"]):
        return "fail"
    if any(x["state"] == "undetermined" for x in value["controls"]):
        return "undetermined"
    return "pass"


def blocked_sides(db, document):
    result = {}
    for hop in document["hops"]:
        for role, side in joints.hop_sides(document, hop["code"]).items():
            origin = joints.side_run(document, side)
            rows = db.execute(
                "SELECT DISTINCT side FROM incidents WHERE run=? AND side=? AND kind='sequence_conflict'",
                (origin, side)).fetchall()
            if rows:
                result.setdefault(hop["code"], []).append(side)
    return result


def hop_evidence(db, document, hop):
    """某一跳的客户侧和服务侧观察，保留其来自哪一次运行。"""
    found = {}
    for role, side in joints.hop_sides(document, hop).items():
        origin = joints.side_run(document, side)
        row = observation_for(db, origin, side)
        if row:
            found[role] = {"run": origin, "side": side, "row": row}
    return found


def hops_seen(db, document, side):
    """本侧观察已落到证据流中，才算本跳具备该侧证据。"""
    origin = joints.side_run(document, side)
    row = observation_for(db, origin, side)
    return row is not None


def hop_controls(evidence, rule_map, tests):
    facts = {role: parse(item["row"]["body"]) for role, item in evidence.items()}
    paired = linked(facts.get("client"), facts.get("server"))
    decisions = [evaluated(rule_map[control], paired, facts.get("client", {}).get("facts", {}),
                          facts.get("server", {}).get("facts", {}))
                for control in tests]
    return paired, facts, decisions


def hop_result(db, document, hop, rule_map, tests, blocked):
    evidence = hop_evidence(db, document, hop)
    paired, _, decisions = hop_controls(evidence, rule_map, tests)
    carried = joints.carried_run(document, hop)
    return {"kind": "hop", "hop": hop, "label": joints.hop_label(document, hop),
            "required": joints.hop_required(document, hop),
            "carried_from": carried, "correlation": paired, "blocked": blocked.get(hop, []),
            "evidence": {role: {"run": item["run"], "side": item["side"],
                                "sequence": item["row"]["sequence"], "digest": item["row"]["digest"]}
                         for role, item in evidence.items()},
            "controls": decisions}


def path_result(document, path, hops, transit_states):
    missing = [hop for hop in path["hops"]
               if hop not in hops or hops[hop]["correlation"] == "missing_side"]
    broken = [hop for hop in path["hops"] if hop in hops and hop not in missing
              and hops[hop]["correlation"] != "paired"]
    blocked = [hop for hop in path["hops"] if hops.get(hop, {}).get("blocked")]
    pairs = [list(pair) for pair in zip(path["hops"], path["hops"][1:])]
    unverified = [item for item in transit_states if item["state"] != "paired" and item["hops"] in pairs]
    verified = [item for item in transit_states if item["state"] == "paired" and item["hops"] in pairs]
    controls = {}
    reasons = []
    for hop in missing:
        reasons.append({"reason": "missing_hop", "hop": hop})
    for hop in blocked:
        reasons.append({"reason": "signature_conflict", "hop": hop, "sides": hops[hop]["blocked"]})
    for hop in path["hops"]:
        if hop in hops and hop not in missing and hops[hop]["correlation"] != "paired":
            reasons.append({"reason": "hop_unpaired", "hop": hop, "correlation": hops[hop]["correlation"]})
    for item in unverified:
        later = item["hops"][-1]
        if later in hops and hops[later].get("carried_from"):
            reasons.append({"reason": "transit_changed", "transit": item["transit"],
                            "hops": item["hops"], "carried": hops[later]["carried_from"]})
        else:
            reasons.append({"reason": "transit_unverified", "transit": item["transit"],
                            "hops": item["hops"]})
    for control in sorted({x["control"] for hop in path["hops"] if hop in hops for x in hops[hop]["controls"]}):
        conditions = [next(x for x in hops[hop]["controls"] if x["control"] == control)
                      for hop in path["hops"] if hop in hops]
        if missing or blocked or unverified or broken:
            state, why = "undetermined", "path_incomplete"
        elif any(x["state"] == "fail" for x in conditions):
            state, why = "fail", "outside_profile"
        elif any(x["state"] == "undetermined" for x in conditions):
            state, why = "undetermined", "missing_evidence"
        else:
            state, why = "pass", "confirmed"
        controls[control] = {"control": control, "state": state, "reason": why}
    if missing:
        state, why = "undetermined", "missing_hop"
    elif blocked:
        state, why = "undetermined", "signature_conflict"
    elif unverified or broken:
        state, why = "undetermined", "transit_unverified"
    elif any(x["state"] == "fail" for x in controls.values()):
        state, why = "fail", "outside_profile"
    elif any(x["state"] == "undetermined" for x in controls.values()):
        state, why = "undetermined", "missing_evidence"
    else:
        state, why = "pass", "confirmed"
    stale_transit = {name for item in unverified for name in item["hops"]}
    retained = [hop for hop in path["hops"] if hop in hops and not hops[hop]["blocked"]
                and hops[hop]["correlation"] == "paired"
                and all(x["state"] == "pass" for x in hops[hop]["controls"])
                and not (hops[hop].get("carried_from") and hop in stale_transit)]
    return {"kind": "path", "path": path["code"], "label": path["label"],
            "hops": path["hops"], "state": state, "reason": why, "reasons": reasons,
            "missing_hops": missing, "unverified_transits": [item["transit"] for item in unverified],
            "unverified_connections": [{"transit": item["transit"], "hops": item["hops"],
                                        "state": item["state"], "sides": item["sides"]}
                                       for item in unverified],
            "retained_hops": retained, "retained_transits": [item["transit"] for item in verified],
            "controls": [controls[name] for name in sorted(controls)]}


def joint_findings(db, row):
    """按跳解释联测结果：每个跳只采信它自己的两侧观察，路径结论另行汇总。"""
    document = joints.stored(db, row["code"])
    doc = runs.profile_document(db, row)
    rule_map = profiles.rules(doc)
    tests = sorted({control for test in doc["scenarios"] for control in test["controls"]})
    blocked = blocked_sides(db, document)
    hops = {hop["code"]: hop_result(db, document, hop["code"], rule_map, tests, blocked)
            for hop in document["hops"]}
    for code, value in hops.items():
        value["state"] = hop_state(value)
    transits = [transit_pair(db, document, first, second, path)
                for path in document["paths"]
                for first, second in zip(path["hops"], path["hops"][1:])]
    for item in hops.values():
        item["transits"] = [{"transit": x["transit"], "hops": x["hops"], "state": x["state"]}
                            for x in transits if item["hop"] in x["hops"]]
    results = [hops[hop["code"]] for hop in document["hops"]] + \
              [path_result(document, path, hops, transits) for path in document["paths"]]
    return results


def per_test(row, test, rule_map, matched):
    code = test["code"]
    evidence = matched.get(code, {})
    facts = {side: parse(item["body"]) for side, item in evidence.items()}
    left, right = facts.get("client"), facts.get("server")
    paired = linked(left, right)
    decisions = [evaluated(rule_map[control], paired, left["facts"] if left else {}, right["facts"] if right else {})
                 for control in test["controls"]]
    return {"specimen": code, "correlation": paired,
            "evidence": {side: {"sequence": item["sequence"], "digest": item["digest"]} for side, item in evidence.items()},
            "controls": decisions}


def findings(db, row):
    document = joints.stored(db, row["code"])
    doc = runs.profile_document(db, row)
    if document is not None:
        return joint_findings(db, row)
    rule_map = profiles.rules(doc)
    matched = attachment(db, row["code"])
    return [per_test(row, test, rule_map, matched) for test in doc["scenarios"]]


def counted(items):
    """只统计逐跳或逐场景的控制结论，路径结论不重复计入。"""
    return Counter(x["state"] for item in items if item.get("kind") in {None, "hop", "case"}
                   for x in item["controls"])


def summarise(items, streams):
    paths = [item for item in items if item.get("kind") == "path"]
    values = counted(items)
    if paths:
        path_values = Counter(x["state"] for item in paths for x in item["controls"])
        complete = all(v["closed"] and not v["staged"] for v in streams.values())
        if path_values["fail"]:
            conclusion = "nonconforming"
        elif path_values["undetermined"] or not path_values["pass"] or not complete:
            conclusion = "inconclusive"
        else:
            conclusion = "conforming"
        return {"pass": values["pass"], "fail": values["fail"], "undetermined": values["undetermined"],
                "result": conclusion, "paths": {"pass": path_values["pass"], "fail": path_values["fail"],
                                                "undetermined": path_values["undetermined"]}}
    if values["fail"]:
        conclusion = "nonconforming"
    elif values["undetermined"] or not values["pass"] or not all(v["closed"] and not v["staged"] for v in streams.values()):
        conclusion = "inconclusive"
    else:
        conclusion = "conforming"
    return {"pass": values["pass"], "fail": values["fail"], "undetermined": values["undetermined"], "result": conclusion}


def item_key(item):
    if item.get("kind") == "path":
        return "path-" + item["path"]
    if item.get("kind") == "hop":
        return "hop-" + item["hop"]
    return item["specimen"]


def freeze(db, person, at, raw, audit):
    need(person, "operator")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["operator"] != person.code:
        stop("operator", "只能提交本人登记的运行")
    if row["state"] == "frozen":
        return result(db, person, at, raw, audit)
    joint = joints.stored(db, row["code"])
    quarantined = row["state"] == "held" and joint is not None \
        and (row["hold_reason"] or "").startswith("evidence_")
    if not quarantined and (row["state"] != "open" or at < row["opens"]):
        stop("run_state", "该运行不能归档")
    stream = runs.stream_status(db, row["code"])
    if not quarantined and at < row["submitted"] and not all(
            x["closed"] and not x["staged"] for x in stream.values()):
        stop("stream_pending", "尚有采端未确认完整，同时未到送审截止")
    items = findings(db, row)
    db.executemany("INSERT INTO findings VALUES(?,?,?)",
                   [(row["code"], item_key(item), canonical(item)) for item in items])
    db.execute("UPDATE runs SET state='frozen',frozen=? WHERE code=?", (at, row["code"]))
    evidence = {"findings": hash_of(items), "summary": summarise(items, stream),
                "heads": {k: v["head"] for k, v in stream.items()}}
    audit.record(db, at, row["lab"], person.code, "run_frozen", row["code"], evidence)
    return result(db, person, at, raw, audit)


def frozen_items(db, run):
    rows = db.execute("SELECT payload FROM findings WHERE run=? ORDER BY specimen", (run,)).fetchall()
    return [parse(row["payload"]) for row in rows]


def explain(items):
    paths = [item for item in items if item.get("kind") == "path"]
    return [{"path": item["path"], "state": item["state"], "reason": item["reason"],
             "missing_hops": item["missing_hops"],
             "unverified_transits": item["unverified_transits"],
             "unverified_connections": item["unverified_connections"],
             "retained_hops": item["retained_hops"],
             "retained_transits": item["retained_transits"],
             "details": item["reasons"]} for item in paths]


def result(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "frozen":
        stop("run_state", "尚未形成冻结的合规测试结论")
    items = frozen_items(db, row["code"])
    streams = runs.stream_status(db, row["code"])
    answer = {"run": row["code"], "profile": row["profile"], "digest": row["profile_digest"],
              "frozen": row["frozen"], "findings": items, "summary": summarise(items, streams),
              "coverage": {side: {"closed": value["closed"], "staged": value["staged"]}
                           for side, value in streams.items()}}
    document = joints.stored(db, row["code"])
    if document is not None:
        answer |= {"joint": joints.digest_of(document), "paths": explain(items)}
    return answer


def joint_pending(db, row, document, at):
    waiting = []
    for hop in document["hops"]:
        sides = joints.hop_sides(document, hop["code"])
        present = [role for role, side in sides.items()
                   if hops_seen(db, document, side)]
        if len(present) < 2:
            owners = {role: joints.side_run(document, sides[role]) for role in sides
                      if role not in present}
            waiting.append({"hop": hop["code"], "sides_seen": sorted(present), "carried_from": owners})
    return {"run": row["code"], "status": runs.phase(row, at), "streams": runs.stream_status(db, row["code"]),
            "missing": waiting, "hops": [hop["code"] for hop in document["hops"]]}


def pending(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    document = joints.stored(db, row["code"])
    if document is not None:
        return joint_pending(db, row, document, at)
    expected = profiles.cases(runs.profile_document(db, row))
    available = attachment(db, row["code"])
    waiting = []
    for code in expected:
        known = sorted(available.get(code, {}))
        if len(known) < 2:
            waiting.append({"specimen": code, "sides_seen": known})
    return {"run": row["code"], "status": runs.phase(row, at), "streams": runs.stream_status(db, row["code"]),
            "missing": waiting}
