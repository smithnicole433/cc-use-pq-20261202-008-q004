"""把两家机构对同一组可比结论的认可固化为可核验的办理。"""

from ..identity import need
from ..intake import runs
from ..values import (
    canonical, digest, hash_of, ident, mac, number, option, page, parse, same, shape, stop, text, unavailable,
)
from . import comparison, statements

MAX_DECISION_WINDOW = 7 * 86_400


def lookup(db, code):
    return db.execute("SELECT * FROM recognitions WHERE code=?", (ident(code, "办理"),)).fetchone()


def applicable(record, at):
    if record["status"] == "offered" and at >= record["expires"]:
        return "expired"
    return record["status"]


def participants(record, person):
    if record is None or person.lab not in {record["from_lab"], record["to_lab"]}:
        unavailable()
    return record


def just_comparable(result):
    return any(row["state"] in {"agreed", "different_outcome"} for row in result["checks"])


def offer(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("recognition", "own", "partner", "expires"))
    code = ident(raw["recognition"], "互认办理")
    if lookup(db, code):
        stop("exists", "互认办理编号已使用")
    expires = number(raw["expires"], "受理截止", at + 1, at + MAX_DECISION_WINDOW)
    left, error_a = statements.external(db, audit.key, raw["own"])
    right, error_b = statements.external(db, audit.key, raw["partner"])
    if error_a or error_b or left["lab"] != person.lab or left["lab"] == right["lab"]:
        stop("proof_scope", "只能提交本实验室和独立实验室共享的结论")
    results = comparison.resolve(db, {"left": raw["own"], "right": raw["partner"]}, audit.key)
    if not results["eligible"] or not just_comparable(results):
        stop("comparable", "没有仍可互认的共同结论")
    fingerprint = hash_of(results)
    db.execute(
        """INSERT INTO recognitions(code,proposer,from_lab,to_lab,left_run,right_run,comparison,
                                    comparison_hash,created,expires,status)
           VALUES(?,?,?,?,?,?,?,?,?,?,'offered')""",
        (code, person.code, left["lab"], right["lab"], left["run"], right["run"], canonical(results), fingerprint, at, expires),
    )
    for lab in (left["lab"], right["lab"]):
        audit.record(db, at, lab, person.code, "recognition_offered", code,
                     {"comparison": fingerprint, "expires": expires})
    return describe(db, lookup(db, code), at)


def checkset(results):
    return {(x["case"], x["control"]): x for x in results["checks"] if x["state"] == "agreed"}


def select(raw, results):
    if not isinstance(raw, list) or not 1 <= len(raw) <= 24 * 24:
        stop("recognition_set", "应选至少一项双方结果一致的控制")
    accepted = checkset(results)
    found = set()
    for item in raw:
        shape(item, ("case", "control"))
        pair = ident(item["case"]), ident(item["control"])
        if pair in found or pair not in accepted:
            stop("recognition_set", "所选控制重复或无法互认")
        found.add(pair)
    return [accepted[key] for key in sorted(found)]


def decide(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("recognition", "comparison", "decision"), ("scope", "reason"))
    row = participants(lookup(db, raw["recognition"]), person)
    if row["to_lab"] != person.lab:
        unavailable()
    if applicable(row, at) != "offered":
        stop("recognition_state", "该互认办理已结束")
    if digest(raw["comparison"]) != row["comparison_hash"]:
        stop("comparison_changed", "请核对当时显示的对照摘要")
    action = option(raw["decision"], {"accept", "decline"}, "互认决定")
    if action == "decline":
        if "scope" in raw or "reason" not in raw:
            stop("fields", "退回需注明原因")
        chosen, message = [], text(raw["reason"], "退回原因")
    else:
        if "scope" not in raw or "reason" in raw:
            stop("fields", "接受需明确所选控制项")
        if withdrawn_sources(db, row):
            stop("source_withdrawn", "至少一方已撤回，不能完成当前办理")
        selected = parse(row["comparison"])
        chosen, message = select(raw["scope"], selected), None
    document = receipt(row, at, person.code, action, chosen, message)
    proof = mac(audit.key, document, "recognition")
    db.execute(
        """UPDATE recognitions SET status=?,reviewer=?,decided=?,reason=?,receipt=?,proof=? WHERE code=?""",
        (action, person.code, at, message, canonical(document), proof, row["code"]),
    )
    for lab in (row["from_lab"], row["to_lab"]):
        audit.record(db, at, lab, person.code, "recognition_decided", row["code"],
                     {"decision": action, "scope": len(chosen)})
    return describe(db, lookup(db, row["code"]), at)


def receipt(row, at, reviewer, action, scope, message):
    return {"format": 1, "recognition": row["code"], "decision": action,
            "from_lab": row["from_lab"], "to_lab": row["to_lab"], "reviewer": reviewer,
            "left": row["left_run"], "right": row["right_run"], "comparison": row["comparison_hash"],
            "scope": scope, "at": at, "reason": message}


def withdrawn_sources(db, row):
    return [code for code in (row["left_run"], row["right_run"]) if statements.withdrawal(db, code)]


def describe(db, row, at):
    selected = {name: row[name] for name in ("code", "from_lab", "to_lab", "created", "expires",
                                              "left_run", "right_run", "comparison_hash")}
    approval = {"receipt": parse(row["receipt"]), "signature": row["proof"]} if row["receipt"] else None
    return selected | {"state": applicable(row, at), "withdrawn_sources": withdrawn_sources(db, row),
                       "comparison": parse(row["comparison"]), "signed": approval}


def view(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("recognition",))
    row = participants(lookup(db, raw["recognition"]), person)
    return describe(db, row, at)


def list_items(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, optional=("after", "limit", "direction"))
    after, size = page(raw)
    direction = option(raw.get("direction", "all"), {"all", "provided", "received"}, "往来方向")
    if direction == "all":
        condition, args = "(from_lab=? OR to_lab=?)", (person.lab, person.lab)
    elif direction == "provided":
        condition, args = "from_lab=?", (person.lab,)
    else:
        condition, args = "to_lab=?", (person.lab,)
    rows = db.execute(f"SELECT * FROM recognitions WHERE {condition} AND code>? ORDER BY code LIMIT ?",
                      (*args, after, size + 1)).fetchall()
    return {"items": [{"code": row["code"], "left": row["left_run"], "right": row["right_run"],
                       "state": applicable(row, at), "eligible": not withdrawn_sources(db, row)} for row in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}


def verify(db, key, raw):
    shape(raw, ("receipt", "signature"))
    data = raw["receipt"]
    if not isinstance(data, dict) or not same(mac(key, data, "recognition"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    row = lookup(db, data["recognition"])
    if not row or row["receipt"] != canonical(data) or row["proof"] != raw["signature"]:
        return {"valid": False, "reason": "not_recorded"}
    stale = withdrawn_sources(db, row)
    return {"valid": True, "recognition": row["code"], "decision": row["status"],
            "eligible": not stale and row["status"] == "accept", "withdrawn_sources": stale,
            "scope_size": len(data["scope"])}
