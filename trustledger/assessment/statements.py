"""独立审阅人签发可核对的互认结论并保留撤回历史。"""

from ..identity import need
from ..intake import joints, runs
from ..values import MAX_COUNTER, canonical, digest, hash_of, ident, mac, number, parse, same, shape, stop, text, unavailable
from . import evaluate, profiles


def row_for(db, run):
    return db.execute("SELECT * FROM attestations WHERE run=?", (ident(run, "运行"),)).fetchone()


def pull(row):
    return {"statement": parse(row["payload"]), "signature": row["proof"]}


def coverage(db, run):
    return {side: {k: status[k] for k in ("closed", "staged", "head")}
            for side, status in runs.stream_status(db, run).items()}


def verdicts(doc, findings):
    controls = profiles.rules(doc)
    values = []
    for finding in findings:
        scope = finding.get("hop") or finding.get("path") or finding["specimen"]
        for judgement in finding["controls"]:
            control = judgement["control"]
            values.append({"case": scope, "control": control, "rule": hash_of(controls[control]),
                           "state": judgement["state"], "reason": judgement["reason"]})
    return values


def payload(db, run, reviewer, number, at):
    doc = runs.profile_document(db, run)
    entries = evaluate.frozen_items(db, run["code"])
    measures = verdicts(doc, entries)
    waves = coverage(db, run["code"])
    return {"format": 1, "sequence": number, "lab": run["lab"], "run": run["code"],
            "profile": run["profile"], "profile_digest": run["profile_digest"], "family": doc["family"],
            "revision": doc["revision"], "reviewer": reviewer, "signed_at": at,
            "summary": evaluate.summarise(entries, waves), "streams_complete": all(
                row["closed"] and not row["staged"] for row in waves.values()
            ), "findings_digest": hash_of(entries), "coverage_digest": hash_of(waves), "checks": measures,
            "joint": bool(joints.stored(db, run["code"])),
            "paths": evaluate.explain(entries) if joints.stored(db, run["code"]) else None}


def issue(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run", "findings_digest"))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "frozen" or person.code == row["operator"]:
        stop("independence", "须由独立审阅人核对已冻结的材料")
    expected = digest(raw["findings_digest"])
    old = row_for(db, row["code"])
    if expected != hash_of(evaluate.frozen_items(db, row["code"])):
        stop("findings_changed", "审阅时的结论摘要与冻结数据不一致")
    if old:
        return pull(old)
    number = db.execute("SELECT COALESCE(max(sequence),0)+1 FROM attestations").fetchone()[0]
    value = payload(db, row, person.code, number, at)
    proof = mac(audit.key, value, "statement")
    db.execute("INSERT INTO attestations VALUES(?,?,?,?,?,?,?)",
               (row["code"], row["lab"], person.code, number, at, canonical(value), proof))
    audit.record(db, at, row["lab"], person.code, "statement_signed", row["code"],
                 {"sequence": number, "summary": value["summary"], "findings": expected})
    return pull(row_for(db, row["code"]))


def external(db, key, raw):
    shape(raw, ("statement", "signature"))
    document = raw["statement"]
    if not isinstance(document, dict) or not same(mac(key, document, "statement"), raw["signature"]):
        return None, "signature"
    row = row_for(db, document["run"])
    if not row or row["payload"] != canonical(document) or row["proof"] != raw["signature"]:
        return None, "not_recorded"
    return row, None


def withdrawal(db, run):
    return db.execute("SELECT * FROM withdrawals WHERE run=?", (run,)).fetchone()


def verify(db, key, raw):
    row, invalid = external(db, key, raw)
    if invalid:
        return {"valid": False, "reason": invalid}
    change = withdrawal(db, row["run"])
    return {"valid": True, "sequence": row["sequence"], "run": row["run"], "status": "withdrawn" if change else "current",
            "withdrawn_at": change["at"] if change else None}


def withdraw(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run", "reason"))
    run = runs.scoped(db, person, raw["run"])
    row = row_for(db, run["code"])
    if not row:
        unavailable()
    cause = text(raw["reason"])
    old = withdrawal(db, row["run"])
    if not old:
        db.execute("INSERT INTO withdrawals VALUES(?,?,?,?)", (row["run"], at, person.code, cause))
        audit.record(db, at, row["lab"], person.code, "statement_withdrawn", row["run"], {"reason": cause})
    return {"run": row["run"], "changed": old is None, "status": "withdrawn",
            "reason": old["cause"] if old else cause}


def view(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    scope = runs.scoped(db, person, raw["run"])
    row = row_for(db, scope["code"])
    if not row:
        unavailable()
    return pull(row)


def index(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, optional=("after", "limit", "current"))
    start = number(raw.get("after", 0), "游标", 0, MAX_COUNTER)
    size = number(raw.get("limit", 25), "页长", 1, 70)
    current = raw.get("current", False)
    if type(current) is not bool:
        stop("choice", "筛选项需要布尔值")
    values = db.execute(
        """SELECT a.*,w.at AS withdrawn FROM attestations a LEFT JOIN withdrawals w ON w.run=a.run
           WHERE a.lab=? AND a.sequence>? AND (?=0 OR w.at IS NULL) ORDER BY a.sequence LIMIT ?""",
        (person.lab, start, int(current), size + 1),
    ).fetchall()
    rows = [{key: row[key] for key in ("run", "reviewer", "sequence", "signed_at", "withdrawn")} |
            {"summary": parse(row["payload"])["summary"]} for row in values[:size]]
    return {"items": rows, "next": rows[-1]["sequence"] if len(values) > size else None}
