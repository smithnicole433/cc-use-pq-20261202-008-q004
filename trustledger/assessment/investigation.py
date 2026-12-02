"""隔离运行的审阅、证据保全和恢复交接。"""

from ..identity import need, peer
from ..intake import runs
from ..values import canonical, digest, hash_of, mac, option, parse, same, shape, stop, text

DISPOSITIONS = {"retain_isolation", "recommend_rerun"}


def inventory(db, run):
    incidents = db.execute(
        "SELECT id,side,sequence,kind,evidence,arrived FROM incidents WHERE run=? ORDER BY id", (run,),
    ).fetchall()
    streams = runs.stream_status(db, run)
    material = db.execute(
        "SELECT side,sequence,digest,state,arrived FROM segments WHERE run=? AND state!='accepted' ORDER BY side,sequence",
        (run,),
    ).fetchall()
    alternatives = db.execute(
        "SELECT side,sequence,digest,arrived FROM alternate_segments WHERE run=? ORDER BY side,sequence,digest", (run,),
    ).fetchall()
    return {"incidents": [dict(item) for item in incidents], "evidence": [dict(item) for item in material],
            "alternatives": [dict(item) for item in alternatives], "streams": streams}


def get(db, run):
    return db.execute("SELECT * FROM incident_decisions WHERE run=?", (run,)).fetchone()


def registered(db, person, row):
    registration = db.execute("SELECT opened FROM incidents_access WHERE run=? AND auditor=?",
                              (row["code"], person.code)).fetchone()
    if not registration:
        stop("review", "须先登记分叉核查")
    return registration["opened"]


def show(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    opened = registered(db, person, row)
    basis = inventory(db, row["code"])
    final = get(db, row["code"])
    decision = {"report": parse(final["basis"]), "signature": final["proof"]} if final else None
    return {"run": row["code"], "status": row["state"], "opened": opened, "basis": basis,
            "report": decision, "digest": hash_of(basis)}


def conclude(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run", "basis", "resolve", "explanation"))
    row = runs.scoped(db, person, raw["run"])
    opened = registered(db, person, row)
    if row["state"] != "held" or get(db, row["code"]):
        stop("review", "已不处于可作出隔离结论的阶段")
    action = option(raw["resolve"], DISPOSITIONS, "核查结论")
    reason = text(raw["explanation"], "核查依据")
    basis = hash_of(inventory(db, row["code"]))
    if digest(raw["basis"]) != basis:
        stop("investigation_changed", "核查所依据的证据已经变化")
    report = {"format": 1, "run": row["code"], "lab": row["lab"], "examiner": person.code,
              "opened": opened, "at": at, "profile": row["profile_digest"],
              "basis": basis, "resolve": action, "explanation": reason}
    signature = mac(audit.key, report, "incident-report")
    db.execute("INSERT INTO incident_decisions VALUES(?,?,?,?,?,?)",
               (row["code"], person.code, at, action, canonical(report), signature))
    audit.record(db, at, person.lab, person.code, "investigation_closed", row["code"],
                 {"result": action, "evidence": basis})
    return {"report": report, "signature": signature}


def verify(db, key, raw):
    shape(raw, ("report", "signature"))
    report = raw["report"]
    if not isinstance(report, dict) or not same(mac(key, report, "incident-report"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    row = get(db, report["run"])
    if not row or row["basis"] != canonical(report) or row["proof"] != raw["signature"]:
        return {"valid": False, "reason": "not_recorded"}
    if hash_of(inventory(db, row["run"])) != report["basis"]:
        return {"valid": False, "reason": "evidence"}
    return {"valid": True, "run": row["run"], "result": row["result"]}


def checked(db, key):
    for row in db.execute("SELECT * FROM incident_decisions ORDER BY run"):
        report = parse(row["basis"])
        scope = runs.get(db, row["run"])
        who = peer(db, row["examiner"])
        reg = db.execute("SELECT opened FROM incidents_access WHERE run=? AND auditor=?",
                         (row["run"], row["examiner"])).fetchone()
        if (not reg or who["lab"] != scope["lab"] or who["role"] != "auditor" or row["result"] != report["resolve"]
                or row["decided"] != report["at"] or reg["opened"] != report["opened"]
                or row["examiner"] != report["examiner"] or scope["profile_digest"] != report["profile"]
                or not verify(db, key, {"report": report, "signature": row["proof"]})["valid"]):
            yield {"category": "investigation", "record": row["run"], "cause": "basis"}
