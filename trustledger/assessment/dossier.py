"""按实验室签出冻结结论目录和特定运行的审阅证据包。"""

from ..identity import need
from ..intake import joints, runs
from ..values import MAX_COUNTER, digest, hash_of, ident, mac, number, parse, same, shape, stop
from . import evaluate, statements

MAX_ENTRIES = 120


def index_data(db, lab, first, last):
    rows = db.execute(
        """SELECT * FROM attestations WHERE lab=? AND sequence>? AND sequence<=? ORDER BY sequence LIMIT ?""",
        (lab, first, last, MAX_ENTRIES + 1),
    ).fetchall()
    if len(rows) > MAX_ENTRIES:
        stop("capacity", "该证据目录过大，请缩窄范围")
    return [
        {"sequence": row["sequence"], "run": row["run"], "at": row["signed_at"],
         "digest": hash_of(statements.pull(row)), "summary": parse(row["payload"])["summary"]}
        for row in rows
    ]


def catalogue(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, optional=("after", "through"))
    last = db.execute("SELECT COALESCE(max(sequence),0) FROM attestations").fetchone()[0]
    first = number(raw.get("after", 0), "起点", 0, last)
    last = number(raw.get("through", last), "水位", first, last)
    result = {"format": 1, "lab": person.lab, "after": first, "through": last, "at": at,
              "entries": index_data(db, person.lab, first, last)}
    proof = mac(audit.key, result, "dossier-catalogue")
    return {"catalogue": result, "signature": proof}


def catalogue_check(db, key, raw):
    shape(raw, ("catalogue", "signature"))
    document = shape(raw["catalogue"], ("format", "lab", "after", "through", "at", "entries"))
    if not same(mac(key, document, "dossier-catalogue"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    first = number(document["after"], "起点", 0, MAX_COUNTER)
    last = number(document["through"], "水位", first, MAX_COUNTER)
    if last and not db.execute("SELECT 1 FROM attestations WHERE sequence=?", (last,)).fetchone():
        return {"valid": False, "reason": "watermark"}
    rows = index_data(db, ident(document["lab"]), first, last)
    if rows != document["entries"]:
        return {"valid": False, "reason": "entries"}
    return {"valid": True, "lab": document["lab"], "count": len(rows)}


def dossier_data(db, row, with_statement):
    findings = evaluate.frozen_items(db, row["code"])
    stream = statements.coverage(db, row["code"])
    published = statements.row_for(db, row["code"])
    return {
        "format": 1, "lab": row["lab"], "run": row["code"], "frozen": row["frozen"],
        "profile": row["profile"], "profile_digest": row["profile_digest"],
        "collection": stream, "findings": findings, "summary": evaluate.summarise(findings, stream),
        "joint": joints.stored(db, row["code"])["code"] if joints.stored(db, row["code"]) else None,
        "paths": evaluate.explain(findings) if joints.stored(db, row["code"]) else None,
        "statement_digest": hash_of(statements.pull(published)) if with_statement and published else None,
    }


def detail(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "frozen":
        stop("run_state", "只能导出已经冻结的运行审阅包")
    document = dossier_data(db, row, True)
    return {"dossier": document, "signature": mac(audit.key, document, "dossier-detail")}


def dossier_check(db, key, raw):
    shape(raw, ("dossier", "signature"))
    value = shape(raw["dossier"], ("format", "lab", "run", "frozen", "profile", "profile_digest",
                                 "collection", "findings", "summary", "statement_digest",
                                 "joint", "paths"))
    if not same(mac(key, value, "dossier-detail"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    row = runs.get(db, value["run"])
    if not row or row["state"] != "frozen" or dossier_data(db, row, value["statement_digest"] is not None) != value:
        return {"valid": False, "reason": "finding"}
    return {"valid": True, "run": row["code"], "scenarios": len(value["findings"])}
