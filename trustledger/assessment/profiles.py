"""定义可核对的通信安全项目和冻结合规测试口径。"""

from ..identity import need
from ..values import canonical, hash_of, ident, number, option, page, parse, shape, stop, text, unique, unavailable, vector

CONTROLS = {"version", "cipher", "peer-trust", "service-name", "application", "resumption"}
VALUES = {
    "version": {"tls12", "tls13"},
    "cipher": {"tls-aes128-gcm", "tls-aes256-gcm", "tls-chacha20", "tls-ecdhe-rsa-aes128"},
    "peer-trust": {"verified", "unverified", "not-checked"},
    "service-name": {"matched", "unmatched", "not-checked"},
    "application": {"h2", "h3", "http11", "none"},
    "resumption": {"fresh", "resumed"},
}


def control(raw):
    shape(raw, ("code", "field", "values"))
    code = ident(raw["code"], "控制项")
    field = option(raw["field"], CONTROLS, "安全字段")
    accepted = sorted(unique([option(value, VALUES[field], "允许值") for value in vector(raw["values"], 8)]))
    return {"code": code, "field": field, "values": accepted}


def scenario(raw, controls):
    shape(raw, ("code", "label", "controls"))
    code = ident(raw["code"], "场景")
    title = text(raw["label"], "场景名称")
    references = sorted(unique([ident(val, "控制项") for val in vector(raw["controls"], 24)]))
    if not set(references) <= controls:
        stop("control", "场景引用了未声明的控制项")
    return {"code": code, "label": title, "controls": references}


def normalise(raw):
    shape(raw, ("family", "revision", "label", "controls", "scenarios"))
    family = ident(raw["family"], "口径系列")
    revision = number(raw["revision"], "口径版本", 1, 999)
    label = text(raw["label"], "口径名")
    check = [control(entry) for entry in vector(raw["controls"], 24)]
    declared = set(unique([entry["code"] for entry in check]))
    cases = [scenario(entry, declared) for entry in vector(raw["scenarios"], 24)]
    unique([entry["code"] for entry in cases])
    used = {code for selected in cases for code in selected["controls"]}
    if declared != used:
        stop("control", "每项控制须覆盖至少一个场景")
    return {"family": family, "revision": revision, "label": label,
            "controls": sorted(check, key=lambda item: item["code"]),
            "scenarios": sorted(cases, key=lambda item: item["code"])}


def by_code(db, code):
    return db.execute("SELECT * FROM profiles WHERE code=?", (ident(code, "口径编号"),)).fetchone()


def freeze(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("profile", "document"))
    code, document = ident(raw["profile"]), normalise(raw["document"])
    if by_code(db, code):
        stop("profile_exists", "该口径编号已使用")
    query = "SELECT COALESCE(max(revision),0) FROM profiles WHERE owner=? AND family=?"
    latest = db.execute(query, (person.lab, document["family"])).fetchone()[0]
    if document["revision"] <= latest:
        stop("revision", "新口径版本应晚于同系列既有版本")
    proof = hash_of(document)
    db.execute(
        "INSERT INTO profiles(code,revision,owner,family,document,digest,created) VALUES(?,?,?,?,?,?,?)",
        (code, document["revision"], person.lab, document["family"], canonical(document), proof, at),
    )
    audit.record(db, at, person.lab, person.code, "profile_frozen", code,
                 {"family": document["family"], "revision": document["revision"], "digest": proof})
    return view(db, person, at, {"profile": code}, audit)


def retire(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("profile", "reason"))
    row = by_code(db, raw["profile"])
    if not row or row["owner"] != person.lab:
        unavailable()
    reason = text(raw["reason"])
    if row["retired"] is not None:
        return {"profile": row["code"], "changed": False}
    db.execute("UPDATE profiles SET retired=? WHERE code=?", (at, row["code"]))
    audit.record(db, at, row["owner"], person.code, "profile_retired", row["code"], {"reason": reason})
    return {"profile": row["code"], "changed": True}


def view(db, person, at, raw, audit):
    shape(raw, ("profile",))
    row = by_code(db, raw["profile"])
    if not row:
        unavailable()
    return {key: row[key] for key in ("code", "digest", "created", "retired", "owner")} | {"document": parse(row["document"])}


def catalogue(db, person, at, raw, audit):
    shape(raw, optional=("after", "limit", "family"))
    after, size = page(raw)
    conditions, params = ["code>?"], [after]
    if "family" in raw:
        conditions.append("family=?")
        params.append(ident(raw["family"], "系列"))
    rows = db.execute(
        f"""SELECT code,digest,owner,family,revision,retired FROM profiles WHERE {' AND '.join(conditions)}
            ORDER BY code LIMIT ?""", (*params, size + 1),
    ).fetchall()
    return {"items": [dict(item) for item in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}


def rules(document):
    return {entry["code"]: entry for entry in document["controls"]}


def cases(document):
    return {entry["code"]: entry for entry in document["scenarios"]}
