"""冻结测试计划、采集窗口、采端代次和运行范围。"""

import secrets

from ..assessment import profiles
from ..identity import need, peer
from ..values import ZERO, ident, number, option, page, parse, shape, stop, text, unavailable

MAX_DURATION = 86_400
SUBMISSION_GRACE = 600


def get(db, code):
    return db.execute("SELECT * FROM runs WHERE code=?", (ident(code, "运行"),)).fetchone()


def scoped(db, person, code):
    row = get(db, code)
    if not row or row["lab"] != person.lab:
        unavailable()
    if person.role == "sensor" and person.code not in (row["client"], row["server"]):
        unavailable()
    return row


def selected_sensor(db, lab, code, side):
    other = peer(db, code)
    if not other or other["lab"] != lab or other["role"] != "sensor" or not other["active"] or other["side"] != side:
        stop("sensor", "须选择本实验室相应侧别的已登记采端")
    return other


def start(db, person, at, raw, audit):
    need(person, "operator")
    shape(raw, ("run", "profile", "title", "client", "server", "opens", "ends"))
    code = ident(raw["run"], "运行")
    selected = profiles.by_code(db, raw["profile"])
    if not selected or selected["retired"] is not None:
        stop("profile", "只能为尚未退役的口径创建新运行")
    if get(db, code):
        stop("run_exists", "已有该编号的运行")
    client = selected_sensor(db, person.lab, raw["client"], "client")
    server = selected_sensor(db, person.lab, raw["server"], "server")
    opens = number(raw["opens"], "采集开始", at, at + MAX_DURATION)
    ends = number(raw["ends"], "采集结束", opens + 1, opens + MAX_DURATION)
    cutoff = ends + SUBMISSION_GRACE
    label = text(raw["title"], "运行名")
    challenge = secrets.token_hex(32)
    db.execute(
        """INSERT INTO runs(code,lab,operator,profile,profile_digest,title,client,client_epoch,server,server_epoch,
                            opens,ends,submitted,state,challenge)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?)""",
        (code, person.lab, person.code, selected["code"], selected["digest"], label,
         client["code"], client["epoch"], server["code"], server["epoch"], opens, ends, cutoff, challenge),
    )
    db.executemany("INSERT INTO streams(run,side,head) VALUES(?,?,?)", ((code, name, ZERO) for name in ("client","server")))
    audit.record(db, at, person.lab, person.code, "run_started", code,
                 {"profile": selected["code"], "opens": opens, "ends": ends, "cutoff": cutoff})
    return view(db, person, at, {"run": code}, audit)


def phase(row, at):
    if row["state"] == "open" and at >= row["submitted"]:
        return "awaiting_freeze"
    return row["state"]


def stream_status(db, run):
    found = db.execute(
        """SELECT s.*, (SELECT count(*) FROM segments e WHERE e.run=s.run AND e.side=s.side AND e.state='staged') AS staged
           FROM streams s WHERE s.run=? ORDER BY s.side""", (run,),
    ).fetchall()
    return {row["side"]: {"next": row["next"], "head": row["head"], "closed": bool(row["closed"]),
                           "staged": row["staged"]} for row in found}


def view(db, person, at, raw, audit):
    shape(raw, ("run",))
    row = scoped(db, person, raw["run"])
    retained = ("code", "lab", "profile", "profile_digest", "title", "opens", "ends", "submitted", "frozen", "hold_reason")
    answer = {name: row[name] for name in retained}
    status = stream_status(db, row["code"])
    if person.role == "sensor":
        status = {person.side: status[person.side]}
    else:
        answer |= {"client": row["client"], "client_epoch": row["client_epoch"],
                   "server": row["server"], "server_epoch": row["server_epoch"]}
    return answer | {"status": phase(row, at), "streams": status, "challenge": row["challenge"]}


def list_runs(db, person, at, raw, audit):
    shape(raw, optional=("after", "limit", "status", "profile"))
    after, size = page(raw)
    expressions, args = ["lab=?", "code>?"], [person.lab, after]
    if person.role == "sensor":
        expressions.append("(client=? OR server=?)")
        args.extend((person.code, person.code))
    if "status" in raw:
        wanted = option(raw["status"], {"open", "awaiting_freeze", "held", "frozen", "cancelled"}, "阶段")
        if wanted in {"open", "awaiting_freeze"}:
            terms = ">" if wanted == "open" else "<="
            expressions.append(f"state='open' AND submitted{terms}?")
            args.append(at)
        else:
            expressions.append("state=?")
            args.append(wanted)
    if "profile" in raw:
        expressions.append("profile=?")
        args.append(ident(raw["profile"]))
    where = " AND ".join(expressions)
    rows = db.execute(f"SELECT * FROM runs WHERE {where} ORDER BY code LIMIT ?", (*args, size + 1)).fetchall()
    return {"items": [{"code": row["code"], "profile": row["profile"], "title": row["title"], "status": phase(row, at)}
                      for row in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}


def hold(db, row, at, who, reason, audit):
    if row["state"] != "open":
        return False
    db.execute("UPDATE runs SET state='held',hold_reason=? WHERE code=?", (reason, row["code"]))
    audit.record(db, at, row["lab"], who, "run_held", row["code"], {"reason": reason})
    return True


def invalidate_sensor(db, code, at, audit):
    rows = db.execute("SELECT * FROM runs WHERE state='open' AND (client=? OR server=?) ORDER BY code", (code, code)).fetchall()
    return [row["code"] for row in rows if hold(db, row, at, "registry", "collector_changed", audit)]


def cancel(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run", "reason"))
    row = scoped(db, person, raw["run"])
    why = text(raw["reason"])
    if row["state"] == "frozen":
        stop("run_frozen", "已归档运行应使用撤回结论流程")
    if row["state"] != "cancelled":
        db.execute("UPDATE runs SET state='cancelled',hold_reason=? WHERE code=?", (why, row["code"]))
        audit.record(db, at, person.lab, person.code, "run_cancelled", row["code"], {"reason": why})
    return {"run": row["code"], "status": "cancelled"}


def profile_document(db, row):
    pinned = profiles.by_code(db, row["profile"])
    if pinned["digest"] != row["profile_digest"]:
        stop("profile_integrity", "运行所用口径完整性无法核对")
    return parse(pinned["document"])
