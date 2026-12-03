"""验证、暂存并顺序接纳采端片段，保留证据分叉。"""

from ..assessment.profiles import cases
from ..identity import need
from ..values import canonical, hash_of, number, parse, shape, stop, unavailable
from . import joints, messages, runs

MAX_AHEAD = 12
FORKS = {"sequence_conflict", "predecessor", "after_final", "specimen_repeated", "time_order"}


def stream(db, run, side):
    return db.execute("SELECT * FROM streams WHERE run=? AND side=?", (run, side)).fetchone()


def stored(db, run, side, number):
    return db.execute("SELECT * FROM segments WHERE run=? AND side=? AND sequence=?", (run, side, number)).fetchone()


def sensor_for(db, row, side):
    document = joints.stored(db, row["code"])
    if document is not None:
        return joints.by_side(document)[side]["sensor"]
    return row[side]


def assigned(db, row, person, side, epoch):
    document = joints.stored(db, row["code"])
    if document is None:
        return (person.side == side and person.code == row[side]
                and person.epoch == row[side + "_epoch"] == epoch)
    chosen = joints.side_for_sensor(document, person)
    return chosen["side"] == side and chosen["epoch"] == epoch and person.epoch == epoch


def joint_observation(db, row, side, item):
    """网关两侧各自的观察须携带同一次转接的摘要，平台才能核对对应关系。"""
    document = joints.stored(db, row["code"])
    if document is None:
        if side not in ("client", "server"):
            stop("joint", "未声明联测的运行只有客户侧和服务侧两条流")
        if "transit" in item:
            stop("segment", "未声明联测的运行不接受转接摘要")
        return
    if side not in joints.by_side(document):
        stop("joint", "观察侧未在联测声明中登记")
    if joints.adjacent_transits(document, side) and "transit" not in item:
        stop("segment", "承担转接的观察侧须提交转接摘要")
    if not joints.adjacent_transits(document, side) and "transit" in item:
        stop("segment", "只有承担转接的观察侧才提交转接摘要")


def incident(db, at, row, side, sequence, kind, evidence, audit):
    args = (row["code"], side, sequence, kind, evidence, at)
    record = db.execute(
        "INSERT OR IGNORE INTO incidents(run,side,sequence,kind,evidence,arrived) VALUES(?,?,?,?,?,?)", args,
    )
    if record.rowcount:
        audit.record(db, at, row["lab"], sensor_for(db, row, side), "stream_incident", row["code"],
                     {"side": side, "sequence": sequence, "kind": kind, "evidence": evidence})
    if kind in FORKS:
        runs.hold(db, row, at, sensor_for(db, row, side), "evidence_" + kind, audit)


def ingest(db, person, at, raw, audit):
    need(person, "sensor")
    raw = messages.parse_bundle(raw)
    meta = raw["body"]
    row = runs.scoped(db, person, meta["run"])
    side, sequence = meta["side"], meta["sequence"]
    if not assigned(db, row, person, side, meta["epoch"]) or meta["sensor"] != person.code:
        unavailable()
    key = db.execute("SELECT key FROM principals WHERE code=?", (person.code,)).fetchone()[0]
    owner = sensor_for(db, row, side)
    if not messages.verify(key, raw) or meta["challenge"] != row["challenge"]:
        stop("evidence_proof", "送审片段未通过来源核对")
    proof = hash_of(raw)
    existing = stored(db, row["code"], side, sequence)
    if existing and existing["digest"] == proof:
        return pulse(db, row, side, "duplicate")
    if row["state"] != "open" or not row["opens"] <= at < row["submitted"]:
        stop("collection_closed", "该运行当前不接收新片段")
    time = messages.stamp(meta)
    if time > at or time < row["opens"] or (
        time > row["ends"] if "final" in meta else time >= row["ends"]
    ):
        stop("capture_window", "观测或结束标记不在该次采集窗口")
    if "observation" in meta:
        joint_observation(db, row, side, meta["observation"])
        known = cases(runs.profile_document(db, row))
        if meta["observation"]["specimen"] not in known:
            stop("specimen", "该运行未计划此场景")
    state = stream(db, row["code"], side)
    if existing:
        db.execute("INSERT OR IGNORE INTO alternate_segments VALUES(?,?,?,?,?,?,?)",
                   (row["code"], side, sequence, proof, canonical(meta), raw["proof"], at))
        incident(db, at, row, side, sequence, "sequence_conflict", proof, audit)
        return pulse(db, row, side, "quarantined")
    if sequence > state["next"] + MAX_AHEAD:
        stop("reorder_limit", "序段过远，请先补交较早片段")
    if state["closed"]:
        incident(db, at, row, side, sequence, "after_final", proof, audit)
        return pulse(db, row, side, "quarantined")
    db.execute("INSERT INTO segments VALUES(?,?,?,'staged',?,?,?,?)",
               (row["code"], side, sequence, canonical(meta), raw["proof"], proof, at))
    affected = promote(db, row, side, at, audit)
    return pulse(db, row, side, affected)


def pulse(db, row, side, response):
    state = stream(db, row["code"], side)
    current = runs.get(db, row["code"])
    return {"run": row["code"], "side": side, "result": response, "next": state["next"],
            "head": state["head"], "closed": bool(state["closed"]), "status": current["state"]}


def promote(db, row, side, at, audit):
    progressed = False
    while True:
        state = stream(db, row["code"], side)
        packet = stored(db, row["code"], side, state["next"])
        if not packet:
            return "accepted" if progressed else "staged"
        meta = parse(packet["body"])
        selected = reason(db, row["code"], side, state, meta)
        if selected:
            db.execute("UPDATE segments SET state='quarantined' WHERE run=? AND side=? AND sequence=?",
                       (row["code"], side, packet["sequence"]))
            incident(db, at, row, side, packet["sequence"], selected, packet["digest"], audit)
            return "quarantined"
        accept(db, row, side, state, packet, meta, at, audit)
        progressed = True
        if "final" in meta:
            beyond = db.execute(
                "SELECT * FROM segments WHERE run=? AND side=? AND state='staged' ORDER BY sequence",
                (row["code"], side),
            ).fetchall()
            if beyond:
                for wrong in beyond:
                    db.execute("UPDATE segments SET state='quarantined' WHERE run=? AND side=? AND sequence=?",
                               (row["code"], side, wrong["sequence"]))
                    incident(db, at, runs.get(db, row["code"]), side, wrong["sequence"], "after_final", wrong["digest"], audit)
                return "quarantined"
            return "accepted"


def reason(db, run, side, state, meta):
    if state["closed"]:
        return "after_final"
    if meta["previous"] != state["head"]:
        return "predecessor"
    if state["last_at"] is not None and messages.stamp(meta) < state["last_at"]:
        return "time_order"
    if "observation" in meta and db.execute(
        "SELECT 1 FROM observations WHERE run=? AND side=? AND specimen=?",
        (run, side, meta["observation"]["specimen"]),
    ).fetchone():
        return "specimen_repeated"
    return None


def accept(db, run, side, state, packet, meta, at, audit):
    code, counter = run["code"], packet["sequence"]
    final = "final" in meta
    if not final:
        item = meta["observation"]
        db.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?,?)",
                   (code, side, item["specimen"], item["connection"], item["at"], counter,
                    canonical(item), hash_of(item)))
    db.execute("UPDATE segments SET state='accepted' WHERE run=? AND side=? AND sequence=?", (code, side, counter))
    db.execute("UPDATE streams SET next=?,head=?,last_at=?,closed=? WHERE run=? AND side=?",
               (counter + 1, packet["digest"], messages.stamp(meta), int(final), code, side))
    audit.record(db, at, run["lab"], sensor_for(db, run, side), "segment_accepted", code,
                 {"side": side, "sequence": counter, "digest": packet["digest"], "final": final})


def open_case(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "held":
        stop("review", "只有隔离运行可受理分叉核查")
    change = db.execute("INSERT OR IGNORE INTO incidents_access VALUES(?,?,?)", (row["code"], person.code, at))
    if change.rowcount:
        audit.record(db, at, row["lab"], person.code, "incident_opened", row["code"], {})
    return {"run": row["code"], "opened": bool(change.rowcount)}


def incident_list(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run",), ("after", "limit"))
    row = runs.scoped(db, person, raw["run"])
    registered = db.execute("SELECT 1 FROM incidents_access WHERE run=? AND auditor=?", (row["code"], person.code)).fetchone()
    if not registered:
        stop("review", "须先登记分叉核查")
    after = number(raw.get("after", 0), "起点")
    limit = number(raw.get("limit", 30), "页长", 1, 60)
    found = db.execute("SELECT * FROM incidents WHERE run=? AND id>? ORDER BY id LIMIT ?",
                       (row["code"], after, limit + 1)).fetchall()
    return {"items": [dict(item) for item in found[:limit]], "next": found[limit - 1]["id"] if len(found) > limit else None}
