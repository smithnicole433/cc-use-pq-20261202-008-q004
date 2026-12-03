"""发起可追溯的重测，避免把新运行证据塞回原结论。"""

from ..identity import need
from ..values import shape, stop, text
from . import runs


def create(db, person, at, raw, audit):
    need(person, "operator")
    shape(raw, ("original", "reason", "plan"))
    origin = runs.scoped(db, person, raw["original"])
    if origin["operator"] != person.code:
        stop("operator", "只能衔接本人发起的原运行")
    if origin["state"] not in {"held", "cancelled", "frozen"}:
        stop("run_state", "应先完成、隔离或取消原运行")
    reason = text(raw["reason"], "重测原因")
    if db.execute("SELECT 1 FROM reruns WHERE original=?", (origin["code"],)).fetchone():
        stop("rerun_exists", "原运行已有接续重测")
    if "joint" in raw["plan"]:
        _check_carried(db, origin, raw["plan"]["joint"])
    new = runs.start(db, person, at, raw["plan"], audit)
    db.execute("INSERT INTO reruns VALUES(?,?,?,?,?)", (origin["code"], new["code"], person.code, at, reason))
    audit.record(db, at, origin["lab"], person.code, "rerun_started", origin["code"],
                 {"replacement": new["code"], "reason": reason})
    return {"previous": origin["code"], "new": new, "reason": reason}


def _check_carried(db, origin, joint):
    """重测接入原运行所属的联测，逐跳沿用须由平台核对，而不是把整段路径当成已证明。"""
    from . import joints
    prior = joints.stored(db, origin["code"])
    if not prior:
        stop("joint", "原运行没有可续接的联测声明")
    for item in joint.get("carried", []):
        hop = item.get("hop")
        if hop and not any(known["code"] == hop for known in prior["hops"]):
            stop("joint", "重测沿用了原运行未声明的跳")


def lineage(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    requested = runs.scoped(db, person, raw["run"])
    track = [requested["code"]]
    seen = set(track)
    for direction in ("original", "replacement"):
        other = "replacement" if direction == "original" else "original"
        current = track[0 if direction == "original" else -1]
        while True:
            link = db.execute(f"SELECT {direction} FROM reruns WHERE {other}=?", (current,)).fetchone()
            if not link:
                break
            current = link[0]
            if current in seen or len(track) >= 60:
                stop("lineage", "重测关系过长或形成闭环")
            seen.add(current)
            if direction == "original":
                track.insert(0, current)
            else:
                track.append(current)
    evaluated = []
    for code in track:
        row = runs.scoped(db, person, code)
        evaluated.append({"run": code, "profile": row["profile"], "state": runs.phase(row, at)})
    return {"origin": track[0], "focus": requested["code"], "series": evaluated}
