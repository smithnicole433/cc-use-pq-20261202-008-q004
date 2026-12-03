"""为采集运维绘制缺失序段与已验证场景的边界。"""

from ..identity import need
from ..values import parse, shape, stop
from . import joints, messages, runs


def gaps(state, records):
    next_seq = state["next"]
    occupied = {row["sequence"] for row in records}
    highest = max(occupied, default=next_seq - 1)
    missing, start = [], None
    for seq in range(next_seq, highest + 1):
        if seq not in occupied and start is None:
            start = seq
        if seq in occupied and start is not None:
            missing.append({"first": start, "last": seq - 1})
            start = None
    if start is not None:
        missing.append({"first": start, "last": highest})
    return missing


def map_stream(db, code, side, state):
    rows = db.execute(
        "SELECT sequence,state,digest,arrived,body FROM segments WHERE run=? AND side=? ORDER BY sequence", (code, side),
    ).fetchall()
    if len(rows) > messages.MAX_SEQUENCE:
        stop("sequence_overflow", "该运行存在超上限的已存序段")
    markers = []
    for row in rows:
        body = parse(row["body"])
        selected = {k: row[k] for k in ("sequence", "state", "digest", "arrived")}
        if "final" in body:
            selected |= {"kind": "end", "at": body["final"]}
        else:
            item = body["observation"]
            selected |= {"kind": "observation", "at": item["at"], "case": item["specimen"]}
        markers.append(selected)
    return {"head": state["head"], "next": state["next"], "closed": state["closed"],
            "holes": gaps(state, rows), "records": markers}


def describe(db, person, at, raw, audit):
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    available = runs.stream_status(db, row["code"])
    document = joints.stored(db, row["code"])
    if person.role == "sensor":
        chosen = joints.side_for_sensor(document, person)["side"] if document else person.side
        available = {chosen: available[chosen]}
    answer = {"run": row["code"], "cutoff": row["submitted"], "status": runs.phase(row, at),
              "sides": {side: map_stream(db, row["code"], side, state) for side, state in available.items()}}
    if document:
        answer |= {"hops": [{"hop": hop["code"], "label": hop["label"], "required": hop["required"],
                            "collected": hop["code"] in document["collect"],
                            "carried_from": joints.carried_run(document, hop["code"]),
                            "sides": joints.hop_sides(document, hop["code"])} for hop in document["hops"]],
                   "paths": document["paths"]}
    return answer


def transfer_manifest(db, person, at, raw, audit):
    need(person, "sensor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    document = joints.stored(db, row["code"])
    side = joints.side_for_sensor(document, person)["side"] if document else person.side
    expected = joints.by_side(document)[side]["epoch"] if document else row[side + "_epoch"]
    if person.epoch != expected:
        stop("collector_changed", "此采端已轮换，不能用新代次生成旧运行的继续资料")
    available = runs.stream_status(db, row["code"])
    state = available[side]
    neighbour = None
    if document:
        edges = joints.adjacent_transits(document, side)
        neighbour = edges[0]["transit"] if edges else None
    answer = {"code": row["code"], "side": side, "actor": person.code, "epoch": person.epoch,
              "profile_digest": row["profile_digest"], "opens": row["opens"], "ends": row["ends"],
              "submit_before": row["submitted"], "challenge": row["challenge"],
              "streams": {side: state}, "paused": row["state"] != "open" or at >= row["submitted"]}
    if document:
        answer |= {"hop": joints.by_side(document)[side]["hop"], "transit": neighbour}
    return answer
