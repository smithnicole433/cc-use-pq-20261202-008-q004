"""判定联测路径的局部证据：哪一跳缺失、哪个转接未被证实、重测后还能采用哪部分。"""

from ..identity import need
from ..intake import joints, runs
from ..values import hash_of, shape, stop
from . import evaluate


def detail(db, run):
    """从冻结的逐跳与路径结论重建报告，不重复推断。"""
    items = evaluate.frozen_items(db, run)
    hops = {item["hop"]: item for item in items if item.get("kind") == "hop"}
    paths = [item for item in items if item.get("kind") == "path"]
    return {"hops": {code: {"state": value["state"], "correlation": value["correlation"],
                            "carried_from": value["carried_from"], "blocked": value["blocked"],
                            "controls": {x["control"]: x["state"] for x in value["controls"]}} for code, value in hops.items()},
            "paths": [{"path": path["path"], "state": path["state"], "reason": path["reason"],
                       "missing_hops": path["missing_hops"],
                       "unverified_transits": path["unverified_transits"],
                       "unverified_connections": path["unverified_connections"],
                       "retained_hops": path["retained_hops"],
                       "retained_transits": path["retained_transits"],
                       "reasons": path["reasons"]} for path in paths],
            "digest": hash_of(items)}


def available(db, run, hop):
    """只核对单跳是否成立时，仍可引用该跳自己的证据。"""
    value = detail(db, run)["hops"].get(hop)
    if not value or value["blocked"] or value["correlation"] != "paired":
        return None
    return {"hop": hop, "state": value["state"], "controls": value["controls"]}


def after_rerun(db, run):
    """重测后，原路径中仍然成立的跳与被替换的跳分别列出。"""
    following = db.execute("SELECT replacement FROM reruns WHERE original=?", (run,)).fetchone()
    previous = db.execute("SELECT original FROM reruns WHERE replacement=?", (run,)).fetchone()
    if following:
        return {"original": run, "replacement": following["replacement"]}
    if previous:
        return {"original": previous["original"], "replacement": run}
    return None


def report(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, ("run",))
    row = runs.scoped(db, person, raw["run"])
    if row["state"] != "frozen":
        stop("run_state", "尚无冻结结论可解释")
    document = joints.stored(db, row["code"])
    if document is None:
        stop("joint", "该运行不是联测，没有路径报告")
    complete = detail(db, row["code"])
    following = after_rerun(db, row["code"])
    hops = {hop["code"]: hop for hop in document["hops"]}
    still = sorted({name for path in complete["paths"] for name in path["retained_hops"]})
    lacking = sorted({name for path in complete["paths"] for name in path["missing_hops"]})
    absent = [name for name in hops if name not in complete["hops"]]
    return {"run": row["code"], "joint": document["code"],
            "missing": sorted(set(lacking) | set(absent)),
            "paths": complete["paths"], "hops": complete["hops"],
            "retained_hops": sorted(still), "digest": complete["digest"],
            "rerun": following}
