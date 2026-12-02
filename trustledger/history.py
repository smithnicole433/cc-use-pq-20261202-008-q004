"""冻结单次运行的审计事件区间并验证原始水位。"""

from .identity import need
from .intake import runs
from .journal import projection
from .values import MAX_COUNTER, ident, mac, number, same, shape, stop

MAX_EVENTS = 128


def capture(db, row, first, last):
    entries = db.execute(
        """SELECT * FROM events WHERE lab=? AND subject=? AND seq>? AND seq<=? AND kind IN (
            'run_started','run_frozen','run_held','run_cancelled','segment_accepted','stream_incident',
            'incident_opened','investigation_closed','rerun_started','statement_signed','statement_withdrawn'
            ) ORDER BY seq LIMIT ?""", (row["lab"], row["code"], first, last, MAX_EVENTS + 1),
    ).fetchall()
    if len(entries) > MAX_EVENTS:
        stop("history_size", "请缩窄冻结的活动区间")
    result = []
    for item in entries:
        data = projection(item)
        del data["previous"]
        result.append(data)
    return {"format": 1, "lab": row["lab"], "run": row["code"], "after": first,
            "through": last, "events": result}


def export(db, person, at, raw, audit):
    need(person, "auditor")
    shape(raw, ("run",), ("after", "through"))
    row = runs.scoped(db, person, raw["run"])
    tail = db.execute("SELECT COALESCE(max(seq),0) FROM events").fetchone()[0]
    first = number(raw.get("after", 0), "起点", 0, tail)
    actual = number(raw.get("through", tail), "终点", first, tail)
    captured = capture(db, row, first, actual)
    return {"history": captured, "signature": mac(audit.key, captured, "run-history")}


def verify(db, key, raw):
    shape(raw, ("history", "signature"))
    value = shape(raw["history"], ("format", "lab", "run", "after", "through", "events"))
    if not same(mac(key, value, "run-history"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    row = runs.get(db, ident(value["run"]))
    if not row or row["lab"] != value["lab"]:
        return {"valid": False, "reason": "scope"}
    first = number(value["after"], "起点", 0, MAX_COUNTER)
    last = number(value["through"], "终点", first, MAX_COUNTER)
    if last and not db.execute("SELECT 1 FROM events WHERE seq=?", (last,)).fetchone():
        return {"valid": False, "reason": "watermark"}
    if capture(db, row, first, last) != value:
        return {"valid": False, "reason": "events"}
    return {"valid": True, "run": row["code"], "count": len(value["events"])}
