"""核对数据库拼接的状态和审计链的冻结决定。"""

from .assessment import evaluate
from .intake import joints, runs
from .values import hash_of, parse

CRITICAL = {"run_started", "run_held", "run_frozen", "run_cancelled", "segment_accepted",
            "statement_signed", "statement_withdrawn", "recognition_offered", "recognition_decided"}


def issue(record, cause):
    return {"category": "activity", "record": record, "cause": cause}


def stored(db):
    events = {}
    for row in db.execute("SELECT * FROM events ORDER BY seq"):
        kind = row["kind"]
        if kind not in CRITICAL:
            continue
        detail = parse(row["detail"])
        suffix = (detail["side"], detail["sequence"]) if kind == "segment_accepted" else ()
        key = (row["lab"], row["subject"], kind) + suffix
        if key in events:
            yield issue(row["subject"], "repeated_event")
        events[key] = (row, detail)
    yield from check_runs(db, events)
    yield from check_statements(db, events)
    for _, (row, _) in events.items():
        yield issue(row["subject"], "unsupported_" + row["kind"])


def check_runs(db, events):
    for row in db.execute("SELECT * FROM runs ORDER BY code"):
        key = row["lab"], row["code"]
        starter = events.pop(key + ("run_started",), None)
        if not starter or starter[0]["actor"] != row["operator"] or starter[1] != {
                "profile": row["profile"], "opens": row["opens"], "ends": row["ends"], "cutoff": row["submitted"],
        }:
            yield issue(row["code"], "run_started")
        if row["state"] in {"held", "cancelled"}:
            cancelled = row["state"] == "cancelled"
            held = events.pop(key + ("run_held",), None)
            event = events.pop(key + ("run_cancelled",), None) if cancelled else held
            if not event or event[1].get("reason") != row["hold_reason"]:
                yield issue(row["code"], "run_pause")
        elif row["state"] == "frozen" and row["hold_reason"]:
            held = events.pop(key + ("run_held",), None)
            if not held or held[1].get("reason") != row["hold_reason"]:
                yield issue(row["code"], "run_pause")
        if row["state"] == "frozen":
            event = events.pop(key + ("run_frozen",), None)
            items = evaluate.frozen_items(db, row["code"])
            streams = runs.stream_status(db, row["code"])
            expected = {"findings": hash_of(items), "summary": evaluate.summarise(items, streams),
                        "heads": {k: v["head"] for k, v in streams.items()}}
            if not event or event[0]["at"] != row["frozen"] or event[1] != expected:
                yield issue(row["code"], "run_frozen")
        document = joints.stored(db, row["code"])
        for saved in db.execute("SELECT * FROM segments WHERE run=? AND state='accepted'", (row["code"],)):
            event = events.pop(key + ("segment_accepted", saved["side"], saved["sequence"]), None)
            owner = joints.by_side(document)[saved["side"]]["sensor"] if document else row[saved["side"]]
            if not event or event[1].get("digest") != saved["digest"] or event[0]["actor"] != owner:
                yield issue(row["code"], "segment_accepted")


def check_statements(db, events):
    for row in db.execute("SELECT a.*,w.at AS removed FROM attestations a LEFT JOIN withdrawals w ON w.run=a.run"):
        key = row["lab"], row["run"]
        signed = events.pop(key + ("statement_signed",), None)
        if not signed or signed[0]["at"] != row["signed_at"] or signed[1].get("sequence") != row["sequence"]:
            yield issue(row["run"], "statement_signed")
        if row["removed"] is not None:
            cancel = events.pop(key + ("statement_withdrawn",), None)
            if not cancel or cancel[0]["at"] != row["removed"]:
                yield issue(row["run"], "statement_withdrawn")
    for row in db.execute("SELECT * FROM recognitions"):
        for lab in (row["from_lab"], row["to_lab"]):
            key = lab, row["code"]
            ready = events.pop(key + ("recognition_offered",), None)
            if not ready or ready[0]["at"] != row["created"] or ready[1].get("comparison") != row["comparison_hash"]:
                yield issue(row["code"], "recognition_offered")
            if row["status"] != "offered":
                decided = events.pop(key + ("recognition_decided",), None)
                if not decided or decided[0]["at"] != row["decided"] or decided[1].get("decision") != row["status"]:
                    yield issue(row["code"], "recognition_decided")
