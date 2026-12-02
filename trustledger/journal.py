"""记录实验室边界和关键证据状态的审计链。"""

from .values import MAX_COUNTER, ZERO, canonical, ident, mac, number, parse, same, shape


def projection(row):
    result = {name: row[name] for name in ("seq", "at", "lab", "actor", "kind", "subject", "previous")}
    return result | {"detail": parse(row["detail"])}


class Audit:
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("需要 32 字节的审核材料")
        self.key = key

    def record(self, db, at, lab, actor, kind, subject, detail):
        tip = db.execute("SELECT seq,proof FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq, parent = (tip["seq"] + 1, tip["proof"]) if tip else (1, ZERO)
        value = {"seq": seq, "at": at, "lab": lab, "actor": actor, "kind": kind, "subject": subject,
                 "previous": parent, "detail": detail}
        proof = mac(self.key, value, "audit")
        db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)",
                   (seq, at, lab, actor, kind, subject, canonical(detail), parent, proof))
        return seq

    def inspect(self, db):
        seq, parent = 1, ZERO
        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != seq or row["previous"] != parent:
                return {"valid": False, "failed_at": seq, "reason": "chain"}
            if not same(mac(self.key, projection(row), "audit"), row["proof"]):
                return {"valid": False, "failed_at": seq, "reason": "proof"}
            seq, parent = seq + 1, row["proof"]
        return {"valid": True, "events": seq - 1, "head": parent}


def listing(db, person, now, raw, audit):
    from .identity import need
    need(person, "auditor")
    shape(raw, optional=("after", "limit", "subject"))
    start = number(raw.get("after", 0), "游标", 0, MAX_COUNTER)
    limit = number(raw.get("limit", 35), "页长", 1, 80)
    where, args = ["lab=?", "seq>?"], [person.lab, start]
    if "subject" in raw:
        where.append("subject=?")
        args.append(ident(raw["subject"]))
    rows = db.execute(
        f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY seq LIMIT ?", (*args, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        p = projection(row)
        p.pop("previous")
        items.append(p)
    return {"items": items, "next": items[-1]["seq"] if len(rows) > limit else None}
