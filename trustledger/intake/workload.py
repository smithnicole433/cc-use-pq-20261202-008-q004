"""显示送审期限、缺失链路与各实验室的后续办理。"""

from ..identity import need
from ..values import option, page, shape
from . import runs


def blockers(db, person, at, raw, audit):
    need(person, "operator", "auditor")
    shape(raw, optional=("after", "limit", "phase"))
    after, size = page(raw, 25, 50)
    state = option(raw.get("phase", "all"), {"all", "held", "overdue"}, "待处理类型")
    rows = db.execute(
        """SELECT r.*,i.result AS decision FROM runs r LEFT JOIN incident_decisions i ON i.run=r.code
           WHERE r.lab=? AND r.code>? AND
              ((?!='overdue' AND r.state='held') OR (?!='held' AND r.state='open' AND r.submitted<=?))
           ORDER BY r.code LIMIT ?""",
        (person.lab, after, state, state, at, size + 1),
    ).fetchall()
    findings = []
    for row in rows[:size]:
        streams = runs.stream_status(db, row["code"])
        lacked = [k for k, value in streams.items() if not value["closed"] or value["staged"]]
        following = db.execute("SELECT replacement FROM reruns WHERE original=?", (row["code"],)).fetchone()
        findings.append({"run": row["code"], "status": runs.phase(row, at), "missing_streams": lacked,
                         "cause": row["hold_reason"], "decision": row["decision"], "cutoff": row["submitted"],
                         "replacement": following["replacement"] if following else None})
    return {"items": findings, "next": rows[size - 1]["code"] if len(rows) > size else None}
