"""核对互认双方的权源、历史决定及重测关系。"""

from . import identity
from .assessment import recognition, statements
from .intake import runs
from .values import canonical, hash_of, mac, parse, same


def problem(record, reason):
    return {"category": "continuity", "record": record, "cause": reason}


def decisions(db, key):
    for row in db.execute("SELECT * FROM recognitions ORDER BY code"):
        proof = parse(row["comparison"])
        code = row["code"]
        proposer = identity.peer(db, row["proposer"])
        left, right = (statements.row_for(db, row[name]) for name in ("left_run", "right_run"))
        if (proposer["lab"] != row["from_lab"] or proposer["role"] != "auditor"
                or left["lab"] != row["from_lab"] or right["lab"] != row["to_lab"]
                or left["lab"] == right["lab"] or not row["created"] < row["expires"]
                or max(left["signed_at"], right["signed_at"]) > row["created"]
                or hash_of(proof) != row["comparison_hash"]):
            yield problem(code, "recognition_source")
        if row["status"] == "offered":
            if any(row[field] is not None for field in ("reviewer", "decided", "reason", "receipt", "proof")):
                yield problem(code, "incomplete_recognition")
        elif row["status"] in {"accept", "decline"}:
            yield from final(db, row, proof, key)
        else:
            yield problem(code, "recognition_state")


def final(db, row, result, key):
    who = identity.peer(db, row["reviewer"])
    code = row["code"]
    if not who or who["role"] != "auditor" or who["lab"] != row["to_lab"] or not row["created"] <= row["decided"] < row["expires"]:
        yield problem(code, "recognition_authority")
        return
    accepted = row["status"] == "accept"
    actual = parse(row["receipt"])
    chosen = actual["scope"]
    if accepted:
        expected_options = recognition.checkset(result)
        keys = [(item["case"], item["control"]) for item in chosen]
        if (not keys or keys != sorted(set(keys)) or any(expected_options.get(k) != c for k, c in zip(keys, chosen, strict=True))
                or row["reason"]):
            yield problem(code, "recognition_scope")
        for source in (row["left_run"], row["right_run"]):
            removed = statements.withdrawal(db, source)
            if removed and removed["at"] < row["decided"]:
                yield problem(code, "recognition_withdrawn_source")
    elif chosen or not row["reason"]:
        yield problem(code, "recognition_reason")
    expected = recognition.receipt(row, row["decided"], row["reviewer"], row["status"], chosen, row["reason"])
    if not same(mac(key, expected, "recognition"), row["proof"]) or canonical(expected) != row["receipt"]:
        yield problem(code, "recognition_signature")


def replacements(db):
    parent = {}
    for row in db.execute("SELECT * FROM reruns ORDER BY original"):
        previous, following = runs.get(db, row["original"]), runs.get(db, row["replacement"])
        code = row["original"]
        parent[code] = following["code"]
        if (previous["operator"] != row["operator"] or following["operator"] != row["operator"]
                or previous["lab"] != following["lab"] or previous["state"] not in {"held", "frozen", "cancelled"}
                or row["at"] > following["opens"]):
            yield problem(code, "rerun_authority")
    processed = set()
    for code in parent:
        visited, value = set(), code
        while value in parent and value not in processed:
            if value in visited:
                yield problem(value, "rerun_cycle")
                break
            visited.add(value)
            value = parent[value]
        processed.update(visited)
