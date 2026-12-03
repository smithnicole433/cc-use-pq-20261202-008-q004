"""从原签章序段重算证据并与冻结的运行和结论比对。"""

from . import continuity, evidence_chain, identity
from .assessment import evaluate, investigation, profiles, statements
from .intake import joints, messages, runs
from .values import Fault, ZERO, canonical, hash_of, mac, parse, same


def finding(category, code, cause, **where):
    return {"category": category, "record": code, "cause": cause} | where


def inspect(db, audit):
    sqlite_ok = db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok"
    references = db.execute("PRAGMA foreign_key_check").fetchone() is None
    try:
        activity = audit.inspect(db)
    except (Fault, TypeError):
        activity = {"valid": False, "reason": "payload"}
    findings = []
    if sqlite_ok and references:
        crosscheck = (evidence_chain.stored(db),) if activity["valid"] else ()
        for group in (registered(db), frozen_profiles(db), indexed_runs(db), signed(db, audit.key),
                      continuity.decisions(db, audit.key), continuity.replacements(db),
                      investigation.checked(db, audit.key), alternatives(db), declared_joints(db)) + crosscheck:
            try:
                for item in group:
                    if len(findings) >= 80:
                        break
                    findings.append(item)
            except (Fault, TypeError, KeyError, ValueError) as error:
                findings.append(finding("ledger", "stored", "invalid_payload", detail=type(error).__name__))
            if len(findings) >= 80:
                break
    return {"ok": sqlite_ok and references and activity["valid"] and not findings,
            "sqlite": sqlite_ok, "references": references, "activity": activity, "findings": findings,
            "counts": {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                       for name in ("labs", "profiles", "runs", "segments", "observations", "attestations")}}


def declared_joints(db):
    from .assessment import evaluate
    for row in db.execute("SELECT * FROM joints ORDER BY run"):
        try:
            document = parse(row["document"])
        except (Fault, TypeError, KeyError, ValueError):
            yield finding("joint", row["run"], "document")
            continue
        if hash_of(document) != row["digest"] or document["code"] != row["code"]:
            yield finding("joint", row["run"], "digest")
        streams = {item["side"] for item in db.execute(
            "SELECT side FROM streams WHERE run=?", (row["run"],))}
        declared = {item["side"] for item in document["sides"] if item["run"] == row["run"]}
        if streams != declared:
            yield finding("joint", row["run"], "streams")
        for item in document["carried"]:
            if not db.execute("SELECT 1 FROM joints WHERE run=?", (item["run"],)).fetchone():
                yield finding("joint", row["run"], "carried_scope")


def registered(db):
    for record in db.execute("SELECT * FROM principals ORDER BY code"):
        versions = db.execute("SELECT * FROM trust_versions WHERE actor=? ORDER BY epoch", (record["code"],)).fetchall()
        end = None
        for index, row in enumerate(versions, 1):
            if row["epoch"] != index or (index > 1 and end is not None and row["start"] < end):
                yield finding("actor", record["code"], "epoch_history")
            if row["end"] is not None and row["end"] < row["start"]:
                yield finding("actor", record["code"], "epoch_time")
            end = row["end"]
        if not versions:
            yield finding("actor", record["code"], "epoch_missing")
            continue
        last = versions[-1]
        if (last["epoch"] != record["epoch"] or last["key"] != record["key"]
                or bool(record["active"]) != (last["end"] is None)
                or any(item["end"] is None for item in versions[:-1])):
            yield finding("actor", record["code"], "epoch_current")


def frozen_profiles(db):
    for row in db.execute("SELECT * FROM profiles ORDER BY code"):
        data = parse(row["document"])
        regenerated = profiles.normalise(data)
        if (canonical(regenerated) != row["document"] or hash_of(regenerated) != row["digest"]
                or data["revision"] != row["revision"] or data["family"] != row["family"]):
            yield finding("profile", row["code"], "document")
        if row["retired"] is not None and row["retired"] < row["created"]:
            yield finding("profile", row["code"], "retired_time")


def indexed_runs(db):
    for row in db.execute("SELECT * FROM runs ORDER BY code"):
        code = row["code"]
        profile = profiles.by_code(db, row["profile"])
        creator = identity.peer(db, row["operator"])
        if (profile["digest"] != row["profile_digest"] or creator["lab"] != row["lab"]
                or creator["role"] != "operator" or not row["opens"] < row["ends"] < row["submitted"]):
            yield finding("run", code, "authorisation")
        document = joints.stored(db, code)
        candidates = [result["side"] for result in db.execute("SELECT side FROM streams WHERE run=? ORDER BY side", (code,))]
        if document is None:
            if candidates != ["client", "server"]:
                yield finding("run", code, "streams")
        else:
            declared = [item["side"] for item in document["sides"] if item["run"] == code]
            if sorted(candidates) != sorted(declared):
                yield finding("run", code, "streams")
        for side in candidates:
            if document is None and side not in ("client", "server"):
                yield finding("run", code, "side")
                continue
            collector = (joints.by_side(document)[side]["sensor"] if document else row[side])
            epoch = joints.by_side(document)[side]["epoch"] if document else row[side + "_epoch"]
            role = joints.by_side(document)[side]["role"] if document else side
            peer = identity.peer(db, collector)
            version = identity.history_key(db, collector, epoch)
            if (not peer or peer["lab"] != row["lab"] or peer["side"] != role
                    or peer["role"] != "sensor" or not version):
                yield finding("stream", code, "collector", side=side)
            else:
                yield from reconstruct(db, row, side, version, document)
        durable = evaluate.frozen_items(db, code)
        if row["state"] == "frozen":
            if row["frozen"] is None or durable != evaluate.findings(db, row):
                yield finding("run", code, "frozen_findings")
        elif durable or row["state"] not in {"open", "held", "cancelled"}:
            yield finding("run", code, "state")


def reconstruct(db, run, side, version, document=None):
    code = run["code"]
    sensor = joints.by_side(document)[side]["sensor"] if document else run[side]
    epoch = joints.by_side(document)[side]["epoch"] if document else run[side + "_epoch"]
    continuous, tip, closed, latest = 1, ZERO, False, None
    facts = {}
    rows = db.execute("SELECT * FROM segments WHERE run=? AND side=? ORDER BY sequence", (code, side))
    for saved in rows:
        raw = {"body": parse(saved["body"]), "proof": saved["proof"]}
        meta = messages.parse_bundle(raw)["body"]
        seq = saved["sequence"]
        taken = messages.stamp(meta)
        if (meta["run"] != code or meta["side"] != side or meta["sequence"] != seq
                or meta["challenge"] != run["challenge"] or meta["sensor"] != sensor
                or meta["epoch"] != epoch or hash_of(raw) != saved["digest"]
                or not messages.verify(version["key"], raw)):
            yield finding("segment", code, "proof", side=side, sequence=seq)
        allowed = run["opens"] <= taken <= saved["arrived"] < run["submitted"] and taken <= run["ends"]
        if not allowed or ("observation" in meta and taken == run["ends"]):
            yield finding("segment", code, "window", side=side, sequence=seq)
        if saved["state"] == "accepted":
            if closed or seq != continuous or meta["previous"] != tip or latest is not None and taken < latest:
                yield finding("segment", code, "order", side=side, sequence=seq)
            continuous, tip, closed, latest = seq + 1, saved["digest"], "final" in meta, taken
            if not closed:
                item = meta["observation"]
                if item["specimen"] in facts:
                    yield finding("observation", code, "duplicate", side=side, sequence=seq)
                facts[item["specimen"]] = (seq, hash_of(item), canonical(item), item["connection"], item["at"])
        elif saved["state"] not in {"staged", "quarantined"}:
            yield finding("segment", code, "state", side=side, sequence=seq)
    stream = db.execute("SELECT * FROM streams WHERE run=? AND side=?", (code, side)).fetchone()
    if (stream["next"], stream["head"], stream["closed"], stream["last_at"]) != (continuous, tip, int(closed), latest):
        yield finding("stream", code, "checkpoint", side=side)
    indexed = {
        item["specimen"]: (item["sequence"], item["digest"], item["body"], item["connection"], item["at"])
        for item in db.execute("SELECT * FROM observations WHERE run=? AND side=?", (code, side))
    }
    if indexed != facts:
        yield finding("observation", code, "projection", side=side)


def signed(db, key):
    for row in db.execute("SELECT * FROM attestations ORDER BY sequence"):
        run = runs.get(db, row["run"])
        reviewer = identity.peer(db, row["reviewer"])
        rebuilt = statements.payload(db, run, row["reviewer"], row["sequence"], row["signed_at"])
        if not same(mac(key, rebuilt, "statement"), row["proof"]) or canonical(rebuilt) != row["payload"]:
            yield finding("statement", row["run"], "signature")
        if (run["state"] != "frozen" or row["signed_at"] < run["frozen"] or row["lab"] != run["lab"]
                or reviewer["lab"] != row["lab"] or reviewer["role"] != "auditor" or reviewer["code"] == run["operator"]):
            yield finding("statement", row["run"], "reviewer")
        removed = statements.withdrawal(db, row["run"])
        if removed:
            person = identity.peer(db, removed["reviewer"])
            if removed["at"] < row["signed_at"] or person["role"] != "auditor" or person["lab"] != row["lab"]:
                yield finding("statement", row["run"], "withdrawal")


def alternatives(db):
    for saved in db.execute("SELECT * FROM alternate_segments ORDER BY run,side,sequence,digest"):
        raw = {"body": parse(saved["body"]), "proof": saved["proof"]}
        meta = messages.parse_bundle(raw)["body"]
        code, side, sequence = saved["run"], saved["side"], saved["sequence"]
        run = runs.get(db, code)
        document = joints.stored(db, code)
        collector = joints.by_side(document)[side]["sensor"] if document else run[side]
        epoch = joints.by_side(document)[side]["epoch"] if document else run[side + "_epoch"]
        version = identity.history_key(db, collector, epoch)
        incident = db.execute(
            """SELECT 1 FROM incidents WHERE run=? AND side=? AND sequence=? AND evidence=?
               AND kind='sequence_conflict'""", (code, side, sequence, saved["digest"]),
        ).fetchone()
        if (not incident or not version or meta["run"] != code or meta["side"] != side
                or meta["sequence"] != sequence or meta["challenge"] != run["challenge"]
                or meta["sensor"] != collector or meta["epoch"] != epoch
                or not messages.verify(version["key"], raw) or hash_of(raw) != saved["digest"]):
            yield finding("segment", code, "alternative", side=side, sequence=sequence)
