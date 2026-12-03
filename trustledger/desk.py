"""互认台的应用事务、消息幂等和离线核查入口。"""

import time

from . import history, identity, journal
from .assessment import comparison, dossier, evaluate, investigation, lineage, profiles, recognition, statements
from .intake import coverage, joints, replay, runs, streams, workload
from .store import isolate
from .values import Fault, canonical, hash_of, number, parse, stop

MUTATIONS = {
    "freeze-profile": profiles.freeze,
    "retire-profile": profiles.retire,
    "start-run": runs.start,
    "cancel-run": runs.cancel,
    "freeze-run": evaluate.freeze,
    "open-incident": streams.open_case,
    "issue-statement": statements.issue,
    "withdraw-statement": statements.withdraw,
    "offer-recognition": recognition.offer,
    "decide-recognition": recognition.decide,
    "rerun": replay.create,
    "conclude-incident": investigation.conclude,
}
CALLS = MUTATIONS | {
    "view-profile": profiles.view,
    "list-profiles": profiles.catalogue,
    "view-run": runs.view,
    "list-runs": runs.list_runs,
    "submit-segment": streams.ingest,
    "list-incidents": streams.incident_list,
    "findings": evaluate.result,
    "pending": evaluate.pending,
    "view-statement": statements.view,
    "list-statements": statements.index,
    "compare": comparison.compare,
    "activity": journal.listing,
    "export-dossier": dossier.detail,
    "export-index": dossier.catalogue,
    "view-recognition": recognition.view,
    "list-recognitions": recognition.list_items,
    "run-lineage": replay.lineage,
    "review-incident": investigation.show,
    "export-history": history.export,
    "workload": workload.blockers,
    "coverage-map": coverage.describe,
    "collector-manifest": coverage.transfer_manifest,
    "profile-delta": comparison.scope_delta,
    "joint-report": lineage.report,
}


class Desk:
    def __init__(self, store, key, clock=time.time):
        self.store = store
        self.audit = journal.Audit(key)
        self.clock = clock

    def at(self):
        return number(int(self.clock()), "账本时刻")

    def register_lab(self, raw):
        with self.store.transaction(write=True) as db:
            return identity.register_lab(db, raw, self.at(), self.audit)

    def register_actor(self, raw):
        with self.store.transaction(write=True) as db:
            return identity.register_actor(db, raw, self.at(), self.audit)

    def change_actor(self, raw):
        with self.store.transaction(write=True) as db:
            now = self.at()
            changed = identity.change(db, raw, now, self.audit)
            person = identity.peer(db, changed["actor"])
            records = runs.invalidate_sensor(db, changed["actor"], now, self.audit, person["lab"]) \
                if changed["changed"] else []
            return changed | {"held": records}

    def apply(self, raw):
        problem = None
        with self.store.transaction(write=True) as db:
            now = self.at()
            person = identity.authenticate(db, raw, now)
            try:
                with isolate(db):
                    result = self.dispatch(db, person, now, raw)
            except Fault as error:
                problem = error
        if problem is not None:
            raise problem
        return result

    def dispatch(self, db, person, at, raw):
        action, request, body = raw["operation"], raw["request"], raw["body"]
        operation = CALLS.get(action)
        if operation is None:
            stop("operation", "未知业务操作")
        if action not in MUTATIONS:
            return operation(db, person, at, body, self.audit)
        signature = hash_of({"action": action, "body": body})
        scope = (person.code, person.epoch, request)
        old = db.execute("SELECT * FROM operations WHERE actor=? AND epoch=? AND request=?", scope).fetchone()
        if old:
            if old["fingerprint"] != signature:
                stop("request_reused", "办理号已绑定不同业务内容")
            return parse(old["result"])
        done = operation(db, person, at, body, self.audit)
        db.execute("INSERT INTO operations VALUES(?,?,?,?,?)", (*scope, signature, canonical(done)))
        return done

    def verify(self, proof, category="statement"):
        options = {"statement": statements.verify, "recognition": recognition.verify,
                   "dossier": dossier.dossier_check, "index": dossier.catalogue_check,
                   "history": history.verify, "incident": investigation.verify}
        if category not in options:
            stop("verification", "不支持的核对类别")
        with self.store.transaction() as db:
            return options[category](db, self.audit.key, proof)

    def check(self):
        from . import integrity
        with self.store.transaction() as db:
            return integrity.inspect(db, self.audit)

    def cleanup(self):
        with self.store.transaction(write=True) as db:
            return {"references_removed": identity.prune(db, self.at())}
