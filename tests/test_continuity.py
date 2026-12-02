from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fixture import Bench
from trustledger import backup, files, identity
from trustledger.intake import exchange, messages
from trustledger.values import Fault, ZERO, hash_of, key_text


class ContinuityTests(Bench):
    def plan(self, lab="east", code="run-one"):
        self.profile(lab, lab + "-policy")
        return self.start_run(lab, lab + "-policy", code)

    def wave(self, lab, plan, side, readings, final=True):
        who = lab + "-" + side
        config = {"actor": who, "side": side, "epoch": plan[side + "_epoch"]}
        return exchange.notices(self.keys[who], config, plan, readings, self.now if final else None)

    def send(self, lab, side, packet):
        return self.ask(lab + "-" + side, "submit-segment", packet)

    def evidence(self, lab, plan, *, missing=frozenset(), changed=False):
        code = plan["code"]
        sample = self.observation(lab)
        for side in ("client", "server"):
            if side not in missing:
                chosen = sample if side == "client" or not changed else sample | {"transcript": hash_of("different")}
                for data in self.wave(lab, plan, side, [chosen]):
                    self.send(lab, side, data)
        if missing:
            self.now = plan["submitted"]
        return self.ask(lab + "-operator", "freeze-run", {"run": code})

    def attest(self, lab, result):
        return self.ask(lab + "-auditor", "issue-statement",
                        {"run": result["run"], "findings_digest": hash_of(result["findings"])})

    def test_two_matching_samples_without_closed_streams_never_prove_full_conformance(self):
        plan = self.plan()
        self.submit("east", "client", "run-one")
        self.submit("east", "server", "run-one")
        self.expect_error("stream_pending", self.ask, "east-operator", "freeze-run", {"run": "run-one"})
        self.now = plan["submitted"]
        queue = self.ask("east-operator", "workload", {"phase": "overdue"})
        self.assertEqual(queue["items"][0]["missing_streams"], ["client", "server"])
        result = self.ask("east-operator", "freeze-run", {"run": "run-one"})
        self.assertEqual(result["summary"], {"pass": 3, "fail": 0, "undetermined": 0, "result": "inconclusive"})
        statement = self.attest("east", result)
        self.assertFalse(statement["statement"]["streams_complete"])
        self.assertTrue(self.desk.verify(statement)["valid"])
        self.assertTrue(self.desk.check()["ok"])

    def test_mismatched_transcript_and_missing_side_are_distinct(self):
        first = self.plan()
        misjoined = self.evidence("east", first, changed=True)
        self.assertEqual(misjoined["findings"][0]["correlation"], "different_connection")
        self.assertEqual(misjoined["summary"]["undetermined"], 3)
        left = self.plan("west", "run-two")
        unknown = self.evidence("west", left, missing={"server"})
        self.assertEqual(unknown["findings"][0]["correlation"], "missing_side")
        first, second = self.attest("east", misjoined), self.attest("west", unknown)
        candidate = self.ask("east-auditor", "compare", {"left": first, "right": second})
        self.assertEqual(candidate["totals"], {"no_evidence": 3})
        self.assertFalse(candidate["equivalent"])
        self.expect_error("comparable", self.ask, "east-auditor", "offer-recognition",
                          {"recognition": "no-evidence", "own": first, "partner": second, "expires": self.now + 60})
        self.assertTrue(self.desk.check()["ok"])

    def test_fork_preserves_both_variants_and_rerun_has_new_challenge(self):
        plan = self.plan()
        initial = self.wave("east", plan, "client", [self.observation("east")], final=False)[0]
        self.send("east", "client", initial)
        changed = self.observation("east", trust="unverified")
        competing = self.wave("east", plan, "client", [changed], final=False)[0]
        result = self.send("east", "client", competing)
        self.assertEqual(result["status"], "held")
        self.assertEqual(self.send("east", "client", initial)["result"], "duplicate")
        lookup = {"run": "run-one"}
        self.expect_error("review", self.ask, "east-auditor", "review-incident", lookup)
        self.ask("east-auditor", "open-incident", lookup)
        basis = self.ask("east-auditor", "review-incident", lookup)
        self.assertEqual(basis["basis"]["alternatives"][0]["digest"], hash_of(competing))
        note = lookup | {"basis": basis["digest"], "resolve": "recommend_rerun", "explanation": "同序号来源有冲突"}
        self.expect_error("investigation_changed", self.ask, "east-auditor", "conclude-incident", note | {"basis": ZERO})
        verified = self.ask("east-auditor", "conclude-incident", note)
        self.assertTrue(self.desk.verify(verified, "incident")["valid"])
        new = {"run": "second-run", "profile": "east-policy", "title": "再次采集", "client": "east-client",
               "server": "east-server", "opens": self.now, "ends": self.now + 20}
        rerun = self.ask("east-operator", "rerun", {"original": "run-one", "reason": "采集证据重核", "plan": new})
        self.assertNotEqual(rerun["new"]["challenge"], plan["challenge"])
        chain = self.ask("east-auditor", "run-lineage", {"run": "second-run"})
        self.assertEqual([(x["run"], x["state"]) for x in chain["series"]], [("run-one", "held"), ("second-run", "open")])
        self.assertEqual(self.ask("east-operator", "workload", {})["items"][0]["replacement"], "second-run")
        self.assertTrue(self.desk.check()["ok"])

    def test_known_late_final_marker_exposes_holes_and_requires_predecessor(self):
        plan = self.plan()
        records = self.wave("east", plan, "client", [self.observation("east")])
        self.send("east", "client", records[1])
        state = self.ask("east-client", "coverage-map", {"run": "run-one"})
        self.assertEqual(set(state["sides"]), {"client"})
        self.assertEqual(state["sides"]["client"]["holes"], [{"first": 1, "last": 1}])
        self.assertEqual(state["sides"]["client"]["records"][0]["kind"], "end")
        self.send("east", "client", records[0])
        after = self.ask("east-operator", "coverage-map", {"run": "run-one"})
        self.assertEqual(after["sides"]["client"]["holes"], [])
        self.assertTrue(after["sides"]["client"]["closed"])
        self.assertFalse(after["sides"]["server"]["closed"])
        self.assertTrue(self.desk.check()["ok"])

    def test_staged_post_end_segment_is_frozen_as_an_incident(self):
        plan = self.plan()
        actor = "east-client"
        end = self.wave("east", plan, "client", [], final=True)[0]
        beyond = messages.bundle(self.keys[actor], "run-one", actor, "client", 1, plan["challenge"],
                                 4, hash_of(end), item=self.observation("east"))
        self.assertEqual(self.send("east", "client", beyond)["result"], "staged")
        self.assertEqual(self.send("east", "client", end)["result"], "quarantined")
        self.assertEqual(self.ask("east-operator", "view-run", {"run": "run-one"})["hold_reason"],
                         "evidence_after_final")
        self.assertTrue(self.desk.check()["ok"])

    def test_current_and_prior_recognition_are_consistent_during_withdrawal(self):
        left, right = self.plan(), self.plan("west", "run-two")
        a, b = self.attest("east", self.evidence("east", left)), self.attest("west", self.evidence("west", right))
        offer = self.ask("east-auditor", "offer-recognition",
                         {"recognition": "round-one", "own": a, "partner": b, "expires": self.now + 50})
        body = {"recognition": "round-one", "comparison": offer["comparison_hash"], "decision": "accept",
                "scope": [{"case": "s01", "control": "tls"}]}
        sync = Barrier(2)

        def decide():
            sync.wait(timeout=5)
            try:
                return self.ask("west-auditor", "decide-recognition", body)
            except Fault as error:
                return {"denied": error.code}

        def withdraw():
            sync.wait(timeout=5)
            return self.ask("east-auditor", "withdraw-statement", {"run": "run-one", "reason": "后续审核"})

        with ThreadPoolExecutor(max_workers=2) as executor:
            waiting, remove = executor.submit(decide), executor.submit(withdraw)
            self.assertTrue(remove.result(timeout=8)["changed"])
            outcome = waiting.result(timeout=8)
        if "signed" in outcome:
            receipt = self.desk.verify(outcome["signed"], "recognition")
            self.assertTrue(receipt["valid"])
            self.assertFalse(receipt["eligible"])
        else:
            self.assertEqual(outcome, {"denied": "source_withdrawn"})
        state = self.ask("east-auditor", "view-recognition", {"recognition": "round-one"})
        self.assertEqual(state["withdrawn_sources"], ["run-one"])
        self.assertTrue(self.desk.check()["ok"])

    def test_signed_index_dossier_and_history_remain_valid_when_ledger_grows(self):
        plan = self.plan()
        finished = self.evidence("east", plan)
        ds = self.ask("east-auditor", "export-dossier", {"run": "run-one"})
        self.assertIsNone(ds["dossier"]["statement_digest"])
        self.attest("east", finished)
        index = self.ask("east-auditor", "export-index", {})
        history = self.ask("east-auditor", "export-history", {"run": "run-one"})
        self.now += 1
        self.ask("east-auditor", "withdraw-statement", {"run": "run-one", "reason": "合成复核"})
        self.assertTrue(self.desk.verify(ds, "dossier")["valid"])
        self.assertTrue(self.desk.verify(index, "index")["valid"])
        self.assertTrue(self.desk.verify(history, "history")["valid"])
        self.assertEqual(index["catalogue"]["entries"][0]["run"], "run-one")
        self.expect_error("not_visible", self.ask, "west-auditor", "export-history", {"run": "run-one"})
        tampered = deepcopy(history)
        tampered["history"]["events"].clear()
        self.assertEqual(self.desk.verify(tampered, "history")["reason"], "signature")

    def test_independent_snapshot_and_cross_link_audit(self):
        plan = self.plan()
        finished = self.evidence("east", plan)
        original = self.attest("east", finished)
        path = self.folder / "archive.sqlite"
        sealed = backup.create(self.desk, path)
        self.expect_error("file_exists", backup.create, self.desk, path)
        self.ask("east-auditor", "withdraw-statement", {"run": "run-one", "reason": "合成复核"})
        self.assertEqual(self.desk.verify(original)["status"], "withdrawn")
        self.assertTrue(backup.verify(self.desk, path, sealed)["valid"])
        with self.db.transaction(write=True) as db:
            db.execute("DELETE FROM withdrawals WHERE run='run-one'")
        inspection = self.desk.check()
        self.assertTrue(inspection["activity"]["valid"])
        self.assertFalse(inspection["ok"])
        self.assertIn("unsupported_statement_withdrawn", {x["cause"] for x in inspection["findings"]})
        self.expect_error("copy_integrity", backup.create, self.desk, self.folder / "invalid.sqlite")
