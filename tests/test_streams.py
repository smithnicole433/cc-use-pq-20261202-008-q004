from fixture import Bench
from trustledger import identity
from trustledger.values import mac


class StreamTests(Bench):
    def setUp(self):
        super().setUp()
        self.profile("east", "east-v1")
        self.start_run("east", "east-v1", "run-one")

    def packet(self, side, sequence, previous="0" * 64, trust="verified", at=None):
        row = self.run_row("run-one")
        actor = "east-" + side
        item = self.observation("east", at, trust=trust)
        body = {"format": 1, "run": "run-one", "sensor": actor, "side": side,
                "epoch": row[side + "_epoch"], "challenge": row["challenge"],
                "sequence": sequence, "previous": previous, "observation": item}
        return {"body": body, "proof": mac(self.keys[actor], body, "segment")}

    def post(self, side, sequence, previous="0" * 64, trust="verified", request=None):
        actor = "east-" + side
        packet = self.packet(side, sequence, previous, trust)
        return self.desk.apply(identity.build_request(self.keys[actor], actor, self.now,
            request or f"{side}-{sequence}", "submit-segment", packet))

    def test_out_of_order_segments_stage_then_promote(self):
        late = self.post("client", 2, "0" * 64)
        self.assertEqual(late["result"], "staged")
        first = self.post("client", 1)
        self.assertEqual(first["next"], 2)
        with self.db.transaction() as db:
            rows = db.execute("select sequence,state from segments where run='run-one' and side='client' order by sequence").fetchall()
        self.assertEqual([(x["sequence"], x["state"]) for x in rows], [(1, "accepted"), (2, "quarantined")])

    def test_conflicting_observation_fork_holds_run_and_requires_review(self):
        self.post("client", 1)
        self.post("server", 1)
        conflict = self.post("client", 2, "0" * 64, trust="unverified")
        self.assertEqual(conflict["result"], "quarantined")
        self.assertEqual(self.ask("east-operator", "view-run", {"run": "run-one"})["status"], "held")
        opened = self.ask("east-auditor", "open-incident", {"run": "run-one"})
        self.assertTrue(opened["opened"])
        detail = self.ask("east-auditor", "review-incident", {"run": "run-one"})
        self.assertEqual(len(detail["basis"]["incidents"]), 1)

    def test_capture_window_and_unknown_specimen_rejected(self):
        row = self.run_row("run-one")
        self.now = row["ends"]
        self.expect_error("capture_window", self.post, "client", 1)
        packet = self.packet("client", 1, at=row["opens"])
        changed = packet["body"] | {"observation": packet["body"]["observation"] | {"specimen": "unknown-case"}}
        alternative = {"body": changed, "proof": mac(self.keys["east-client"], changed, "segment")}
        self.expect_error("specimen", self.ask, "east-client", "submit-segment", alternative)
        self.now = row["submitted"]
        self.expect_error("collection_closed", self.ask, "east-client", "submit-segment", packet)

    def test_duplicate_specimen_is_quarantined(self):
        first = self.post("client", 1)
        packet = self.packet("client", 2, first["head"])
        actor = "east-client"
        result = self.desk.apply(identity.build_request(self.keys[actor], actor, self.now,
            "duplicate", "submit-segment", packet))
        self.assertEqual(result["result"], "quarantined")
        self.assertEqual(self.ask("east-operator", "view-run", {"run": "run-one"})["hold_reason"], "evidence_specimen_repeated")

    def test_collectors_are_scope_limited(self):
        self.post("client", 1)
        self.expect_error("not_visible", self.ask, "west-auditor", "view-run", {"run": "run-one"})
        self.expect_error("not_visible", self.ask, "west-server", "view-run", {"run": "run-one"})
