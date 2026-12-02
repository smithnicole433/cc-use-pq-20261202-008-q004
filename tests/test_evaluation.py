from fixture import Bench
from trustledger import identity
from trustledger.values import hash_of, mac


class EvaluationTests(Bench):
    def setUp(self):
        super().setUp()
        self.profile("east", "east-v1")
        self.profile("west", "west-v1")
        self.start_run("east", "east-v1", "east-run")
        self.start_run("west", "west-v1", "west-run")

    def complete(self, lab, run, trust="verified"):
        for side in ("client", "server"):
            result = self.submit(lab, side, run, trust=trust)
            self.assertIn(result["result"], {"accepted", "staged"})
            row = self.run_row(run)
            actor = lab + "-" + side
            final_body = {"format": 1, "run": run, "sensor": actor, "side": side,
                          "epoch": row[side + "_epoch"], "challenge": row["challenge"],
                          "sequence": 2, "previous": result["head"], "final": self.now}
            packet = {"body": final_body, "proof": mac(self.keys[actor], final_body, "segment")}
            self.desk.apply(identity.build_request(self.keys[actor], actor, self.now,
                f"final-{side}-{run}", "submit-segment", packet))
        return self.ask(lab + "-operator", "freeze-run", {"run": run})

    def test_both_sides_required_for_conforming_result(self):
        result = self.complete("east", "east-run")
        self.assertEqual(result["summary"]["result"], "conforming")
        statement = self.ask("east-auditor", "issue-statement", {
            "run": "east-run", "findings_digest": hash_of(result["findings"])})
        self.assertTrue(self.desk.verify(statement)["valid"])
        self.assertEqual(self.ask("east-auditor", "findings", {"run": "east-run"})["coverage"]["client"]["closed"], True)

    def test_observed_failed_control_creates_nonconforming_result(self):
        result = self.complete("east", "east-run", trust="unverified")
        self.assertEqual(result["summary"]["result"], "nonconforming")
        outcomes = {item["control"]: item["state"] for item in result["findings"][0]["controls"]}
        self.assertEqual(outcomes, {"tls": "pass", "name": "pass", "trust": "fail"})

    def test_statement_requires_independent_reviewer(self):
        result = self.complete("east", "east-run")
        self.expect_error("forbidden", self.ask, "east-operator", "issue-statement", {
            "run": "east-run", "findings_digest": hash_of(result["findings"])})

    def test_withdrawal_preserves_history_but_invalidates_current_recognition(self):
        left = self.complete("east", "east-run")
        right = self.complete("west", "west-run")
        left_statement = self.ask("east-auditor", "issue-statement", {"run": "east-run", "findings_digest": hash_of(left["findings"])})
        right_statement = self.ask("west-auditor", "issue-statement", {"run": "west-run", "findings_digest": hash_of(right["findings"])})
        compared = self.ask("east-auditor", "compare", {"left": left_statement, "right": right_statement})
        self.assertTrue(compared["equivalent"])
        offered = self.ask("east-auditor", "offer-recognition", {
            "recognition": "rec-1", "own": left_statement, "partner": right_statement, "expires": self.now + 200})
        accepted = self.ask("west-auditor", "decide-recognition", {
            "recognition": "rec-1", "comparison": offered["comparison_hash"], "decision": "accept",
            "scope": [{"case": "s01", "control": "name"}]})
        self.assertTrue(self.desk.verify(accepted["signed"], "recognition")["eligible"])
        self.ask("west-auditor", "withdraw-statement", {"run": "west-run", "reason": "撤回合成来源"})
        self.assertFalse(self.desk.verify(accepted["signed"], "recognition")["eligible"])
        self.assertTrue(self.desk.check()["ok"])
