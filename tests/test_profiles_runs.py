from fixture import Bench
from trustledger.values import key_text


class ProfileRunTests(Bench):
    def test_profile_revisions_and_scope(self):
        self.profile("east", "east-v1")
        self.expect_error("revision", self.profile, "east", "east-v0")
        self.profile("west", "west-v1", changed=True)
        self.assertEqual(self.ask("east-auditor", "list-profiles", {})["items"][0]["code"], "east-v1")
        self.assertEqual(self.ask("west-auditor", "view-profile", {"profile": "east-v1"})["owner"], "east")

    def test_run_requires_matching_sides_and_deadlines(self):
        self.profile("east", "east-v1")
        self.expect_error("sensor", self.ask, "east-operator", "start-run", {
            "run": "bad-run", "profile": "east-v1", "title": "错误", "client": "east-server",
            "server": "east-client", "opens": self.now, "ends": self.now + 5,
        })
        started = self.start_run("east", "east-v1", "run-one")
        self.assertEqual(started["status"], "open")
        self.assertEqual(set(started["streams"]), {"client", "server"})
        self.expect_error("not_visible", self.ask, "west-auditor", "view-run", {"run": "run-one"})

    def test_sensor_epoch_change_holds_open_runs(self):
        self.profile("east", "east-v1")
        self.start_run("east", "east-v1", "run-one")
        changed = self.desk.change_actor({"actor": "east-client", "operation": "rotate",
                                          "material": key_text(b"z" * 32)})
        self.assertEqual(changed["held"], ["run-one"])
        self.assertEqual(self.ask("east-operator", "view-run", {"run": "run-one"})["status"], "held")

    def test_repeated_request_is_stable_and_body_change_rejected(self):
        body = {"run": "run-one", "profile": "east-v1", "title": "合成运行", "client": "east-client",
                "server": "east-server", "opens": self.now, "ends": self.now + 20}
        self.profile("east", "east-v1")
        first = self.ask("east-operator", "start-run", body, "same")
        self.assertEqual(self.ask("east-operator", "start-run", body, "same"), first)
        self.expect_error("request_reused", self.ask, "east-operator", "start-run",
                          body | {"title": "不同运行"}, "same")

    def test_profile_delta_compares_rules_instead_of_labels(self):
        first = self.profile("east", "east-v1")
        changes = first["document"] | {"label": "独立译名", "revision": 2}
        controls = [row | {"values": ["tls12", "tls13"]} if row["code"] == "tls" else row
                    for row in changes["controls"]]
        self.ask("west-auditor", "freeze-profile", {"profile": "west-v2", "document": changes | {"controls": controls}})
        delta = self.ask("east-operator", "profile-delta", {"left_profile": "east-v1", "right_profile": "west-v2"})
        self.assertTrue(delta["compatible"])
        estimates = {item["control"]: item["status"] for item in delta["items"]}
        self.assertEqual(estimates, {"name": "comparable", "trust": "comparable", "tls": "different_rule"})

    def test_retirement_blocks_new_runs_and_keeps_an_existing_run_pinned(self):
        initial = self.profile("east", "east-v1")
        plan = self.start_run("east", "east-v1", "run-one")
        self.ask("east-auditor", "retire-profile", {"profile": "east-v1", "reason": "口径换版"})
        self.expect_error("profile", self.start_run, "east", "east-v1", "new-run")
        remembered = self.ask("east-client", "collector-manifest", {"run": "run-one"})
        self.assertEqual(remembered["profile_digest"], initial["digest"])
        self.assertEqual(remembered["challenge"], plan["challenge"])
        self.assertFalse(remembered["paused"])

    def test_current_wrapper_and_capture_proof_have_distinct_roles(self):
        self.profile("east", "east-v1")
        self.start_run("east", "east-v1", "run-one")
        old = self.message("east-client", "collector-manifest", {"run": "run-one"})
        self.desk.change_actor({"actor": "east-client", "operation": "rotate", "material": key_text(b"k" * 32)})
        self.expect_error("authentication", self.desk.apply, old)
        self.keys["east-client"] = b"k" * 32
        self.expect_error("collector_changed", self.ask, "east-client", "collector-manifest", {"run": "run-one"})
        self.assertTrue(self.desk.check()["ok"])

    def test_business_failure_consumes_reference_only(self):
        packet = self.message("east-auditor", "view-run", {"run": "missing-run"})
        self.expect_error("not_visible", self.desk.apply, packet)
        self.expect_error("replay", self.desk.apply, packet)
        with self.db.transaction() as db:
            self.assertEqual(db.execute("select count(*) from operations").fetchone()[0], 0)
        self.now += 361
        self.assertEqual(self.desk.cleanup()["references_removed"], 1)
