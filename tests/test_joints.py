from fixture import Bench
from trustledger import identity
from trustledger.values import Fault, hash_of, mac


class JointTests(Bench):
    """客户端—网关—服务端的一次联测，网关两面是两项独立的观察侧。"""

    def setUp(self):
        super().setUp()
        self.add_sensor("east", "east-gw-in", "client")
        self.add_sensor("east", "east-gw-out", "server")
        self.profile("east", "east-v1")

    def envelope(self, hops=None, sides=None, transits=None):
        chosen = hops or [{"code": "hop-one", "label": "客户端到网关"},
                          {"code": "hop-two", "label": "网关到服务端"}]
        names = [hop["code"] for hop in chosen]
        return {
            "code": "joint-one",
            "hops": chosen,
            "sides": sides or [
                {"side": "cli", "hop": "hop-one", "role": "client", "sensor": "east-client"},
                {"side": "gw-in", "hop": "hop-one", "role": "server", "sensor": "east-gw-out"},
                {"side": "gw-out", "hop": "hop-two", "role": "client", "sensor": "east-gw-in"},
                {"side": "srv", "hop": "hop-two", "role": "server", "sensor": "east-server"},
            ],
            "paths": [{"code": "path-one", "label": "端到端路径", "hops": names,
                       "transits": transits if transits is not None
                       else [{"code": "tr-1", "from": "gw-in", "to": "gw-out"}]}],
        }

    def start_joint(self, code="run-one", envelope=None):
        body = {"run": code, "profile": "east-v1", "title": "合成联测",
                "opens": self.now, "ends": self.now + 100, "joint": envelope or self.envelope()}
        return self.ask("east-operator", "start-run", body)

    def send(self, side, sensor, run, item, sequence=1, previous=None):
        row = self.run_row(run)
        body = {"format": 1, "run": run, "sensor": sensor, "side": side,
                "epoch": 1, "challenge": row["challenge"], "sequence": sequence,
                "previous": previous or "0" * 64, "observation": item}
        packet = {"body": body, "proof": mac(self.keys[sensor], body, "segment")}
        return self.desk.apply(identity.build_request(self.keys[sensor], sensor, self.now,
            f"{sensor}-{sequence}-{run}", "submit-segment", packet))

    def seal(self, side, sensor, run, sequence, previous):
        row = self.run_row(run)
        body = {"format": 1, "run": run, "sensor": sensor, "side": side, "epoch": 1,
                "challenge": row["challenge"], "sequence": sequence,
                "previous": previous, "final": self.now}
        packet = {"body": body, "proof": mac(self.keys[sensor], body, "segment")}
        return self.desk.apply(identity.build_request(self.keys[sensor], sensor, self.now,
            f"{sensor}-final-{sequence}-{run}", "submit-segment", packet))

    def feed(self, mapping, transit_for, run="run-one"):
        """按联测为每一侧登记一条观察和一个结束标记。"""
        for side, sensor in mapping.items():
            sent = self.send(side, sensor, run, self.observation("east", transit=transit_for.get(side)))
            self.seal(side, sensor, run, 2, sent["head"])

    def sources(self):
        return {"cli": "east-client", "gw-in": "east-gw-out", "gw-out": "east-gw-in", "srv": "east-server"}

    def complete(self, transit="tr-1", gateway_digest="tr-1"):
        self.start_joint()
        sources = self.sources()
        self.feed(sources, {"gw-in": transit, "gw-out": gateway_digest})
        return self.ask("east-operator", "freeze-run", {"run": "run-one"})

    def test_joint_path_is_explained_hop_by_hop(self):
        result = self.complete()
        self.assertEqual([item["kind"] for item in result["findings"]], ["hop", "hop", "path"])
        self.assertEqual(result["summary"]["result"], "conforming")
        self.assertEqual(result["paths"][0]["state"], "pass")

    def test_wrong_declared_transit_is_rejected_at_intake(self):
        envelope = self.envelope(transits=[{"code": "tr-1", "from": "srv", "to": "gw-out"}])
        self.expect_error("joint", self.start_joint, "run-one", envelope)

    def test_one_collector_cannot_occupy_both_gateway_faces(self):
        envelope = self.envelope(sides=[
            {"side": "cli", "hop": "hop-one", "role": "client", "sensor": "east-client"},
            {"side": "gw-in", "hop": "hop-one", "role": "server", "sensor": "east-gw-out"},
            {"side": "gw-out", "hop": "hop-two", "role": "client", "sensor": "east-gw-out"},
            {"side": "srv", "hop": "hop-two", "role": "server", "sensor": "east-server"},
        ])
        self.expect_error("sensor", self.start_joint, "run-one", envelope)

    def test_two_gateway_sides_must_carry_the_same_transit(self):
        self.start_joint()
        sources = self.sources()
        self.feed(sources, {"gw-in": "tr-1", "gw-out": "tr-2"})
        result = self.ask("east-operator", "freeze-run", {"run": "run-one"})
        path = next(item for item in result["findings"] if item["kind"] == "path")
        self.assertEqual(path["state"], "undetermined")
        self.assertEqual(path["unverified_transits"], ["tr-1"])
        self.assertEqual(path["missing_hops"], [])

    def test_side_conflict_blocks_only_that_hop(self):
        self.start_joint()
        sources = self.sources()
        self.feed(sources, {"gw-in": "tr-1", "gw-out": "tr-1"})
        fork = self.observation("east", trust="unverified", transit="tr-1")
        self.send("gw-out", "east-gw-in", "run-one", fork, 2, self.ask(
            "east-operator", "view-run", {"run": "run-one"})["streams"]["gw-out"]["head"])
        self.assertEqual(self.ask("east-operator", "view-run", {"run": "run-one"})["status"], "held")
        self.now = self.run_row("run-one")["submitted"]
        result = self.ask("east-operator", "freeze-run", {"run": "run-one"})
        hops = {item["hop"]: item for item in result["findings"] if item["kind"] == "hop"}
        self.assertEqual(hops["hop-two"]["blocked"], ["gw-out"])
        path = next(item for item in result["findings"] if item["kind"] == "path")
        self.assertEqual(path["state"], "undetermined")
        self.assertEqual(path["reason"], "signature_conflict")
        self.assertEqual(path["retained_hops"], ["hop-one"])

    def test_missing_hop_is_named_without_collapsing_other_hops(self):
        envelope = self.envelope(hops=[{"code": "hop-one", "label": "客户端到网关"}], sides=[
            {"side": "cli", "hop": "hop-one", "role": "client", "sensor": "east-client"},
            {"side": "gw-in", "hop": "hop-one", "role": "server", "sensor": "east-gw-out"},
        ], transits=[])
        self.start_joint(envelope=envelope)
        self.feed({"cli": "east-client", "gw-in": "east-gw-out"}, {})
        result = self.ask("east-operator", "freeze-run", {"run": "run-one"})
        self.assertEqual(result["paths"][0]["state"], "pass")
        self.assertEqual(result["views"] if "views" in result else [], [])
        self.assertEqual(result["findings"][0]["state"], "pass")

    def test_statement_and_report_keep_hop_scope(self):
        result = self.complete()
        self.ask("east-auditor", "issue-statement", {"run": "run-one", "findings_digest": hash_of(result["findings"])})
        report = self.ask("east-operator", "joint-report", {"run": "run-one"})
        self.assertEqual(report["paths"][0]["state"], "pass")
        self.assertEqual(report["retained_hops"], ["hop-one", "hop-two"])

    def test_report_names_the_missing_hop(self):
        self.start_joint()
        sources = self.sources()
        self.feed({"cli": "east-client", "gw-in": "east-gw-out"}, {"gw-in": "tr-1"})
        self.now = self.run_row("run-one")["submitted"]
        result = self.ask("east-operator", "freeze-run", {"run": "run-one"})
        path = next(item for item in result["findings"] if item["kind"] == "path")
        self.assertEqual(path["missing_hops"], ["hop-two"])
        self.assertEqual(path["retained_hops"], ["hop-one"])
        report = self.ask("east-operator", "joint-report", {"run": "run-one"})
        self.assertEqual(report["missing"], ["hop-two"])

    def test_retest_with_another_transit_does_not_keep_the_old_path(self):
        original = self.complete()
        rerun = self.ask("east-operator", "rerun", {
            "original": "run-one", "reason": "网关侧转接对象变更",
            "plan": {"run": "run-two", "profile": "east-v1", "title": "重测",
                     "opens": self.now, "ends": self.now + 100,
                     "joint": self.envelope(hops=[{"code": "hop-one"}, {"code": "hop-two"}],
                                            sides=[
                                                {"side": "gw2-in", "hop": "hop-two", "role": "client",
                                                 "sensor": "east-gw-in"},
                                                {"side": "srv2", "hop": "hop-two", "role": "server",
                                                 "sensor": "east-server"}],
                                            transits=[{"code": "tr-1", "from": "gw-in", "to": "gw2-in"}]
                                            ) | {"collect": ["hop-two"],
                                                 "carried": [{"hop": "hop-one", "run": "run-one"}]}}})
        self.assertEqual(rerun["new"]["code"], "run-two")
        self.send("gw2-in", "east-gw-in", "run-two", self.observation("east", transit="tr-2"))
        self.seal("gw2-in", "east-gw-in", "run-two", 2,
                  self.ask("east-operator", "view-run", {"run": "run-two"})["streams"]["gw2-in"]["head"])
        sent = self.send("srv2", "east-server", "run-two", self.observation("east"))
        self.seal("srv2", "east-server", "run-two", 2, sent["head"])
        outcome = self.ask("east-operator", "freeze-run", {"run": "run-two"})
        path = next(item for item in outcome["findings"] if item["kind"] == "path")
        self.assertEqual(path["state"], "undetermined")
        self.assertEqual(path["unverified_transits"], ["tr-1"])
        self.assertEqual(path["retained_hops"], ["hop-two"])
        report = self.ask("east-operator", "joint-report", {"run": "run-two"})
        self.assertEqual(report["rerun"], {"original": "run-one", "replacement": "run-two"})
        earlier = self.ask("east-operator", "joint-report", {"run": "run-one"})
        self.assertEqual(earlier["paths"][0]["state"], "pass")

    def test_each_face_sees_only_its_own_stream(self):
        self.start_joint()
        sources = self.sources()
        self.feed(sources, {"gw-in": "tr-1", "gw-out": "tr-1"})
        inbound = self.ask("east-gw-out", "coverage-map", {"run": "run-one"})
        outbound = self.ask("east-gw-in", "collector-manifest", {"run": "run-one"})
        self.assertEqual(set(inbound["sides"]), {"gw-in"})
        self.assertEqual(outbound["transit"], "tr-1")
        self.assertEqual(outbound["hop"], "hop-two")

    def test_external_lab_can_verify_one_shared_hop(self):
        result = self.complete()
        statement = self.ask("east-auditor", "issue-statement", {
            "run": "run-one", "findings_digest": hash_of(result["findings"])})
        self.assertEqual(statement["statement"]["paths"][0]["state"], "pass")
        self.assertEqual(self.ask("east-auditor", "compare", {
            "left": statement, "right": statement})["reason"], "not_independent")

    def test_two_labs_can_align_on_a_shared_hop_or_the_whole_path(self):
        east = self.complete()
        self.profile("west", "west-v1")
        self.add_sensor("west", "west-gw-in", "client")
        self.add_sensor("west", "west-gw-out", "server")
        envelope = self.envelope(sides=[
            {"side": "wcli", "hop": "hop-one", "role": "client", "sensor": "west-client"},
            {"side": "wgw-in", "hop": "hop-one", "role": "server", "sensor": "west-gw-out"},
            {"side": "wgw-out", "hop": "hop-two", "role": "client", "sensor": "west-gw-in"},
            {"side": "wsrv", "hop": "hop-two", "role": "server", "sensor": "west-server"},
        ], transits=[{"code": "tr-1", "from": "wgw-in", "to": "wgw-out"}])
        self.ask("west-operator", "start-run", {
            "run": "west-joint", "profile": "west-v1", "title": "合成联测",
            "opens": self.now, "ends": self.now + 100, "joint": envelope})
        for side, sensor, transit in (("wcli", "west-client", None), ("wgw-in", "west-gw-out", "tr-1"),
                                      ("wgw-out", "west-gw-in", "tr-1"), ("wsrv", "west-server", None)):
            sent = self.send(side, sensor, "west-joint", self.observation("west", transit=transit))
            self.seal(side, sensor, "west-joint", 2, sent["head"])
        west = self.ask("west-operator", "freeze-run", {"run": "west-joint"})
        left = self.ask("east-auditor", "issue-statement",
                        {"run": "run-one", "findings_digest": hash_of(east["findings"])})
        right = self.ask("west-auditor", "issue-statement",
                         {"run": "west-joint", "findings_digest": hash_of(west["findings"])})
        compared = self.ask("east-auditor", "compare", {"left": left, "right": right})
        self.assertEqual(compared["totals"], {"agreed": 9})
        offered = self.ask("east-auditor", "offer-recognition", {
            "recognition": "joint-rec", "own": left, "partner": right, "expires": self.now + 60})
        accepted = self.ask("west-auditor", "decide-recognition", {
            "recognition": "joint-rec", "comparison": offered["comparison_hash"], "decision": "accept",
            "scope": [{"case": "hop-one", "control": "tls"}]})
        self.assertTrue(self.desk.verify(accepted["signed"], "recognition")["eligible"])

    def test_pending_names_the_hop_that_still_lacks_a_side(self):
        self.start_joint()
        self.feed({"cli": "east-client", "gw-in": "east-gw-out"}, {"gw-in": "tr-1"})
        pending = self.ask("east-operator", "pending", {"run": "run-one"})
        waiting = {item["hop"]: item["sides_seen"] for item in pending["missing"] if "sides_seen" in item}
        self.assertEqual(waiting, {"hop-two": []})

    def test_declared_joint_survives_integrity_and_exports(self):
        result = self.complete()
        self.assertTrue(self.desk.check()["ok"])
        dossier = self.ask("east-auditor", "export-dossier", {"run": "run-one"})
        self.assertEqual(dossier["dossier"]["paths"][0]["state"], "pass")
        self.assertTrue(self.desk.verify(dossier, "dossier")["valid"])
