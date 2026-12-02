import json
import os
import stat
import subprocess
import sys

from fixture import Bench
from trustledger import files
from trustledger.intake import exchange



class FileTests(Bench):
    def test_batch_import_uses_fresh_envelopes_and_authentication(self):
        self.profile("east", "east-policy")
        plan = self.start_run("east", "east-policy", "run-one")
        name = "east-client"
        scope = {"side": "client", "actor": name, "epoch": plan["client_epoch"]}
        signs = exchange.notices(self.keys[name], scope, plan, [self.observation("east")], self.now)
        records = exchange.sign_messages(list(reversed(signs)), self.keys[name], name, self.now)
        output = self.folder / "packet.local.jsonl"
        files.save_records(output, [*records, records[-1]])
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        result = exchange.import_file(self.desk, output)
        self.assertEqual(result["accepted"], 2)
        self.assertEqual(result["records"][0]["result"]["result"], "staged")
        self.assertTrue(result["records"][1]["result"]["closed"])
        self.assertEqual(result["records"][2]["code"], "replay")
        fresh = exchange.sign_messages(signs, self.keys[name], name, self.now)
        self.assertEqual(self.desk.apply(fresh[0])["result"], "duplicate")
        self.assertTrue(self.desk.check()["ok"])

    def test_exclusivity_and_strict_json_protect_outbox(self):
        destination = self.folder / "existing.local.json"
        files.save(destination, {"good": 1})
        self.expect_error("file_exists", files.save, destination, {"other": 7})
        self.assertEqual(files.load(destination), {"good": 1})
        destination.chmod(0o644)
        self.expect_error("file_permissions", files.load, destination)
        malformed = self.folder / "two.local.json"
        files.save_bytes(malformed, b'{"field":1,"field":2}')
        self.expect_error("json", files.load, malformed)
        linked = self.folder / "pointer.local.json"
        linked.symlink_to(malformed)
        with self.assertRaises(OSError):
            files.load(linked)

    def test_operation_file_round_trip_through_cli(self):
        key_file = files.save_bytes(self.folder / "vault.trust-key", self.audit_key)
        config = self.folder / "configuration.local.json"
        from trustledger.values import key_text
        files.save(config, {"actor": "east-auditor", "material": key_text(self.keys["east-auditor"])})
        content = files.save(self.folder / "body.local.json", {})
        signed = self.folder / "request.local.json"
        result = self.folder / "result.local.json"
        cmd = [sys.executable, "-m", "trustledger"]
        options = {"capture_output": True, "text": True, "timeout": 10,
                   "env": os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}}
        signed_result = subprocess.run([*cmd, "sign", str(config), "show-profiles", "list-profiles",
                                        str(content), str(signed)], **options)
        self.assertEqual(signed_result.returncode, 0, signed_result.stderr)
        active = self.desk.clock
        self.now = files.load(signed)["at"]
        self.desk.clock = active
        handled = self.desk.apply(files.load(signed))
        self.assertEqual(handled["items"], [])
        report = subprocess.run([*cmd, "ledger", "--db", str(self.db.path), "--key", str(key_file),
                                 "inspect"], **options)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertTrue(json.loads(report.stdout)["ok"])
