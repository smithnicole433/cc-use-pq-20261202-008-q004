from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import unittest
from trustledger import identity
from trustledger.desk import Desk
from trustledger.store import Store
from trustledger.values import key_text, hash_of, mac, Fault


class Bench(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.now = 1_820_000_000
        self.db = Store(self.folder / "ledger.sqlite")
        self.db.initialise()
        self.audit_key = b"a" * 32
        self.desk = Desk(self.db, self.audit_key, lambda: self.now)
        self.keys = {}
        self.add_lab("east")
        self.add_lab("west")

    def add_lab(self, lab, sensors=None):
        self.desk.register_lab({"lab": lab, "title": "合成实验室 " + lab})
        selected = sensors or (("sensor", "client"), ("sensor", "server"))
        for role, side in (("operator", None), ("auditor", None)) + tuple(selected):
            code = lab + "-" + (side or role)
            key = bytes([len(self.keys) + 1]) * 32
            self.keys[code] = key
            value = {"actor": code, "lab": lab, "role": role, "material": key_text(key)}
            if side:
                value["side"] = side
            self.desk.register_actor(value)

    def add_sensor(self, lab, code, side):
        key = bytes([len(self.keys) + 1]) * 32
        self.keys[code] = key
        self.desk.register_actor({"actor": code, "lab": lab, "role": "sensor", "side": side,
                                  "material": key_text(key)})
        return code

    def message(self, actor, operation, body, request=None):
        return identity.build_request(self.keys[actor], actor, self.now,
                                       request or "test-" + secrets.token_hex(10), operation, body)

    def ask(self, actor, operation, body, request=None):
        return self.desk.apply(self.message(actor, operation, body, request))

    def expect_error(self, code, fn, *args):
        with self.assertRaises(Fault) as result:
            fn(*args)
        self.assertEqual(result.exception.code, code)

    def profile(self, lab, code, changed=False):
        document = {
            "family": "session-family", "revision": 2 if changed else 1, "label": "合成互通口径",
            "controls": [
                {"code": "tls", "field": "version", "values": ["tls13"]},
                {"code": "trust", "field": "peer-trust", "values": ["verified"]},
                {"code": "name", "field": "service-name", "values": ["matched"]},
            ],
            "scenarios": [{"code": "s01", "label": "首次握手", "controls": ["tls", "trust", "name"]}],
        }
        return self.ask(lab + "-auditor", "freeze-profile", {"profile": code, "document": document})

    def start_run(self, lab, profile, code):
        return self.ask(lab + "-operator", "start-run", {
            "run": code, "profile": profile, "title": "合成运行",
            "client": lab + "-client", "server": lab + "-server",
            "opens": self.now, "ends": self.now + 100,
        })

    def observation(self, lab, at=None, version="tls13", trust="verified", transit=None):
        value = {"specimen": "s01", "connection": hash_of(lab + "-connection"),
                 "transcript": hash_of(lab + "-transcript"), "at": self.now if at is None else at,
                 "facts": {"version": version, "peer-trust": trust, "service-name": "matched"}}
        if transit:
            value["transit"] = transit
        return value

    def run_row(self, code):
        with self.db.transaction() as db:
            return db.execute("SELECT * FROM runs WHERE code=?", (code,)).fetchone()

    def submit(self, lab, side, run, facts=None, sequence=1, previous=None, trust="verified"):
        row = self.run_row(run)
        actor = lab + "-" + side
        item = self.observation(lab, trust=trust if facts is None else facts)
        body = {"format": 1, "run": run, "sensor": actor, "side": side, "epoch": row[side + "_epoch"],
                "challenge": row["challenge"], "sequence": sequence, "previous": previous or "0" * 64,
                "observation": item}
        packet = {"body": body, "proof": mac(self.keys[actor], body, "segment")}
        return self.desk.apply(identity.build_request(self.keys[actor], actor, self.now,
            f"submit-{side}-{sequence}-{run}", "submit-segment", packet))
