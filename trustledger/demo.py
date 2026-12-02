"""可复查的两实验室合成互认流程。"""

from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time

from . import files, identity
from .desk import Desk
from .intake import exchange
from .store import Store
from .values import hash_of, key_text


def proof_policy(changed=False):
    return {
        "family": "safe-session", "revision": 2 if changed else 1, "label": "合成会话互操作口径",
        "controls": [
            {"code": "tls-floor", "field": "version", "values": ["tls13"] if changed else ["tls12", "tls13"]},
            {"code": "verify-peer", "field": "peer-trust", "values": ["verified"]},
            {"code": "confirm-name", "field": "service-name", "values": ["matched"]},
        ],
        "scenarios": [{"code": "fresh-session", "label": "合成首次连接", "controls": [
            "tls-floor", "verify-peer", "confirm-name",
        ]}],
    }


def observations(lab, now):
    return {"specimen": "fresh-session", "connection": hash_of(lab + "/simulated-connection"),
            "transcript": hash_of(lab + "/public-handshake-summary"), "at": now,
            "facts": {"version": "tls13", "peer-trust": "verified", "service-name": "matched"}}


class Bench:
    def __init__(self, desk):
        self.desk = desk
        self.keys = {}

    def enroll(self, lab, names=None):
        self.desk.register_lab({"lab": lab, "title": "合成技术实验室 " + lab})
        for item in names or ("operator", "auditor", "client", "server"):
            mode = item if item in {"operator", "auditor"} else "sensor"
            key = secrets.token_bytes(32)
            name = lab + "-" + item
            self.desk.register_actor({"actor": name, "lab": lab, "role": mode, "material": key_text(key)} |
                                     ({"side": item} if mode == "sensor" else {}))
            self.keys[name] = key
        return lab

    def ask(self, who, operation, body, request=None):
        chosen = request or "req-" + secrets.token_hex(8)
        return self.desk.apply(identity.build_request(self.keys[who], who, self.desk.at(), chosen, operation, body))

    def publish(self, lab, profile, changed=False):
        return self.ask(lab + "-auditor", "freeze-profile", {"profile": profile, "document": proof_policy(changed)})

    def begin(self, lab, profile, run, opens=None, ends=None):
        now = self.desk.at()
        return self.ask(lab + "-operator", "start-run", {
            "run": run, "profile": profile, "title": "合成边界会话",
            "client": lab + "-client", "server": lab + "-server",
            "opens": now if opens is None else opens, "ends": now + 120 if ends is None else ends,
        })

    def signed(self, lab, side, plan, observations, final):
        actor = lab + "-" + side
        origin = {"actor": actor, "side": side, "epoch": plan[side + "_epoch"]}
        return exchange.notices(self.keys[actor], origin, plan, observations, final)

    def freeze(self, lab, run):
        return self.ask(lab + "-operator", "freeze-run", {"run": run})

    def attest(self, lab, run):
        result = self.ask(lab + "-auditor", "findings", {"run": run})
        return self.ask(lab + "-auditor", "issue-statement",
                        {"run": run, "findings_digest": hash_of(result["findings"])})


def conformity(bench, directory, lab, profile, run, changed):
    bench.enroll(lab)
    bench.publish(lab, profile, changed)
    manifest = bench.begin(lab, profile, run)
    now = bench.desk.at()
    observation = observations(lab, now)
    for side in ("client", "server"):
        who = lab + "-" + side
        meta = [observation]
        if side == "server":
            meta = [observation | {"facts": {"version": "tls13"}}]
        body = bench.signed(lab, side, manifest, meta, now)
        requests = exchange.sign_messages(list(reversed(body)), bench.keys[who], who, now)
        data = files.save_records(directory / (who + ".local.jsonl"), requests)
        receipt = exchange.import_file(bench.desk, data)
        if receipt["accepted"] != 2 or receipt["records"][0]["result"]["result"] != "staged":
            raise RuntimeError("乱序收件回归未通过")
    result = bench.freeze(lab, run)
    if result["summary"]["result"] != "conforming":
        raise RuntimeError("双侧合成证据未通过")
    return bench.attest(lab, run)


def demonstration():
    with TemporaryDirectory(prefix="trustledger-demo-") as name:
        folder = Path(name)
        store = Store(folder / "bench.sqlite")
        store.initialise()
        stamp = int(time.time())
        desk = Desk(store, secrets.token_bytes(32), lambda: stamp)
        bench = Bench(desk)
        left = conformity(bench, folder, "lab-east", "east-v01", "east-run", False)
        right = conformity(bench, folder, "lab-west", "west-v02", "west-run", True)
        preview = bench.ask("lab-east-auditor", "compare", {"left": left, "right": right})
        if preview["totals"] != {"agreed": 2, "different_rule": 1}:
            raise RuntimeError("不同口径的范围未被区分")
        offer = bench.ask("lab-east-auditor", "offer-recognition", {
            "recognition": "cross-recognition", "own": left, "partner": right, "expires": stamp + 100,
        })
        accepted = bench.ask("lab-west-auditor", "decide-recognition", {
            "recognition": "cross-recognition", "decision": "accept", "comparison": offer["comparison_hash"],
            "scope": [{"case": "fresh-session", "control": "confirm-name"}],
        })["signed"]
        if not desk.verify(accepted, "recognition")["eligible"]:
            raise RuntimeError("选定的互认项未完成")
        bench.ask("lab-west-auditor", "withdraw-statement", {"run": "west-run", "reason": "合成来源收到复核申请"})
        prior = desk.verify(accepted, "recognition")
        healthy = desk.check()
        if not prior["valid"] or prior["eligible"] or not healthy["ok"]:
            raise RuntimeError("撤回以后仍错误采信或者历史无法核验")
        return {"comparison": preview["totals"], "original": prior, "integrity": healthy["ok"],
                "counts": healthy["counts"]}
