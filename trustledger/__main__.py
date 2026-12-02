"""供实验室、采端和审阅人调用的离线命令行。"""

import argparse
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import time

from . import backup, files, identity
from .desk import CALLS, Desk
from .intake import exchange
from .store import Store
from .values import Fault, canonical, ident, key_bytes, key_text, number, shape, stop


def options():
    parser = argparse.ArgumentParser(description="通信安全标准互认台")
    ops = parser.add_subparsers(dest="action", required=True)
    ops.add_parser("demo", help="执行两实验室的合成观测互认演示")
    secret = ops.add_parser("new-key", help="创建独占的管理密钥文件")
    secret.add_argument("output", type=Path)
    init = ops.add_parser("initialise")
    init.add_argument("database", type=Path)
    who = ops.add_parser("actor-config", help="为实验室参与者建立独立的本机配置")
    who.add_argument("actor")
    who.add_argument("output", type=Path)
    endpoint = ops.add_parser("collector-config")
    endpoint.add_argument("actor")
    endpoint.add_argument("side", choices=("client", "server"))
    endpoint.add_argument("output", type=Path)
    endpoint.add_argument("--epoch", type=int, default=1)
    sign = ops.add_parser("sign", help="签出可离线传递的办理信封")
    sign.add_argument("config", type=Path)
    sign.add_argument("request")
    sign.add_argument("operation", choices=sorted(CALLS))
    sign.add_argument("body", type=Path)
    sign.add_argument("output", type=Path)
    emit = ops.add_parser("package", help="把采端观察打成可排序导入的签章 JSONL 文件")
    emit.add_argument("config", type=Path)
    emit.add_argument("manifest", type=Path)
    emit.add_argument("observations", type=Path)
    emit.add_argument("output", type=Path)
    emit.add_argument("--final", type=int)
    emit.add_argument("--sequence", type=int, default=1)
    emit.add_argument("--previous", default="0" * 64)
    commands_for_ledger(ops)
    return parser


def commands_for_ledger(ops):
    admin = ops.add_parser("ledger", help="本机账本操作与审核")
    admin.add_argument("--db", required=True, type=Path)
    admin.add_argument("--key", required=True, type=Path)
    choices = admin.add_subparsers(dest="operation", required=True)
    for name in ("inspect", "prune"):
        choices.add_parser(name)
    for name in ("register-lab", "register-actor", "change-actor", "apply", "import"):
        use = choices.add_parser(name)
        use.add_argument("document", type=Path)
        if name in {"apply", "import"}:
            use.add_argument("--output", type=Path)
    verify = choices.add_parser("verify")
    verify.add_argument("category", choices=("statement", "recognition", "dossier", "index", "history", "incident"))
    verify.add_argument("document", type=Path)
    for name in ("backup", "verify-backup", "certify-backup"):
        snap = choices.add_parser(name)
        snap.add_argument("snapshot", type=Path)
        snap.add_argument("document", type=Path)


def configured(path, sensor=False):
    want = ("actor", "material", "side", "epoch") if sensor else ("actor", "material")
    data = shape(files.load(path), want, ("side", "epoch") if not sensor else ())
    key = key_bytes(data["material"])
    return data, key


def do_admin(args):
    key = files.content(args.key, 32)
    desk = Desk(Store(args.db), key)
    mode = args.operation
    if mode == "inspect":
        return desk.check()
    if mode == "prune":
        return desk.cleanup()
    command = {"register-lab": desk.register_lab, "register-actor": desk.register_actor,
               "change-actor": desk.change_actor}
    if mode in command:
        return command[mode](files.load(args.document))
    if mode == "verify":
        return desk.verify(files.load(args.document), args.category)
    if mode in {"certify-backup", "backup"}:
        files.reserve(args.document)
        if mode == "backup":
            passage = backup.create(desk, args.snapshot)
        else:
            passage = backup.seal(backup.report(args.snapshot, desk.audit), desk.audit)
        return {"output": str(files.save(args.document, passage))}
    if mode == "verify-backup":
        return backup.verify(desk, args.snapshot, files.load(args.document))
    if args.output:
        files.reserve(args.output)
    result = exchange.import_file(desk, args.document) if mode == "import" else desk.apply(files.load(args.document))
    return {"output": str(files.save(args.output, result))} if args.output else result


def execute(args):
    action = args.action
    if action == "demo":
        from .demo import demonstration
        return demonstration()
    if action == "initialise":
        store = Store(args.database)
        store.initialise()
        return {"database": str(store.path)}
    if action == "new-key":
        return {"output": str(files.save_bytes(args.output, secrets.token_bytes(32)))}
    if action in {"actor-config", "collector-config"}:
        manifest = {"actor": ident(args.actor), "material": key_text(secrets.token_bytes(32))}
        if action == "collector-config":
            manifest |= {"side": args.side, "epoch": number(args.epoch, "采端代次", 1)}
        return {"output": str(files.save(args.output, manifest))}
    if action == "sign":
        configuration, key = configured(args.config)
        result = identity.build_request(key, configuration["actor"], int(time.time()), args.request, args.operation,
                                        files.load(args.body))
        return {"output": str(files.save(args.output, result))}
    if action == "package":
        configuration, key = configured(args.config, sensor=True)
        descriptor = {k: configuration[k] for k in ("actor", "side", "epoch")}
        from .values import digest
        packets = exchange.notices(key, descriptor, files.load(args.manifest), list(files.records(args.observations)),
                                   args.final, sequence=args.sequence, previous=digest(args.previous))
        signed = exchange.sign_messages(packets, key, descriptor["actor"], int(time.time()))
        return {"count": len(signed), "output": str(files.save_records(args.output, signed))}
    return do_admin(args)


def main(argv=None):
    args = options().parse_args(argv)
    os.umask(0o077)
    try:
        output = execute(args)
        print(canonical(output).decode("utf-8"))
        if output.get("valid", True) is False or output.get("ok", True) is False:
            return 3
        return 0
    except Fault as error:
        print(canonical({"code": error.code, "message": error.message}).decode("utf-8"), file=sys.stderr)
        return 2
    except (OSError, RuntimeError, sqlite3.Error, KeyError) as error:
        print(f"本机操作未完成（{type(error).__name__}）", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
