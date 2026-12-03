"""由采端生成有序交换件，并在接收端按实际状态报告每条结果。"""

from .. import files, identity
from ..values import Fault, ZERO, hash_of, ident, number, shape, stop, vector
from . import messages


def notices(key, person, manifest, readings, seal_at, *, sequence=1, previous=ZERO):
    shape(person, ("actor", "side", "epoch"))
    run = ident(manifest["code"], "运行")
    side = person["side"]
    if manifest.get("paused"):
        stop("collection_closed", "该清单不允许继续采集")
    if side not in ("server", "client") or side not in manifest["streams"]:
        stop("side", "采端与任务单侧别不相符")
    code = ident(person["actor"], "采端")
    version = number(person["epoch"], "采端代次", 1)
    if "actor" in manifest and (manifest["actor"] != code or manifest["epoch"] != version):
        stop("collector_changed", "本机配置与采集清单的身份或代次不同")
    number(sequence, "开始序号", 1, messages.MAX_SEQUENCE)
    staged = vector(readings, messages.MAX_SEQUENCE, "观测") if readings else []
    last = None
    used = set()
    generated = []
    capacity = messages.MAX_SEQUENCE - sequence + 1
    if len(staged) + int(seal_at is not None) > capacity:
        stop("sequence_overflow", "已超过本次运行允许的最大序号")
    if manifest.get("transit"):
        for reading in staged:
            if reading.get("transit") != manifest["transit"]:
                stop("transit", "观察的转接摘要与采集清单不相符")
    for reading in staged:
        item = messages.observation(reading)
        stamp = item["at"]
        if not manifest["opens"] <= stamp < manifest["ends"] or last is not None and stamp < last:
            stop("time_order", "本序段观测时间倒序或超出采集期")
        if item["specimen"] in used:
            stop("specimen_repeated", "同一输出件不可重复登记场景")
        used.add(item["specimen"])
        last = stamp
        packet = messages.bundle(key, run, code, side, version, manifest["challenge"], sequence, previous, item=item)
        previous = hash_of(packet)
        generated.append(packet)
        sequence += 1
    if seal_at is not None:
        at = number(seal_at, "结束时刻", manifest["opens"], manifest["ends"])
        if last is not None and at < last:
            stop("time_order", "结束标记早于所收录观测")
        generated.append(messages.bundle(key, run, code, side, version, manifest["challenge"], sequence, previous, final_at=at))
    return generated


def import_file(desk, path):
    records = list(files.records(path))
    output = []
    for ordinal, raw in enumerate(records, 1):
        try:
            shape(raw, ("version", "actor", "at", "request", "operation", "reference", "body", "proof"))
            if raw["operation"] != "submit-segment":
                stop("operation", "批量导入只接受采集观测")
            value = desk.apply(raw)
        except Fault as error:
            output.append({"line": ordinal, "accepted": False, "code": error.code})
        else:
            output.append({"line": ordinal, "accepted": value["result"] != "quarantined", "result": value})
    return {"total": len(output), "accepted": sum(x["accepted"] for x in output), "records": output}


def sign_messages(segments, key, actor, at):
    return [identity.build_request(key, actor, at, f"segment-{index:03d}", "submit-segment", item)
            for index, item in enumerate(segments, 1)]
