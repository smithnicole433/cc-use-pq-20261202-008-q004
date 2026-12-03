"""校验采端握手摘要，封装经认证的序段和结束标记。"""

from ..assessment.profiles import VALUES
from ..values import digest, hash_of, ident, mac, number, option, same, shape, stop

MAX_SEQUENCE = 64
FIELDS = {"version", "cipher", "peer-trust", "service-name", "application", "resumption"}


def observation(raw, joint=False):
    shape(raw, ("specimen", "connection", "at", "transcript", "facts"), ("transit",))
    ident(raw["specimen"], "场景")
    number(raw["at"], "采集时刻")
    digest(raw["connection"])
    digest(raw["transcript"])
    if "transit" in raw:
        ident(raw["transit"], "转接")
    facts = shape(raw["facts"], optional=FIELDS)
    for rule, val in facts.items():
        option(val, VALUES[rule], rule)
    return raw


def bundle(key, run, sensor, side, epoch, challenge, sequence, previous, *, item=None, final_at=None, joint=False):
    if (item is None) == (final_at is None):
        raise ValueError("须提供握手观察或结束时刻之一")
    raw = {"format": 1, "run": run, "sensor": sensor, "side": side, "epoch": epoch,
           "challenge": challenge, "sequence": sequence, "previous": previous}
    body = raw | ({"observation": item} if item is not None else {"final": final_at})
    return {"body": body, "proof": mac(key, body, "segment")}


def parse_bundle(raw):
    document = shape(raw, ("body", "proof"))
    body = shape(document["body"], ("format", "run", "sensor", "side", "epoch", "challenge", "sequence", "previous"),
                 ("observation", "final"))
    number(body["format"], "格式版本", 1, 1)
    ident(body["run"], "运行")
    ident(body["sensor"], "采端")
    ident(body["side"], "采端位置")
    number(body["epoch"], "采端代次", 1)
    number(body["sequence"], "传输序号", 1, MAX_SEQUENCE)
    digest(body["challenge"])
    digest(body["previous"])
    digest(document["proof"])
    if ("observation" in body) == ("final" in body):
        stop("segment", "结束标记和观测须分段")
    if "observation" in body:
        observation(body["observation"])
    else:
        number(body["final"], "结束标记")
    return document


def verify(key, raw):
    return same(mac(key, raw["body"], "segment"), raw["proof"])


def stamp(body):
    return body["final"] if "final" in body else body["observation"]["at"]
