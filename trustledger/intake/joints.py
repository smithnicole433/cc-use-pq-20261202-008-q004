"""声明并核对一项联测的观察侧、必经跳与转接关系。

联测把一个端到端试验拆成若干相邻的跳。每个跳由两个经认证的观察侧共同记录，
相邻跳之间由一条转接声明连起来。转接声明只说明哪两个侧面属于同一次转接；
实际是否同一次转接由两侧观察共同携带的转接摘要证明，而不由声明本身担保。
"""

from ..values import canonical, hash_of, ident, number, option, parse, shape, stop, text, unique, vector
from . import runs

MAX_SIDES = 16
MAX_HOPS = 12
MAX_PATHS = 12
ROLES = {"client", "server"}


def hop_document(raw):
    shape(raw, ("code",), ("label", "required"))
    code = ident(raw["code"], "跳")
    label = text(raw["label"], "跳名称") if "label" in raw else code
    required = raw.get("required", True)
    if type(required) is not bool:
        stop("choice", "跳的必经标记需要布尔值")
    return {"code": code, "label": label, "required": required}


def binding(raw, lab, db):
    shape(raw, ("side", "hop", "role", "sensor"), ("epoch",))
    side = ident(raw["side"], "观察侧")
    role = option(raw["role"], ROLES, "观察角色")
    sensor = runs.selected_sensor(db, lab, raw["sensor"], role)
    epoch = number(raw.get("epoch", sensor["epoch"]), "采端代次", 1)
    if epoch != sensor["epoch"]:
        stop("joint", "联测须锁定采端当前代次")
    return {"side": side, "hop": ident(raw["hop"], "跳"), "role": role,
            "sensor": sensor["code"], "epoch": epoch}


def carried_document(raw, hops, lab, db, run_code):
    shape(raw, ("hop", "run"))
    hop, prior = ident(raw["hop"], "沿用跳"), ident(raw["run"], "原运行")
    if hop not in hops:
        stop("joint", "沿用证据引用了未声明的跳")
    if prior == run_code:
        stop("joint", "不能沿用本次运行自身的证据")
    row = runs.get(db, prior)
    if not row or row["lab"] != lab:
        stop("joint", "沿用证据须来自本实验室的既有运行")
    document = stored(db, prior)
    if not document or not any(item["code"] == hop for item in document["hops"]):
        stop("joint", "原运行没有声明该跳的联测证据")
    return {"hop": hop, "run": prior}


def transit_document(raw, by_side):
    shape(raw, ("code", "from", "to"))
    link = {"code": ident(raw["code"], "转接"),
            "from": ident(raw["from"], "转接出发点"), "to": ident(raw["to"], "转接到达点")}
    if link["from"] not in by_side or link["to"] not in by_side:
        stop("joint", "转接引用了未声明的观察侧")
    if by_side[link["from"]]["role"] != "server" or by_side[link["to"]]["role"] != "client":
        stop("joint", "转接须由前一跳的服务侧指向后一跳的客户侧")
    return link


def path_document(raw, hops, by_side):
    shape(raw, ("code", "hops"), ("transits", "label"))
    code = ident(raw["code"], "路径")
    selected = [ident(item, "路径跳") for item in vector(raw["hops"], MAX_HOPS, "路径跳")]
    unique(selected)
    codes = {hop["code"] for hop in hops}
    if not set(selected) <= codes:
        stop("joint", "路径引用了未声明的跳")
    required = {hop["code"] for hop in hops if hop["required"]}
    if not required <= set(selected):
        stop("joint", "路径须经过全部必经跳")
    links = [transit_document(item, by_side)
             for item in vector(raw["transits"], MAX_HOPS, "转接")] if raw.get("transits") else []
    unique([item["code"] for item in links])
    unique([(link["from"], link["to"]) for link in links])
    label = text(raw["label"], "路径名称") if "label" in raw else code
    for first, second in zip(selected, selected[1:]):
        edge = (hop_sides_by(by_side, first)["server"], hop_sides_by(by_side, second)["client"])
        if sum((link["from"], link["to"]) == edge for link in links) != 1:
            stop("joint", "相邻跳之间须有一条明确的转接声明")
    if len(links) != max(len(selected) - 1, 0):
        stop("joint", "转接声明须恰好连接路径中的相邻跳")
    return {"code": code, "label": label, "hops": selected, "transits": links}


def hop_sides_by(by_side, hop):
    found = {item["role"]: item["side"] for item in by_side.values() if item["hop"] == hop}
    if sorted(found) != ["client", "server"]:
        stop("joint", "跳的观察侧声明不完整")
    return found


def default_path(code, hops, by_side):
    ordered = [hop["code"] for hop in hops]
    links = []
    for first, second in zip(ordered, ordered[1:]):
        links.append({"code": "link-" + first + "-" + second,
                      "from": hop_sides_by(by_side, first)["server"],
                      "to": hop_sides_by(by_side, second)["client"]})
    return {"code": code, "label": code, "hops": ordered, "transits": links}


def normalise(db, lab, raw, run_code):
    shape(raw, ("sides", "hops", "paths"), ("code", "carried", "collect"))
    code = ident(raw.get("code", run_code), "联测")
    hops = [hop_document(item) for item in vector(raw["hops"], MAX_HOPS, "跳")]
    unique([item["code"] for item in hops])
    known = {item["code"] for item in hops}
    collect = [ident(item, "采集跳") for item in vector(raw["collect"], MAX_HOPS, "采集跳")] \
        if "collect" in raw else sorted(known)
    unique(collect)
    if not set(collect) <= known or not collect:
        stop("joint", "采集跳须属于本联测且至少一项")
    carried = [carried_document(item, known, lab, db, run_code)
               for item in vector(raw["carried"], MAX_HOPS, "沿用证据")] if "carried" in raw else []
    unique([item["hop"] for item in carried])
    if {item["hop"] for item in carried} != known - set(collect):
        stop("joint", "未采集的跳须逐项说明沿用的原运行")
    sides = [binding(item, lab, db) for item in vector(raw["sides"], MAX_SIDES, "观察侧")]
    unique([item["side"] for item in sides])
    unique([item["sensor"] for item in sides])
    if {item["hop"] for item in sides} != set(collect):
        stop("joint", "观察侧须恰好覆盖本次重新采集的跳")
    for hop in collect:
        roles = [item["role"] for item in sides if item["hop"] == hop]
        if sorted(roles) != ["client", "server"]:
            stop("joint", "重新采集的跳须各有客户侧和服务侧观察")
    if unique([item["sensor"] for item in sides]) != [item["sensor"] for item in sides]:
        stop("joint", "同一采端不能占用两个观察侧")
    inherited = []
    for item in carried:
        prior = stored(db, item["run"])
        found = [side | {"run": item["run"]} for side in prior["sides"] if side["hop"] == item["hop"]]
        if sorted(side["role"] for side in found) != ["client", "server"]:
            stop("joint", "原运行缺少该跳的完整观察侧")
        inherited.extend(found)
    new_sides = [item | {"run": run_code} for item in sides]
    all_sides = new_sides + inherited
    unique([item["side"] for item in all_sides])
    by_side = {item["side"]: item for item in all_sides}
    for item in all_sides:
        hop_sides_by(by_side, item["hop"])
    paths = [path_document(item, hops, by_side) for item in vector(raw.get("paths", []), MAX_PATHS, "路径")]
    unique([item["code"] for item in paths])
    if not paths:
        paths = [default_path(code, hops, by_side)]
    covered = {hop for path in paths for hop in path["hops"]}
    if covered != known:
        stop("joint", "每项跳都须在路径中说明")
    if known & {path["code"] for path in paths}:
        stop("joint", "跳和路径须使用不同编号，便于逐项对照")
    return {"code": code, "run": run_code, "sides": sorted(all_sides, key=lambda item: item["side"]),
            "hops": sorted(hops, key=lambda item: item["code"]),
            "paths": sorted(paths, key=lambda item: item["code"]),
            "collect": sorted(collect), "carried": sorted(carried, key=lambda item: item["hop"])}


def anchors(document):
    """运行仍须登记首尾两端的采端，作为权属和审计锚点。"""
    path = document["paths"][0]
    first, last = path["hops"][0], path["hops"][-1]
    opening = next(item for item in document["sides"] if item["hop"] == first and item["role"] == "client")
    closing = next(item for item in document["sides"] if item["hop"] == last and item["role"] == "server")
    return {"client": opening["sensor"], "client_epoch": opening["epoch"],
            "server": closing["sensor"], "server_epoch": closing["epoch"]}


def stored(db, run):
    row = db.execute("SELECT document FROM joints WHERE run=?", (run,)).fetchone()
    return parse(row["document"]) if row else None


def carried_run(document, hop):
    for item in document["carried"]:
        if item["hop"] == hop:
            return item["run"]
    return None


def digest_of(document):
    return hash_of(document)


def by_side(document):
    return {item["side"]: item for item in document["sides"]}


def side_for_sensor(document, person):
    found = [item for item in document["sides"]
             if item["sensor"] == person.code and item["role"] == person.side
             and item["run"] == document["run"]]
    if len(found) != 1:
        stop("joint", "当前采端不属于该项联测本次采集的侧面")
    return found[0]


def hop_sides(document, hop):
    return hop_sides_by(by_side(document), hop)


def hop_label(document, hop):
    return next(item["label"] for item in document["hops"] if item["code"] == hop)


def hop_required(document, hop):
    return next(item["required"] for item in document["hops"] if item["code"] == hop)


def links(document):
    result = {}
    for path in document["paths"]:
        for link in path["transits"]:
            result[(link["from"], link["to"])] = link["code"]
    return result


def link_code(document, path_code, first, second):
    edge = (hop_sides(document, first)["server"], hop_sides(document, second)["client"])
    for path in document["paths"]:
        if path["code"] == path_code:
            for link in path["transits"]:
                if (link["from"], link["to"]) == edge:
                    return link["code"]
    return None


def adjacent_transits(document, side):
    chosen = []
    for (first, second), code in links(document).items():
        if first == side:
            chosen.append({"transit": code, "hop": by_side(document)[second]["hop"], "role": "outgoing"})
        if second == side:
            chosen.append({"transit": code, "hop": by_side(document)[first]["hop"], "role": "incoming"})
    return chosen


def side_run(document, side):
    return by_side(document)[side]["run"]


def store(db, run, document):
    db.execute("INSERT INTO joints VALUES(?,?,?,?)",
               (run, document["code"], canonical(document), hash_of(document)))
