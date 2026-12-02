"""登记实验室角色、采端身份及当前消息认证材料。"""

from dataclasses import dataclass
import secrets

from .values import digest, denied, hash_of, ident, key_bytes, mac, number, option, same, shape, stop, text, unavailable

ROLES = {"operator", "sensor", "auditor"}
SIDES = {"client", "server"}
WINDOW = 180


@dataclass(frozen=True)
class Actor:
    code: str
    lab: str
    role: str
    side: str | None
    epoch: int


def peer(db, code):
    return db.execute("SELECT * FROM principals WHERE code=?", (ident(code, "参与人"),)).fetchone()


def lab(db, code):
    return db.execute("SELECT * FROM labs WHERE code=?", (ident(code, "实验室"),)).fetchone()


def register_lab(db, raw, at, audit):
    shape(raw, ("lab", "title"))
    code, title = ident(raw["lab"]), text(raw["title"], "实验室名称")
    if lab(db, code):
        stop("exists", "实验室已登记")
    db.execute("INSERT INTO labs(code,title) VALUES(?,?)", (code, title))
    audit.record(db, at, code, "registry", "lab_registered", code, {})
    return {"lab": code, "title": title}


def register_actor(db, raw, at, audit):
    shape(raw, ("actor", "lab", "role", "material"), ("side",))
    code, selected = ident(raw["actor"]), lab(db, raw["lab"])
    if not selected or not selected["active"]:
        unavailable()
    role = option(raw["role"], ROLES, "岗位")
    if (role == "sensor") != ("side" in raw):
        stop("side", "只有采端需要登记握手侧别")
    side = option(raw["side"], SIDES, "握手侧别") if role == "sensor" else None
    key = key_bytes(raw["material"])
    if peer(db, code) or db.execute("SELECT 1 FROM trust_versions WHERE key=?", (key,)).fetchone():
        stop("exists", "身份或认证材料已登记")
    db.execute("INSERT INTO principals(code,lab,role,side,key) VALUES(?,?,?,?,?)",
               (code, selected["code"], role, side, key))
    db.execute("INSERT INTO trust_versions VALUES(?,?,?, ?,NULL)", (code, 1, key, at))
    audit.record(db, at, selected["code"], "registry", "principal_registered", code, {"role": role, "side": side})
    return {"actor": code, "lab": selected["code"], "role": role, "epoch": 1}


def change(db, raw, at, audit):
    shape(raw, ("actor", "operation"), ("material",))
    saved = peer(db, raw["actor"])
    if not saved:
        unavailable()
    action = option(raw["operation"], {"disable", "rotate"}, "登记变更")
    if (action == "rotate") != ("material" in raw):
        stop("key", "轮换须提供新的独立材料")
    if action == "disable" and not saved["active"]:
        return {"changed": False, "actor": saved["code"], "epoch": saved["epoch"]}
    key = key_bytes(raw["material"]) if action == "rotate" else saved["key"]
    if action == "rotate" and db.execute("SELECT 1 FROM trust_versions WHERE key=?", (key,)).fetchone():
        stop("exists", "新材料不可重复使用")
    epoch = saved["epoch"] + int(action == "rotate")
    db.execute("UPDATE trust_versions SET end=? WHERE actor=? AND epoch=? AND end IS NULL",
               (at, saved["code"], saved["epoch"]))
    if action == "rotate":
        db.execute("INSERT INTO trust_versions VALUES(?,?,?,?,NULL)", (saved["code"], epoch, key, at))
    db.execute("UPDATE principals SET active=?,epoch=?,key=? WHERE code=?",
               (int(action == "rotate"), epoch, key, saved["code"]))
    audit.record(db, at, saved["lab"], "registry", "principal_changed", saved["code"],
                 {"operation": action, "epoch": epoch})
    return {"changed": True, "actor": saved["code"], "epoch": epoch}


def actor(row):
    return Actor(row["code"], row["lab"], row["role"], row["side"], row["epoch"])


def need(person, *roles):
    if person.role not in roles:
        denied()


def build_request(key, actor_code, at, request, operation, body):
    unsigned = {"version": 1, "actor": actor_code, "at": at, "request": request, "operation": operation,
                "reference": secrets.token_hex(32), "body": body}
    return unsigned | {"proof": mac(key, unsigned, "operation")}


def authenticate(db, raw, now):
    shape(raw, ("version", "actor", "at", "request", "operation", "reference", "body", "proof"))
    number(raw["version"], "协议版本", 1, 1)
    at = number(raw["at"], "送审时刻")
    ident(raw["request"], "办理号")
    ident(raw["operation"], "操作")
    ref = digest(raw["reference"])
    if not isinstance(raw["body"], dict):
        stop("fields", "办理正文须为对象")
    row = peer(db, raw["actor"])
    unsigned = {key: val for key, val in raw.items() if key != "proof"}
    check = mac(row["key"] if row else bytes(32), unsigned, "operation")
    if not same(check, raw["proof"]) or not row or not row["active"] or abs(now - at) > WINDOW:
        stop("authentication", "操作认证失败")
    existing = db.execute("SELECT 1 FROM references_seen WHERE actor=? AND epoch=? AND reference=?",
                          (row["code"], row["epoch"], ref)).fetchone()
    if existing:
        stop("replay", "该操作信封已经受理，请用新信封查询原办理")
    db.execute("INSERT INTO references_seen VALUES(?,?,?,?)", (row["code"], row["epoch"], ref, now))
    return actor(row)


def history_key(db, code, epoch):
    return db.execute("SELECT * FROM trust_versions WHERE actor=? AND epoch=?", (code, epoch)).fetchone()


def prune(db, now):
    return db.execute("DELETE FROM references_seen WHERE arrived<?", (now - 2 * WINDOW,)).rowcount
