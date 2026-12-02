"""受限的离线互认文件格式及通用值约束。"""

import base64
import binascii
import hashlib
import hmac
import json
import re

IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{2,59}\Z", re.ASCII)
HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
MAX_TIME = 4_102_444_800
MAX_COUNTER = (1 << 63) - 1
ZERO = "0" * 64


class Fault(Exception):
    def __init__(self, code, message):
        self.code = code
        self.message = message
        super().__init__(message)


def stop(code, message):
    raise Fault(code, message)


def unavailable():
    stop("not_visible", "没有可办理的记录")


def denied():
    stop("forbidden", "当前登记角色没有该项权限")


def shape(value, required=(), optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or not value.keys() <= set(required) | set(optional):
        stop("fields", "对象字段与协议约定不符")
    return value


def ident(value, label="编号"):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        stop("id", label + "须为 3 至 60 位小写编号")
    return value


def digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        stop("digest", "摘要须为小写 SHA-256 十六进制")
    return value


def number(value, label="数值", start=0, end=MAX_TIME):
    if type(value) is not int or not start <= value <= end:
        stop("number", label + "超出范围")
    return value


def option(value, choices, label="选项"):
    if not isinstance(value, str) or value not in choices:
        stop("choice", label + "不支持")
    return value


def text(value, label="说明", bound=180):
    if not isinstance(value, str):
        stop("text", label + "需要文字")
    value = value.strip()
    if not 1 <= len(value) <= bound or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        stop("text", label + "为空、过长或含控制符")
    try:
        value.encode("utf-8")
    except UnicodeError:
        stop("text", label + "编码无效")
    return value


def vector(value, cap, label="列表"):
    if not isinstance(value, list) or not 1 <= len(value) <= cap:
        stop("list", label + "条目数超出范围")
    return value


def unique(items):
    if len(set(items)) != len(items):
        stop("duplicate", "存在重复的标识")
    return items


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def parse(raw):
    def members(items):
        result = {}
        for key, item in items:
            if key in result:
                stop("json", "JSON 包含重复字段")
            result[key] = item
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=members)
        canonical(value)
        return value
    except (ValueError, UnicodeError, RecursionError):
        stop("json", "必须提供合法的 UTF-8 JSON")


def hash_of(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def mac(key, value, use):
    purpose = b"trustledger/" + use.encode("ascii") + b"/v1\x00"
    return hmac.digest(key, purpose + canonical(value), "sha256").hex()


def same(left, right):
    digest(left)
    digest(right)
    return hmac.compare_digest(left, right)


def key_text(value):
    return base64.b64encode(value).decode("ascii")


def key_bytes(value):
    if not isinstance(value, str) or len(value) != 44:
        stop("key", "需要 32 字节的 Base64 登记材料")
    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        stop("key", "登记材料编码无效")
    if len(key) != 32 or key_text(key) != value:
        stop("key", "登记材料不满足当前协议")
    return key


def page(raw, default=25, cap=70):
    after = ident(raw["after"], "游标") if "after" in raw else ""
    limit = number(raw.get("limit", default), "页长", 1, cap)
    return after, limit
