"""在管理员边界内制作并验证带审计截面的只读副本。"""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
import time

from . import files, integrity
from .store import VERSION
from .values import mac, same, shape, stop


def fields_for(stat):
    return stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size


def digest_file(path):
    with files.opened(path) as source:
        start = os.fstat(source.fileno())
        value = hashlib.file_digest(source, "sha256").hexdigest()
        if fields_for(start) != fields_for(os.fstat(source.fileno())):
            stop("copy_changed", "副本在核对期间发生变化")
    return start, value


def report(path, audit):
    target = Path(path).absolute()
    before, digest = digest_file(target)
    try:
        with closing(sqlite3.connect(target.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA user_version").fetchone()[0] not in {VERSION, VERSION - 1}:
                stop("schema", "副本结构不受支持")
            checked = integrity.inspect(db, audit)
    except sqlite3.Error:
        stop("copy_read", "副本无法只读核对")
    if fields_for(before) != fields_for(target.stat(follow_symlinks=False)):
        stop("copy_changed", "副本已被替换")
    return checked | {"sha256": digest, "bytes": before.st_size}


def _copy(source, target):
    timeout = time.monotonic() + 25

    def watch(status, remaining, total):
        if time.monotonic() > timeout:
            stop("copy_timeout", "账本忙，未能在时限内取得快照")

    with closing(sqlite3.connect(target)) as db:
        source.backup(db, pages=128, progress=watch, sleep=0.05)
        if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            stop("copy_storage", "无法保存为单文件副本")


def seal(value, audit):
    if not value["ok"]:
        stop("copy_integrity", "副本没有通过完整性核对")
    document = {"format": 1, "sha256": value["sha256"], "bytes": value["bytes"],
                "head": value["activity"]["head"], "events": value["activity"]["events"]}
    return {"checkpoint": document, "signature": mac(audit.key, document, "checkpoint")}


def create(desk, path):
    output = files.reserve(path)
    with NamedTemporaryFile(dir=output.parent, prefix=".trust-backup-", delete=False) as staging:
        local = Path(staging.name)
    try:
        with closing(desk.store.open()) as opened:
            _copy(opened, local)
        document = seal(report(local, desk.audit), desk.audit)
        with local.open("rb") as stored:
            os.fsync(stored.fileno())
        try:
            os.link(local, output, follow_symlinks=False)
        except FileExistsError:
            stop("file_exists", "不能覆盖已有副本")
        fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return document
    finally:
        local.unlink(missing_ok=True)


def verify(desk, path, raw):
    shape(raw, ("checkpoint", "signature"))
    checkpoint = shape(raw["checkpoint"], ("format", "sha256", "bytes", "head", "events"))
    if not same(mac(desk.audit.key, checkpoint, "checkpoint"), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    checked = report(path, desk.audit)
    if not checked["ok"]:
        return {"valid": False, "reason": "integrity", "findings": checked["findings"]}
    if seal(checked, desk.audit)["checkpoint"] != checkpoint:
        return {"valid": False, "reason": "snapshot_changed"}
    return {"valid": True, "checkpoint": checkpoint, "counts": checked["counts"]}
