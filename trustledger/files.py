"""读写私有的交换文件和独占的导出结果。"""

import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from .values import canonical, parse, stop

MAX_DOCUMENT = 512 * 1024
MAX_LINE = 32 * 1024
MAX_RECORDS = 128


def opened(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    output = os.fdopen(fd, "rb")
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        output.close()
        stop("file_permissions", "仅可读取当前账户独占的普通文件")
    return output


def content(path, cap=MAX_DOCUMENT):
    with opened(path) as source:
        raw = source.read(cap + 1)
    if len(raw) > cap:
        stop("file_size", "交换文件超过长度限制")
    return raw


def load(path):
    return parse(content(path))


def records(path):
    with opened(path) as source:
        for index in range(1, MAX_RECORDS + 2):
            raw = source.readline(MAX_LINE + 1)
            if not raw:
                break
            if len(raw) > MAX_LINE:
                stop("line_size", "证据片段超过单行限制")
            if index > MAX_RECORDS:
                stop("file_size", "证据片段数超过文件限制")
            if not raw.strip():
                stop("jsonl", "证据序段不允许空行")
            yield parse(raw)


def reserve(path):
    target = Path(path).absolute()
    if target.exists() or target.is_symlink():
        stop("file_exists", "目的文件已存在")
    return target


def save(path, value):
    return save_bytes(path, canonical(value) + b"\n")


def save_bytes(path, raw):
    destination = reserve(path)
    staging = None
    try:
        with NamedTemporaryFile(dir=destination.parent, prefix=".trustledger-", delete=False) as tmp:
            staging = Path(tmp.name)
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
        try:
            os.link(staging, destination, follow_symlinks=False)
        except FileExistsError:
            stop("file_exists", "目的文件已存在")
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return destination
    finally:
        if staging:
            staging.unlink(missing_ok=True)


def save_records(path, items):
    return save_bytes(path, b"".join(canonical(item) + b"\n" for item in items))
