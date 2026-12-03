"""离线送审账本和证据读取事务。"""

from contextlib import contextmanager
from pathlib import Path
import os
import sqlite3

from .values import stop

SCHEMA = """
CREATE TABLE labs(code TEXT PRIMARY KEY,title TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE principals(
 code TEXT PRIMARY KEY, lab TEXT NOT NULL REFERENCES labs(code), role TEXT NOT NULL,
 side TEXT, active INTEGER NOT NULL DEFAULT 1, epoch INTEGER NOT NULL DEFAULT 1, key BLOB NOT NULL UNIQUE
);
CREATE TABLE profiles(
 code TEXT PRIMARY KEY, revision INTEGER NOT NULL, owner TEXT NOT NULL REFERENCES labs(code),
 family TEXT NOT NULL, document BLOB NOT NULL, digest TEXT NOT NULL, created INTEGER NOT NULL,
 retired INTEGER, UNIQUE(owner,family,revision)
);
CREATE TABLE runs(
 code TEXT PRIMARY KEY, lab TEXT NOT NULL REFERENCES labs(code), operator TEXT NOT NULL REFERENCES principals(code),
 profile TEXT NOT NULL REFERENCES profiles(code), profile_digest TEXT NOT NULL, title TEXT NOT NULL,
 client TEXT NOT NULL REFERENCES principals(code), client_epoch INTEGER NOT NULL,
 server TEXT NOT NULL REFERENCES principals(code), server_epoch INTEGER NOT NULL,
 opens INTEGER NOT NULL, ends INTEGER NOT NULL, submitted INTEGER NOT NULL, state TEXT NOT NULL,
 frozen INTEGER, hold_reason TEXT, challenge TEXT NOT NULL
);
CREATE INDEX runs_lab ON runs(lab,code);
CREATE TABLE streams(
 run TEXT NOT NULL REFERENCES runs(code), side TEXT NOT NULL, next INTEGER NOT NULL DEFAULT 1,
 head TEXT NOT NULL, last_at INTEGER, closed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(run,side)
);
CREATE TABLE segments(
 run TEXT NOT NULL, side TEXT NOT NULL, sequence INTEGER NOT NULL,
 state TEXT NOT NULL, body BLOB NOT NULL, proof TEXT NOT NULL, digest TEXT NOT NULL,
 arrived INTEGER NOT NULL, PRIMARY KEY(run,side,sequence),
 FOREIGN KEY(run,side) REFERENCES streams(run,side)
);
CREATE TABLE alternate_segments(
 run TEXT NOT NULL, side TEXT NOT NULL, sequence INTEGER NOT NULL, digest TEXT NOT NULL,
 body BLOB NOT NULL, proof TEXT NOT NULL, arrived INTEGER NOT NULL,
 PRIMARY KEY(run,side,sequence,digest), FOREIGN KEY(run,side,sequence) REFERENCES segments(run,side,sequence)
);
CREATE TABLE incidents(
 id INTEGER PRIMARY KEY, run TEXT NOT NULL REFERENCES runs(code), side TEXT NOT NULL,
 sequence INTEGER NOT NULL, kind TEXT NOT NULL, evidence TEXT, arrived INTEGER NOT NULL,
 UNIQUE(run,side,sequence,kind,evidence)
);
CREATE TABLE observations(
 run TEXT NOT NULL, side TEXT NOT NULL, specimen TEXT NOT NULL, connection TEXT NOT NULL, at INTEGER NOT NULL,
 sequence INTEGER NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(run,side,specimen),
 FOREIGN KEY(run,side,sequence) REFERENCES segments(run,side,sequence)
);
CREATE TABLE joints(
 run TEXT PRIMARY KEY REFERENCES runs(code), code TEXT NOT NULL, document BLOB NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE findings(
 run TEXT NOT NULL REFERENCES runs(code), specimen TEXT NOT NULL, payload BLOB NOT NULL,
 PRIMARY KEY(run,specimen)
);
CREATE TABLE attestations(
 run TEXT PRIMARY KEY REFERENCES runs(code), lab TEXT NOT NULL REFERENCES labs(code),
 reviewer TEXT NOT NULL REFERENCES principals(code), sequence INTEGER NOT NULL UNIQUE, signed_at INTEGER NOT NULL,
 payload BLOB NOT NULL, proof TEXT NOT NULL
);
CREATE TABLE recognitions(
 code TEXT PRIMARY KEY, proposer TEXT NOT NULL REFERENCES principals(code), from_lab TEXT NOT NULL REFERENCES labs(code),
 to_lab TEXT NOT NULL REFERENCES labs(code), left_run TEXT NOT NULL REFERENCES attestations(run),
 right_run TEXT NOT NULL REFERENCES attestations(run), comparison BLOB NOT NULL, comparison_hash TEXT NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL,
 reviewer TEXT REFERENCES principals(code), decided INTEGER, reason TEXT, receipt BLOB, proof TEXT
);
CREATE INDEX recognitions_from ON recognitions(from_lab,code);
CREATE INDEX recognitions_to ON recognitions(to_lab,code);
CREATE TABLE reruns(
 original TEXT PRIMARY KEY REFERENCES runs(code), replacement TEXT NOT NULL UNIQUE REFERENCES runs(code),
 operator TEXT NOT NULL REFERENCES principals(code), at INTEGER NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE withdrawals(
 run TEXT PRIMARY KEY REFERENCES attestations(run), at INTEGER NOT NULL, reviewer TEXT NOT NULL REFERENCES principals(code),
 cause TEXT NOT NULL
);
CREATE TABLE incidents_access(
 run TEXT NOT NULL REFERENCES runs(code), auditor TEXT NOT NULL REFERENCES principals(code),
 opened INTEGER NOT NULL, PRIMARY KEY(run,auditor)
);
CREATE TABLE incident_decisions(
 run TEXT PRIMARY KEY REFERENCES runs(code), examiner TEXT NOT NULL REFERENCES principals(code),
 decided INTEGER NOT NULL, result TEXT NOT NULL, basis BLOB NOT NULL, proof TEXT NOT NULL
);
CREATE TABLE events(
 seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, lab TEXT NOT NULL, actor TEXT NOT NULL,
 kind TEXT NOT NULL, subject TEXT NOT NULL, detail BLOB NOT NULL,
 previous TEXT NOT NULL, proof TEXT NOT NULL
);
CREATE INDEX events_lab ON events(lab,seq);
CREATE TABLE operations(
 actor TEXT NOT NULL REFERENCES principals(code), epoch INTEGER NOT NULL, request TEXT NOT NULL,
 fingerprint TEXT NOT NULL, result BLOB NOT NULL, PRIMARY KEY(actor,epoch,request)
);
CREATE TABLE references_seen(
 actor TEXT NOT NULL REFERENCES principals(code), epoch INTEGER NOT NULL, reference TEXT NOT NULL,
 arrived INTEGER NOT NULL, PRIMARY KEY(actor,epoch,reference)
);
CREATE TABLE trust_versions(
 actor TEXT NOT NULL REFERENCES principals(code), epoch INTEGER NOT NULL, key BLOB NOT NULL UNIQUE,
 start INTEGER NOT NULL, end INTEGER, PRIMARY KEY(actor,epoch)
);
CREATE TRIGGER immutable_events_before_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT,'frozen activity'); END;
CREATE TRIGGER immutable_events_before_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT,'frozen activity'); END;
CREATE TRIGGER immutable_receipts_before_update BEFORE UPDATE ON attestations
BEGIN SELECT RAISE(ABORT,'frozen attestation'); END;
CREATE TRIGGER immutable_receipts_before_delete BEFORE DELETE ON attestations
BEGIN SELECT RAISE(ABORT,'frozen attestation'); END;
CREATE TRIGGER immutable_findings_before_update BEFORE UPDATE ON findings
BEGIN SELECT RAISE(ABORT,'frozen finding'); END;
CREATE TRIGGER immutable_findings_before_delete BEFORE DELETE ON findings
BEGIN SELECT RAISE(ABORT,'frozen finding'); END;
"""

JOINTS = """CREATE TABLE joints(
 run TEXT PRIMARY KEY REFERENCES runs(code), code TEXT NOT NULL, document BLOB NOT NULL, digest TEXT NOT NULL
)"""
VERSION = 2


class Store:
    def __init__(self, path, timeout=4):
        self.path, self.timeout = Path(path).absolute(), timeout

    def open(self):
        if self.path.is_symlink():
            stop("storage", "数据库路径不能是符号链接")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                             isolation_level=None, timeout=self.timeout)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    def initialise(self):
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if self.path.is_symlink() or not self.path.is_file():
                stop("storage", "数据库路径须为普通文件")
        else:
            os.close(fd)
        db = self.open()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1, VERSION}:
                stop("storage", "数据库版本不受支持")
            if version == 1:
                db.execute(JOINTS)
                db.execute(f"PRAGMA user_version={VERSION}")
            if version == 0:
                statement = ""
                for line in SCHEMA.splitlines(keepends=True):
                    statement += line
                    if sqlite3.complete_statement(statement):
                        db.execute(statement)
                        statement = ""
                if statement.strip():
                    raise RuntimeError("数据库定义不完整")
                db.execute(f"PRAGMA user_version={VERSION}")
            db.commit()
        finally:
            db.close()

    @contextmanager
    def transaction(self, *, write=False):
        db = self.open()
        try:
            if db.execute("PRAGMA user_version").fetchone()[0] != VERSION:
                stop("storage", "数据库未完成初始化")
            if not write:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) & 255 in {sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_BUSY}:
                stop("busy", "账本暂忙，可重新办理")
            raise
        finally:
            db.close()


@contextmanager
def isolate(db):
    db.execute("SAVEPOINT handling")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO handling")
        raise
    finally:
        db.execute("RELEASE handling")
