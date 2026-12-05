import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing

EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
OTP = re.compile(r"[0-9]{6}")


def valid_email(value):
    return isinstance(value, str) and len(value) <= 254 and EMAIL.fullmatch(value)


class AuthStore:
    def __init__(self, path, secret):
        self.path = path
        self.secret = secret.encode()
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS otp_challenges (
                    id TEXT PRIMARY KEY, identity TEXT, extra TEXT, digest TEXT,
                    expires INTEGER, attempts INTEGER
                );
                CREATE TABLE IF NOT EXISTS otp_limits (bucket TEXT, at INTEGER);
                CREATE INDEX IF NOT EXISTS otp_limits_lookup ON otp_limits(bucket, at);
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    id TEXT PRIMARY KEY, identity TEXT, expires INTEGER
                );
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=10)

    def digest(self, value):
        return hmac.new(self.secret, value.encode(), hashlib.sha256).hexdigest()

    def reserve(self, action, identity, ip):
        now = int(time.time())
        rules = (
            (("send-account", identity, 3, 900), ("send-ip", ip, 20, 900))
            if action == "send"
            else (("verify-account", identity, 12, 900), ("verify-ip", ip, 50, 900))
        )
        buckets = [(self.digest(kind + ":" + key), maximum, period)
                   for kind, key, maximum, period in rules]
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM otp_limits WHERE at <= ?", (now - 900,))
            for bucket, maximum, period in buckets:
                count = db.execute(
                    "SELECT count(*) FROM otp_limits WHERE bucket=? AND at>?",
                    (bucket, now - period),
                ).fetchone()[0]
                if count >= maximum:
                    return False
            db.executemany("INSERT INTO otp_limits VALUES (?, ?)",
                           [(bucket, now) for bucket, _, _ in buckets])
            return True

    def issue(self, identity, extra=""):
        ident = secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(1_000_000):06d}"
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM otp_challenges WHERE expires <= ? OR identity=?",
                       (now, identity))
            db.execute("INSERT INTO otp_challenges VALUES (?, ?, ?, ?, ?, ?)",
                       (ident, identity, extra, self.digest(ident + code), now + 300, 0))
        return ident, code

    def discard(self, ident):
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM otp_challenges WHERE id=?", (ident,))

    def verify(self, ident, identity, code):
        if not ident or not isinstance(code, str) or not OTP.fullmatch(code):
            return None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT extra, digest, expires, attempts FROM otp_challenges WHERE id=? AND identity=?",
                (ident, identity),
            ).fetchone()
            if not row or row[2] <= int(time.time()) or row[3] >= 5:
                return None
            if not hmac.compare_digest(row[1], self.digest(ident + code)):
                db.execute("UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?", (ident,))
                return None
            db.execute("DELETE FROM otp_challenges WHERE id=?", (ident,))
            return row[0]

    def start_session(self, identity):
        sid = secrets.token_urlsafe(32)
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM auth_sessions WHERE expires <= ?", (now,))
            db.execute("INSERT INTO auth_sessions VALUES (?, ?, ?)",
                       (self.digest(sid), identity, now + 3600))
        return sid

    def identity(self, sid):
        if not sid:
            return None
        with closing(self.connect()) as db:
            row = db.execute("SELECT identity FROM auth_sessions WHERE id=? AND expires>?",
                             (self.digest(sid), int(time.time()))).fetchone()
            return row[0] if row else None

    def end_session(self, sid):
        if sid:
            with closing(self.connect()) as db, db:
                db.execute("DELETE FROM auth_sessions WHERE id=?", (self.digest(sid),))
