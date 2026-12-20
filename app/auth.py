import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time

from .config import DATA_DIR

AUTH_DB = DATA_DIR / "auth.sqlite3"
PBKDF2_ROUNDS = 310000
SESSION_DAYS = 30
TOKEN_HOURS = 24


def _connect():
    conn = sqlite3.connect(AUTH_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_auth_db():
    with _connect() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_hash TEXT,
            google_sub TEXT UNIQUE,role TEXT NOT NULL DEFAULT 'user',status TEXT NOT NULL DEFAULT 'pending',
            plan TEXT,email_verified INTEGER NOT NULL DEFAULT 0,created REAL NOT NULL,updated REAL NOT NULL,
            approved_at REAL,approved_by TEXT,last_login REAL
        );
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY,csrf_token TEXT NOT NULL,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created REAL NOT NULL,expires REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
        CREATE TABLE IF NOT EXISTS email_tokens(
            token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            purpose TEXT NOT NULL,created REAL NOT NULL,expires REAL NOT NULL,used REAL
        );
        CREATE INDEX IF NOT EXISTS email_tokens_user ON email_tokens(user_id,purpose);
        CREATE TABLE IF NOT EXISTS rate_limits(bucket TEXT PRIMARY KEY,window_start REAL NOT NULL,attempts INTEGER NOT NULL);
        """)
        conn.commit()


def _hash_token(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return "pbkdf2_sha256$" + str(PBKDF2_ROUNDS) + "$" + salt.hex() + "$" + digest.hex()


def _password_valid(password, stored):
    try:
        algorithm, rounds, salt_hex, digest_hex = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(actual.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _admin_email():
    return (os.environ.get("OSINT_ADMIN_EMAIL") or "").strip().lower()


def _public(row):
    if not row:
        return None
    d = dict(row)
    d.pop("password_hash", None)
    d.pop("google_sub", None)
    d.pop("csrf_token", None)
    return d


def get_user(user_id):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return _public(row)


def get_user_by_email(email):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email.strip(),)).fetchone()
    return _public(row)


def register_user(email, password):
    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Ingresá un correo válido.")
    if len(password) < 10 or len(password) > 256:
        raise ValueError("La contraseña debe tener entre 10 y 256 caracteres.")
    now = time.time()
    user_id = secrets.token_urlsafe(18)
    admin = bool(_admin_email() and hmac.compare_digest(email, _admin_email()))
    with _connect() as conn:
        if conn.execute("SELECT 1 FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone():
            raise ValueError("Ya existe una cuenta con ese correo.")
        conn.execute(
            "INSERT INTO users(id,email,password_hash,role,status,plan,email_verified,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
            (user_id,email,_password_hash(password),"admin" if admin else "user","approved" if admin else "pending",None,0,now,now),
        )
        conn.commit()
    return get_user(user_id)


def authenticate(email, password):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email.strip(),)).fetchone()
        if not row or not row["password_hash"] or not _password_valid(password, row["password_hash"]):
            return None
        conn.execute("UPDATE users SET last_login=?,updated=? WHERE id=?", (time.time(),time.time(),row["id"]))
        conn.commit()
        return _public(row)


def upsert_google_user(email, google_sub, verified):
    email = email.strip().lower()
    if not email or not google_sub:
        raise ValueError("Google no devolvió una identidad válida.")
    now = time.time()
    admin = bool(_admin_email() and hmac.compare_digest(email, _admin_email()))
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
        if row:
            if row["google_sub"] and row["google_sub"] != google_sub:
                raise ValueError("Ese correo ya está vinculado a otra identidad de Google.")
            conn.execute(
                "UPDATE users SET google_sub=?,email_verified=MAX(email_verified,?),role=CASE WHEN ? THEN 'admin' ELSE role END,status=CASE WHEN ? THEN 'approved' ELSE status END,updated=?,last_login=? WHERE id=?",
                (google_sub,int(bool(verified)),int(admin and bool(verified)),int(admin and bool(verified)),now,now,row["id"]),
            )
            user_id = row["id"]
        else:
            user_id = secrets.token_urlsafe(18)
            conn.execute(
                "INSERT INTO users(id,email,google_sub,role,status,plan,email_verified,created,updated,last_login) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (user_id,email,google_sub,"admin" if admin else "user","approved" if admin else "pending",None,int(bool(verified)),now,now,now),
            )
        conn.commit()
    return get_user(user_id)


def create_guest_user():
    now = time.time()
    user_id = "guest_" + secrets.token_urlsafe(18)
    email = user_id + "@guest.invalid"
    with _connect() as conn:
        conn.execute(
            "INSERT INTO users(id,email,password_hash,role,status,plan,email_verified,created,updated,last_login) VALUES(?,?,NULL,'user','approved','guest',1,?,?,?)",
            (user_id, email, now, now, now),
        )
        conn.commit()
    return get_user(user_id)


def create_session(user_id):
    raw, csrf = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
    now = time.time()
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE expires<?", (now,))
        conn.execute("INSERT INTO sessions(token_hash,csrf_token,user_id,created,expires) VALUES(?,?,?,?,?)",
                     (_hash_token(raw),csrf,user_id,now,now + SESSION_DAYS * 86400))
        conn.commit()
    return raw, csrf


def session_user(raw):
    if not raw:
        return None
    with _connect() as conn:
        row = conn.execute(
            "SELECT u.*,s.csrf_token FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",
            (_hash_token(raw),time.time()),
        ).fetchone()
    return dict(row) if row else None


def revoke_session(raw):
    if raw:
        with _connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (_hash_token(raw),))
            conn.commit()


def issue_token(user_id, purpose):
    raw, now = secrets.token_urlsafe(40), time.time()
    with _connect() as conn:
        conn.execute("UPDATE email_tokens SET used=? WHERE user_id=? AND purpose=? AND used IS NULL", (now,user_id,purpose))
        conn.execute("INSERT INTO email_tokens(token_hash,user_id,purpose,created,expires) VALUES(?,?,?,?,?)",
                     (_hash_token(raw),user_id,purpose,now,now + TOKEN_HOURS * 3600))
        conn.commit()
    return raw


def consume_token(raw, purpose):
    if not raw:
        return None
    now = time.time()
    with _connect() as conn:
        row = conn.execute(
            "SELECT user_id FROM email_tokens WHERE token_hash=? AND purpose=? AND used IS NULL AND expires>?",
            (_hash_token(raw),purpose,now),
        ).fetchone()
        if not row:
            return None
        conn.execute("UPDATE email_tokens SET used=? WHERE token_hash=?", (now,_hash_token(raw)))
        if purpose == "verify":
            conn.execute("UPDATE users SET email_verified=1,updated=? WHERE id=?", (now,row["user_id"]))
        conn.commit()
        return row["user_id"]


def reset_password(raw, password):
    if len(password) < 10 or len(password) > 256:
        raise ValueError("La contraseña debe tener entre 10 y 256 caracteres.")
    user_id = consume_token(raw, "reset")
    if not user_id:
        return False
    with _connect() as conn:
        conn.execute("UPDATE users SET password_hash=?,updated=? WHERE id=?", (_password_hash(password),time.time(),user_id))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.commit()
    return True


def list_users():
    with _connect() as conn:
        rows = conn.execute("SELECT id,email,role,status,plan,email_verified,created,updated,approved_at,last_login FROM users ORDER BY created DESC").fetchall()
    return [dict(r) for r in rows]


def update_user(user_id, status=None, role=None, plan=None, admin_id=None):
    if status is not None and status not in {"pending","approved","rejected","suspended"}:
        raise ValueError("Estado no válido.")
    if role is not None and role not in {"user","admin"}:
        raise ValueError("Rol no válido.")
    now = time.time()
    with _connect() as conn:
        row = conn.execute("SELECT id FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            return None
        fields, values = [], []
        if status is not None:
            fields.append("status=?"); values.append(status)
            if status == "approved":
                fields.extend(["approved_at=?","approved_by=?"]); values.extend([now,admin_id])
        if role is not None:
            fields.append("role=?"); values.append(role)
        if plan is not None:
            fields.append("plan=?"); values.append(plan.strip()[:40] or None)
        fields.append("updated=?"); values.extend([now,user_id])
        conn.execute("UPDATE users SET " + ",".join(fields) + " WHERE id=?", values)
        if status is not None and status != "approved":
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.commit()
    return get_user(user_id)


def revoke_user_sessions(user_id):
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.commit()


init_auth_db()


def rate_limit_allow(bucket, maximum=10, window_seconds=900):
    now = time.time()
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT window_start,attempts FROM rate_limits WHERE bucket=?", (bucket,)).fetchone()
        if not row or now - row["window_start"] >= window_seconds:
            conn.execute(
                "INSERT INTO rate_limits(bucket,window_start,attempts) VALUES(?,?,1) "
                "ON CONFLICT(bucket) DO UPDATE SET window_start=excluded.window_start,attempts=1",
                (bucket, now),
            )
            conn.commit()
            return True
        if row["attempts"] >= maximum:
            conn.rollback()
            return False
        conn.execute("UPDATE rate_limits SET attempts=attempts+1 WHERE bucket=?", (bucket,))
        conn.commit()
        return True
