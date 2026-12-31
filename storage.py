"""
storage.py – single SQLite access layer.

Tables
------
users       – registered accounts
analyses    – every scam-check result
rules       – detection rules editable from the admin panel
feedback    – user feedback / false-positive reports
"""

import sqlite3
import re
from datetime import datetime, timezone
from config import DATABASE_PATH, HISTORY_LIMIT


# ─────────────────────────── helpers ────────────────────────────

def _conn():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _run(sql, params=(), fetch=False):
    conn = _conn()
    try:
        with conn:
            cur = conn.execute(sql, params)
            if fetch:
                return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()
    return []


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


# ─────────────────────────── schema ─────────────────────────────

def init_db():
    conn = _conn()
    with conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL,
            email       TEXT    NOT NULL UNIQUE,
            username    TEXT    NOT NULL UNIQUE,
            password    TEXT    NOT NULL,
            role        TEXT    NOT NULL DEFAULT 'user',
            is_active   INTEGER NOT NULL DEFAULT 1,
            created_at  TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS analyses (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at  TEXT,
            user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
            username    TEXT,
            message     TEXT,
            preview     TEXT,
            msg_type    TEXT    DEFAULT 'SMS',
            score       INTEGER,
            level       TEXT,
            reasons     TEXT
        );

        CREATE TABLE IF NOT EXISTS rules (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL,
            category    TEXT    NOT NULL DEFAULT 'text',
            pattern     TEXT    NOT NULL,
            weight      INTEGER NOT NULL DEFAULT 10,
            is_active   INTEGER NOT NULL DEFAULT 1,
            created_at  TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS feedback (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at      TEXT,
            user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
            username        TEXT,
            analysis_id     INTEGER REFERENCES analyses(id) ON DELETE SET NULL,
            rating          INTEGER,
            feedback_type   TEXT,
            comment         TEXT,
            contact_email   TEXT,
            contact_message TEXT
        );
        """)
    conn.close()


# ─────────────────────────── users ──────────────────────────────

def create_user(name, email, username, hashed_password, role="user"):
    _run(
        "INSERT INTO users (name,email,username,password,role,created_at) VALUES (?,?,?,?,?,?)",
        (name, email, username, hashed_password, role, _now())
    )


def get_user_by_username(username):
    rows = _run("SELECT * FROM users WHERE username=?", (username,), fetch=True)
    return rows[0] if rows else None


def get_user_by_email(email):
    rows = _run("SELECT * FROM users WHERE email=?", (email,), fetch=True)
    return rows[0] if rows else None


def get_user_by_id(uid):
    rows = _run("SELECT * FROM users WHERE id=?", (uid,), fetch=True)
    return rows[0] if rows else None


def all_users():
    return _run("SELECT id,name,email,username,role,is_active,created_at FROM users ORDER BY id", fetch=True)


def set_user_active(uid, active: bool):
    _run("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, uid))


def delete_user(uid):
    _run("DELETE FROM users WHERE id=?", (uid,))


def count_users():
    rows = _run("SELECT COUNT(*) as n FROM users", fetch=True)
    return rows[0]["n"] if rows else 0


# ─────────────────────────── analyses ────────────────────────────

def save_analysis(username, text, score, level, reasons, msg_type="SMS"):
    import json
    user = get_user_by_username(username)
    uid = user["id"] if user else None
    preview = re.sub(r'\s+', ' ', text).strip()[:120]
    reasons_json = json.dumps(reasons)
    conn = _conn()
    try:
        with conn:
            cur = conn.execute(
                """INSERT INTO analyses
                   (created_at,user_id,username,message,preview,msg_type,score,level,reasons)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (_now(), uid, username, text, preview, msg_type, score, level, reasons_json)
            )
            return cur.lastrowid
    finally:
        conn.close()


def get_analysis(analysis_id):
    import json
    rows = _run("SELECT * FROM analyses WHERE id=?", (analysis_id,), fetch=True)
    if not rows:
        return None
    row = rows[0]
    try:
        row["reasons"] = json.loads(row["reasons"] or "[]")
    except Exception:
        row["reasons"] = []
    return row


def recent(limit=HISTORY_LIMIT, username=None):
    import json
    if username:
        rows = _run(
            "SELECT * FROM analyses WHERE username=? ORDER BY id DESC LIMIT ?",
            (username, limit), fetch=True
        )
    else:
        rows = _run(
            "SELECT * FROM analyses ORDER BY id DESC LIMIT ?",
            (limit,), fetch=True
        )
    for r in rows:
        try:
            r["reasons"] = json.loads(r["reasons"] or "[]")
        except Exception:
            r["reasons"] = []
    return rows


def all_analyses():
    import json
    rows = _run("SELECT * FROM analyses ORDER BY id DESC", fetch=True)
    for r in rows:
        try:
            r["reasons"] = json.loads(r["reasons"] or "[]")
        except Exception:
            r["reasons"] = []
    return rows


def delete_analysis(analysis_id):
    _run("DELETE FROM analyses WHERE id=?", (analysis_id,))


def all_scores():
    return _run("SELECT score,level FROM analyses", fetch=True)


def count_analyses():
    rows = _run("SELECT COUNT(*) as n FROM analyses", fetch=True)
    return rows[0]["n"] if rows else 0


# ─────────────────────────── rules ───────────────────────────────

def all_rules():
    return _run("SELECT * FROM rules ORDER BY id", fetch=True)


def active_rules():
    return _run("SELECT * FROM rules WHERE is_active=1 ORDER BY id", fetch=True)


def get_rule(rule_id):
    rows = _run("SELECT * FROM rules WHERE id=?", (rule_id,), fetch=True)
    return rows[0] if rows else None


def create_rule(name, category, pattern, weight):
    _run(
        "INSERT INTO rules (name,category,pattern,weight,is_active,created_at) VALUES (?,?,?,?,1,?)",
        (name, category, pattern, weight, _now())
    )


def update_rule(rule_id, name, category, pattern, weight, is_active):
    _run(
        "UPDATE rules SET name=?,category=?,pattern=?,weight=?,is_active=? WHERE id=?",
        (name, category, pattern, weight, is_active, rule_id)
    )


def delete_rule(rule_id):
    _run("DELETE FROM rules WHERE id=?", (rule_id,))


# ─────────────────────────── feedback ────────────────────────────

def save_feedback(username, analysis_id, rating, feedback_type, comment,
                  contact_email, contact_message):
    user = get_user_by_username(username) if username else None
    uid = user["id"] if user else None
    _run(
        """INSERT INTO feedback
           (created_at,user_id,username,analysis_id,rating,feedback_type,comment,
            contact_email,contact_message)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (_now(), uid, username, analysis_id, rating, feedback_type,
         comment, contact_email, contact_message)
    )


def all_feedback():
    return _run("SELECT * FROM feedback ORDER BY id DESC", fetch=True)
