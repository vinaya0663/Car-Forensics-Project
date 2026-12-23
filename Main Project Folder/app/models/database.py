"""SQLite database schema and operations."""
from __future__ import annotations

import base64
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from app.config import Config


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    encryption_salt TEXT NOT NULL,
    rsa_public_key TEXT,
    rsa_private_key_enc TEXT,
    rsa_key_nonce TEXT,
    created_at TEXT NOT NULL,
    last_login TEXT,
    is_active INTEGER DEFAULT 1,
    failed_attempts INTEGER DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    username_enc TEXT,
    password_enc TEXT NOT NULL,
    url TEXT,
    category TEXT DEFAULT 'General',
    notes_enc TEXT,
    nonce TEXT NOT NULL,
    integrity_hash TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    details TEXT,
    ip_address TEXT,
    user_agent TEXT,
    timestamp TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    ip_address TEXT,
    timestamp TEXT NOT NULL,
    resolved INTEGER DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    backup_data_enc TEXT NOT NULL,
    nonce TEXT NOT NULL,
    record_count INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS administrators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL,
    role TEXT DEFAULT 'admin',
    permissions TEXT DEFAULT 'full',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_activity_user ON activity_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_security_user ON security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_backups_user ON backups(user_id);
"""


def get_db_path() -> str:
    path = Path(Config.database_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


@contextmanager
def get_db():
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)


def row_to_dict(row) -> dict | None:
    if row is None:
        return None
    return dict(row)


class UserRepository:
    @staticmethod
    def create(username, email, password_hash, salt, encryption_salt, rsa_public, rsa_private_enc, rsa_nonce):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            cursor = conn.execute(
                """INSERT INTO users (username, email, password_hash, salt, encryption_salt,
                   rsa_public_key, rsa_private_key_enc, rsa_key_nonce, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    username, email, password_hash,
                    base64.b64encode(salt).decode(),
                    base64.b64encode(encryption_salt).decode(),
                    rsa_public.decode() if isinstance(rsa_public, bytes) else rsa_public,
                    rsa_private_enc, rsa_nonce, now,
                ),
            )
            return cursor.lastrowid

    @staticmethod
    def get_by_username(username: str) -> dict | None:
        with get_db() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return row_to_dict(row)

    @staticmethod
    def get_by_id(user_id: int) -> dict | None:
        with get_db() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return row_to_dict(row)

    @staticmethod
    def get_by_email(email: str) -> dict | None:
        with get_db() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            return row_to_dict(row)

    @staticmethod
    def update_login(user_id: int):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET last_login = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (now, user_id),
            )

    @staticmethod
    def increment_failed_attempts(user_id: int) -> int:
        with get_db() as conn:
            conn.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?", (user_id,))
            row = conn.execute("SELECT failed_attempts FROM users WHERE id = ?", (user_id,)).fetchone()
            return row["failed_attempts"]

    @staticmethod
    def lock_account(user_id: int, minutes: int):
        locked_until = (datetime.utcnow() + timedelta(minutes=minutes)).isoformat()
        with get_db() as conn:
            conn.execute("UPDATE users SET locked_until = ? WHERE id = ?", (locked_until, user_id))

    @staticmethod
    def get_all():
        with get_db() as conn:
            rows = conn.execute("SELECT id, username, email, created_at, last_login, is_active, failed_attempts FROM users").fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def count() -> int:
        with get_db() as conn:
            return conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]


class CredentialRepository:
    @staticmethod
    def create(user_id, title, username_enc, password_enc, url, category, notes_enc, nonce, integrity_hash):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            cursor = conn.execute(
                """INSERT INTO credentials
                   (user_id, title, username_enc, password_enc, url, category, notes_enc, nonce, integrity_hash, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (user_id, title, username_enc, password_enc, url, category, notes_enc, nonce, integrity_hash, now, now),
            )
            return cursor.lastrowid

    @staticmethod
    def get_by_user(user_id: int, search: str = "", category: str = "") -> list:
        query = "SELECT * FROM credentials WHERE user_id = ?"
        params = [user_id]
        if search:
            query += " AND (title LIKE ? OR category LIKE ? OR url LIKE ?)"
            params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
        if category:
            query += " AND category = ?"
            params.append(category)
        query += " ORDER BY updated_at DESC"
        with get_db() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def get_by_id(cred_id: int, user_id: int) -> dict | None:
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM credentials WHERE id = ? AND user_id = ?",
                (cred_id, user_id),
            ).fetchone()
            return row_to_dict(row)

    @staticmethod
    def update(cred_id, user_id, title, username_enc, password_enc, url, category, notes_enc, nonce, integrity_hash):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            conn.execute(
                """UPDATE credentials SET title=?, username_enc=?, password_enc=?, url=?, category=?,
                   notes_enc=?, nonce=?, integrity_hash=?, updated_at=? WHERE id=? AND user_id=?""",
                (title, username_enc, password_enc, url, category, notes_enc, nonce, integrity_hash, now, cred_id, user_id),
            )

    @staticmethod
    def delete(cred_id: int, user_id: int):
        with get_db() as conn:
            conn.execute("DELETE FROM credentials WHERE id = ? AND user_id = ?", (cred_id, user_id))

    @staticmethod
    def count_by_user(user_id: int) -> int:
        with get_db() as conn:
            return conn.execute("SELECT COUNT(*) as c FROM credentials WHERE user_id = ?", (user_id,)).fetchone()["c"]

    @staticmethod
    def categories_by_user(user_id: int) -> list:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT category, COUNT(*) as count FROM credentials WHERE user_id = ? GROUP BY category",
                (user_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def get_all_encrypted(user_id: int) -> list:
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM credentials WHERE user_id = ?", (user_id,)).fetchall()
            return [dict(r) for r in rows]


class ActivityRepository:
    @staticmethod
    def log(user_id, action, details="", ip_address="", user_agent=""):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            conn.execute(
                "INSERT INTO activity_logs (user_id, action, details, ip_address, user_agent, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, action, details, ip_address, user_agent, now),
            )

    @staticmethod
    def get_by_user(user_id: int, limit: int = 50) -> list:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM activity_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def get_recent(limit: int = 100) -> list:
        with get_db() as conn:
            rows = conn.execute(
                """SELECT a.*, u.username FROM activity_logs a
                   LEFT JOIN users u ON a.user_id = u.id
                   ORDER BY a.timestamp DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def count_by_user(user_id: int) -> int:
        with get_db() as conn:
            return conn.execute(
                "SELECT COUNT(*) as c FROM activity_logs WHERE user_id = ?",
                (user_id,),
            ).fetchone()["c"]


class SecurityEventRepository:
    @staticmethod
    def create(user_id, event_type, severity, description, ip_address=""):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            conn.execute(
                "INSERT INTO security_events (user_id, event_type, severity, description, ip_address, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, event_type, severity, description, ip_address, now),
            )

    @staticmethod
    def get_by_user(user_id: int, limit: int = 20) -> list:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def get_all(limit: int = 100) -> list:
        with get_db() as conn:
            rows = conn.execute(
                """SELECT s.*, u.username FROM security_events s
                   LEFT JOIN users u ON s.user_id = u.id
                   ORDER BY s.timestamp DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def count_unresolved() -> int:
        with get_db() as conn:
            return conn.execute("SELECT COUNT(*) as c FROM security_events WHERE resolved = 0").fetchone()["c"]

    @staticmethod
    def resolve(event_id: int):
        with get_db() as conn:
            conn.execute("UPDATE security_events SET resolved = 1 WHERE id = ?", (event_id,))


class BackupRepository:
    @staticmethod
    def create(user_id, filename, backup_data_enc, nonce, record_count):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            cursor = conn.execute(
                "INSERT INTO backups (user_id, filename, backup_data_enc, nonce, record_count, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, filename, backup_data_enc, nonce, record_count, now),
            )
            return cursor.lastrowid

    @staticmethod
    def get_by_user(user_id: int) -> list:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT id, user_id, filename, record_count, created_at FROM backups WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def get_by_id(backup_id: int, user_id: int) -> dict | None:
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM backups WHERE id = ? AND user_id = ?",
                (backup_id, user_id),
            ).fetchone()
            return row_to_dict(row)

    @staticmethod
    def delete(backup_id: int, user_id: int):
        with get_db() as conn:
            conn.execute("DELETE FROM backups WHERE id = ? AND user_id = ?", (backup_id, user_id))


class AdminRepository:
    @staticmethod
    def create(user_id: int, role: str = "admin"):
        now = datetime.utcnow().isoformat()
        with get_db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO administrators (user_id, role, created_at) VALUES (?, ?, ?)",
                (user_id, role, now),
            )

    @staticmethod
    def is_admin(user_id: int) -> bool:
        with get_db() as conn:
            row = conn.execute("SELECT id FROM administrators WHERE user_id = ?", (user_id,)).fetchone()
            return row is not None

    @staticmethod
    def get_all() -> list:
        with get_db() as conn:
            rows = conn.execute(
                """SELECT a.*, u.username, u.email FROM administrators a
                   JOIN users u ON a.user_id = u.id""",
            ).fetchall()
            return [dict(r) for r in rows]
