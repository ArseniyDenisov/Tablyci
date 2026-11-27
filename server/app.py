"""Локальный сервер табличного редактора.

Только стандартная библиотека Python: SQLite + HTTP.
Модель доступа: таблица — контейнер, доступ выдаётся на КОНКРЕТНЫЙ РАЗДЕЛ.
Данные хранятся в data/app.db.
"""

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(os.environ.get("APP_ROOT", Path(__file__).resolve().parents[1]))
DATA_DIR = Path(os.environ.get("DATA_DIR", ROOT / "data"))
DB_PATH = DATA_DIR / "app.db"
PORT = int(os.environ.get("PORT", "8000"))
ADMIN_LOGIN = os.environ.get("ADMIN_LOGIN", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
SESSION_TTL = 7 * 24 * 3600
MAX_BODY = 64 * 1024 * 1024

LOGIN_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
PERMISSIONS = {"view", "edit"}

# Поля документа раздела, которые хранятся на сервере.
DOC_KEYS = ("sheets", "active", "fileName", "align", "bold", "italic", "fontSize")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def check_password(password, stored):
    try:
        salt_b64, digest_b64 = stored.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(actual, expected)


def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def normalize_doc(data):
    """Приводит документ раздела к безопасному минимальному виду."""
    if not isinstance(data, dict):
        data = {}
    sheets = data.get("sheets")
    if not isinstance(sheets, list):
        sheets = []
    clean = []
    for sh in sheets[:200]:
        if not isinstance(sh, dict):
            continue
        rows = sh.get("data")
        if not isinstance(rows, list):
            rows = []
        clean_rows = []
        for row in rows[:1000]:
            if not isinstance(row, list):
                row = []
            clean_rows.append(["" if v is None else str(v) for v in row[:200]])
        clean.append({"name": str(sh.get("name") or "Лист")[:60], "data": clean_rows})
    if not clean:
        clean = [{"name": "Таблица 1", "data": []}]
    try:
        active = int(data.get("active") or 0)
    except (TypeError, ValueError):
        active = 0
    try:
        font_size = int(data.get("fontSize") or 13)
    except (TypeError, ValueError):
        font_size = 13
    return {
        "name": str(data.get("name") or "Раздел 1")[:100],
        "sheets": clean,
        "active": max(0, min(active, len(clean) - 1)),
        "fileName": str(data.get("fileName") or "книга.xlsx")[:120],
        "align": data.get("align") if data.get("align") in ("left", "center", "right") else "left",
        "bold": bool(data.get("bold")),
        "italic": bool(data.get("italic")),
        "fontSize": max(9, min(28, font_size)),
    }


def init_db():
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tables (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                doc TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shares (
                table_id INTEGER NOT NULL REFERENCES tables(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                permission TEXT NOT NULL,
                PRIMARY KEY (table_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS sections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                table_id INTEGER NOT NULL REFERENCES tables(id) ON DELETE CASCADE,
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                doc TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS section_shares (
                section_id INTEGER NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                permission TEXT NOT NULL,
                PRIMARY KEY (section_id, user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_tables_owner ON tables(owner_id);
            CREATE INDEX IF NOT EXISTS idx_sections_table ON sections(table_id);
            CREATE INDEX IF NOT EXISTS idx_sections_owner ON sections(owner_id);
            CREATE INDEX IF NOT EXISTS idx_section_shares_user ON section_shares(user_id);
            """
        )

        # Миграция старого формата: документ таблицы -> отдельные разделы.
        for t in conn.execute("SELECT * FROM tables").fetchall():
            if conn.execute("SELECT 1 FROM sections WHERE table_id=?", (t["id"],)).fetchone():
                continue
            try:
                old = json.loads(t["doc"] or "{}")
            except Exception:
                old = {}
            old_sections = old.get("sections") if isinstance(old, dict) else None
            if not isinstance(old_sections, list) or not old_sections:
                old_sections = [{"name": "Раздел 1", **{k: old.get(k) for k in DOC_KEYS}}]
            stamp = now_iso()
            for sec in old_sections:
                if not isinstance(sec, dict):
                    continue
                doc = normalize_doc({k: sec.get(k) for k in DOC_KEYS} | {"name": sec.get("name")})
                cur = conn.execute(
                    "INSERT INTO sections (table_id, owner_id, title, doc, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (t["id"], t["owner_id"], doc["name"], json.dumps(doc, ensure_ascii=False), stamp, stamp),
                )
                for sh in conn.execute("SELECT * FROM shares WHERE table_id=?", (t["id"],)).fetchall():
                    conn.execute(
                        "INSERT OR REPLACE INTO section_shares (section_id, user_id, permission) VALUES (?, ?, ?)",
                        (cur.lastrowid, sh["user_id"], sh["permission"]),
                    )

        if not conn.execute("SELECT 1 FROM users WHERE login=?", (ADMIN_LOGIN,)).fetchone():
            conn.execute(
                "INSERT INTO users (login, display_name, password_hash, is_admin, created_at) "
                "VALUES (?, ?, ?, 1, ?)",
                (ADMIN_LOGIN, "Администратор", hash_password(ADMIN_PASSWORD), now_iso()),
            )
        conn.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))


class Handler(BaseHTTPRequestHandler):
    server_version = "TableEditor/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # В LAN приходят в том числе некорректные TCP-запросы; лог не должен
        # ронять поток из-за несовместимой кодировки консоли (cp1251).
        try:
            line = "[%s] %s\n" % (self.address_string(), fmt % args)
            sys.stdout.buffer.write(line.encode("utf-8", "backslashreplace"))
            sys.stdout.buffer.flush()
        except Exception:
            pass

    # ---------- базовые ответы ----------
    def send_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, status, message):
        self.send_json(status, {"ok": False, "error": message})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Некорректная длина запроса")
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError("Слишком большой запрос")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("Ожидается JSON")
        if not isinstance(data, dict):
            raise ValueError("Ожидается объект JSON")
        return data

    def cookie_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        try:
            cookie = SimpleCookie()
            cookie.load(raw)
            morsel = cookie.get("sid")
            return morsel.value if morsel else None
        except Exception:
            return None

    def current_user(self, conn):
        token = self.cookie_token()
        if not token:
            return None
        return conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token=? AND s.expires>?",
            (token, time.time()),
        ).fetchone()

    def require_user(self, conn):
        user = self.current_user(conn)
        if not user:
            self.send_error_json(401, "Нужно войти")
        return user

    def require_admin(self, conn):
        user = self.require_user(conn)
        if not user:
            return None
        if not user["is_admin"]:
            self.send_error_json(403, "Только администратор")
            return None
        return user

    def table_access(self, conn, tid, user):
        row = conn.execute(
            "SELECT t.*, u.login AS owner_login FROM tables t "
            "JOIN users u ON u.id=t.owner_id WHERE t.id=?",
            (tid,),
        ).fetchone()
        if not row:
            return None, None
        if row["owner_id"] == user["id"]:
            return row, "owner"
        best = None
        if conn.execute(
            "SELECT 1 FROM sections WHERE table_id=? AND owner_id=? LIMIT 1",
            (tid, user["id"]),
        ).fetchone():
            best = "edit"
        rows = conn.execute(
            "SELECT sh.permission FROM sections s JOIN section_shares sh ON sh.section_id=s.id "
            "WHERE s.table_id=? AND sh.user_id=?",
            (tid, user["id"]),
        ).fetchall()
        if any(r["permission"] == "edit" for r in rows):
            best = "edit"
        elif best is None and rows:
            best = "view"
        return row, best

    def can_create_section(self, conn, tid, user):
        """Раздел может создать владелец таблицы, владелец раздела или редактор."""
        if not user:
            return False
        row = conn.execute("SELECT owner_id FROM tables WHERE id=?", (tid,)).fetchone()
        if not row:
            return False
        if row["owner_id"] == user["id"]:
            return True
        if conn.execute(
            "SELECT 1 FROM sections WHERE table_id=? AND owner_id=? LIMIT 1",
            (tid, user["id"]),
        ).fetchone():
            return True
        return bool(conn.execute(
            "SELECT 1 FROM sections s JOIN section_shares sh ON sh.section_id=s.id "
            "WHERE s.table_id=? AND sh.user_id=? AND sh.permission='edit' LIMIT 1",
            (tid, user["id"]),
        ).fetchone())

    def section_access(self, conn, sid, user):
        row = conn.execute(
            "SELECT s.*, t.title AS table_title, t.owner_id AS table_owner_id, "
            "u.login AS owner_login FROM sections s "
            "JOIN tables t ON t.id=s.table_id JOIN users u ON u.id=s.owner_id WHERE s.id=?",
            (sid,),
        ).fetchone()
        if not row:
            return None, None
        if row["owner_id"] == user["id"] or row["table_owner_id"] == user["id"]:
            return row, "owner"
        share = conn.execute(
            "SELECT permission FROM section_shares WHERE section_id=? AND user_id=?",
            (sid, user["id"]),
        ).fetchone()
        return row, (share["permission"] if share else None)

    def section_dto(self, conn, row, permission):
        return {
            "id": row["id"],
            "table_id": row["table_id"],
            "table_title": row["table_title"],
            "table_owner_id": row["table_owner_id"],
            "title": row["title"],
            "owner": row["owner_login"],
            "owner_id": row["owner_id"],
            "permission": permission,
            "updated_at": row["updated_at"],
        }

    # ---------- маршрутизация ----------
    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def do_PUT(self):
        self.handle_request("PUT")

    def do_DELETE(self):
        self.handle_request("DELETE")

    def handle_request(self, method):
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            if path == "/health":
                return self.send_json(200, {"ok": True})
            if path.startswith("/api/"):
                self.handle_api(method, path)
            else:
                self.serve_static(path)
        except ValueError as exc:
            self.send_error_json(400, str(exc))
        except Exception as exc:
            print("ERROR:", repr(exc), flush=True)
            self.send_error_json(500, "Ошибка сервера: " + str(exc))

    # ---------- API ----------
    def handle_api(self, method, path):
        with connect() as conn:
            user = self.current_user(conn)

            if path == "/api/health" and method == "GET":
                return self.send_json(200, {"ok": True})

            if path == "/api/me" and method == "GET":
                return self.send_json(200, {"user": self.user_dto(user) if user else None})

            if path == "/api/login" and method == "POST":
                data = self.read_json()
                row = conn.execute(
                    "SELECT * FROM users WHERE login=?", (str(data.get("login", "")).strip(),)
                ).fetchone()
                if not row or not check_password(str(data.get("password", "")), row["password_hash"]):
                    return self.send_error_json(401, "Неверный логин или пароль")
                token = secrets.token_urlsafe(32)
                conn.execute(
                    "INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)",
                    (token, row["id"], time.time() + SESSION_TTL),
                )
                return self.send_json(
                    200,
                    {"ok": True, "user": self.user_dto(row)},
                    [("Set-Cookie", "sid=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (token, SESSION_TTL))],
                )

            if path == "/api/logout" and method == "POST":
                token = self.cookie_token()
                if token:
                    conn.execute("DELETE FROM sessions WHERE token=?", (token,))
                return self.send_json(
                    200, {"ok": True},
                    [("Set-Cookie", "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")],
                )

            if path == "/api/change-password" and method == "POST":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                data = self.read_json()
                if not check_password(str(data.get("old", "")), user["password_hash"]):
                    return self.send_error_json(400, "Старый пароль неверен")
                new = str(data.get("new", ""))
                if len(new) < 6:
                    return self.send_error_json(400, "Новый пароль — минимум 6 символов")
                conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(new), user["id"]))
                return self.send_json(200, {"ok": True})

            if path == "/api/users" and method == "GET":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                rows = conn.execute("SELECT id, login, display_name, is_admin FROM users ORDER BY id").fetchall()
                return self.send_json(200, {"users": [self.user_dto(r) for r in rows]})

            if path == "/api/admin/users" and method == "GET":
                if not self.require_admin(conn):
                    return
                rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
                return self.send_json(200, {"users": [self.user_dto(r) for r in rows]})

            if path == "/api/admin/users" and method == "POST":
                if not self.require_admin(conn):
                    return
                data = self.read_json()
                login = str(data.get("login", "")).strip()
                password = str(data.get("password", ""))
                display = str(data.get("display_name", "")).strip()
                if not LOGIN_RE.match(login):
                    return self.send_error_json(400, "Логин: 3–32 символа, латиница, цифры, _ . -")
                if len(password) < 6:
                    return self.send_error_json(400, "Пароль — минимум 6 символов")
                if conn.execute("SELECT 1 FROM users WHERE login=?", (login,)).fetchone():
                    return self.send_error_json(409, "Такой логин уже есть")
                cur = conn.execute(
                    "INSERT INTO users (login, display_name, password_hash, is_admin, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (login, display or login, hash_password(password), 1 if data.get("is_admin") else 0, now_iso()),
                )
                return self.send_json(201, {"ok": True, "id": cur.lastrowid})

            match = re.fullmatch(r"/api/admin/users/(\d+)/password", path)
            if match and method == "POST":
                if not self.require_admin(conn):
                    return
                data = self.read_json()
                password = str(data.get("password", ""))
                if len(password) < 6:
                    return self.send_error_json(400, "Пароль — минимум 6 символов")
                uid = int(match.group(1))
                if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                    return self.send_error_json(404, "Пользователь не найден")
                conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(password), uid))
                conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                return self.send_json(200, {"ok": True})

            match = re.fullmatch(r"/api/admin/users/(\d+)/admin", path)
            if match and method == "POST":
                admin = self.require_admin(conn)
                if not admin:
                    return
                uid = int(match.group(1))
                data = self.read_json()
                value = 1 if data.get("is_admin") else 0
                if uid == admin["id"] and not value:
                    if conn.execute("SELECT COUNT(*) n FROM users WHERE is_admin=1").fetchone()["n"] <= 1:
                        return self.send_error_json(400, "Нельзя снять права с последнего администратора")
                conn.execute("UPDATE users SET is_admin=? WHERE id=?", (value, uid))
                return self.send_json(200, {"ok": True})

            match = re.fullmatch(r"/api/admin/users/(\d+)", path)
            if match and method == "DELETE":
                admin = self.require_admin(conn)
                if not admin:
                    return
                uid = int(match.group(1))
                if uid == admin["id"]:
                    return self.send_error_json(400, "Нельзя удалить себя")
                target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                if not target:
                    return self.send_error_json(404, "Пользователь не найден")
                if target["is_admin"] and conn.execute("SELECT COUNT(*) n FROM users WHERE is_admin=1").fetchone()["n"] <= 1:
                    return self.send_error_json(400, "Нельзя удалить последнего администратора")
                conn.execute("DELETE FROM users WHERE id=?", (uid,))
                return self.send_json(200, {"ok": True})

            # ----- таблицы (контейнеры) -----
            if path == "/api/tables" and method == "GET":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                uid = user["id"]
                rows = conn.execute(
                    "SELECT t.id, t.title, t.owner_id, t.updated_at, u.login AS owner_login, "
                    "COUNT(DISTINCT CASE WHEN s.owner_id=? OR s.owner_id=t.owner_id OR sh.user_id IS NOT NULL THEN s.id END) AS section_count "
                    "FROM tables t JOIN users u ON u.id=t.owner_id "
                    "LEFT JOIN sections s ON s.table_id=t.id "
                    "LEFT JOIN section_shares sh ON sh.section_id=s.id AND sh.user_id=? "
                    "WHERE t.owner_id=? OR s.owner_id=? OR sh.user_id=? "
                    "GROUP BY t.id ORDER BY t.updated_at DESC",
                    (uid, uid, uid, uid, uid),
                ).fetchall()
                return self.send_json(200, {"tables": [{
                    "id": r["id"], "title": r["title"], "owner": r["owner_login"],
                    "owner_id": r["owner_id"], "owned": r["owner_id"] == uid,
                    "can_create": self.can_create_section(conn, r["id"], user),
                    "section_count": r["section_count"], "updated_at": r["updated_at"],
                } for r in rows]})

            if path == "/api/tables" and method == "POST":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                data = self.read_json()
                title = str(data.get("title", "")).strip() or "Новая таблица"
                stamp = now_iso()
                cur = conn.execute(
                    "INSERT INTO tables (title, owner_id, doc, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (title[:100], user["id"], "{}", stamp, stamp),
                )
                doc = normalize_doc(data.get("doc") or {"name": "Раздел 1"})
                sec = conn.execute(
                    "INSERT INTO sections (table_id, owner_id, title, doc, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (cur.lastrowid, user["id"], doc["name"], json.dumps(doc, ensure_ascii=False), stamp, stamp),
                )
                return self.send_json(201, {"ok": True, "id": cur.lastrowid, "section_id": sec.lastrowid})

            match = re.fullmatch(r"/api/tables/(\d+)", path)
            if match:
                tid = int(match.group(1))
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                table, perm = self.table_access(conn, tid, user)
                if not table or not perm:
                    return self.send_error_json(404, "Таблица не найдена или нет доступа")
                if method == "GET":
                    rows = conn.execute(
                        "SELECT s.id, s.title, s.owner_id, s.updated_at, sh.permission AS share_permission, "
                        "u.login AS owner_login FROM sections s "
                        "JOIN tables t ON t.id=s.table_id "
                        "JOIN users u ON u.id=s.owner_id "
                        "LEFT JOIN section_shares sh ON sh.section_id=s.id AND sh.user_id=? "
                        "WHERE s.table_id=? AND (s.owner_id=? OR s.owner_id=t.owner_id OR sh.user_id=?) ORDER BY s.updated_at",
                        (user["id"], tid, user["id"], user["id"]),
                    ).fetchall()
                    return self.send_json(200, {
                        "id": table["id"], "title": table["title"],
                        "owner": table["owner_login"], "owner_id": table["owner_id"],
                        "owned": table["owner_id"] == user["id"],
                        "can_create": self.can_create_section(conn, tid, user),
                        "sections": [{
                            "id": r["id"], "title": r["title"],
                            "permission": "owner" if r["owner_id"] == user["id"] or r["owner_id"] == table["owner_id"] else r["share_permission"],
                            "owner": r["owner_login"], "updated_at": r["updated_at"],
                        } for r in rows],
                    })
                if method == "PUT":
                    if perm != "owner":
                        return self.send_error_json(403, "Только владелец таблицы")
                    data = self.read_json()
                    title = str(data.get("title", "")).strip() or table["title"]
                    conn.execute("UPDATE tables SET title=?, updated_at=? WHERE id=?", (title[:100], now_iso(), tid))
                    return self.send_json(200, {"ok": True})
                if method == "DELETE":
                    if perm != "owner":
                        return self.send_error_json(403, "Удалять может только владелец таблицы")
                    conn.execute("DELETE FROM tables WHERE id=?", (tid,))
                    return self.send_json(200, {"ok": True})

            # ----- разделы (единица доступа) -----
            if path == "/api/sections" and method == "GET":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                uid = user["id"]
                rows = conn.execute(
                    "SELECT s.*, t.title AS table_title, t.owner_id AS table_owner_id, "
                    "u.login AS owner_login, sh.permission AS share_permission FROM sections s "
                    "JOIN tables t ON t.id=s.table_id JOIN users u ON u.id=s.owner_id "
                    "LEFT JOIN section_shares sh ON sh.section_id=s.id AND sh.user_id=? "
                    "WHERE s.owner_id=? OR t.owner_id=? OR sh.user_id=? ORDER BY s.updated_at DESC",
                    (uid, uid, uid, uid),
                ).fetchall()
                result = []
                for r in rows:
                    dto = self.section_dto(conn, r, "owner" if r["owner_id"] == uid or r["table_owner_id"] == uid else r["share_permission"])
                    dto["can_create"] = self.can_create_section(conn, r["table_id"], user)
                    result.append(dto)
                return self.send_json(200, {"sections": result})

            if path == "/api/sections" and method == "POST":
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                data = self.read_json()
                try:
                    tid = int(data.get("table_id", 0))
                except (TypeError, ValueError):
                    return self.send_error_json(400, "Некорректная таблица")
                table, perm = self.table_access(conn, tid, user)
                if not table or not perm:
                    return self.send_error_json(404, "Таблица не найдена или нет доступа")
                if not self.can_create_section(conn, tid, user):
                    return self.send_error_json(403, "Создавать разделы здесь нельзя")
                doc = normalize_doc(data.get("doc") or {})
                title = str(data.get("title") or doc["name"]).strip()[:100] or "Раздел"
                doc["name"] = title
                stamp = now_iso()
                cur = conn.execute(
                    "INSERT INTO sections (table_id, owner_id, title, doc, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (tid, user["id"], title, json.dumps(doc, ensure_ascii=False), stamp, stamp),
                )
                conn.execute("UPDATE tables SET updated_at=? WHERE id=?", (stamp, tid))
                return self.send_json(201, {"ok": True, "id": cur.lastrowid})

            match = re.fullmatch(r"/api/sections/(\d+)", path)
            if match:
                sid = int(match.group(1))
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                row, perm = self.section_access(conn, sid, user)
                if not row or not perm:
                    return self.send_error_json(404, "Раздел не найден или нет доступа")
                if method == "GET":
                    result = self.section_dto(conn, row, perm)
                    result["doc"] = json.loads(row["doc"])
                    result["can_create"] = self.can_create_section(conn, row["table_id"], user)
                    return self.send_json(200, result)
                if method == "PUT":
                    if perm not in ("owner", "edit"):
                        return self.send_error_json(403, "Только просмотр")
                    data = self.read_json()
                    title = row["title"]
                    doc = json.loads(row["doc"])
                    if "title" in data:
                        title = str(data["title"]).strip()[:100] or title
                    if "doc" in data:
                        doc = normalize_doc(data["doc"])
                    doc["name"] = title
                    stamp = now_iso()
                    conn.execute(
                        "UPDATE sections SET title=?, doc=?, updated_at=? WHERE id=?",
                        (title, json.dumps(doc, ensure_ascii=False), stamp, sid),
                    )
                    conn.execute("UPDATE tables SET updated_at=? WHERE id=?", (stamp, row["table_id"]))
                    return self.send_json(200, {"ok": True})
                if method == "DELETE":
                    if perm != "owner":
                        return self.send_error_json(403, "Удалять может только владелец раздела")
                    conn.execute("DELETE FROM sections WHERE id=?", (sid,))
                    return self.send_json(200, {"ok": True})

            match = re.fullmatch(r"/api/sections/(\d+)/shares", path)
            if match:
                sid = int(match.group(1))
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                row, perm = self.section_access(conn, sid, user)
                if not row:
                    return self.send_error_json(404, "Раздел не найден")
                if perm != "owner":
                    return self.send_error_json(403, "Доступ к участникам есть только у владельца раздела")
                if method == "GET":
                    rows = conn.execute(
                        "SELECT u.id, u.login, u.display_name, s.permission FROM section_shares s "
                        "JOIN users u ON u.id=s.user_id WHERE s.section_id=? ORDER BY u.id",
                        (sid,),
                    ).fetchall()
                    return self.send_json(200, {"shares": [dict(r) for r in rows]})
                if method == "POST":
                    data = self.read_json()
                    permission = str(data.get("permission", ""))
                    try:
                        uid = int(data.get("user_id", 0))
                    except (TypeError, ValueError):
                        return self.send_error_json(400, "Некорректный пользователь")
                    if permission not in PERMISSIONS:
                        return self.send_error_json(400, "Права: view или edit")
                    if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                        return self.send_error_json(404, "Пользователь не найден")
                    if uid == row["owner_id"]:
                        return self.send_error_json(400, "Владелец и так имеет полный доступ")
                    conn.execute(
                        "INSERT INTO section_shares (section_id, user_id, permission) VALUES (?, ?, ?) "
                        "ON CONFLICT(section_id, user_id) DO UPDATE SET permission=excluded.permission",
                        (sid, uid, permission),
                    )
                    return self.send_json(201, {"ok": True})

            match = re.fullmatch(r"/api/sections/(\d+)/shares/(\d+)", path)
            if match and method == "DELETE":
                sid, uid = int(match.group(1)), int(match.group(2))
                if not user:
                    return self.send_error_json(401, "Нужно войти")
                row, perm = self.section_access(conn, sid, user)
                if not row or perm != "owner":
                    return self.send_error_json(403, "Недостаточно прав")
                conn.execute("DELETE FROM section_shares WHERE section_id=? AND user_id=?", (sid, uid))
                return self.send_json(200, {"ok": True})

            return self.send_error_json(404, "Маршрут не найден")

    @staticmethod
    def user_dto(row):
        return {
            "id": row["id"], "login": row["login"],
            "display_name": row["display_name"], "is_admin": bool(row["is_admin"]),
        }

    # ---------- статические файлы ----------
    def serve_static(self, path):
        if path == "/":
            path = "/login.html"
        relative = path.lstrip("/")
        target = (ROOT / relative).resolve()
        try:
            target.relative_to(ROOT.resolve())
        except ValueError:
            return self.send_error_json(403, "Доступ запрещён")
        for forbidden in ("server", "data"):
            if target.is_relative_to((ROOT / forbidden).resolve()):
                return self.send_error_json(403, "Доступ запрещён")
        if not target.is_file():
            body = "Не найдено".encode("utf-8")
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or "javascript" in ctype:
            ctype += "; charset=utf-8"
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    init_db()
    print("Table editor server: http://0.0.0.0:%d" % PORT, flush=True)
    print("Static root: %s" % ROOT, flush=True)
    print("Database: %s" % DB_PATH, flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
