"""
إستخراج الايداعات — السيرفر المحلي
FastAPI server receiving deposit events from the Android app.
Developer: ابراهيم الجداوي
"""
import os
import sys
import json
import sqlite3
import hmac
import hashlib
import time
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Optional, Any

from fastapi import FastAPI, Request, HTTPException, Query, WebSocket, WebSocketDisconnect, Header, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel


# دالة لتحديد مسار الموارد المدمجة داخل الـ exe (templates / static)
def resource_path(rel_path: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.abspath("."))
    return os.path.join(base, rel_path)


# دالة لتحديد مجلد التشغيل الفعلي بجانب ملف الـ exe (لحفظ deposits.db و secret.key)
def app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.abspath(".")


DB_PATH = os.getenv("DEPOSIT_DB", os.path.join(app_dir(), "deposits.db"))
SECRET_FILE = os.path.join(app_dir(), "secret.key")

SECRET = os.getenv("DEPOSIT_SECRET", "")
if not SECRET:
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, encoding="utf-8") as f:
            SECRET = f.read().strip()
    else:
        SECRET = secrets.token_hex(32)
        with open(SECRET_FILE, "w", encoding="utf-8") as f:
            f.write(SECRET)

# ------------------------- Config -------------------------
API_TOKEN = os.getenv("DEPOSIT_API_TOKEN", "")
ADMIN_USER = os.getenv("DEPOSIT_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("DEPOSIT_ADMIN_PASSWORD", "admin123")
VIEWER_PASS = os.getenv("DEPOSIT_VIEWER_PASSWORD", "view123")
COOKIE_NAME = "deposit_auth"

DEFAULT_WALLETS = {
    "MFloos": {"custom_name": "", "color": "#8b5cf6"},
    "Jaib": {"custom_name": "", "color": "#f59e0b"},
    "jawali": {"custom_name": "", "color": "#06b6d4"},
    "ONE cash": {"custom_name": "", "color": "#ec4899"},
    "Floosak": {"custom_name": "", "color": "#10b981"},
}

ARABIC_DAYS = {
    0: "الإثنين",
    1: "الثلاثاء",
    2: "الأربعاء",
    3: "الخميس",
    4: "الجمعة",
    5: "السبت",
    6: "الأحد",
}

EFFECTIVE_DATE_EXPR = "SUBSTR(COALESCE(NULLIF(transaction_time, ''), received_at), 1, 10)"

DEFAULT_MANAGER_PERMS = {
    "can_view_operations": True,
    "can_view_counts": True,
    "can_view_totals": True,
    "can_view_days": True,
    "can_control_devices": True,
    "can_authorize_devices": True,
    "can_fetch_messages": True,
    "can_manage_wallets": True,
    "can_manage_branches": True,
    "can_manage_users": True,
    "can_view_logs": True,
}

DEFAULT_BRANCH_MANAGER_PERMS = {
    "can_view_operations": True,
    "can_view_counts": True,
    "can_view_totals": True,
    "can_view_days": True,
    "can_control_devices": True,
    "can_authorize_devices": False,
    "can_fetch_messages": True,
    "can_manage_wallets": False,
    "can_manage_branches": False,
    "can_manage_users": False,
    "can_view_logs": False,
}

DEFAULT_VIEWER_PERMS = {
    "can_view_operations": True,
    "can_view_counts": True,
    "can_view_totals": False,
    "can_view_days": False,
    "can_control_devices": False,
    "can_authorize_devices": False,
    "can_fetch_messages": False,
    "can_manage_wallets": False,
    "can_manage_branches": False,
    "can_manage_users": False,
    "can_view_logs": False,
}


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def now_millis() -> int:
    return int(time.time() * 1000)


def arabic_day_name(date_str: str) -> str:
    try:
        dt = datetime.strptime(date_str[:10], "%Y-%m-%d")
        return ARABIC_DAYS.get(dt.weekday(), "")
    except Exception:
        return ""


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"{salt}${dk}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, dk_hex = stored_hash.split("$", 1)
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return hmac.compare_digest(calc, dk_hex)


def normalize_perms(role: str, raw_perms: Optional[Any]) -> dict[str, bool]:
    if role in ("app_manager", "admin"):
        base = dict(DEFAULT_MANAGER_PERMS)
    elif role == "branch_manager":
        base = dict(DEFAULT_BRANCH_MANAGER_PERMS)
    else:
        base = dict(DEFAULT_VIEWER_PERMS)

    if isinstance(raw_perms, str):
        try:
            raw_perms = json.loads(raw_perms or "{}")
        except Exception:
            raw_perms = {}
    if isinstance(raw_perms, dict):
        for k in base:
            if k in raw_perms:
                base[k] = bool(raw_perms[k])

    # app_manager always retains core management powers, while display prefs can be hidden on self
    if role in ("app_manager", "admin"):
        base["can_manage_branches"] = True
        base["can_manage_users"] = True
        base["can_control_devices"] = True
        base["can_authorize_devices"] = True
        base["can_fetch_messages"] = True
        base["can_manage_wallets"] = True
        base["can_view_logs"] = True
    else:
        base["can_manage_branches"] = False
        base["can_manage_users"] = False
    return base


# ------------------------- Database -------------------------
db_lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL;")


def deduplicate_existing_deposits():
    """Remove any historical duplicate rows before enforcing unique indexes."""
    db.execute("""
        DELETE FROM deposits
        WHERE TRIM(COALESCE(reference_number, '')) != ''
          AND id NOT IN (
            SELECT MIN(id)
            FROM deposits
            WHERE TRIM(COALESCE(reference_number, '')) != ''
            GROUP BY LOWER(TRIM(COALESCE(wallet_name, ''))), TRIM(COALESCE(reference_number, '')), amount
          )
    """)
    db.execute("""
        DELETE FROM deposits
        WHERE TRIM(COALESCE(raw_message, '')) != ''
          AND id NOT IN (
            SELECT MIN(id)
            FROM deposits
            WHERE TRIM(COALESCE(raw_message, '')) != ''
            GROUP BY LOWER(TRIM(COALESCE(wallet_name, ''))), amount, TRIM(COALESCE(raw_message, ''))
          )
    """)


def init_db():
    with db_lock:
        db.execute("""CREATE TABLE IF NOT EXISTS branches(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            code TEXT DEFAULT '',
            description TEXT DEFAULT '',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT,
            updated_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            branch_id INTEGER,
            is_active INTEGER NOT NULL DEFAULT 1,
            permissions_json TEXT DEFAULT '{}',
            created_at TEXT,
            updated_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS deposits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_hash TEXT UNIQUE,
            device_id TEXT,
            branch_id INTEGER,
            source_type TEXT,
            sender TEXT,
            wallet_name TEXT,
            wallet_custom_name TEXT,
            wallet_display_name TEXT,
            amount REAL,
            currency TEXT,
            payer_name TEXT,
            reference_number TEXT,
            balance_after REAL,
            transaction_time TEXT,
            timestamp_millis INTEGER,
            raw_message TEXT,
            device_tag TEXT,
            received_at TEXT
        )""")

        dep_cols = {r["name"] for r in db.execute("PRAGMA table_info(deposits)").fetchall()}
        if "device_id" not in dep_cols:
            db.execute("ALTER TABLE deposits ADD COLUMN device_id TEXT DEFAULT ''")
        if "wallet_custom_name" not in dep_cols:
            db.execute("ALTER TABLE deposits ADD COLUMN wallet_custom_name TEXT DEFAULT ''")
        if "branch_id" not in dep_cols:
            db.execute("ALTER TABLE deposits ADD COLUMN branch_id INTEGER")

        deduplicate_existing_deposits()

        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_wallet_ref_amt ON deposits(wallet_name, reference_number, amount)")
        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_deposits_wallet_ref_amt
            ON deposits(LOWER(TRIM(COALESCE(wallet_name, ''))), TRIM(COALESCE(reference_number, '')), amount)
            WHERE TRIM(COALESCE(reference_number, '')) != ''
        """)
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_device_id ON deposits(device_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_branch_id ON deposits(branch_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_received_at ON deposits(received_at)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_tx_time ON deposits(transaction_time)")

        db.execute("""CREATE TABLE IF NOT EXISTS devices(
            device_id TEXT PRIMARY KEY,
            device_name TEXT DEFAULT '',
            branch_id INTEGER,
            device_role TEXT NOT NULL DEFAULT 'sender',
            username TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            password_hash TEXT DEFAULT '',
            app_id TEXT DEFAULT '',
            device_tag TEXT DEFAULT '',
            device_model TEXT DEFAULT '',
            android_version TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            is_active INTEGER NOT NULL DEFAULT 1,
            can_send_deposits INTEGER NOT NULL DEFAULT 1,
            receive_scope TEXT NOT NULL DEFAULT 'ALL',
            allowed_sources_json TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            last_seen_at TEXT,
            last_seen_millis INTEGER,
            requested_at TEXT,
            approved_at TEXT,
            created_at TEXT,
            updated_at TEXT
        )""")

        dev_cols = {r["name"] for r in db.execute("PRAGMA table_info(devices)").fetchall()}
        dev_migrations = [
            ("device_name", "TEXT DEFAULT ''"),
            ("branch_id", "INTEGER"),
            ("device_role", "TEXT NOT NULL DEFAULT 'sender'"),
            ("username", "TEXT DEFAULT ''"),
            ("phone", "TEXT DEFAULT ''"),
            ("password_hash", "TEXT DEFAULT ''"),
            ("is_active", "INTEGER NOT NULL DEFAULT 1"),
            ("can_send_deposits", "INTEGER NOT NULL DEFAULT 1"),
            ("receive_scope", "TEXT NOT NULL DEFAULT 'ALL'"),
            ("allowed_sources_json", "TEXT DEFAULT '[]'"),
        ]
        for col_name, col_def in dev_migrations:
            if col_name not in dev_cols:
                db.execute(f"ALTER TABLE devices ADD COLUMN {col_name} {col_def}")

        db.execute("""CREATE TABLE IF NOT EXISTS admin_commands(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT UNIQUE NOT NULL,
            device_id TEXT DEFAULT '',
            branch_id INTEGER,
            command TEXT NOT NULL DEFAULT 'fetch_deposits',
            from_timestamp INTEGER,
            to_timestamp INTEGER,
            wallets_json TEXT DEFAULT '["ALL"]',
            forward_scope TEXT NOT NULL DEFAULT 'NONE',
            forward_targets_json TEXT DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'pending',
            result_count INTEGER DEFAULT 0,
            inserted_count INTEGER DEFAULT 0,
            duplicate_count INTEGER DEFAULT 0,
            created_by TEXT DEFAULT 'admin',
            created_at TEXT,
            sent_at TEXT,
            completed_at TEXT
        )""")

        cmd_cols = {r["name"] for r in db.execute("PRAGMA table_info(admin_commands)").fetchall()}
        if "branch_id" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN branch_id INTEGER")
        if "forward_scope" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN forward_scope TEXT NOT NULL DEFAULT 'NONE'")
        if "forward_targets_json" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN forward_targets_json TEXT DEFAULT '[]'")
        if "queue_id" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN queue_id TEXT DEFAULT ''")
        if "queue_day_index" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN queue_day_index INTEGER DEFAULT 0")
        if "queue_total_days" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN queue_total_days INTEGER DEFAULT 0")
        if "queue_date" not in cmd_cols:
            db.execute("ALTER TABLE admin_commands ADD COLUMN queue_date TEXT DEFAULT ''")
        db.execute("CREATE INDEX IF NOT EXISTS idx_admin_commands_queue ON admin_commands(queue_id)")

        db.execute("""CREATE TABLE IF NOT EXISTS fetch_queues(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            queue_id TEXT UNIQUE NOT NULL,
            device_id TEXT DEFAULT 'ALL',
            branch_id INTEGER,
            from_timestamp INTEGER,
            to_timestamp INTEGER,
            wallets_json TEXT DEFAULT '["ALL"]',
            forward_scope TEXT NOT NULL DEFAULT 'NONE',
            forward_targets_json TEXT DEFAULT '[]',
            total_days INTEGER NOT NULL DEFAULT 1,
            completed_days INTEGER NOT NULL DEFAULT 0,
            current_day_index INTEGER NOT NULL DEFAULT 1,
            current_request_id TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'running',
            result_total INTEGER DEFAULT 0,
            inserted_total INTEGER DEFAULT 0,
            duplicate_total INTEGER DEFAULT 0,
            day_durations_json TEXT DEFAULT '[]',
            slices_json TEXT DEFAULT '[]',
            created_by TEXT DEFAULT 'admin',
            created_at TEXT,
            started_at TEXT,
            completed_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS admin_command_deposits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            deposit_id INTEGER,
            message_hash TEXT NOT NULL,
            fetch_status TEXT NOT NULL DEFAULT 'inserted',
            device_id TEXT DEFAULT '',
            source_type TEXT DEFAULT '',
            sender TEXT DEFAULT '',
            wallet_name TEXT DEFAULT '',
            wallet_custom_name TEXT DEFAULT '',
            wallet_display_name TEXT DEFAULT '',
            amount REAL,
            currency TEXT DEFAULT 'YER',
            payer_name TEXT DEFAULT '',
            reference_number TEXT DEFAULT '',
            balance_after REAL,
            transaction_time TEXT DEFAULT '',
            timestamp_millis INTEGER,
            raw_message TEXT DEFAULT '',
            device_tag TEXT DEFAULT '',
            created_at TEXT
        )""")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_cmd_dep_hash ON admin_command_deposits(request_id, message_hash)")
        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_cmd_dep_ref
            ON admin_command_deposits(request_id, LOWER(TRIM(COALESCE(wallet_name, ''))), TRIM(COALESCE(reference_number, '')), amount)
            WHERE TRIM(COALESCE(reference_number, '')) != ''
        """)

        db.execute("""CREATE TABLE IF NOT EXISTS device_inbox(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_device_id TEXT NOT NULL,
            source_device_id TEXT DEFAULT '',
            deposit_id INTEGER,
            command_request_id TEXT DEFAULT '',
            payload_json TEXT NOT NULL,
            delivered INTEGER NOT NULL DEFAULT 0,
            created_at TEXT,
            delivered_at TEXT
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_inbox_target ON device_inbox(target_device_id, delivered)")

        db.execute("""CREATE TABLE IF NOT EXISTS system_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            level TEXT NOT NULL DEFAULT 'info',
            category TEXT NOT NULL DEFAULT 'system',
            message TEXT NOT NULL,
            details_json TEXT DEFAULT '{}',
            branch_id INTEGER,
            device_id TEXT DEFAULT '',
            actor TEXT DEFAULT '',
            created_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS deposit_claims(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            deposit_id INTEGER NOT NULL,
            user_id INTEGER DEFAULT 0,
            username TEXT NOT NULL,
            display_name TEXT DEFAULT '',
            device_id TEXT DEFAULT '',
            branch_id INTEGER,
            claimed_at TEXT,
            UNIQUE(deposit_id, username)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_claims_dep ON deposit_claims(deposit_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_claims_user ON deposit_claims(username)")

        db.execute("""CREATE TABLE IF NOT EXISTS wallet_aliases(
            wallet_name TEXT PRIMARY KEY,
            custom_name TEXT DEFAULT '',
            color TEXT DEFAULT '',
            updated_at TEXT
        )""")

        ts = now_str()
        for wname, meta in DEFAULT_WALLETS.items():
            db.execute(
                "INSERT OR IGNORE INTO wallet_aliases(wallet_name, custom_name, color, updated_at) VALUES (?,?,?,?)",
                (wname, meta["custom_name"], meta["color"], ts),
            )

        # Seed default branch if empty
        if db.execute("SELECT COUNT(*) FROM branches").fetchone()[0] == 0:
            db.execute(
                "INSERT INTO branches(name, code, description, is_active, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                ("الفرع الرئيسي", "MAIN", "الفرع الافتراضي للنظام", 1, ts, ts),
            )

        # Ensure initial app_manager user exists ONLY on first run (when no app_manager exists)
        has_app_manager = db.execute("SELECT COUNT(*) FROM users WHERE role='app_manager'").fetchone()[0]
        if has_app_manager == 0:
            db.execute(
                """INSERT INTO users(username, full_name, phone, password_hash, role, branch_id, is_active, permissions_json, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    ADMIN_USER,
                    "مدير التطبيق",
                    "",
                    hash_password(ADMIN_PASS),
                    "app_manager",
                    None,
                    1,
                    json.dumps(DEFAULT_MANAGER_PERMS),
                    ts,
                    ts,
                ),
            )

        db.commit()


init_db()

INSERT_SQL = """INSERT OR IGNORE INTO deposits
(message_hash, device_id, branch_id, source_type, sender, wallet_name, wallet_custom_name, wallet_display_name,
 amount, currency, payer_name, reference_number, balance_after,
 transaction_time, timestamp_millis, raw_message, device_tag, received_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""


def row_to_dict(r) -> dict[str, Any]:
    return {k: r[k] for k in r.keys()}


# ------------------------- Wallet Alias Helpers -------------------------
def get_wallet_map() -> dict[str, dict[str, str]]:
    with db_lock:
        rows = db.execute("SELECT wallet_name, custom_name, color FROM wallet_aliases").fetchall()
    result: dict[str, dict[str, str]] = {}
    for r in rows:
        result[r["wallet_name"]] = {
            "custom_name": (r["custom_name"] or "").strip(),
            "color": (r["color"] or "").strip(),
        }
    return result


def resolve_wallet_labels(
    wallet_name: Optional[str],
    wallet_custom_name: Optional[str],
    wallet_display_name: Optional[str],
    wmap: dict[str, dict[str, str]],
) -> tuple[str, str, str]:
    w_name = (wallet_name or "").strip()
    meta = wmap.get(w_name, {})
    admin_custom = (meta.get("custom_name") or "").strip()
    app_custom = (wallet_custom_name or "").strip()
    effective_custom = admin_custom or app_custom

    if effective_custom and w_name and effective_custom != w_name:
        effective_display = f"{effective_custom} ({w_name})"
    elif effective_custom:
        effective_display = effective_custom
    else:
        effective_display = (wallet_display_name or w_name or "غير محدد").strip()

    color = meta.get("color") or DEFAULT_WALLETS.get(w_name, {}).get("color") or "#64748b"
    return effective_custom, effective_display, color


def enrich_deposit(
    d: dict[str, Any],
    wmap: Optional[dict[str, dict[str, str]]] = None,
    for_viewer: bool = False,
    hide_counts: bool = False,
    hide_totals: bool = False,
) -> dict[str, Any]:
    if wmap is None:
        wmap = get_wallet_map()
    eff_custom, eff_display, color = resolve_wallet_labels(
        d.get("wallet_name"), d.get("wallet_custom_name"), d.get("wallet_display_name"), wmap
    )
    d["wallet_custom_name"] = eff_custom
    d["wallet_display_name"] = eff_display
    d["wallet_color"] = color
    if for_viewer:
        d["raw_message"] = None
        d["device_tag"] = None
        d["device_id"] = None
    if hide_totals:
        d["amount"] = None
        d["balance_after"] = None
    return d


def get_claims_map(deposit_ids: list[int]) -> dict[int, list[dict[str, Any]]]:
    if not deposit_ids:
        return {}
    placeholders = ",".join("?" for _ in deposit_ids)
    with db_lock:
        rows = db.execute(
            f"""SELECT deposit_id, user_id, username, display_name, device_id, branch_id, claimed_at
                FROM deposit_claims
                WHERE deposit_id IN ({placeholders})
                ORDER BY id ASC""",
            deposit_ids,
        ).fetchall()
    res: dict[int, list[dict[str, Any]]] = {}
    for r in rows:
        res.setdefault(r["deposit_id"], []).append({
            "user_id": r["user_id"],
            "username": r["username"],
            "display_name": r["display_name"] or r["username"],
            "device_id": r["device_id"] or "",
            "claimed_at": r["claimed_at"] or "",
        })
    return res


def get_session_device_ids(sess: dict[str, Any], cookie_device_id: str = "") -> set[str]:
    dids: set[str] = set()
    if cookie_device_id and cookie_device_id.strip():
        dids.add(cookie_device_id.strip())
    uname = (sess.get("username") or "").strip()
    if uname and uname != "viewer":
        with db_lock:
            rows = db.execute("SELECT device_id FROM devices WHERE LOWER(username)=LOWER(?)", (uname,)).fetchall()
        for r in rows:
            dids.add(r["device_id"])
    return dids


def resolve_claimer_identity(sess: dict[str, Any], cookie_device_id: str = "") -> tuple[str, str, str]:
    uname = (sess.get("username") or "").strip()
    did = (cookie_device_id or "").strip()
    if not did and uname and uname != "viewer":
        with db_lock:
            drow = db.execute("SELECT device_id, device_name FROM devices WHERE LOWER(username)=LOWER(?) LIMIT 1", (uname,)).fetchone()
        if drow:
            did = drow["device_id"]
    key = uname if (sess.get("user_id", 0) > 0 or (uname and uname != "viewer")) else (did or "viewer")
    disp = (sess.get("full_name") or "").strip()
    if not disp or disp == "مستخدم عادي":
        if did:
            with db_lock:
                drow = db.execute("SELECT device_name FROM devices WHERE device_id=?", (did,)).fetchone()
            if drow and drow["device_name"]:
                disp = drow["device_name"]
    if not disp:
        disp = key
    return key, disp, did


def attach_claims(items: list[dict[str, Any]], my_key: str) -> list[dict[str, Any]]:
    dep_ids = [int(it["id"]) for it in items if it.get("id") is not None]
    cmap = get_claims_map(dep_ids)
    for it in items:
        did = it.get("id")
        clist = cmap.get(did, []) if did is not None else []
        it["claims"] = clist
        it["claimed_by_me"] = any(c["username"] == my_key for c in clist)
    return items


# ------------------------- WebSocket Hubs & Realtime Logs -------------------------
class FeedHub:
    """Broadcast hub for web UI clients (/ws/feed) with role, branch & permission filtering."""

    def __init__(self):
        self.clients: dict[WebSocket, dict[str, Any]] = {}

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.clients[ws] = {}

    def set_session(self, ws: WebSocket, session: dict[str, Any]):
        if ws in self.clients:
            self.clients[ws] = session

    def disconnect(self, ws: WebSocket):
        self.clients.pop(ws, None)

    async def broadcast(
        self,
        data: dict,
        admin_only: bool = False,
        required_perm: Optional[str] = None,
        branch_id: Optional[int] = None,
    ):
        dead = []
        today = today_str()
        ev = data.get("event")

        for ws, sess in list(self.clients.items()):
            if not sess:
                continue
            role = sess.get("role", "")
            perms = sess.get("permissions", {})
            user_branch = sess.get("branch_id")

            if admin_only and role not in ("app_manager", "branch_manager", "admin"):
                continue
            if required_perm and not perms.get(required_perm, False):
                continue

            # Branch scoping for branch_manager or branch-bound viewer
            if role in ("branch_manager", "viewer") and user_branch is not None and branch_id is not None:
                if int(branch_id) != int(user_branch) and ev not in ("admin_command_updated", "claims_updated"):
                    continue

            if ev == "forwarded_deposit":
                targets = set(data.get("target_device_ids") or [])
                if role not in ("app_manager", "admin"):
                    sess_dids = set(sess.get("device_ids") or [])
                    if not (targets & sess_dids):
                        continue

            try:
                payload = data
                if ev == "new_deposit" and isinstance(data.get("deposit"), dict):
                    if not perms.get("can_view_operations", True):
                        continue
                    dep = data["deposit"]
                    if role == "viewer":
                        eff_date = (dep.get("transaction_time") or dep.get("received_at") or "")[:10]
                        if eff_date and eff_date != today:
                            continue
                    dep_copy = dict(dep)
                    if role == "viewer":
                        dep_copy["raw_message"] = None
                        dep_copy["device_tag"] = None
                        dep_copy["device_id"] = None
                    payload = {**data, "deposit": dep_copy}
                await ws.send_text(json.dumps(payload, ensure_ascii=False))
            except Exception:
                dead.append(ws)

        for ws in dead:
            self.clients.pop(ws, None)


class LogHub:
    """Dedicated WebSocket hub for /ws/logs."""

    def __init__(self):
        self.clients: dict[WebSocket, dict[str, Any]] = {}

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.clients[ws] = {}

    def set_session(self, ws: WebSocket, session: dict[str, Any]):
        if ws in self.clients:
            self.clients[ws] = session

    def disconnect(self, ws: WebSocket):
        self.clients.pop(ws, None)

    async def broadcast_log(self, log_entry: dict[str, Any]):
        dead = []
        msg = json.dumps({"event": "system_log", "log": log_entry}, ensure_ascii=False)
        for ws, sess in list(self.clients.items()):
            if not sess:
                continue
            if not sess.get("permissions", {}).get("can_view_logs", False):
                continue
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.pop(ws, None)


class DeviceHub:
    """Hub for connected Android devices (/ws/deposits)."""

    def __init__(self):
        self.clients: dict[WebSocket, str] = {}

    async def connect(self, ws: WebSocket, device_id: str = ""):
        await ws.accept()
        self.clients[ws] = (device_id or "").strip()

    def register(self, ws: WebSocket, device_id: str):
        did = (device_id or "").strip()
        if did and ws in self.clients:
            self.clients[ws] = did

    def disconnect(self, ws: WebSocket):
        self.clients.pop(ws, None)

    def connected_device_ids(self) -> set[str]:
        return {did for did in self.clients.values() if did}

    async def disconnect_device(self, device_id: str, reason: str = "تم إلغاء تخويل الجهاز من الإدارة"):
        target = (device_id or "").strip()
        if not target:
            return
        payload = json.dumps({
            "event": "device_revoked",
            "authorized": False,
            "status": "rejected",
            "device_id": target,
            "message": reason,
        }, ensure_ascii=False)
        for ws, did in list(self.clients.items()):
            if did == target:
                try:
                    await ws.send_text(payload)
                except Exception:
                    pass
                try:
                    await ws.close(code=4403)
                except Exception:
                    pass
                self.clients.pop(ws, None)

    async def push_command(self, cmd_payload: dict, target_device_id: str = "", branch_id: Optional[int] = None) -> int:
        sent_count = 0
        dead = []
        target = (target_device_id or "").strip()
        send_all = target in ("", "ALL")

        eligible_ids: Optional[set[str]] = None
        if send_all and branch_id is not None:
            with db_lock:
                rows = db.execute(
                    """SELECT device_id FROM devices
                       WHERE branch_id=? AND status='approved' AND is_active=1
                         AND device_role IN ('sender', 'both') AND can_send_deposits=1""",
                    (int(branch_id),),
                ).fetchall()
            eligible_ids = {r["device_id"] for r in rows}
        elif send_all:
            with db_lock:
                rows = db.execute(
                    """SELECT device_id FROM devices
                       WHERE status='approved' AND is_active=1
                         AND device_role IN ('sender', 'both') AND can_send_deposits=1"""
                ).fetchall()
            eligible_ids = {r["device_id"] for r in rows}

        msg = json.dumps(cmd_payload, ensure_ascii=False)
        for ws, did in list(self.clients.items()):
            if not did:
                continue
            if not send_all and did != target:
                continue
            if eligible_ids is not None and did not in eligible_ids:
                continue
            try:
                await ws.send_text(msg)
                sent_count += 1
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.pop(ws, None)
        return sent_count

    async def push_to_device(self, device_id: str, payload: dict) -> bool:
        target = (device_id or "").strip()
        if not target:
            return False
        msg = json.dumps(payload, ensure_ascii=False)
        delivered = False
        dead = []
        for ws, did in list(self.clients.items()):
            if did == target:
                try:
                    await ws.send_text(msg)
                    delivered = True
                except Exception:
                    dead.append(ws)
        for ws in dead:
            self.clients.pop(ws, None)
        return delivered


feed_hub = FeedHub()
log_hub = LogHub()
device_hub = DeviceHub()


def record_log_sync(
    level: str,
    category: str,
    message: str,
    details: Optional[dict] = None,
    branch_id: Optional[int] = None,
    device_id: str = "",
    actor: str = "",
) -> dict[str, Any]:
    lvl = level if level in ("info", "warning", "error") else "info"
    now = now_str()
    det_json = json.dumps(details or {}, ensure_ascii=False)
    with db_lock:
        cur = db.execute(
            """INSERT INTO system_logs(level, category, message, details_json, branch_id, device_id, actor, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (lvl, category, message, det_json, branch_id, (device_id or "").strip(), (actor or "").strip(), now),
        )
        # Keep table bounded to recent 2000 rows for lightweight performance
        db.execute("DELETE FROM system_logs WHERE id <= (SELECT MAX(id) - 2000 FROM system_logs)")
        db.commit()
        row = db.execute("SELECT * FROM system_logs WHERE id=?", (cur.lastrowid,)).fetchone()
    entry = row_to_dict(row) if row else {
        "level": lvl, "category": category, "message": message, "details_json": det_json,
        "branch_id": branch_id, "device_id": device_id, "actor": actor, "created_at": now,
    }
    try:
        entry["details"] = json.loads(entry.get("details_json") or "{}")
    except Exception:
        entry["details"] = {}
    return entry


async def emit_log(
    level: str,
    category: str,
    message: str,
    details: Optional[dict] = None,
    branch_id: Optional[int] = None,
    device_id: str = "",
    actor: str = "",
):
    entry = record_log_sync(level, category, message, details, branch_id, device_id, actor)
    await feed_hub.broadcast({"event": "system_log", "log": entry}, admin_only=True, required_perm="can_view_logs")
    await log_hub.broadcast_log(entry)


# ------------------------- Auth (signed cookie & users) -------------------------
def sign(msg: str) -> str:
    return hmac.new(SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest()[:32]


def make_token(role: str, user_id: int = 0, days: int = 7) -> str:
    exp = int(time.time()) + days * 86400
    payload = f"{user_id}:{role}:{exp}"
    return f"{payload}:{sign(payload)}"


def parse_token_raw(t: str) -> Optional[tuple[int, str]]:
    parts = (t or "").split(":")
    if len(parts) == 4:
        uid_s, role, exp_s, sig = parts
        payload = f"{uid_s}:{role}:{exp_s}"
        if sig != sign(payload):
            return None
        try:
            if int(exp_s) < int(time.time()):
                return None
            return int(uid_s), role
        except ValueError:
            return None
    if len(parts) == 3:
        role, exp_s, sig = parts
        payload = f"{role}:{exp_s}"
        if sig != sign(payload):
            return None
        try:
            if int(exp_s) < int(time.time()):
                return None
            return 0, role
        except ValueError:
            return None
    return None


def resolve_session_from_token(t: str) -> Optional[dict[str, Any]]:
    parsed = parse_token_raw(t)
    if not parsed:
        return None
    uid, role = parsed

    if uid > 0:
        with db_lock:
            u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u or not u["is_active"]:
            return None
        if u["role"] in ("branch_manager", "viewer") and u["branch_id"]:
            with db_lock:
                br = db.execute("SELECT is_active FROM branches WHERE id=?", (u["branch_id"],)).fetchone()
            if br and not br["is_active"]:
                return None
        return {
            "user_id": u["id"],
            "username": u["username"],
            "full_name": u["full_name"] or u["username"],
            "role": u["role"],
            "branch_id": u["branch_id"],
            "is_active": bool(u["is_active"]),
            "device_ids": get_session_device_ids({"username": u["username"]}),
            "permissions": normalize_perms(u["role"], u["permissions_json"]),
        }

    if role in ("admin", "app_manager"):
        with db_lock:
            u = db.execute("SELECT * FROM users WHERE role='app_manager' ORDER BY id ASC LIMIT 1").fetchone()
        if u:
            return {
                "user_id": u["id"],
                "username": u["username"],
                "full_name": u["full_name"] or "مدير التطبيق",
                "role": "app_manager",
                "branch_id": None,
                "is_active": True,
                "permissions": normalize_perms("app_manager", u["permissions_json"]),
            }
        return None

    return {
        "user_id": 0,
        "username": "viewer",
        "full_name": "مستخدم عادي",
        "role": "viewer",
        "branch_id": None,
        "is_active": True,
        "permissions": dict(DEFAULT_VIEWER_PERMS),
    }


def get_session(request: Request) -> Optional[dict[str, Any]]:
    return resolve_session_from_token(request.cookies.get(COOKIE_NAME, ""))


def read_token(request: Request) -> Optional[str]:
    s = get_session(request)
    return s["role"] if s else None


def is_dashboard_role(role: Optional[str]) -> bool:
    return role in ("app_manager", "branch_manager", "admin")


def require_dashboard_page(request: Request, next_path: str = "/dashboard"):
    sess = get_session(request)
    if not sess or not is_dashboard_role(sess["role"]):
        q = []
        if sess is not None:
            q.append("denied=1")
        if next_path:
            q.append(f"next={next_path}")
        suffix = ("?" + "&".join(q)) if q else ""
        return RedirectResponse(f"/login{suffix}", status_code=303)
    return None


def require_dashboard_api(request: Request, perm: Optional[str] = None) -> dict[str, Any]:
    sess = get_session(request)
    if not sess or not is_dashboard_role(sess["role"]):
        raise HTTPException(status_code=403, detail="Dashboard access required")
    if perm and not sess["permissions"].get(perm, False):
        raise HTTPException(status_code=403, detail=f"Missing permission: {perm}")
    return sess


def require_app_manager_api(request: Request) -> dict[str, Any]:
    sess = get_session(request)
    if not sess or sess["role"] not in ("app_manager", "admin"):
        raise HTTPException(status_code=403, detail="App manager access required")
    return sess


def safe_next_url(next_url: str, default: str) -> str:
    n = (next_url or "").strip()
    if n.startswith("/") and not n.startswith("//"):
        return n
    return default


# ------------------------- Schemas -------------------------
class DepositIn(BaseModel):
    event: Optional[str] = "deposit_extracted"
    message_hash: Optional[str] = None
    device_id: Optional[str] = ""
    source_type: Optional[str] = "SMS_LIVE"
    sender: Optional[str] = ""
    wallet_name: Optional[str] = ""
    wallet_custom_name: Optional[str] = ""
    wallet_display_name: Optional[str] = ""
    amount: Optional[float] = None
    currency: Optional[str] = "YER"
    payer_name: Optional[str] = ""
    reference_number: Optional[str] = ""
    balance_after: Optional[float] = None
    transaction_time: Optional[str] = ""
    timestamp_millis: Optional[int] = None
    raw_message: Optional[str] = ""
    device_tag: Optional[str] = ""


class BranchIn(BaseModel):
    name: str
    code: Optional[str] = ""
    description: Optional[str] = ""
    is_active: Optional[bool] = True


class BranchToggleIn(BaseModel):
    is_active: bool


class UserCreateIn(BaseModel):
    username: str
    full_name: Optional[str] = ""
    phone: Optional[str] = ""
    password: str
    role: str = "branch_manager"
    branch_id: Optional[int] = None
    is_active: bool = True
    permissions: Optional[dict[str, bool]] = None


class UserUpdateIn(BaseModel):
    username: Optional[str] = None
    full_name: Optional[str] = None
    phone: Optional[str] = None
    role: Optional[str] = None
    branch_id: Optional[int] = None
    is_active: Optional[bool] = None
    permissions: Optional[dict[str, bool]] = None


class BrowserRegisterIn(BaseModel):
    branch_id: int
    username: str
    phone: str
    password: Optional[str] = ""
    device_name: Optional[str] = ""
    device_id: Optional[str] = ""


class UserPasswordIn(BaseModel):
    password: str


class DeviceStatusIn(BaseModel):
    status: str
    notes: Optional[str] = ""


class DeviceUpdateIn(BaseModel):
    device_name: Optional[str] = None
    branch_id: Optional[int] = None
    device_role: Optional[str] = None
    username: Optional[str] = None
    phone: Optional[str] = None
    is_active: Optional[bool] = None
    can_send_deposits: Optional[bool] = None
    receive_scope: Optional[str] = None
    allowed_sources: Optional[list[str]] = None
    notes: Optional[str] = None


class DevicePasswordIn(BaseModel):
    device_id: Optional[str] = None
    username: Optional[str] = None
    old_password: Optional[str] = ""
    new_password: str


class ClaimIn(BaseModel):
    claimed: Optional[bool] = None
    device_id: Optional[str] = ""


class AdminCommandCreateIn(BaseModel):
    device_id: Optional[str] = "ALL"
    branch_id: Optional[int] = None
    from_timestamp: Optional[int] = None
    to_timestamp: Optional[int] = None
    wallets: list[str] = ["ALL"]
    forward_scope: Optional[str] = "NONE"
    forward_targets: Optional[list[str]] = []
    tz_offset_minutes: Optional[int] = None


class WalletAliasIn(BaseModel):
    wallet_name: str
    custom_name: Optional[str] = ""
    color: Optional[str] = ""


# ------------------------- App -------------------------
app = FastAPI(title="إستخراج الايداعات — السيرفر المحلي", docs_url="/docs")

static_dir = resource_path("static")
if os.path.isdir(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")
templates = Jinja2Templates(directory=resource_path("templates"))


def check_auth(authorization: Optional[str]):
    if not API_TOKEN:
        return
    if not authorization or authorization.replace("Bearer ", "").strip() != API_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid token")


# ------------------------- Core Data Helpers -------------------------
def get_device_full(device_id: str) -> Optional[dict[str, Any]]:
    did = (device_id or "").strip()
    if not did:
        return None
    with db_lock:
        row = db.execute(
            """SELECT d.*, b.name AS branch_name, b.is_active AS branch_active
               FROM devices d
               LEFT JOIN branches b ON b.id = d.branch_id
               WHERE d.device_id = ?""",
            (did,),
        ).fetchone()
    if not row:
        return None
    d = row_to_dict(row)
    try:
        d["allowed_sources"] = json.loads(d.get("allowed_sources_json") or "[]")
    except Exception:
        d["allowed_sources"] = []
    d.pop("password_hash", None)
    return d


def check_device_approved(device_id: Optional[str], require_send_perm: bool = False) -> Optional[dict[str, Any]]:
    """Enforce device approval, active status, active branch, and optional send permission."""
    did = (device_id or "").strip()
    if not did:
        return None
    with db_lock:
        row = db.execute(
            """SELECT d.*, b.is_active AS branch_active, b.name AS branch_name
               FROM devices d
               LEFT JOIN branches b ON b.id = d.branch_id
               WHERE d.device_id = ?""",
            (did,),
        ).fetchone()
    if not row:
        raise HTTPException(
            status_code=403,
            detail={"authorized": False, "status": "pending", "message": "الجهاز غير مخوّل أو تم حذفه"},
        )
    if row["status"] != "approved":
        raise HTTPException(
            status_code=403,
            detail={"authorized": False, "status": row["status"], "message": "تم إلغاء تخويل هذا الجهاز"},
        )
    if not row["is_active"]:
        raise HTTPException(
            status_code=403,
            detail={"authorized": False, "status": "disabled", "message": "تم إيقاف هذا الجهاز من الإدارة"},
        )
    if row["branch_id"] and row["branch_active"] == 0:
        raise HTTPException(
            status_code=403,
            detail={"authorized": False, "status": "branch_disabled", "message": "تم إيقاف الفرع التابع له هذا الجهاز"},
        )
    if require_send_perm and not row["can_send_deposits"]:
        raise HTTPException(
            status_code=403,
            detail={"authorized": True, "send_blocked": True, "message": "تم إيقاف استقبال الرسائل من هذا الجهاز"},
        )
    return row_to_dict(row)


def touch_device_seen(
    device_id: Optional[str],
    device_tag: Optional[str] = None,
    device_model: Optional[str] = None,
    app_id: Optional[str] = None,
    android_version: Optional[str] = None,
    ts_millis: Optional[int] = None,
    device_name: Optional[str] = None,
    branch_id: Optional[int] = None,
    device_role: Optional[str] = None,
    username: Optional[str] = None,
    phone: Optional[str] = None,
    password: Optional[str] = None,
):
    did = (device_id or "").strip()
    if not did:
        return
    now = now_str()
    millis = ts_millis or now_millis()
    pw_raw = (password or "").strip() or (phone or "").strip()
    pw_hash = hash_password(pw_raw) if pw_raw else ""
    d_role = (device_role or "").strip().lower()
    if d_role not in ("sender", "receiver", "both"):
        d_role = ""

    with db_lock:
        existing = db.execute("SELECT * FROM devices WHERE device_id=?", (did,)).fetchone()
        if not existing:
            eff_name = (device_name or "").strip() or (username or "").strip() or (device_tag or "").strip() or (device_model or "").strip()
            eff_user = (username or "").strip() or eff_name
            db.execute(
                """INSERT INTO devices(
                    device_id, device_name, branch_id, device_role, username, phone, password_hash,
                    app_id, device_tag, device_model, android_version,
                    status, last_seen_at, last_seen_millis, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)""",
                (
                    did,
                    eff_name,
                    branch_id,
                    d_role or "sender",
                    eff_user,
                    (phone or "").strip(),
                    pw_hash,
                    (app_id or "").strip(),
                    (device_tag or "").strip(),
                    (device_model or "").strip(),
                    (android_version or "").strip(),
                    now,
                    millis,
                    now,
                    now,
                ),
            )
        else:
            db.execute(
                """UPDATE devices SET
                    device_name = COALESCE(NULLIF(?, ''), device_name),
                    branch_id = COALESCE(?, branch_id),
                    device_role = COALESCE(NULLIF(?, ''), device_role),
                    username = COALESCE(NULLIF(?, ''), username),
                    phone = COALESCE(NULLIF(?, ''), phone),
                    password_hash = CASE WHEN ? != '' AND (password_hash IS NULL OR password_hash = '') THEN ? ELSE password_hash END,
                    app_id = COALESCE(NULLIF(?, ''), app_id),
                    device_tag = COALESCE(NULLIF(?, ''), device_tag),
                    device_model = COALESCE(NULLIF(?, ''), device_model),
                    android_version = COALESCE(NULLIF(?, ''), android_version),
                    last_seen_at = ?,
                    last_seen_millis = ?,
                    updated_at = ?
                WHERE device_id = ?""",
                (
                    (device_name or "").strip(),
                    branch_id,
                    d_role,
                    (username or "").strip(),
                    (phone or "").strip(),
                    pw_hash,
                    pw_hash,
                    (app_id or "").strip(),
                    (device_tag or "").strip(),
                    (device_model or "").strip(),
                    (android_version or "").strip(),
                    now,
                    millis,
                    now,
                    did,
                ),
            )
        db.commit()


def ensure_wallet_registered(wallet_name: Optional[str]):
    w_name = (wallet_name or "").strip()
    if not w_name:
        return
    default_color = DEFAULT_WALLETS.get(w_name, {}).get("color", "#64748b")
    with db_lock:
        db.execute(
            "INSERT OR IGNORE INTO wallet_aliases(wallet_name, custom_name, color, updated_at) VALUES (?,?,?,?)",
            (w_name, "", default_color, now_str()),
        )
        db.commit()


def compute_deterministic_hash(p: DepositIn) -> str:
    raw = "|".join([
        (p.wallet_name or "").strip().lower(),
        (p.reference_number or "").strip(),
        str(p.amount if p.amount is not None else ""),
        (p.transaction_time or "").strip(),
        (p.raw_message or "").strip(),
        str(p.timestamp_millis or ""),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def find_existing_deposit_id(p: DepositIn, mh: str) -> Optional[int]:
    wallet = (p.wallet_name or "").strip()
    ref = (p.reference_number or "").strip()
    raw_msg = (p.raw_message or "").strip()
    payer = (p.payer_name or "").strip()
    tx_date = ((p.transaction_time or "")[:10] or today_str()).strip()

    dup_hash = db.execute("SELECT id FROM deposits WHERE message_hash = ? LIMIT 1", (mh,)).fetchone()
    if dup_hash:
        return dup_hash["id"]

    if ref and ref.lower() not in ("none", "null", "-", "—"):
        if p.amount is None:
            dup_ref = db.execute(
                """SELECT id FROM deposits
                   WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                     AND TRIM(COALESCE(reference_number, '')) = ?
                     AND amount IS NULL
                   LIMIT 1""",
                (wallet, ref),
            ).fetchone()
        else:
            dup_ref = db.execute(
                """SELECT id FROM deposits
                   WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                     AND TRIM(COALESCE(reference_number, '')) = ?
                     AND amount IS NOT NULL
                     AND ABS(amount - ?) < 0.0001
                   LIMIT 1""",
                (wallet, ref, float(p.amount)),
            ).fetchone()
        if dup_ref:
            return dup_ref["id"]

    if raw_msg:
        if p.amount is None:
            dup_raw = db.execute(
                """SELECT id FROM deposits
                   WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                     AND TRIM(COALESCE(raw_message, '')) = ?
                     AND amount IS NULL
                   LIMIT 1""",
                (wallet, raw_msg),
            ).fetchone()
        else:
            dup_raw = db.execute(
                """SELECT id FROM deposits
                   WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                     AND TRIM(COALESCE(raw_message, '')) = ?
                     AND amount IS NOT NULL
                     AND ABS(amount - ?) < 0.0001
                   LIMIT 1""",
                (wallet, raw_msg, float(p.amount)),
            ).fetchone()
        if dup_raw:
            return dup_raw["id"]

    if not ref and p.amount is not None and p.balance_after is not None:
        dup_bal = db.execute(
            f"""SELECT id FROM deposits
                WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                  AND amount IS NOT NULL AND ABS(amount - ?) < 0.0001
                  AND balance_after IS NOT NULL AND ABS(balance_after - ?) < 0.0001
                  AND {EFFECTIVE_DATE_EXPR} = ?
                LIMIT 1""",
            (wallet, float(p.amount), float(p.balance_after), tx_date),
        ).fetchone()
        if dup_bal:
            return dup_bal["id"]

    if not ref and payer and p.amount is not None and p.timestamp_millis:
        dup_win = db.execute(
            """SELECT id FROM deposits
               WHERE LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                 AND amount IS NOT NULL AND ABS(amount - ?) < 0.0001
                 AND LOWER(TRIM(COALESCE(payer_name, ''))) = LOWER(?)
                 AND timestamp_millis IS NOT NULL
                 AND ABS(timestamp_millis - ?) <= 120000
               LIMIT 1""",
            (wallet, float(p.amount), payer, int(p.timestamp_millis)),
        ).fetchone()
        if dup_win:
            return dup_win["id"]

    return None


def store_deposit(p: DepositIn, branch_id: Optional[int] = None) -> tuple[bool, Optional[int], str]:
    wallet = (p.wallet_name or "").strip()
    ref = (p.reference_number or "").strip()
    mh = (p.message_hash or "").strip() or compute_deterministic_hash(p)
    did = (p.device_id or "").strip()

    with db_lock:
        if branch_id is None and did:
            drow = db.execute("SELECT branch_id FROM devices WHERE device_id=?", (did,)).fetchone()
            if drow:
                branch_id = drow["branch_id"]

        existing_id = find_existing_deposit_id(p, mh)
        if existing_id is not None:
            return False, existing_id, mh

        try:
            cur = db.execute(
                INSERT_SQL,
                (
                    mh,
                    did,
                    branch_id,
                    p.source_type,
                    p.sender,
                    wallet,
                    (p.wallet_custom_name or "").strip(),
                    p.wallet_display_name,
                    p.amount,
                    p.currency,
                    p.payer_name,
                    ref,
                    p.balance_after,
                    p.transaction_time,
                    p.timestamp_millis,
                    p.raw_message,
                    p.device_tag,
                    now_str(),
                ),
            )
            db.commit()
        except sqlite3.IntegrityError:
            existing_id = find_existing_deposit_id(p, mh)
            return False, existing_id, mh

        if cur.rowcount == 0:
            existing_id = find_existing_deposit_id(p, mh)
            return False, existing_id, mh
        dep_id = cur.lastrowid

    ensure_wallet_registered(wallet)
    if did:
        touch_device_seen(did, device_tag=p.device_tag, ts_millis=p.timestamp_millis)
    return True, dep_id, mh


def store_command_fetched_item(request_id: str, p: DepositIn, mh: str, dep_id: Optional[int], is_new: bool):
    if not request_id:
        return
    wallet = (p.wallet_name or "").strip()
    ref = (p.reference_number or "").strip()
    fetch_status = "inserted" if is_new else "existing"
    with db_lock:
        if ref and ref.lower() not in ("none", "null", "-", "—"):
            dup = db.execute(
                """SELECT id FROM admin_command_deposits
                   WHERE request_id = ?
                     AND LOWER(TRIM(COALESCE(wallet_name, ''))) = LOWER(?)
                     AND TRIM(COALESCE(reference_number, '')) = ?
                     AND (
                       (? IS NULL AND amount IS NULL)
                       OR (amount IS NOT NULL AND ? IS NOT NULL AND ABS(amount - ?) < 0.0001)
                     )
                   LIMIT 1""",
                (request_id, wallet, ref, p.amount, p.amount, float(p.amount) if p.amount is not None else 0.0),
            ).fetchone()
            if dup:
                return
        try:
            db.execute(
                """INSERT OR IGNORE INTO admin_command_deposits(
                    request_id, deposit_id, message_hash, fetch_status, device_id,
                    source_type, sender, wallet_name, wallet_custom_name, wallet_display_name,
                    amount, currency, payer_name, reference_number, balance_after,
                    transaction_time, timestamp_millis, raw_message, device_tag, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    request_id,
                    dep_id,
                    mh,
                    fetch_status,
                    (p.device_id or "").strip(),
                    p.source_type or "",
                    p.sender or "",
                    wallet,
                    (p.wallet_custom_name or "").strip(),
                    p.wallet_display_name or "",
                    p.amount,
                    p.currency or "YER",
                    p.payer_name or "",
                    ref,
                    p.balance_after,
                    p.transaction_time or "",
                    p.timestamp_millis,
                    p.raw_message or "",
                    p.device_tag or "",
                    now_str(),
                ),
            )
            db.commit()
        except sqlite3.IntegrityError:
            pass


async def forward_deposit_to_receivers(
    dep_dict: dict[str, Any],
    source_device_id: str,
    command_request_id: str = "",
    force_scope: Optional[str] = None,
    force_targets: Optional[list[str]] = None,
):
    """Route a deposit to eligible receiver devices based on receive_scope / allowed_sources or command forward targets."""
    with db_lock:
        receivers = db.execute(
            """SELECT d.device_id, d.branch_id, d.receive_scope, d.allowed_sources_json, b.is_active AS branch_active
               FROM devices d
               LEFT JOIN branches b ON b.id = d.branch_id
               WHERE d.device_role IN ('receiver', 'both')
                 AND d.status = 'approved'
                 AND d.is_active = 1"""
        ).fetchall()

    targets_set = set(force_targets or [])
    forwarded_count = 0
    forwarded_targets: list[str] = []
    payload = {
        "event": "deposit_forwarded",
        "command_request_id": command_request_id,
        "source_device_id": source_device_id,
        "deposit": dep_dict,
    }
    payload_json = json.dumps(payload, ensure_ascii=False)
    now = now_str()

    for r in receivers:
        tid = r["device_id"]
        if tid == source_device_id:
            continue
        if r["branch_id"] and r["branch_active"] == 0:
            continue

        if force_scope == "SPECIFIC":
            if tid not in targets_set:
                continue
        elif force_scope == "ALL_RECEIVERS":
            pass
        else:
            # Normal live routing: receiver in a branch only receives from its branch (unless scope == ALL_BRANCHES)
            scope = (r["receive_scope"] or "ALL").upper()
            src_branch = dep_dict.get("branch_id")
            if scope == "SPECIFIC":
                try:
                    allowed = set(json.loads(r["allowed_sources_json"] or "[]"))
                except Exception:
                    allowed = set()
                if not source_device_id or source_device_id not in allowed:
                    continue
            elif scope != "ALL_BRANCHES":
                if r["branch_id"] is not None and src_branch is not None and int(r["branch_id"]) != int(src_branch):
                    continue

        pushed = await device_hub.push_to_device(tid, payload)
        with db_lock:
            db.execute(
                """INSERT INTO device_inbox(
                    target_device_id, source_device_id, deposit_id, command_request_id,
                    payload_json, delivered, created_at, delivered_at
                ) VALUES (?,?,?,?,?,?,?,?)""",
                (
                    tid,
                    source_device_id,
                    dep_dict.get("id"),
                    command_request_id,
                    payload_json,
                    1 if pushed else 0,
                    now,
                    now if pushed else None,
                ),
            )
            db.commit()
        forwarded_count += 1
        forwarded_targets.append(tid)

    if forwarded_count > 0:
        if command_request_id:
            await feed_hub.broadcast({
                "event": "forwarded_deposit",
                "command_request_id": command_request_id,
                "target_device_ids": forwarded_targets,
                "deposit": dep_dict,
            })
        await emit_log(
            "info",
            "routing",
            f"تم توجيه الإيداع إلى {forwarded_count} جهاز مستقبل",
            {"deposit_id": dep_dict.get("id"), "command_request_id": command_request_id},
            branch_id=dep_dict.get("branch_id"),
            device_id=source_device_id,
        )


def command_row_to_payload(r) -> dict[str, Any]:
    try:
        wallets = json.loads(r["wallets_json"] or '["ALL"]')
        if not isinstance(wallets, list) or len(wallets) == 0:
            wallets = ["ALL"]
    except Exception:
        wallets = ["ALL"]
    return {
        "command": r["command"] or "fetch_deposits",
        "request_id": r["request_id"],
        "from_timestamp": r["from_timestamp"],
        "to_timestamp": r["to_timestamp"],
        "wallets": wallets,
    }


def command_row_to_admin_dict(r) -> dict[str, Any]:
    d = row_to_dict(r)
    try:
        d["wallets"] = json.loads(d.get("wallets_json") or '["ALL"]')
    except Exception:
        d["wallets"] = ["ALL"]
    try:
        d["forward_targets"] = json.loads(d.get("forward_targets_json") or "[]")
    except Exception:
        d["forward_targets"] = []
    return d


def split_timestamp_range_by_days(
    from_ms: Optional[int],
    to_ms: Optional[int],
    tz_offset_minutes: Optional[int] = None,
) -> list[dict[str, Any]]:
    """Split a millisecond range into ordered per-day slices using caller or local timezone."""
    if from_ms is None or to_ms is None or to_ms < from_ms or from_ms < 946684800000:
        return []
    tz = timezone(timedelta(minutes=-int(tz_offset_minutes))) if tz_offset_minutes is not None else None
    dt_from = datetime.fromtimestamp(from_ms / 1000.0, tz=tz) if tz else datetime.fromtimestamp(from_ms / 1000.0)
    dt_to = datetime.fromtimestamp(to_ms / 1000.0, tz=tz) if tz else datetime.fromtimestamp(to_ms / 1000.0)

    start_date = dt_from.date()
    end_date = dt_to.date()
    day_count = (end_date - start_date).days + 1
    if day_count > 366:
        raise HTTPException(status_code=400, detail="الحد الأقصى لطابور الجلب هو 366 يوماً في الطلب الواحد")

    slices: list[dict[str, Any]] = []
    for idx in range(day_count):
        cur_date = start_date + timedelta(days=idx)
        day_start = datetime(cur_date.year, cur_date.month, cur_date.day, 0, 0, 0, 0, tzinfo=tz) if tz else datetime(cur_date.year, cur_date.month, cur_date.day, 0, 0, 0, 0)
        day_end = datetime(cur_date.year, cur_date.month, cur_date.day, 23, 59, 59, 999000, tzinfo=tz) if tz else datetime(cur_date.year, cur_date.month, cur_date.day, 23, 59, 59, 999000)

        s_dt = dt_from if idx == 0 else day_start
        e_dt = dt_to if idx == day_count - 1 else day_end
        s_ms = int(s_dt.timestamp() * 1000)
        e_ms = int(e_dt.timestamp() * 1000)
        if e_ms < s_ms:
            e_ms = s_ms
        slices.append({
            "index": idx + 1,
            "date": cur_date.strftime("%Y-%m-%d"),
            "from_ts": s_ms,
            "to_ts": e_ms,
            "status": "pending",
            "request_id": "",
            "inserted": 0,
            "duplicates": 0,
            "result_count": 0,
            "duration_sec": None,
        })
    return slices


def format_eta_arabic(seconds: Optional[float]) -> str:
    if seconds is None:
        return "جاري الحساب بعد إتمام أول يوم..."
    sec = max(0, int(round(seconds)))
    if sec < 10:
        return "أقل من 10 ثوانٍ"
    if sec < 60:
        return f"حوالي {sec} ثانية"
    mins, rem_s = divmod(sec, 60)
    if mins < 60:
        return f"حوالي {mins} دقيقة" + (f" و{rem_s} ثانية" if rem_s >= 10 else "")
    hrs, rem_m = divmod(mins, 60)
    return f"حوالي {hrs} ساعة" + (f" و{rem_m} دقيقة" if rem_m > 0 else "")


def enrich_fetch_queue(r) -> dict[str, Any]:
    d = row_to_dict(r)
    for col, key, default in (
        ("wallets_json", "wallets", ["ALL"]),
        ("forward_targets_json", "forward_targets", []),
        ("slices_json", "slices", []),
        ("day_durations_json", "day_durations", []),
    ):
        try:
            d[key] = json.loads(d.get(col) or json.dumps(default))
        except Exception:
            d[key] = list(default) if isinstance(default, list) else default

    total_days = max(1, int(d.get("total_days") or len(d["slices"]) or 1))
    completed_days = max(0, int(d.get("completed_days") or 0))
    remaining_days = max(0, total_days - completed_days)
    progress_pct = 100 if d.get("status") == "completed" else min(99, round((completed_days / total_days) * 100))

    durations = [float(x) for x in (d.get("day_durations") or []) if x is not None]
    avg_sec = (sum(durations) / len(durations)) if durations else None
    total_elapsed = sum(durations) if durations else 0.0
    eta_sec = (avg_sec * remaining_days) if (avg_sec is not None and d.get("status") == "running" and remaining_days > 0) else (0.0 if d.get("status") == "completed" else None)

    cur_idx = int(d.get("current_day_index") or 1)
    cur_slice = next((s for s in d["slices"] if s.get("index") == cur_idx), None)
    cur_date = (cur_slice or {}).get("date") or ""
    eta_txt = format_eta_arabic(eta_sec) if d.get("status") == "running" else "منتهي"

    status = d.get("status") or "running"
    if status == "completed":
        smart_msg = (
            f"اكتمل جلب جميع الأيام ({total_days} أيام) بنجاح — "
            f"جديد: {d.get('inserted_total', 0)} · مكرر: {d.get('duplicate_total', 0)} "
            f"(المدة الكلية: {format_eta_arabic(total_elapsed)})"
        )
    elif status == "cancelled":
        smart_msg = f"تم إيقاف الطابور بعد إنجاز {completed_days} من أصل {total_days} أيام."
    elif completed_days == 0:
        smart_msg = (
            f"تتم الآن معالجة اليوم الأول ({cur_date}) من أصل {total_days} أيام لتخفيف الضغط على الهاتف والسيرفر — "
            f"سيتم حساب الوقت المتبقي تلقائياً فور انتهاء اليوم الأول."
        )
    else:
        smart_msg = (
            f"تتم الآن معالجة اليوم {cur_idx} ({cur_date}) من أصل {total_days} أيام · "
            f"أُنجز {completed_days} وبقي {remaining_days} — الوقت التقديري المتبقي: {eta_txt}"
        )

    d.update({
        "remaining_days": remaining_days,
        "progress_pct": progress_pct,
        "avg_sec_per_day": round(avg_sec, 1) if avg_sec is not None else None,
        "eta_seconds": round(eta_sec, 1) if eta_sec is not None else None,
        "eta_text": eta_txt,
        "current_date": cur_date,
        "smart_message": smart_msg,
    })
    return d


def advance_fetch_queue_after_day(
    cmd_row,
    result_count: int,
    inserted: int,
    duplicates: int,
    completed_at_str: str,
) -> Optional[dict[str, Any]]:
    """Advance multi-day fetch queue when a day command completes; prepares next day's command."""
    qid = (cmd_row["queue_id"] if cmd_row else "") or ""
    if not qid:
        return None

    ref_time_str = cmd_row["sent_at"] or cmd_row["created_at"] or completed_at_str
    try:
        t0 = datetime.strptime(ref_time_str[:19], "%Y-%m-%d %H:%M:%S")
        t1 = datetime.strptime(completed_at_str[:19], "%Y-%m-%d %H:%M:%S")
        dur_sec = max(1.0, (t1 - t0).total_seconds())
    except Exception:
        dur_sec = 2.0

    next_payload = None
    next_admin_dict = None
    target_device = "ALL"
    target_branch = None
    next_req_id = ""
    next_date = ""
    queue_dict = None

    with db_lock:
        q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (qid,)).fetchone()
        if not q_row:
            return None
        try:
            slices = json.loads(q_row["slices_json"] or "[]")
        except Exception:
            slices = []
        try:
            durations = json.loads(q_row["day_durations_json"] or "[]")
        except Exception:
            durations = []

        day_idx = int(cmd_row["queue_day_index"] or 1)
        for s in slices:
            if int(s.get("index") or 0) == day_idx or s.get("request_id") == cmd_row["request_id"]:
                if s.get("status") == "completed":
                    return None
                s["status"] = "completed"
                s["inserted"] = inserted
                s["duplicates"] = duplicates
                s["result_count"] = result_count
                s["duration_sec"] = round(dur_sec, 1)
                break

        durations.append(round(dur_sec, 1))
        completed_days = sum(1 for s in slices if s.get("status") == "completed")
        total_days = int(q_row["total_days"] or len(slices) or 1)
        new_inserted = int(q_row["inserted_total"] or 0) + inserted
        new_dup = int(q_row["duplicate_total"] or 0) + duplicates
        new_res = int(q_row["result_total"] or 0) + result_count

        target_device = q_row["device_id"] or "ALL"
        target_branch = q_row["branch_id"]
        q_status = q_row["status"]

        next_slice = next((s for s in slices if s.get("status") == "pending"), None) if q_status == "running" else None
        if q_status == "running" and next_slice:
            next_idx = int(next_slice["index"])
            next_req_id = f"cmd_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}"
            next_date = next_slice.get("date") or ""
            next_slice["status"] = "running"
            next_slice["request_id"] = next_req_id

            db.execute(
                """INSERT INTO admin_commands(
                    request_id, device_id, branch_id, command, from_timestamp, to_timestamp,
                    wallets_json, forward_scope, forward_targets_json,
                    queue_id, queue_day_index, queue_total_days, queue_date,
                    status, created_by, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    next_req_id,
                    target_device,
                    target_branch,
                    "fetch_deposits",
                    next_slice["from_ts"],
                    next_slice["to_ts"],
                    q_row["wallets_json"],
                    q_row["forward_scope"],
                    q_row["forward_targets_json"],
                    qid,
                    next_idx,
                    total_days,
                    next_date,
                    "pending",
                    q_row["created_by"] or "admin",
                    completed_at_str,
                ),
            )
            next_cmd_row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (next_req_id,)).fetchone()
            next_payload = command_row_to_payload(next_cmd_row)
            next_admin_dict = command_row_to_admin_dict(next_cmd_row)
            db.execute(
                """UPDATE fetch_queues SET
                    completed_days=?, current_day_index=?, current_request_id=?,
                    inserted_total=?, duplicate_total=?, result_total=?,
                    day_durations_json=?, slices_json=?
                   WHERE queue_id=?""",
                (
                    completed_days,
                    next_idx,
                    next_req_id,
                    new_inserted,
                    new_dup,
                    new_res,
                    json.dumps(durations),
                    json.dumps(slices, ensure_ascii=False),
                    qid,
                ),
            )
        else:
            final_status = "completed" if (q_status == "running" and completed_days >= total_days) else q_status
            db.execute(
                """UPDATE fetch_queues SET
                    status=?, completed_days=?, current_request_id=?,
                    inserted_total=?, duplicate_total=?, result_total=?,
                    day_durations_json=?, slices_json=?, completed_at=?
                   WHERE queue_id=?""",
                (
                    final_status,
                    completed_days,
                    "" if final_status == "completed" else q_row["current_request_id"],
                    new_inserted,
                    new_dup,
                    new_res,
                    json.dumps(durations),
                    json.dumps(slices, ensure_ascii=False),
                    completed_at_str if final_status == "completed" else q_row["completed_at"],
                    qid,
                ),
            )

        db.commit()
        q_updated = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (qid,)).fetchone()
        queue_dict = enrich_fetch_queue(q_updated)

    return {
        "queue": queue_dict,
        "next_payload": next_payload,
        "next_admin_dict": next_admin_dict,
        "next_req_id": next_req_id,
        "next_date": next_date,
        "target_device": target_device,
        "target_branch": target_branch,
    }


async def process_admin_fetch_response(data: dict) -> dict[str, Any]:
    req_id = (data.get("request_id") or "").strip()
    parent_device_id = (data.get("device_id") or "").strip()
    parent_device_tag = (data.get("device_tag") or "").strip()
    if parent_device_id:
        touch_device_seen(parent_device_id, device_tag=parent_device_tag, ts_millis=data.get("timestamp_millis"))

    cmd_meta = None
    if req_id:
        with db_lock:
            cmd_meta = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()
    fwd_scope = (cmd_meta["forward_scope"] if cmd_meta else "NONE") or "NONE"
    try:
        fwd_targets = json.loads(cmd_meta["forward_targets_json"] or "[]") if cmd_meta else []
    except Exception:
        fwd_targets = []

    deposits_list = data.get("deposits") or []
    inserted = 0
    duplicates = 0
    wmap = get_wallet_map()

    for item in deposits_list:
        if not isinstance(item, dict):
            continue
        merged = dict(item)
        if not merged.get("device_id") and parent_device_id:
            merged["device_id"] = parent_device_id
        if not merged.get("device_tag") and parent_device_tag:
            merged["device_tag"] = parent_device_tag
        p = DepositIn(**merged)
        is_new, dep_id, mh = store_deposit(p)
        store_command_fetched_item(req_id, p, mh, dep_id, is_new)
        if dep_id is not None:
            with db_lock:
                row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
            if row:
                dep_dict = enrich_deposit(row_to_dict(row), wmap)
                if is_new:
                    inserted += 1
                    await feed_hub.broadcast(
                        {"event": "new_deposit", "deposit": dep_dict},
                        branch_id=dep_dict.get("branch_id"),
                    )
                else:
                    duplicates += 1
                if fwd_scope in ("ALL_RECEIVERS", "SPECIFIC"):
                    await forward_deposit_to_receivers(
                        dep_dict,
                        parent_device_id,
                        command_request_id=req_id,
                        force_scope=fwd_scope,
                        force_targets=fwd_targets,
                    )
        else:
            duplicates += 1

    fetched_items: list[dict[str, Any]] = []
    if req_id:
        with db_lock:
            db.execute(
                """UPDATE admin_commands SET
                    status = 'completed',
                    result_count = ?,
                    inserted_count = ?,
                    duplicate_count = ?,
                    completed_at = ?
                WHERE request_id = ?""",
                (len(deposits_list), inserted, duplicates, now_str(), req_id),
            )
            db.commit()
            cmd_row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()
            f_rows = db.execute(
                """SELECT * FROM admin_command_deposits
                   WHERE request_id = ?
                   ORDER BY COALESCE(timestamp_millis, CAST(strftime('%s', REPLACE(SUBSTR(COALESCE(NULLIF(transaction_time,''), created_at), 1, 19), 'T', ' ')) AS INTEGER) * 1000, 0) DESC, id DESC""",
                (req_id,),
            ).fetchall()
        fetched_items = [enrich_deposit(row_to_dict(fr), wmap) for fr in f_rows]
        if cmd_row:
            await feed_hub.broadcast(
                {
                    "event": "admin_command_updated",
                    "command": command_row_to_admin_dict(cmd_row),
                    "fetched_items": fetched_items,
                },
                admin_only=True,
                required_perm="can_fetch_messages",
            )
            await emit_log(
                "info",
                "command",
                f"اكتمل أمر الجلب {req_id}: جديد {inserted}، مكرر {duplicates}",
                {"request_id": req_id, "inserted": inserted, "duplicates": duplicates, "forward_scope": fwd_scope},
                device_id=parent_device_id,
            )

            # If this command belongs to a multi-day fetch queue, advance and dispatch the next day
            adv = advance_fetch_queue_after_day(cmd_row, len(deposits_list), inserted, duplicates, cmd_row["completed_at"] or now_str())
            if adv:
                if adv["next_payload"]:
                    pushed = await device_hub.push_command(
                        adv["next_payload"],
                        target_device_id=adv["target_device"],
                        branch_id=adv["target_branch"],
                    )
                    if pushed > 0:
                        with db_lock:
                            db.execute("UPDATE admin_commands SET status='sent', sent_at=? WHERE request_id=?", (now_str(), adv["next_req_id"]))
                            db.commit()
                            ncmd = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (adv["next_req_id"],)).fetchone()
                            if ncmd:
                                adv["next_admin_dict"] = command_row_to_admin_dict(ncmd)
                    await feed_hub.broadcast(
                        {"event": "admin_command_updated", "command": adv["next_admin_dict"]},
                        admin_only=True,
                        required_perm="can_fetch_messages",
                    )
                    await emit_log(
                        "info",
                        "command",
                        f"طابور {adv['queue']['queue_id']}: اكتمل يوم وتم إرسال أمر اليوم التالي ({adv['next_date']}) عبر {adv['next_req_id']}",
                        {"queue_id": adv["queue"]["queue_id"], "next_request_id": adv["next_req_id"], "pushed_ws": pushed},
                        branch_id=adv["target_branch"],
                        device_id=parent_device_id,
                    )
                else:
                    await emit_log(
                        "info",
                        "command",
                        f"اكتمل طابور الجلب {adv['queue']['queue_id']} بالكامل ({adv['queue']['total_days']} أيام)",
                        {"queue_id": adv["queue"]["queue_id"], "inserted_total": adv["queue"]["inserted_total"]},
                        branch_id=adv["target_branch"],
                        device_id=parent_device_id,
                    )
                await feed_hub.broadcast(
                    {"event": "fetch_queue_updated", "queue": adv["queue"]},
                    admin_only=True,
                    required_perm="can_fetch_messages",
                )

    return {
        "acknowledged": True,
        "request_id": req_id,
        "inserted": inserted,
        "duplicates": duplicates,
    }


def build_deposits_filter(
    search: Optional[str],
    wallet: Optional[str],
    date_from: Optional[str],
    date_to: Optional[str],
    currency: Optional[str] = None,
    branch_id: Optional[int] = None,
) -> tuple[str, list[Any]]:
    where, params = ["1=1"], []
    if search:
        where.append("(payer_name LIKE ? OR reference_number LIKE ? OR raw_message LIKE ? OR sender LIKE ?)")
        s = f"%{search}%"
        params += [s, s, s, s]
    if wallet:
        where.append("wallet_name = ?")
        params.append(wallet)
    if currency:
        where.append("currency = ?")
        params.append(currency)
    if date_from:
        where.append(f"{EFFECTIVE_DATE_EXPR} >= ?")
        params.append(date_from[:10])
    if date_to:
        where.append(f"{EFFECTIVE_DATE_EXPR} <= ?")
        params.append(date_to[:10])
    if branch_id is not None:
        where.append("branch_id = ?")
        params.append(int(branch_id))
    return " AND ".join(where), params


# ------------------------- Auth Pages -------------------------
@app.get("/api/auth/check-username")
async def check_username_available(username: str = Query("")):
    uname = username.strip()
    if len(uname) < 2:
        return {"available": False, "reason": "يجب أن يكون اسم المستخدم حرفين على الأقل"}
    with db_lock:
        u_hit = db.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (uname,)).fetchone()
        d_hit = db.execute("SELECT device_id FROM devices WHERE LOWER(username)=LOWER(?)", (uname,)).fetchone()
    if u_hit or d_hit:
        return {"available": False, "reason": "اسم المستخدم موجود مسبقاً"}
    return {"available": True, "reason": "اسم المستخدم متاح"}


@app.post("/api/auth/register")
async def browser_register(request: Request, body: BrowserRegisterIn):
    uname = body.username.strip()
    phone = body.phone.strip()
    pw = (body.password or "").strip() or phone
    if len(uname) < 2:
        raise HTTPException(status_code=400, detail="اسم المستخدم يجب أن يكون حرفين على الأقل")
    if not phone and not (body.password or "").strip():
        raise HTTPException(status_code=400, detail="يرجى إدخال رقم الهاتف أو كلمة المرور")
    if len(pw) < 3:
        raise HTTPException(status_code=400, detail="كلمة المرور يجب أن تكون 3 أحرف/أرقام على الأقل")

    with db_lock:
        br = db.execute("SELECT id, name, is_active FROM branches WHERE id=?", (body.branch_id,)).fetchone()
        if not br:
            raise HTTPException(status_code=404, detail="الفرع المختار غير موجود")
        if not br["is_active"]:
            raise HTTPException(status_code=403, detail="الفرع المختار موقوف حالياً")
        if db.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (uname,)).fetchone() or \
           db.execute("SELECT device_id FROM devices WHERE LOWER(username)=LOWER(?)", (uname,)).fetchone():
            raise HTTPException(status_code=400, detail="اسم المستخدم موجود مسبقاً")

    did = (body.device_id or request.cookies.get("device_id") or "").strip()
    if not did:
        did = f"WEB-{secrets.token_hex(6).upper()}"

    dev_name = (body.device_name or "").strip() or f"{uname} ({phone or 'متصفح'})"
    now = now_str()
    pw_hash = hash_password(pw)

    with db_lock:
        db.execute(
            """INSERT INTO users(username, full_name, phone, password_hash, role, branch_id, is_active, permissions_json, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (uname, dev_name, phone, pw_hash, "viewer", body.branch_id, 1, json.dumps(DEFAULT_VIEWER_PERMS), now, now),
        )
        existing_dev = db.execute("SELECT device_id FROM devices WHERE device_id=?", (did,)).fetchone()
        if not existing_dev:
            db.execute(
                """INSERT INTO devices(
                    device_id, device_name, branch_id, device_role, username, phone, password_hash,
                    device_tag, device_model, status, is_active, can_send_deposits, receive_scope,
                    requested_at, last_seen_at, last_seen_millis, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,'pending',1,0,'ALL',?,?,?,?,?)""",
                (did, dev_name, body.branch_id, "receiver", uname, phone, pw_hash, "WebBrowser", "Browser", now, now, now_millis(), now, now),
            )
        else:
            db.execute(
                """UPDATE devices SET
                    device_name=?, branch_id=?, device_role='receiver', username=?, phone=?, password_hash=?,
                    status='pending', requested_at=?, updated_at=?
                   WHERE device_id=?""",
                (dev_name, body.branch_id, uname, phone, pw_hash, now, now, did),
            )
        db.commit()

    dev_dict = get_device_full(did) or {"device_id": did}
    await feed_hub.broadcast({"event": "device_access_request", "device": dev_dict}, admin_only=True, branch_id=body.branch_id)
    await emit_log(
        "info",
        "auth",
        f"تسجيل حساب/جهاز متصفح جديد: {uname} (فرع {br['name']})",
        {"device_id": did, "branch_id": body.branch_id},
        branch_id=body.branch_id,
        device_id=did,
        actor=uname,
    )
    resp = JSONResponse(
        status_code=201,
        content={
            "ok": True,
            "device_id": did,
            "username": uname,
            "branch_name": br["name"],
            "message": "تم التسجيل بنجاح! الحساب والجهاز بانتظار التخويل من الإدارة أو مسؤول الفرع.",
        },
    )
    resp.set_cookie("device_id", did, max_age=365 * 86400, httponly=False, samesite="lax")
    return resp


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "bad": request.query_params.get("bad"),
            "denied": request.query_params.get("denied"),
            "disabled": request.query_params.get("disabled"),
            "pending": request.query_params.get("pending"),
            "next": request.query_params.get("next", ""),
            "mode": request.query_params.get("mode", ""),
        },
    )


@app.post("/login")
async def do_login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    device_id: str = Form(""),
    next_url: str = Form("", alias="next"),
):
    uname = username.strip()
    role = None
    user_id = 0
    disabled_flag = False
    pending_flag = False
    resolved_did = (device_id or request.cookies.get("device_id") or "").strip()

    with db_lock:
        u = db.execute("SELECT * FROM users WHERE LOWER(username)=LOWER(?)", (uname,)).fetchone()
        if u and verify_password(password, u["password_hash"]):
            if not u["is_active"]:
                disabled_flag = True
            elif u["role"] in ("branch_manager", "viewer") and u["branch_id"]:
                br = db.execute("SELECT is_active FROM branches WHERE id=?", (u["branch_id"],)).fetchone()
                if br and not br["is_active"]:
                    disabled_flag = True

            if not disabled_flag and u["role"] == "viewer":
                dev_row = db.execute(
                    "SELECT device_id, status, is_active FROM devices WHERE username=? OR device_id=? LIMIT 1",
                    (u["username"], resolved_did),
                ).fetchone()
                if dev_row:
                    resolved_did = dev_row["device_id"]
                    if not dev_row["is_active"]:
                        disabled_flag = True
                    elif dev_row["status"] != "approved":
                        pending_flag = True

            if not disabled_flag and not pending_flag:
                role = u["role"]
                user_id = u["id"]
        elif not u and uname:
            dev = db.execute("SELECT * FROM devices WHERE LOWER(username)=LOWER(?) OR phone=? LIMIT 1", (uname, uname)).fetchone()
            if dev and dev["password_hash"] and verify_password(password, dev["password_hash"]):
                if not dev["is_active"]:
                    disabled_flag = True
                elif dev["status"] != "approved":
                    pending_flag = True
                else:
                    if dev["branch_id"]:
                        br = db.execute("SELECT is_active FROM branches WHERE id=?", (dev["branch_id"],)).fetchone()
                        if br and not br["is_active"]:
                            disabled_flag = True
                    if not disabled_flag:
                        db.execute(
                            """INSERT OR IGNORE INTO users(username, full_name, phone, password_hash, role, branch_id, is_active, permissions_json, created_at, updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?)""",
                            (dev["username"] or uname, dev["device_name"] or uname, dev["phone"], dev["password_hash"], "viewer", dev["branch_id"], 1, json.dumps(DEFAULT_VIEWER_PERMS), now_str(), now_str()),
                        )
                        db.commit()
                        u2 = db.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (dev["username"] or uname,)).fetchone()
                        user_id = u2["id"] if u2 else 0
                        role = "viewer"
                        resolved_did = dev["device_id"]

    if not role:
        reason = "حساب معطل" if disabled_flag else ("بانتظار التخويل" if pending_flag else "بيانات خاطئة")
        await emit_log("warning", "auth", f"محاولة دخول فاشلة ({reason}): {uname}", actor=uname or "anonymous")
        q = ["disabled=1" if disabled_flag else ("pending=1" if pending_flag else "bad=1")]
        if next_url:
            q.append(f"next={next_url}")
        return RedirectResponse("/login?" + "&".join(q), status_code=303)

    await emit_log("info", "auth", f"تسجيل دخول ناجح: {uname} ({role})", actor=uname, device_id=resolved_did)

    if role in ("app_manager", "branch_manager", "admin"):
        target = safe_next_url(next_url, "/dashboard")
    else:
        target = "/"

    resp = RedirectResponse(target, status_code=303)
    resp.set_cookie(COOKIE_NAME, make_token(role, user_id=user_id), max_age=7 * 86400, httponly=True, samesite="lax")
    if resolved_did:
        resp.set_cookie("device_id", resolved_did, max_age=365 * 86400, httponly=False, samesite="lax")
    return resp


@app.get("/logout")
async def logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE_NAME)
    return resp


# ------------------------- Mobile App HTTP API -------------------------
@app.get("/api/health")
async def health_check():
    return {"status": "ok", "server_time": now_millis()}


@app.get("/api/branches/public")
@app.get("/api/device/branches")
async def list_public_branches(authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    with db_lock:
        rows = db.execute(
            "SELECT id, name, code, description FROM branches WHERE is_active = 1 ORDER BY id ASC"
        ).fetchall()
    return {"branches": [row_to_dict(r) for r in rows]}


@app.post("/api/device/register")
async def register_device(data: dict, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    device_id = (data.get("device_id") or "").strip()
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required")

    branch_id = data.get("branch_id")
    if branch_id is not None and str(branch_id).strip() != "":
        branch_id = int(branch_id)
        with db_lock:
            br = db.execute("SELECT id, name, is_active FROM branches WHERE id=?", (branch_id,)).fetchone()
        if not br:
            raise HTTPException(status_code=404, detail="الفرع غير موجود")
        if not br["is_active"]:
            raise HTTPException(status_code=403, detail="هذا الفرع موقوف حالياً")
    else:
        branch_id = None

    device_name = (data.get("device_name") or data.get("name") or "").strip()
    username = (data.get("username") or device_name or "").strip()
    phone = (data.get("phone") or "").strip()
    password = (data.get("password") or phone or "").strip()
    device_role = (data.get("device_role") or "sender").strip().lower()
    if device_role not in ("sender", "receiver", "both"):
        device_role = "sender"

    touch_device_seen(
        device_id=device_id,
        device_tag=data.get("device_tag"),
        device_model=data.get("device_model"),
        app_id=data.get("app_id"),
        android_version=str(data.get("android_version") or ""),
        ts_millis=data.get("timestamp_millis"),
        device_name=device_name,
        branch_id=branch_id,
        device_role=device_role,
        username=username,
        phone=phone,
        password=password,
    )
    with db_lock:
        db.execute("UPDATE devices SET requested_at=? WHERE device_id=?", (now_str(), device_id))
        db.commit()

    dev_dict = get_device_full(device_id) or {"device_id": device_id}
    await feed_hub.broadcast({"event": "device_access_request", "device": dev_dict}, admin_only=True, branch_id=branch_id)
    await emit_log(
        "info",
        "device",
        f"تسجيل جهاز جديد: {device_name or device_id}",
        {"device_id": device_id, "device_role": device_role, "branch_id": branch_id},
        branch_id=branch_id,
        device_id=device_id,
        actor=username,
    )
    return {
        "success": True,
        "authorized": dev_dict.get("status") == "approved",
        "status": dev_dict.get("status", "pending"),
        "device": dev_dict,
        "message": "تم استلام طلب تسجيل الجهاز بنجاح، بانتظار موافقة الإدارة",
    }


@app.post("/api/device/login")
async def device_login(data: dict, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    identifier = (data.get("username") or data.get("phone") or data.get("device_id") or "").strip()
    password = (data.get("password") or "").strip()
    device_id = (data.get("device_id") or "").strip()
    if not identifier:
        raise HTTPException(status_code=400, detail="اسم المستخدم أو رقم الهاتف مطلوب")

    with db_lock:
        if device_id:
            row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM devices WHERE username=? OR phone=? OR device_id=? LIMIT 1",
                (identifier, identifier, identifier),
            ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="الجهاز غير مسجل")

    if row["password_hash"]:
        if not password or not verify_password(password, row["password_hash"]):
            await emit_log("warning", "device", f"فشل تسجيل دخول الجهاز {row['device_id']}", device_id=row["device_id"])
            raise HTTPException(status_code=401, detail="كلمة المرور غير صحيحة")

    if not row["is_active"]:
        raise HTTPException(status_code=403, detail="تم إيقاف هذا الجهاز من الإدارة")
    if row["status"] != "approved":
        return {"success": False, "authorized": False, "status": row["status"], "message": "الجهاز بانتظار التخويل"}

    if row["branch_id"]:
        with db_lock:
            br = db.execute("SELECT * FROM branches WHERE id=?", (row["branch_id"],)).fetchone()
        if br and not br["is_active"]:
            raise HTTPException(status_code=403, detail="الفرع التابع له الجهاز موقوف حالياً")

    dev_dict = get_device_full(row["device_id"])
    await emit_log("info", "device", f"دخول جهاز مخوّل: {row['device_name'] or row['device_id']}", device_id=row["device_id"], branch_id=row["branch_id"])
    return {"success": True, "authorized": True, "status": "approved", "device": dev_dict}


@app.post("/api/device/change-password")
async def device_change_password(body: DevicePasswordIn, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    new_pw = (body.new_password or "").strip()
    if len(new_pw) < 3:
        raise HTTPException(status_code=400, detail="كلمة المرور الجديدة قصيرة جداً")

    did = (body.device_id or "").strip()
    uname = (body.username or "").strip()
    with db_lock:
        if did:
            row = db.execute("SELECT * FROM devices WHERE device_id=?", (did,)).fetchone()
        elif uname:
            row = db.execute("SELECT * FROM devices WHERE username=? OR phone=? LIMIT 1", (uname, uname)).fetchone()
        else:
            raise HTTPException(status_code=400, detail="device_id or username is required")

        if not row:
            raise HTTPException(status_code=404, detail="الجهاز غير موجود")

        if row["password_hash"] and body.old_password is not None and body.old_password != "":
            if not verify_password(body.old_password, row["password_hash"]):
                raise HTTPException(status_code=401, detail="كلمة المرور الحالية غير صحيحة")

        db.execute(
            "UPDATE devices SET password_hash=?, updated_at=? WHERE device_id=?",
            (hash_password(new_pw), now_str(), row["device_id"]),
        )
        db.commit()
    await emit_log("info", "device", f"تم تغيير كلمة مرور الجهاز {row['device_id']}", device_id=row["device_id"], branch_id=row["branch_id"])
    return {"success": True, "message": "تم تحديث كلمة المرور بنجاح"}


@app.post("/api/device/authorize")
async def device_authorize(data: dict, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    event = (data.get("event") or "device_auth_check").strip()
    device_id = (data.get("device_id") or "").strip()
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required")

    if event == "device_register":
        return await register_device(data, authorization)

    app_id = (data.get("app_id") or "").strip()
    device_tag = (data.get("device_tag") or "").strip()
    device_model = (data.get("device_model") or "").strip()
    android_version = str(data.get("android_version") or "").strip()
    device_name = (data.get("device_name") or data.get("name") or "").strip()
    branch_id_raw = data.get("branch_id")
    branch_id = int(branch_id_raw) if branch_id_raw not in (None, "") else None
    device_role = (data.get("device_role") or "").strip()
    username = (data.get("username") or "").strip()
    phone = (data.get("phone") or "").strip()
    password = (data.get("password") or "").strip()
    ts_millis = data.get("timestamp_millis") or now_millis()
    now = now_str()

    if event == "access_request":
        touch_device_seen(
            device_id=device_id,
            device_tag=device_tag,
            device_model=device_model,
            app_id=app_id,
            android_version=android_version,
            ts_millis=ts_millis,
            device_name=device_name,
            branch_id=branch_id,
            device_role=device_role or "sender",
            username=username,
            phone=phone,
            password=password,
        )
        with db_lock:
            existing = db.execute("SELECT status FROM devices WHERE device_id=?", (device_id,)).fetchone()
            new_status = "approved" if (existing and existing["status"] == "approved") else "pending"
            db.execute(
                "UPDATE devices SET status=?, requested_at=?, updated_at=? WHERE device_id=?",
                (new_status, now, now, device_id),
            )
            db.commit()

        dev_dict = get_device_full(device_id) or {"device_id": device_id}
        await feed_hub.broadcast({"event": "device_access_request", "device": dev_dict}, admin_only=True, branch_id=dev_dict.get("branch_id"))
        await emit_log(
            "info",
            "device",
            f"طلب وصول جهاز: {dev_dict.get('device_name') or device_id}",
            {"device_id": device_id, "branch_id": dev_dict.get("branch_id")},
            branch_id=dev_dict.get("branch_id"),
            device_id=device_id,
        )
        is_approved = dev_dict.get("status") == "approved"
        return {
            "success": True,
            "authorized": is_approved,
            "status": dev_dict.get("status", "pending"),
            "device": dev_dict,
            "message": "الجهاز مخوّل للعمل" if is_approved else "تم استلام طلب الوصول بنجاح، سيتم مراجعته من الإدارة",
        }

    if event == "device_auth_check":
        touch_device_seen(
            device_id=device_id,
            device_tag=device_tag,
            device_model=device_model,
            app_id=app_id,
            android_version=android_version,
            ts_millis=ts_millis,
            device_name=device_name,
            branch_id=branch_id,
            device_role=device_role,
            username=username,
            phone=phone,
        )
        dev_dict = get_device_full(device_id) or {"device_id": device_id, "status": "pending"}
        status = dev_dict.get("status", "pending")
        await feed_hub.broadcast({"event": "device_updated", "device": dev_dict}, admin_only=True, branch_id=dev_dict.get("branch_id"))

        if not dev_dict.get("is_active", 1):
            return {"authorized": False, "status": "disabled", "device": dev_dict, "message": "تم إيقاف هذا الجهاز من الإدارة"}
        if dev_dict.get("branch_id") and dev_dict.get("branch_active") == 0:
            return {"authorized": False, "status": "branch_disabled", "device": dev_dict, "message": "تم إيقاف الفرع التابع له الجهاز"}
        if status == "approved":
            return {"authorized": True, "status": "approved", "device": dev_dict, "message": "الجهاز مخوّل للعمل"}
        if status == "rejected":
            return {"authorized": False, "status": "rejected", "device": dev_dict, "message": "تم رفض أو إيقاف صلاحية هذا الجهاز من الإدارة"}
        return {"authorized": False, "status": "pending", "device": dev_dict, "message": "الجهاز بانتظار موافقة المزود"}

    raise HTTPException(status_code=400, detail="Unknown device authorize event")


@app.get("/api/device/inbox")
async def device_poll_inbox(
    device_id: str = Query(...),
    authorization: Optional[str] = Header(None),
):
    check_auth(authorization)
    check_device_approved(device_id)
    with db_lock:
        rows = db.execute(
            "SELECT id, source_device_id, command_request_id, payload_json, created_at FROM device_inbox WHERE target_device_id=? AND delivered=0 ORDER BY id ASC LIMIT 200",
            (device_id.strip(),),
        ).fetchall()
        now = now_str()
        ids = [r["id"] for r in rows]
        if ids:
            db.execute(
                f"UPDATE device_inbox SET delivered=1, delivered_at=? WHERE id IN ({','.join('?' for _ in ids)})",
                [now, *ids],
            )
            db.commit()
    items = []
    for r in rows:
        try:
            items.append(json.loads(r["payload_json"]))
        except Exception:
            pass
    return {"items": items, "count": len(items)}


@app.post("/api/deposits")
async def receive_deposit(data: dict, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    event = data.get("event")

    if event == "ping":
        did = (data.get("device_id") or "").strip()
        if did:
            check_device_approved(did)
            touch_device_seen(did, device_tag=data.get("device_tag"), ts_millis=data.get("timestamp_millis"))
        return {"status": "pong", "server_time": now_millis()}

    if event == "admin_fetch_response":
        check_device_approved(data.get("device_id"))
        res = await process_admin_fetch_response(data)
        return JSONResponse(status_code=200, content=res)

    if event != "deposit_extracted":
        raise HTTPException(status_code=400, detail="Unknown event")

    p = DepositIn(**data)
    dev_row = check_device_approved(p.device_id, require_send_perm=True)
    dev_branch_id = dev_row.get("branch_id") if dev_row else None

    is_new, dep_id, mh = store_deposit(p, branch_id=dev_branch_id)
    if not is_new:
        await emit_log(
            "warning",
            "deposit",
            f"تم تجاهل إيداع مكرر ({p.wallet_name} · {p.reference_number or p.amount})",
            {"message_hash": mh, "wallet_name": p.wallet_name, "reference_number": p.reference_number},
            branch_id=dev_branch_id,
            device_id=p.device_id or "",
        )
        return JSONResponse(
            status_code=200,
            content={"received": True, "status": "duplicate", "duplicate": True, "message_hash": mh},
        )

    with db_lock:
        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
    dep_dict = enrich_deposit(row_to_dict(row))
    dep_dict["claims"] = []
    dep_dict["claimed_by_me"] = False
    await feed_hub.broadcast({"event": "new_deposit", "deposit": dep_dict}, branch_id=dep_dict.get("branch_id"))
    await forward_deposit_to_receivers(dep_dict, p.device_id or "")
    await emit_log(
        "info",
        "deposit",
        f"إيداع جديد: {p.amount} {p.currency or 'YER'} · {dep_dict.get('wallet_display_name')}",
        {"deposit_id": dep_id, "reference_number": p.reference_number},
        branch_id=dep_dict.get("branch_id"),
        device_id=p.device_id or "",
    )
    return JSONResponse(
        status_code=201,
        content={"received": True, "status": "ok", "id": dep_id, "message_hash": mh},
    )


@app.get("/api/deposits/synced")
async def list_synced_deposits(
    device_id: Optional[str] = Query(None),
    authorization: Optional[str] = Header(None),
):
    check_auth(authorization)
    check_device_approved(device_id)
    if device_id:
        touch_device_seen(device_id)
    with db_lock:
        rows = db.execute(
            """SELECT message_hash, wallet_name, reference_number, amount
               FROM deposits
               ORDER BY id DESC"""
        ).fetchall()

    synced_hashes = []
    synced_references = []
    for r in rows:
        mh = r["message_hash"]
        if mh:
            synced_hashes.append(mh)
        synced_references.append({
            "message_hash": mh,
            "wallet_name": r["wallet_name"] or "",
            "reference_number": r["reference_number"] or "",
            "amount": r["amount"],
        })
    return {
        "synced_hashes": synced_hashes,
        "synced_references": synced_references,
    }


@app.get("/api/admin/commands")
async def poll_admin_commands(
    device_id: Optional[str] = Query(None),
    authorization: Optional[str] = Header(None),
):
    check_auth(authorization)
    did = (device_id or "").strip()
    dev_row = check_device_approved(did)
    dev_branch = dev_row.get("branch_id") if dev_row else None
    if did:
        touch_device_seen(did)
    if dev_row and (not dev_row.get("can_send_deposits", 1) or dev_row.get("device_role") == "receiver"):
        return {"commands": []}
    with db_lock:
        rows = db.execute(
            """SELECT * FROM admin_commands
               WHERE status IN ('pending', 'sent')
                 AND (device_id = ? OR device_id IS NULL OR device_id = '' OR device_id = 'ALL')
                 AND (branch_id IS NULL OR branch_id = ?)
               ORDER BY id ASC""",
            (did, dev_branch),
        ).fetchall()
        now = now_str()
        for r in rows:
            if r["status"] == "pending":
                db.execute(
                    "UPDATE admin_commands SET status = 'sent', sent_at = COALESCE(sent_at, ?) WHERE id = ?",
                    (now, r["id"]),
                )
        db.commit()

    return {"commands": [command_row_to_payload(r) for r in rows]}


# ------------------------- Web UI Data APIs -------------------------
def get_current_user_device_info(request: Request, sess: dict[str, Any]) -> dict[str, Any]:
    """Resolve current user and linked device metadata (username, device_name, device_tag, branch)."""
    did_cookie = (request.cookies.get("device_id") or "").strip()
    uname = (sess.get("username") or "").strip()
    role = sess.get("role") or "viewer"
    role_labels = {
        "app_manager": "مدير التطبيق",
        "admin": "مدير التطبيق",
        "branch_manager": "مسؤول فرع",
        "viewer": "مستخدم مستقبل",
    }
    role_label = role_labels.get(role, role)

    dev_row = None
    user_row = None
    branch_name = ""
    with db_lock:
        if sess.get("user_id"):
            user_row = db.execute("SELECT full_name, phone, branch_id FROM users WHERE id=?", (sess["user_id"],)).fetchone()
        if did_cookie:
            dev_row = db.execute("SELECT * FROM devices WHERE device_id=?", (did_cookie,)).fetchone()
        if not dev_row and uname and uname != "viewer":
            dev_row = db.execute(
                "SELECT * FROM devices WHERE LOWER(username)=LOWER(?) ORDER BY last_seen_millis DESC, updated_at DESC LIMIT 1",
                (uname,),
            ).fetchone()
        bid = sess.get("branch_id") or (dev_row["branch_id"] if dev_row else None)
        if bid:
            br = db.execute("SELECT name FROM branches WHERE id=?", (bid,)).fetchone()
            if br:
                branch_name = br["name"]

    full_name = (sess.get("full_name") or (user_row["full_name"] if user_row else "") or uname).strip()
    phone = ((dev_row["phone"] if dev_row else "") or (user_row["phone"] if user_row else "") or "").strip()
    device_id = ((dev_row["device_id"] if dev_row else "") or did_cookie or "").strip()
    device_model = (dev_row["device_model"] if dev_row else "").strip()
    device_name = ((dev_row["device_name"] if dev_row else "") or device_model or ("متصفح الويب" if device_id else "جلسة متصفح")).strip()
    device_tag = ((dev_row["device_tag"] if dev_row else "") or device_name or device_id or "—").strip()
    device_role = (dev_row["device_role"] if dev_row else "").strip()

    return {
        "username": uname,
        "full_name": full_name,
        "role": role,
        "role_label": role_label,
        "phone": phone,
        "branch_name": branch_name,
        "device_id": device_id,
        "device_name": device_name,
        "device_tag": device_tag,
        "device_model": device_model,
        "device_role": device_role,
    }


@app.get("/api/me")
async def get_current_user_info(request: Request):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    identity = get_current_user_device_info(request, sess)
    return {**sess, "branch_name": identity["branch_name"], "identity": identity}


TIMESTAMP_SORT_EXPR = "COALESCE(timestamp_millis, CAST(strftime('%s', REPLACE(SUBSTR(COALESCE(NULLIF(transaction_time,''), received_at), 1, 19), 'T', ' ')) AS INTEGER) * 1000, 0)"


@app.get("/api/viewer/filters")
async def viewer_filter_options(request: Request):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    if sess["role"] not in ("app_manager", "admin"):
        return {"branches": [], "devices": []}
    with db_lock:
        branches = [row_to_dict(r) for r in db.execute("SELECT id, name, code, is_active FROM branches ORDER BY id ASC").fetchall()]
        devices = [
            row_to_dict(r)
            for r in db.execute(
                "SELECT device_id, device_name, device_tag, branch_id, device_role FROM devices WHERE device_role IN ('sender', 'both') ORDER BY device_name ASC"
            ).fetchall()
        ]
    return {"branches": branches, "devices": devices}


@app.get("/api/deposits")
async def list_deposits(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    currency: Optional[str] = Query(None),
    branch_id: Optional[int] = Query(None),
    device_id: Optional[str] = Query(None),
    sort: str = Query("timestamp"),
    order: str = Query("desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")

    perms = sess["permissions"]
    if not perms.get("can_view_operations", True):
        return {
            "restricted": True,
            "total": None if not perms.get("can_view_counts", True) else 0,
            "page": page,
            "limit": limit,
            "items": [],
            "today": today_str(),
        }

    is_viewer = sess["role"] == "viewer"
    if is_viewer:
        tday = today_str()
        date_from = tday
        date_to = tday

    effective_branch = sess["branch_id"] if sess["role"] in ("branch_manager", "viewer") and sess.get("branch_id") is not None else branch_id

    allowed_sort = {"timestamp", "received_at", "amount", "transaction_time", "wallet_name", "sender", "payer_name", "id"}
    sort = sort if sort in allowed_sort else "timestamp"
    order_sql = "ASC" if order.lower() == "asc" else "DESC"
    sort_expr = TIMESTAMP_SORT_EXPR if sort == "timestamp" else f"d.{sort}"

    cond, params = build_deposits_filter(search, wallet, date_from, date_to, currency, effective_branch)
    if device_id:
        cond += " AND d.device_id = ?"
        params.append(device_id.strip())
    cond_aliased = cond.replace("wallet_name", "d.wallet_name").replace("currency", "d.currency").replace("branch_id", "d.branch_id").replace("transaction_time", "d.transaction_time").replace("received_at", "d.received_at")

    with db_lock:
        total = db.execute(f"SELECT COUNT(*) c FROM deposits d WHERE {cond_aliased}", params).fetchone()["c"]
        rows = db.execute(
            f"""SELECT d.*, b.name AS branch_name, dv.device_name AS sender_device_name
                FROM deposits d
                LEFT JOIN branches b ON b.id = d.branch_id
                LEFT JOIN devices dv ON dv.device_id = d.device_id
                WHERE {cond_aliased}
                ORDER BY {sort_expr} {order_sql}, d.id {order_sql}
                LIMIT ? OFFSET ?""",
            params + [limit, (page - 1) * limit],
        ).fetchall()

    wmap = get_wallet_map()
    hide_counts = not perms.get("can_view_counts", True)
    my_key, _, _ = resolve_claimer_identity(sess, request.cookies.get("device_id", ""))
    items = []
    for r in rows:
        item = enrich_deposit(row_to_dict(r), wmap, for_viewer=is_viewer, hide_counts=hide_counts, hide_totals=False)
        item["branch_name"] = r["branch_name"] or "غير معيّن"
        item["sender_device_name"] = r["sender_device_name"] or r["device_tag"] or r["device_id"] or "غير محدد"
        items.append(item)
    attach_claims(items, my_key)
    return {
        "restricted": False,
        "total": None if hide_counts else total,
        "page": page,
        "limit": limit,
        "items": items,
        "today": today_str(),
    }


@app.post("/api/deposits/{dep_id}/claim")
async def toggle_deposit_claim(request: Request, dep_id: int, body: ClaimIn):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    if not sess["permissions"].get("can_view_operations", True):
        raise HTTPException(status_code=403, detail="Operations view is restricted")

    with db_lock:
        dep_row = db.execute("SELECT id, branch_id, amount, currency FROM deposits WHERE id=?", (dep_id,)).fetchone()
    if not dep_row:
        raise HTTPException(status_code=404, detail="Deposit not found")
    if sess["role"] in ("branch_manager", "viewer") and sess.get("branch_id") is not None and dep_row["branch_id"] is not None:
        if int(dep_row["branch_id"]) != int(sess["branch_id"]):
            raise HTTPException(status_code=403, detail="لا تملك صلاحية على إيداع فرع آخر")

    my_key, disp_name, did = resolve_claimer_identity(sess, body.device_id or request.cookies.get("device_id", ""))
    with db_lock:
        existing = db.execute(
            "SELECT id FROM deposit_claims WHERE deposit_id=? AND username=?",
            (dep_id, my_key),
        ).fetchone()
        target_state = (not bool(existing)) if body.claimed is None else bool(body.claimed)
        if target_state:
            db.execute(
                """INSERT INTO deposit_claims(deposit_id, user_id, username, display_name, device_id, branch_id, claimed_at)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(deposit_id, username) DO UPDATE SET
                     display_name=excluded.display_name,
                     device_id=excluded.device_id,
                     claimed_at=excluded.claimed_at""",
                (dep_id, sess.get("user_id", 0), my_key, disp_name, did, sess.get("branch_id"), now_str()),
            )
        else:
            db.execute("DELETE FROM deposit_claims WHERE deposit_id=? AND username=?", (dep_id, my_key))
        db.commit()

    claims = get_claims_map([dep_id]).get(dep_id, [])
    await feed_hub.broadcast({"event": "claims_updated", "deposit_id": dep_id, "claims": claims}, branch_id=dep_row["branch_id"])
    # Also notify connected receiver devices in same branch
    with db_lock:
        rcvs = db.execute(
            "SELECT device_id FROM devices WHERE device_role IN ('receiver', 'both') AND status='approved' AND is_active=1"
        ).fetchall()
    for rv in rcvs:
        await device_hub.push_to_device(rv["device_id"], {"event": "claims_updated", "deposit_id": dep_id, "claims": claims})

    await emit_log(
        "info",
        "claim",
        f"{'تعليم' if target_state else 'إلغاء تعليم'} الإيداع #{dep_id} بواسطة {disp_name}",
        {"deposit_id": dep_id, "claimed": target_state},
        branch_id=dep_row["branch_id"],
        device_id=did,
        actor=my_key,
    )
    return {"ok": True, "deposit_id": dep_id, "claimed": target_state, "claims": claims}


@app.post("/api/device/deposits/{dep_id}/claim")
async def device_toggle_deposit_claim(dep_id: int, body: ClaimIn, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    did = (body.device_id or "").strip()
    if not did:
        raise HTTPException(status_code=400, detail="device_id is required")
    dev = check_device_approved(did)
    with db_lock:
        dep_row = db.execute("SELECT id, branch_id FROM deposits WHERE id=?", (dep_id,)).fetchone()
    if not dep_row:
        raise HTTPException(status_code=404, detail="Deposit not found")

    key = (dev.get("username") or "").strip() or did
    disp = (dev.get("device_name") or "").strip() or key
    with db_lock:
        existing = db.execute("SELECT id FROM deposit_claims WHERE deposit_id=? AND username=?", (dep_id, key)).fetchone()
        target_state = (not bool(existing)) if body.claimed is None else bool(body.claimed)
        if target_state:
            db.execute(
                """INSERT INTO deposit_claims(deposit_id, user_id, username, display_name, device_id, branch_id, claimed_at)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(deposit_id, username) DO UPDATE SET
                     display_name=excluded.display_name,
                     device_id=excluded.device_id,
                     claimed_at=excluded.claimed_at""",
                (dep_id, 0, key, disp, did, dev.get("branch_id"), now_str()),
            )
        else:
            db.execute("DELETE FROM deposit_claims WHERE deposit_id=? AND username=?", (dep_id, key))
        db.commit()

    claims = get_claims_map([dep_id]).get(dep_id, [])
    await feed_hub.broadcast({"event": "claims_updated", "deposit_id": dep_id, "claims": claims}, branch_id=dep_row["branch_id"])
    return {"ok": True, "deposit_id": dep_id, "claimed": target_state, "claims": claims}


@app.get("/api/viewer/forwarded")
async def viewer_forwarded_deposits(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    order: str = Query("desc"),
):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    perms = sess["permissions"]
    if not perms.get("can_view_operations", True):
        return {"restricted": True, "items": [], "count": None}

    is_viewer = sess["role"] == "viewer"
    is_app_mgr = sess["role"] in ("app_manager", "admin")
    dids = sorted(get_session_device_ids(sess, request.cookies.get("device_id", "")))
    order_sql = "ASC" if order.lower() == "asc" else "DESC"

    where = ["di.command_request_id != ''", "d.id IS NOT NULL"]
    params: list[Any] = []
    if not is_app_mgr:
        if not dids:
            return {"restricted": False, "items": [], "count": 0 if perms.get("can_view_counts", True) else None}
        where.append(f"di.target_device_id IN ({','.join('?' for _ in dids)})")
        params.extend(dids)
    if search:
        where.append("(d.payer_name LIKE ? OR d.reference_number LIKE ? OR d.sender LIKE ?)")
        s = f"%{search}%"
        params.extend([s, s, s])
    if wallet:
        where.append("d.wallet_name = ?")
        params.append(wallet)

    with db_lock:
        rows = db.execute(
            f"""SELECT d.*, MAX(di.command_request_id) AS command_request_id, MAX(di.created_at) AS forwarded_at,
                       b.name AS branch_name, dv.device_name AS sender_device_name
                FROM device_inbox di
                JOIN deposits d ON d.id = di.deposit_id
                LEFT JOIN branches b ON b.id = d.branch_id
                LEFT JOIN devices dv ON dv.device_id = d.device_id
                WHERE {' AND '.join(where)}
                GROUP BY d.id
                ORDER BY {TIMESTAMP_SORT_EXPR} {order_sql}, d.id {order_sql}
                LIMIT 500""",
            params,
        ).fetchall()

    wmap = get_wallet_map()
    my_key, _, _ = resolve_claimer_identity(sess, request.cookies.get("device_id", ""))
    items = []
    for r in rows:
        it = enrich_deposit(row_to_dict(r), wmap, for_viewer=is_viewer)
        it["command_request_id"] = r["command_request_id"]
        it["forwarded_at"] = r["forwarded_at"]
        it["branch_name"] = r["branch_name"] or "غير معيّن"
        it["sender_device_name"] = r["sender_device_name"] or r["device_tag"] or r["device_id"] or "غير محدد"
        items.append(it)
    attach_claims(items, my_key)
    return {
        "restricted": False,
        "items": items,
        "count": None if not perms.get("can_view_counts", True) else len(items),
    }


@app.get("/api/viewer/my-deposits")
async def viewer_my_claimed_deposits(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    order: str = Query("desc"),
):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    perms = sess["permissions"]
    if not perms.get("can_view_operations", True):
        return {"restricted": True, "items": [], "count": None, "total_sum": None}

    is_viewer = sess["role"] == "viewer"
    my_key, _, _ = resolve_claimer_identity(sess, request.cookies.get("device_id", ""))
    order_sql = "ASC" if order.lower() == "asc" else "DESC"

    where = ["dc.username = ?"]
    params: list[Any] = [my_key]
    if search:
        where.append("(d.payer_name LIKE ? OR d.reference_number LIKE ? OR d.sender LIKE ?)")
        s = f"%{search}%"
        params.extend([s, s, s])
    if wallet:
        where.append("d.wallet_name = ?")
        params.append(wallet)

    with db_lock:
        rows = db.execute(
            f"""SELECT d.*, dc.claimed_at, b.name AS branch_name, dv.device_name AS sender_device_name
                FROM deposit_claims dc
                JOIN deposits d ON d.id = dc.deposit_id
                LEFT JOIN branches b ON b.id = d.branch_id
                LEFT JOIN devices dv ON dv.device_id = d.device_id
                WHERE {' AND '.join(where)}
                ORDER BY {TIMESTAMP_SORT_EXPR} {order_sql}, d.id {order_sql}
                LIMIT 500""",
            params,
        ).fetchall()

    wmap = get_wallet_map()
    items = []
    total_sum = 0.0
    for r in rows:
        it = enrich_deposit(row_to_dict(r), wmap, for_viewer=is_viewer)
        it["claimed_at"] = r["claimed_at"]
        it["branch_name"] = r["branch_name"] or "غير معيّن"
        it["sender_device_name"] = r["sender_device_name"] or r["device_tag"] or r["device_id"] or "غير محدد"
        total_sum += float(it.get("amount") or 0.0)
        items.append(it)
    attach_claims(items, my_key)
    return {
        "restricted": False,
        "items": items,
        "count": None if not perms.get("can_view_counts", True) else len(items),
        "total_sum": None if not perms.get("can_view_totals", True) else total_sum,
    }


@app.get("/api/deposits/{dep_id}")
async def deposit_detail(request: Request, dep_id: int):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    perms = sess["permissions"]
    if not perms.get("can_view_operations", True):
        raise HTTPException(status_code=403, detail="Operations view is restricted")
    with db_lock:
        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    if sess["role"] == "branch_manager" and sess.get("branch_id") and row["branch_id"] != sess["branch_id"]:
        raise HTTPException(status_code=403, detail="Access denied for other branch")
    return enrich_deposit(
        row_to_dict(row),
        for_viewer=(sess["role"] == "viewer"),
        hide_totals=False,
    )


@app.get("/api/stats")
async def stats(request: Request, date: Optional[str] = Query(None), branch_id: Optional[int] = Query(None)):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    perms = sess["permissions"]
    today = today_str()
    is_viewer = sess["role"] == "viewer"
    filter_date = today if is_viewer else ((date or "").strip()[:10] if date else "")
    effective_branch = sess["branch_id"] if sess["role"] in ("branch_manager", "viewer") and sess.get("branch_id") is not None else branch_id

    hide_ops = not perms.get("can_view_operations", True)
    hide_counts = not perms.get("can_view_counts", True)
    hide_totals = not perms.get("can_view_totals", True)

    with db_lock:
        def one(sql, *args):
            r = db.execute(sql, args).fetchone()
            return r["c"] if r else 0

        if sess["role"] == "branch_manager" and effective_branch is not None:
            pending_devices = one("SELECT COUNT(*) c FROM devices WHERE status = 'pending' AND branch_id = ?", effective_branch)
            pending_commands = one("SELECT COUNT(*) c FROM admin_commands WHERE status IN ('pending', 'sent') AND (branch_id IS NULL OR branch_id = ?)", effective_branch)
            branch_conn = 0
            for did in device_hub.connected_device_ids():
                drow = db.execute("SELECT branch_id FROM devices WHERE device_id=?", (did,)).fetchone()
                if drow and drow["branch_id"] == effective_branch:
                    branch_conn += 1
            conn_devs = branch_conn
        else:
            pending_devices = one("SELECT COUNT(*) c FROM devices WHERE status = 'pending'")
            pending_commands = one("SELECT COUNT(*) c FROM admin_commands WHERE status IN ('pending', 'sent')")
            conn_devs = len(device_hub.connected_device_ids())

        if hide_ops:
            return {
                "restricted": True,
                "today": today,
                "today_count": None,
                "today_sum": None,
                "all_count": None,
                "all_sum": None,
                "by_wallet": [],
                "pending_devices": pending_devices if is_dashboard_role(sess["role"]) else None,
                "pending_commands": pending_commands if is_dashboard_role(sess["role"]) else None,
                "connected_devices": conn_devs if is_dashboard_role(sess["role"]) else None,
                "server_time": now_str(),
            }

        b_sql = " AND branch_id = ?" if effective_branch is not None else ""
        b_args = (int(effective_branch),) if effective_branch is not None else ()

        t_count = one(f"SELECT COUNT(*) c FROM deposits WHERE {EFFECTIVE_DATE_EXPR} = ? {b_sql}", today, *b_args)
        t_sum = one(f"SELECT COALESCE(SUM(amount),0) c FROM deposits WHERE {EFFECTIVE_DATE_EXPR} = ? {b_sql}", today, *b_args)
        a_count = one(f"SELECT COUNT(*) c FROM deposits WHERE 1=1 {b_sql}", *b_args)
        a_sum = one(f"SELECT COALESCE(SUM(amount),0) c FROM deposits WHERE 1=1 {b_sql}", *b_args)

        if filter_date:
            raw_wallets = db.execute(
                f"""SELECT wallet_name, MAX(wallet_custom_name) wallet_custom_name,
                           MAX(wallet_display_name) wallet_display_name,
                           COUNT(*) cnt, COALESCE(SUM(amount),0) total
                    FROM deposits
                    WHERE {EFFECTIVE_DATE_EXPR} = ? {b_sql}
                    GROUP BY wallet_name ORDER BY total DESC""",
                (filter_date, *b_args),
            ).fetchall()
        else:
            raw_wallets = db.execute(
                f"""SELECT wallet_name, MAX(wallet_custom_name) wallet_custom_name,
                           MAX(wallet_display_name) wallet_display_name,
                           COUNT(*) cnt, COALESCE(SUM(amount),0) total
                    FROM deposits WHERE 1=1 {b_sql}
                    GROUP BY wallet_name ORDER BY total DESC""",
                b_args,
            ).fetchall()

    wmap = get_wallet_map()
    by_wallet = []
    for r in raw_wallets:
        d = row_to_dict(r)
        eff_custom, eff_display, color = resolve_wallet_labels(
            d.get("wallet_name"), d.get("wallet_custom_name"), d.get("wallet_display_name"), wmap
        )
        d["wallet_custom_name"] = eff_custom
        d["wallet_display_name"] = eff_display
        d["wallet_color"] = color
        if hide_counts:
            d["cnt"] = None
        if hide_totals:
            d["total"] = None
        by_wallet.append(d)

    resp = {
        "restricted": False,
        "today": today,
        "today_count": None if hide_counts else t_count,
        "today_sum": None if hide_totals else t_sum,
        "all_count": None if hide_counts else (t_count if is_viewer else a_count),
        "all_sum": None if hide_totals else (t_sum if is_viewer else a_sum),
        "by_wallet": by_wallet,
        "server_time": now_str(),
    }
    if is_dashboard_role(sess["role"]):
        resp["pending_devices"] = pending_devices
        resp["pending_commands"] = pending_commands
        resp["connected_devices"] = conn_devs
    return resp


@app.get("/api/reports/wallets")
async def wallet_matrix_report(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    currency: Optional[str] = Query(None),
    branch_id: Optional[int] = Query(None),
):
    sess = get_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Login required")
    perms = sess["permissions"]
    if not perms.get("can_view_operations", True):
        return {
            "restricted": True,
            "wallets": [],
            "max_rows": 0,
            "grand_total": None,
            "grand_count": None,
            "generated_at": now_str(),
        }

    if sess["role"] == "viewer":
        tday = today_str()
        date_from = tday
        date_to = tday

    effective_branch = sess["branch_id"] if sess["role"] in ("branch_manager", "viewer") and sess.get("branch_id") is not None else branch_id
    cond, params = build_deposits_filter(search, wallet, date_from, date_to, currency, effective_branch)
    with db_lock:
        rows = db.execute(
            f"""SELECT id, wallet_name, wallet_custom_name, wallet_display_name,
                       amount, currency, payer_name, reference_number,
                       transaction_time, received_at
                FROM deposits
                WHERE {cond}
                ORDER BY {TIMESTAMP_SORT_EXPR} DESC, id DESC""",
            params,
        ).fetchall()

    wmap = get_wallet_map()
    hide_counts = not perms.get("can_view_counts", True)
    hide_totals = not perms.get("can_view_totals", True)

    columns: dict[str, dict[str, Any]] = {}
    grand_total = 0.0
    grand_count = 0

    for r in rows:
        w_key = (r["wallet_name"] or "غير محدد").strip()
        eff_custom, eff_display, color = resolve_wallet_labels(
            r["wallet_name"], r["wallet_custom_name"], r["wallet_display_name"], wmap
        )
        if w_key not in columns:
            columns[w_key] = {
                "wallet_name": w_key,
                "custom_name": eff_custom,
                "display_name": eff_display,
                "color": color,
                "count": 0,
                "total": 0.0,
                "entries": [],
            }
        amt = float(r["amount"] or 0.0)
        columns[w_key]["count"] += 1
        columns[w_key]["total"] += amt
        columns[w_key]["entries"].append({
            "id": r["id"],
            "amount": amt,
            "currency": r["currency"] or "YER",
            "payer_name": r["payer_name"] or "",
            "reference_number": r["reference_number"] or "",
            "transaction_time": r["transaction_time"] or "",
            "received_at": r["received_at"] or "",
        })
        grand_total += amt
        grand_count += 1

    ordered_cols = sorted(columns.values(), key=lambda c: c["total"], reverse=True)
    max_rows = max((len(c["entries"]) for c in ordered_cols), default=0)

    if hide_counts or hide_totals:
        for c in ordered_cols:
            if hide_counts:
                c["count"] = None
            if hide_totals:
                c["total"] = None

    return {
        "restricted": False,
        "wallets": ordered_cols,
        "max_rows": max_rows,
        "grand_total": None if hide_totals else grand_total,
        "grand_count": None if hide_counts else grand_count,
        "generated_at": now_str(),
    }


# ------------------------- Admin / Branch Management APIs -------------------------
@app.get("/api/admin/days")
async def admin_list_days(request: Request, branch_id: Optional[int] = Query(None)):
    sess = require_dashboard_api(request)
    perms = sess["permissions"]
    if not perms.get("can_view_days", True) or not perms.get("can_view_operations", True):
        return {"restricted": True, "days": [], "today": today_str()}

    effective_branch = sess["branch_id"] if sess["role"] == "branch_manager" else branch_id
    b_sql = " AND branch_id = ?" if effective_branch is not None else ""
    b_args = (int(effective_branch),) if effective_branch is not None else ()

    with db_lock:
        day_rows = db.execute(
            f"""SELECT {EFFECTIVE_DATE_EXPR} AS day_date,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(amount), 0) AS total
                FROM deposits
                WHERE {EFFECTIVE_DATE_EXPR} != '' {b_sql}
                GROUP BY day_date
                ORDER BY day_date DESC""",
            b_args,
        ).fetchall()
        wallet_rows = db.execute(
            f"""SELECT {EFFECTIVE_DATE_EXPR} AS day_date,
                       wallet_name,
                       MAX(wallet_custom_name) AS wallet_custom_name,
                       MAX(wallet_display_name) AS wallet_display_name,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(amount), 0) AS total
                FROM deposits
                WHERE {EFFECTIVE_DATE_EXPR} != '' {b_sql}
                GROUP BY day_date, wallet_name
                ORDER BY total DESC""",
            b_args,
        ).fetchall()

    wmap = get_wallet_map()
    hide_counts = not perms.get("can_view_counts", True)
    hide_totals = not perms.get("can_view_totals", True)

    by_day_wallets: dict[str, list[dict[str, Any]]] = {}
    for wr in wallet_rows:
        d_date = wr["day_date"]
        eff_custom, eff_display, color = resolve_wallet_labels(
            wr["wallet_name"], wr["wallet_custom_name"], wr["wallet_display_name"], wmap
        )
        by_day_wallets.setdefault(d_date, []).append({
            "wallet_name": wr["wallet_name"] or "",
            "display_name": eff_display,
            "color": color,
            "count": None if hide_counts else wr["cnt"],
            "total": None if hide_totals else wr["total"],
        })

    today = today_str()
    days = []
    for r in day_rows:
        d_date = r["day_date"]
        days.append({
            "date": d_date,
            "day_name": arabic_day_name(d_date),
            "is_today": d_date == today,
            "count": None if hide_counts else r["cnt"],
            "total": None if hide_totals else r["total"],
            "wallets": by_day_wallets.get(d_date, []),
        })
    return {"restricted": False, "days": days, "today": today}


# ---- Branches CRUD ----
@app.get("/api/admin/branches")
async def admin_list_branches(request: Request):
    sess = require_dashboard_api(request)
    with db_lock:
        if sess["role"] == "branch_manager" and sess.get("branch_id"):
            rows = db.execute("SELECT * FROM branches WHERE id=? ORDER BY id ASC", (sess["branch_id"],)).fetchall()
        else:
            rows = db.execute("SELECT * FROM branches ORDER BY id ASC").fetchall()

        items = []
        for r in rows:
            d = row_to_dict(r)
            bid = r["id"]
            d["sender_count"] = db.execute(
                "SELECT COUNT(*) FROM devices WHERE branch_id=? AND device_role IN ('sender', 'both')", (bid,)
            ).fetchone()[0]
            d["receiver_count"] = db.execute(
                "SELECT COUNT(*) FROM devices WHERE branch_id=? AND device_role IN ('receiver', 'both')", (bid,)
            ).fetchone()[0]
            d["manager_count"] = db.execute(
                "SELECT COUNT(*) FROM users WHERE branch_id=? AND role='branch_manager'", (bid,)
            ).fetchone()[0]
            items.append(d)
    return {"items": items}


@app.post("/api/admin/branches")
async def admin_create_branch(request: Request, body: BranchIn):
    sess = require_app_manager_api(request)
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="اسم الفرع مطلوب")
    now = now_str()
    try:
        with db_lock:
            cur = db.execute(
                "INSERT INTO branches(name, code, description, is_active, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                (name, (body.code or "").strip(), (body.description or "").strip(), 1 if body.is_active else 0, now, now),
            )
            db.commit()
            row = db.execute("SELECT * FROM branches WHERE id=?", (cur.lastrowid,)).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="اسم الفرع موجود مسبقاً")
    b_dict = row_to_dict(row)
    await emit_log("info", "branch", f"تم إنشاء فرع جديد: {name}", branch_id=b_dict["id"], actor=sess["username"])
    await feed_hub.broadcast({"event": "branches_updated"}, admin_only=True)
    return {"ok": True, "branch": b_dict}


@app.put("/api/admin/branches/{branch_id}")
async def admin_update_branch(request: Request, branch_id: int, body: BranchIn):
    sess = require_app_manager_api(request)
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="اسم الفرع مطلوب")
    now = now_str()
    with db_lock:
        existing = db.execute("SELECT * FROM branches WHERE id=?", (branch_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="الفرع غير موجود")
        try:
            db.execute(
                "UPDATE branches SET name=?, code=?, description=?, is_active=?, updated_at=? WHERE id=?",
                (name, (body.code or "").strip(), (body.description or "").strip(), 1 if body.is_active else 0, now, branch_id),
            )
            db.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=400, detail="اسم الفرع مستخدم مسبقاً")
        row = db.execute("SELECT * FROM branches WHERE id=?", (branch_id,)).fetchone()
    await emit_log("info", "branch", f"تم تعديل الفرع: {name}", branch_id=branch_id, actor=sess["username"])
    await feed_hub.broadcast({"event": "branches_updated"}, admin_only=True)
    return {"ok": True, "branch": row_to_dict(row)}


@app.post("/api/admin/branches/{branch_id}/toggle")
async def admin_toggle_branch(request: Request, branch_id: int, body: BranchToggleIn):
    sess = require_app_manager_api(request)
    with db_lock:
        existing = db.execute("SELECT * FROM branches WHERE id=?", (branch_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="الفرع غير موجود")
        db.execute(
            "UPDATE branches SET is_active=?, updated_at=? WHERE id=?",
            (1 if body.is_active else 0, now_str(), branch_id),
        )
        db.commit()
        devs = db.execute("SELECT device_id FROM devices WHERE branch_id=?", (branch_id,)).fetchall()
    if not body.is_active:
        for d in devs:
            await device_hub.disconnect_device(d["device_id"], "تم إيقاف الفرع من الإدارة")
    await emit_log(
        "warning" if not body.is_active else "info",
        "branch",
        f"{'تفعيل' if body.is_active else 'إيقاف'} الفرع: {existing['name']}",
        branch_id=branch_id,
        actor=sess["username"],
    )
    await feed_hub.broadcast({"event": "branches_updated"}, admin_only=True)
    return {"ok": True}


@app.delete("/api/admin/branches/{branch_id}")
async def admin_delete_branch(request: Request, branch_id: int):
    sess = require_app_manager_api(request)
    with db_lock:
        existing = db.execute("SELECT * FROM branches WHERE id=?", (branch_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="الفرع غير موجود")
        db.execute("UPDATE devices SET branch_id=NULL WHERE branch_id=?", (branch_id,))
        db.execute("UPDATE users SET branch_id=NULL WHERE branch_id=?", (branch_id,))
        db.execute("UPDATE deposits SET branch_id=NULL WHERE branch_id=?", (branch_id,))
        db.execute("DELETE FROM branches WHERE id=?", (branch_id,))
        db.commit()
    await emit_log("warning", "branch", f"تم حذف الفرع: {existing['name']}", actor=sess["username"])
    await feed_hub.broadcast({"event": "branches_updated"}, admin_only=True)
    return {"ok": True}


# ---- Users & Permissions Management (app_manager) ----
@app.get("/api/admin/users")
async def admin_list_users(request: Request):
    require_app_manager_api(request)
    with db_lock:
        rows = db.execute(
            """SELECT u.*, b.name AS branch_name
               FROM users u
               LEFT JOIN branches b ON b.id = u.branch_id
               ORDER BY CASE u.role WHEN 'app_manager' THEN 1 WHEN 'branch_manager' THEN 2 ELSE 3 END, u.id ASC"""
        ).fetchall()
    items = []
    for r in rows:
        d = row_to_dict(r)
        d.pop("password_hash", None)
        d["permissions"] = normalize_perms(d["role"], d.get("permissions_json"))
        items.append(d)
    return {"items": items}


@app.post("/api/admin/users")
async def admin_create_user(request: Request, body: UserCreateIn):
    sess = require_app_manager_api(request)
    uname = body.username.strip()
    if not uname or not body.password:
        raise HTTPException(status_code=400, detail="اسم المستخدم وكلمة المرور مطلوبان")
    role = body.role if body.role in ("app_manager", "branch_manager", "viewer") else "branch_manager"
    perms = normalize_perms(role, body.permissions)
    now = now_str()
    try:
        with db_lock:
            cur = db.execute(
                """INSERT INTO users(username, full_name, phone, password_hash, role, branch_id, is_active, permissions_json, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    uname,
                    (body.full_name or "").strip(),
                    (body.phone or "").strip(),
                    hash_password(body.password),
                    role,
                    body.branch_id,
                    1 if body.is_active else 0,
                    json.dumps(perms),
                    now,
                    now,
                ),
            )
            db.commit()
            row = db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="اسم المستخدم مسجل مسبقاً")
    d = row_to_dict(row)
    d.pop("password_hash", None)
    d["permissions"] = perms
    await emit_log("info", "user", f"تم إنشاء مستخدم/مسؤول: {uname} ({role})", actor=sess["username"])
    return {"ok": True, "user": d}


@app.put("/api/admin/users/{user_id}")
async def admin_update_user(request: Request, user_id: int, body: UserUpdateIn):
    sess = require_app_manager_api(request)
    with db_lock:
        existing = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="المستخدم غير موجود")

        new_username = existing["username"]
        if body.username is not None:
            candidate = body.username.strip()
            if len(candidate) < 2:
                raise HTTPException(status_code=400, detail="اسم المستخدم يجب أن يكون حرفين على الأقل")
            dup_u = db.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?) AND id != ?", (candidate, user_id)).fetchone()
            if dup_u:
                raise HTTPException(status_code=400, detail="اسم المستخدم مستخدم لحساب آخر")
            new_username = candidate

        new_role = body.role if body.role in ("app_manager", "branch_manager", "viewer") else existing["role"]
        new_active = existing["is_active"] if body.is_active is None else (1 if body.is_active else 0)

        if existing["role"] == "app_manager" and (new_role != "app_manager" or not new_active):
            other_mgrs = db.execute("SELECT COUNT(*) FROM users WHERE role='app_manager' AND is_active=1 AND id != ?", (user_id,)).fetchone()[0]
            if other_mgrs == 0:
                new_role = "app_manager"
                new_active = 1

        new_branch = existing["branch_id"] if body.branch_id is None and body.role is None else body.branch_id
        if body.permissions is not None:
            perms = normalize_perms(new_role, body.permissions)
        else:
            perms = normalize_perms(new_role, existing["permissions_json"])
        db.execute(
            """UPDATE users SET
                username = ?,
                full_name = COALESCE(?, full_name),
                phone = COALESCE(?, phone),
                role = ?,
                branch_id = ?,
                is_active = ?,
                permissions_json = ?,
                updated_at = ?
               WHERE id = ?""",
            (
                new_username,
                body.full_name.strip() if body.full_name is not None else None,
                body.phone.strip() if body.phone is not None else None,
                new_role,
                new_branch,
                new_active,
                json.dumps(perms),
                now_str(),
                user_id,
            ),
        )
        db.commit()
        updated = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    d = row_to_dict(updated)
    d.pop("password_hash", None)
    d["permissions"] = perms
    await emit_log("info", "user", f"تحديث صلاحيات/بيانات المستخدم: {d['username']}", actor=sess["username"])
    return {"ok": True, "user": d}


@app.post("/api/admin/users/{user_id}/password")
async def admin_change_user_password(request: Request, user_id: int, body: UserPasswordIn):
    sess = require_app_manager_api(request)
    pw = (body.password or "").strip()
    if len(pw) < 3:
        raise HTTPException(status_code=400, detail="كلمة المرور قصيرة جداً")
    with db_lock:
        u = db.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="المستخدم غير موجود")
        db.execute("UPDATE users SET password_hash=?, updated_at=? WHERE id=?", (hash_password(pw), now_str(), user_id))
        db.commit()
    await emit_log("info", "user", f"تغيير كلمة مرور المستخدم: {u['username']}", actor=sess["username"])
    return {"ok": True}


@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(request: Request, user_id: int):
    sess = require_app_manager_api(request)
    with db_lock:
        u = db.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="المستخدم غير موجود")
        if u["role"] == "app_manager":
            other_mgrs = db.execute("SELECT COUNT(*) FROM users WHERE role='app_manager' AND id != ?", (user_id,)).fetchone()[0]
            if other_mgrs == 0:
                raise HTTPException(status_code=400, detail="لا يمكن حذف آخر مدير تطبيق في النظام")
        db.execute("DELETE FROM users WHERE id=?", (user_id,))
        db.commit()
    await emit_log("warning", "user", f"تم حذف المستخدم: {u['username']}", actor=sess["username"])
    return {"ok": True}


# ---- Devices Management (app_manager + authorized branch_manager) ----
def ensure_device_scope_access(sess: dict[str, Any], device_row: sqlite3.Row):
    if sess["role"] == "branch_manager" and sess.get("branch_id"):
        if device_row["branch_id"] != sess["branch_id"]:
            raise HTTPException(status_code=403, detail="لا تملك صلاحية على أجهزة فرع آخر")


@app.get("/api/admin/devices")
async def admin_list_devices(
    request: Request,
    branch_id: Optional[int] = Query(None),
    device_role: Optional[str] = Query(None),
):
    sess = require_dashboard_api(request)
    perms = sess["permissions"]
    if not perms.get("can_control_devices") and not perms.get("can_authorize_devices") and not perms.get("can_fetch_messages"):
        raise HTTPException(status_code=403, detail="Missing device access permission")

    connected = device_hub.connected_device_ids()
    where, params = ["1=1"], []
    eff_branch = sess["branch_id"] if sess["role"] == "branch_manager" else branch_id
    if eff_branch is not None:
        where.append("d.branch_id = ?")
        params.append(int(eff_branch))
    if device_role in ("sender", "receiver", "both"):
        where.append("(d.device_role = ? OR d.device_role = 'both')")
        params.append(device_role)

    with db_lock:
        rows = db.execute(
            f"""SELECT d.*, b.name AS branch_name, b.is_active AS branch_active
                FROM devices d
                LEFT JOIN branches b ON b.id = d.branch_id
                WHERE {' AND '.join(where)}
                ORDER BY d.updated_at DESC, d.created_at DESC""",
            params,
        ).fetchall()
    items = []
    for r in rows:
        d = row_to_dict(r)
        d.pop("password_hash", None)
        d["online"] = d["device_id"] in connected
        try:
            d["allowed_sources"] = json.loads(d.get("allowed_sources_json") or "[]")
        except Exception:
            d["allowed_sources"] = []
        items.append(d)
    return {"items": items}


@app.put("/api/admin/devices/{device_id}")
async def admin_update_device(request: Request, device_id: str, body: DeviceUpdateIn):
    sess = require_dashboard_api(request, "can_control_devices")
    with db_lock:
        existing = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Device not found")
        ensure_device_scope_access(sess, existing)

        new_branch = existing["branch_id"] if body.branch_id is None else body.branch_id
        if sess["role"] == "branch_manager" and sess.get("branch_id"):
            new_branch = sess["branch_id"]

        d_role = body.device_role if body.device_role in ("sender", "receiver", "both") else existing["device_role"]
        r_scope = body.receive_scope if body.receive_scope in ("ALL", "ALL_BRANCHES", "SPECIFIC") else existing["receive_scope"]
        allowed_json = json.dumps(body.allowed_sources) if body.allowed_sources is not None else existing["allowed_sources_json"]
        is_active = existing["is_active"] if body.is_active is None else (1 if body.is_active else 0)
        can_send = existing["can_send_deposits"] if body.can_send_deposits is None else (1 if body.can_send_deposits else 0)

        db.execute(
            """UPDATE devices SET
                device_name = COALESCE(?, device_name),
                branch_id = ?,
                device_role = ?,
                username = COALESCE(?, username),
                phone = COALESCE(?, phone),
                is_active = ?,
                can_send_deposits = ?,
                receive_scope = ?,
                allowed_sources_json = ?,
                notes = COALESCE(?, notes),
                updated_at = ?
               WHERE device_id = ?""",
            (
                body.device_name.strip() if body.device_name is not None else None,
                new_branch,
                d_role,
                body.username.strip() if body.username is not None else None,
                body.phone.strip() if body.phone is not None else None,
                is_active,
                can_send,
                r_scope,
                allowed_json,
                body.notes.strip() if body.notes is not None else None,
                now_str(),
                device_id,
            ),
        )
        db.commit()

    if not is_active:
        await device_hub.disconnect_device(device_id, "تم إيقاف هذا الجهاز من الإدارة")

    dev_dict = get_device_full(device_id)
    await feed_hub.broadcast({"event": "device_updated", "device": dev_dict}, admin_only=True, branch_id=dev_dict.get("branch_id") if dev_dict else None)
    await emit_log(
        "info",
        "device",
        f"تحديث إعدادات الجهاز: {(dev_dict or {}).get('device_name') or device_id}",
        {"device_role": d_role, "can_send": can_send, "receive_scope": r_scope, "is_active": is_active},
        branch_id=(dev_dict or {}).get("branch_id"),
        device_id=device_id,
        actor=sess["username"],
    )
    return {"ok": True, "device": dev_dict}


@app.post("/api/admin/devices/{device_id}/password")
async def admin_set_device_password(request: Request, device_id: str, body: UserPasswordIn):
    sess = require_app_manager_api(request)
    pw = (body.password or "").strip()
    if len(pw) < 3:
        raise HTTPException(status_code=400, detail="كلمة المرور قصيرة جداً")
    with db_lock:
        row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        db.execute("UPDATE devices SET password_hash=?, updated_at=? WHERE device_id=?", (hash_password(pw), now_str(), device_id))
        db.commit()
    await emit_log("info", "device", f"تغيير كلمة مرور الجهاز {device_id}", device_id=device_id, branch_id=row["branch_id"], actor=sess["username"])
    return {"ok": True}


@app.post("/api/admin/devices/{device_id}/status")
async def admin_update_device_status(request: Request, device_id: str, body: DeviceStatusIn):
    sess = require_dashboard_api(request, "can_authorize_devices")
    status = body.status.strip().lower()
    if status not in ("approved", "rejected", "pending"):
        raise HTTPException(status_code=400, detail="Invalid status")
    now = now_str()
    with db_lock:
        row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        ensure_device_scope_access(sess, row)
        approved_at = now if status == "approved" else row["approved_at"]
        db.execute(
            "UPDATE devices SET status=?, notes=?, approved_at=?, updated_at=? WHERE device_id=?",
            (status, (body.notes or "").strip(), approved_at, now, device_id),
        )
        db.commit()
    if status != "approved":
        await device_hub.disconnect_device(device_id, "تم إلغاء تخويل هذا الجهاز من الإدارة")
    dev_dict = get_device_full(device_id)
    await feed_hub.broadcast({"event": "device_updated", "device": dev_dict}, admin_only=True, branch_id=(dev_dict or {}).get("branch_id"))
    await emit_log(
        "warning" if status != "approved" else "info",
        "device",
        f"تغيير حالة تخويل الجهاز {device_id} إلى {status}",
        branch_id=(dev_dict or {}).get("branch_id"),
        device_id=device_id,
        actor=sess["username"],
    )
    return {"ok": True, "device": dev_dict}


@app.delete("/api/admin/devices/{device_id}")
async def admin_delete_device(request: Request, device_id: str):
    sess = require_dashboard_api(request, "can_authorize_devices")
    with db_lock:
        row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if row:
            ensure_device_scope_access(sess, row)
            if row["status"] == "approved":
                db.execute(
                    "UPDATE devices SET status='rejected', updated_at=? WHERE device_id=?",
                    (now_str(), device_id),
                )
                db.commit()
    await device_hub.disconnect_device(device_id, "تم إلغاء تخويل الجهاز وحذفه من الإدارة")
    with db_lock:
        db.execute("DELETE FROM devices WHERE device_id=?", (device_id,))
        db.commit()
    await feed_hub.broadcast({"event": "device_deleted", "device_id": device_id}, admin_only=True)
    await emit_log("warning", "device", f"حذف الجهاز {device_id} (بعد إلغاء التخويل)", device_id=device_id, actor=sess["username"])
    return {"ok": True, "revoked_then_deleted": True}


# ---- Admin Fetch Commands ----
@app.get("/api/admin/commands/history")
async def admin_commands_history(request: Request):
    require_dashboard_api(request, "can_fetch_messages")
    with db_lock:
        rows = db.execute("SELECT * FROM admin_commands ORDER BY id DESC LIMIT 100").fetchall()
    return {"items": [command_row_to_admin_dict(r) for r in rows]}


@app.get("/api/admin/commands/{request_id}/deposits")
async def admin_command_fetched_deposits(request: Request, request_id: str):
    sess = require_dashboard_api(request, "can_fetch_messages")
    perms = sess["permissions"]
    with db_lock:
        cmd_row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (request_id,)).fetchone()
        if not cmd_row:
            raise HTTPException(status_code=404, detail="Command not found")
        rows = db.execute(
            """SELECT * FROM admin_command_deposits
               WHERE request_id = ?
               ORDER BY COALESCE(timestamp_millis, CAST(strftime('%s', REPLACE(SUBSTR(COALESCE(NULLIF(transaction_time,''), created_at), 1, 19), 'T', ' ')) AS INTEGER) * 1000, 0) DESC, id DESC""",
            (request_id,),
        ).fetchall()
    wmap = get_wallet_map()
    hide_totals = not perms.get("can_view_totals", True)
    items = [enrich_deposit(row_to_dict(r), wmap, hide_totals=False) for r in rows]
    total_sum = None if hide_totals else sum(float(it.get("amount") or 0.0) for it in items)
    return {
        "command": command_row_to_admin_dict(cmd_row),
        "items": items,
        "count": None if not perms.get("can_view_counts", True) else len(items),
        "total_sum": total_sum,
    }


@app.post("/api/admin/commands")
async def admin_create_command(request: Request, body: AdminCommandCreateIn):
    sess = require_dashboard_api(request, "can_fetch_messages")
    target_device = (body.device_id or "ALL").strip() or "ALL"
    wallets = [w.strip() for w in (body.wallets or ["ALL"]) if w and w.strip()] or ["ALL"]
    fwd_scope = (body.forward_scope or "NONE").strip().upper()
    if fwd_scope not in ("NONE", "ALL_RECEIVERS", "SPECIFIC"):
        fwd_scope = "NONE"
    fwd_targets = [t.strip() for t in (body.forward_targets or []) if t and t.strip()]
    now = now_str()

    slices = split_timestamp_range_by_days(body.from_timestamp, body.to_timestamp, body.tz_offset_minutes)
    is_queued = len(slices) > 1
    req_id = f"cmd_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}"
    queue_id = f"q_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}" if is_queued else ""

    cmd_from_ts = slices[0]["from_ts"] if is_queued else body.from_timestamp
    cmd_to_ts = slices[0]["to_ts"] if is_queued else body.to_timestamp
    cmd_day_idx = 1 if is_queued else 0
    cmd_total_days = len(slices) if is_queued else 0
    cmd_date = slices[0]["date"] if is_queued else ""

    queue_dict = None
    with db_lock:
        if is_queued:
            slices[0]["status"] = "running"
            slices[0]["request_id"] = req_id
            db.execute(
                """INSERT INTO fetch_queues(
                    queue_id, device_id, branch_id, from_timestamp, to_timestamp,
                    wallets_json, forward_scope, forward_targets_json,
                    total_days, completed_days, current_day_index, current_request_id,
                    status, slices_json, created_by, created_at, started_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    queue_id,
                    target_device,
                    body.branch_id,
                    body.from_timestamp,
                    body.to_timestamp,
                    json.dumps(wallets, ensure_ascii=False),
                    fwd_scope,
                    json.dumps(fwd_targets, ensure_ascii=False),
                    len(slices),
                    0,
                    1,
                    req_id,
                    "running",
                    json.dumps(slices, ensure_ascii=False),
                    sess["username"],
                    now,
                    now,
                ),
            )

        db.execute(
            """INSERT INTO admin_commands(
                request_id, device_id, branch_id, command, from_timestamp, to_timestamp,
                wallets_json, forward_scope, forward_targets_json,
                queue_id, queue_day_index, queue_total_days, queue_date,
                status, created_by, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                req_id,
                target_device,
                body.branch_id,
                "fetch_deposits",
                cmd_from_ts,
                cmd_to_ts,
                json.dumps(wallets, ensure_ascii=False),
                fwd_scope,
                json.dumps(fwd_targets, ensure_ascii=False),
                queue_id,
                cmd_day_idx,
                cmd_total_days,
                cmd_date,
                "pending",
                sess["username"],
                now,
            ),
        )
        db.commit()
        row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()
        if is_queued:
            q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (queue_id,)).fetchone()
            queue_dict = enrich_fetch_queue(q_row)

    ws_payload = command_row_to_payload(row)
    pushed = await device_hub.push_command(ws_payload, target_device_id=target_device, branch_id=body.branch_id)
    if pushed > 0:
        with db_lock:
            db.execute("UPDATE admin_commands SET status='sent', sent_at=? WHERE request_id=?", (now_str(), req_id))
            db.commit()
            row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()

    cmd_dict = command_row_to_admin_dict(row)
    await feed_hub.broadcast({"event": "admin_command_updated", "command": cmd_dict}, admin_only=True, required_perm="can_fetch_messages")
    if queue_dict:
        await feed_hub.broadcast({"event": "fetch_queue_updated", "queue": queue_dict}, admin_only=True, required_perm="can_fetch_messages")
    await emit_log(
        "info",
        "command",
        f"بدء طابور جلب ({queue_id} · {len(slices)} أيام) وإرسال اليوم الأول ({req_id})" if is_queued else f"إرسال أمر جلب ({req_id}) إلى {target_device}",
        {"branch_id": body.branch_id, "wallets": wallets, "forward_scope": fwd_scope, "pushed_ws": pushed, "queue_id": queue_id, "total_days": len(slices)},
        branch_id=body.branch_id,
        device_id=target_device if target_device != "ALL" else "",
        actor=sess["username"],
    )
    return {"ok": True, "queued": is_queued, "pushed_ws": pushed, "command": cmd_dict, "queue": queue_dict}


@app.get("/api/admin/queues")
async def admin_list_queues(request: Request):
    require_dashboard_api(request, "can_fetch_messages")
    with db_lock:
        rows = db.execute("SELECT * FROM fetch_queues ORDER BY id DESC LIMIT 40").fetchall()
    return {"items": [enrich_fetch_queue(r) for r in rows]}


@app.get("/api/admin/queues/{queue_id}/deposits")
async def admin_queue_deposits(request: Request, queue_id: str):
    sess = require_dashboard_api(request, "can_fetch_messages")
    perms = sess["permissions"]
    with db_lock:
        q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (queue_id,)).fetchone()
        if not q_row:
            raise HTTPException(status_code=404, detail="Queue not found")
        rows = db.execute(
            """SELECT d.* FROM admin_command_deposits d
               JOIN admin_commands c ON c.request_id = d.request_id
               WHERE c.queue_id = ?
               ORDER BY COALESCE(d.timestamp_millis, CAST(strftime('%s', REPLACE(SUBSTR(COALESCE(NULLIF(d.transaction_time,''), d.created_at), 1, 19), 'T', ' ')) AS INTEGER) * 1000, 0) DESC, d.id DESC""",
            (queue_id,),
        ).fetchall()
    wmap = get_wallet_map()
    hide_totals = not perms.get("can_view_totals", True)
    items = [enrich_deposit(row_to_dict(r), wmap, hide_totals=False) for r in rows]
    total_sum = None if hide_totals else sum(float(it.get("amount") or 0.0) for it in items)
    return {
        "queue": enrich_fetch_queue(q_row),
        "items": items,
        "count": None if not perms.get("can_view_counts", True) else len(items),
        "total_sum": total_sum,
    }


@app.post("/api/admin/queues/{queue_id}/cancel")
async def admin_cancel_queue(request: Request, queue_id: str):
    sess = require_dashboard_api(request, "can_fetch_messages")
    with db_lock:
        q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (queue_id,)).fetchone()
        if not q_row:
            raise HTTPException(status_code=404, detail="Queue not found")
        db.execute("UPDATE fetch_queues SET status='cancelled', completed_at=? WHERE queue_id=?", (now_str(), queue_id))
        db.execute("UPDATE admin_commands SET status='cancelled' WHERE queue_id=? AND status IN ('pending', 'sent')", (queue_id,))
        db.commit()
        q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (queue_id,)).fetchone()
        active_cmds = db.execute("SELECT * FROM admin_commands WHERE queue_id=? ORDER BY id DESC LIMIT 20", (queue_id,)).fetchall()
    q_dict = enrich_fetch_queue(q_row)
    await feed_hub.broadcast({"event": "fetch_queue_updated", "queue": q_dict}, admin_only=True, required_perm="can_fetch_messages")
    for c in active_cmds:
        await feed_hub.broadcast({"event": "admin_command_updated", "command": command_row_to_admin_dict(c)}, admin_only=True, required_perm="can_fetch_messages")
    await emit_log("warning", "command", f"تم إيقاف طابور الجلب {queue_id}", actor=sess["username"])
    return {"ok": True, "queue": q_dict}


@app.delete("/api/admin/queues/{queue_id}")
async def admin_delete_queue(request: Request, queue_id: str):
    require_dashboard_api(request, "can_fetch_messages")
    with db_lock:
        db.execute("DELETE FROM admin_command_deposits WHERE request_id IN (SELECT request_id FROM admin_commands WHERE queue_id=?)", (queue_id,))
        db.execute("DELETE FROM admin_commands WHERE queue_id=?", (queue_id,))
        db.execute("DELETE FROM fetch_queues WHERE queue_id=?", (queue_id,))
        db.commit()
    return {"ok": True}


@app.post("/api/admin/commands/{request_id}/cancel")
async def admin_cancel_command(request: Request, request_id: str):
    sess = require_dashboard_api(request, "can_fetch_messages")
    q_dict = None
    with db_lock:
        db.execute("UPDATE admin_commands SET status='cancelled' WHERE request_id=?", (request_id,))
        row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (request_id,)).fetchone()
        if row and row["queue_id"]:
            db.execute("UPDATE fetch_queues SET status='cancelled', completed_at=? WHERE queue_id=? AND status='running'", (now_str(), row["queue_id"]))
            q_row = db.execute("SELECT * FROM fetch_queues WHERE queue_id=?", (row["queue_id"],)).fetchone()
            if q_row:
                q_dict = enrich_fetch_queue(q_row)
        db.commit()
    if row:
        await feed_hub.broadcast(
            {"event": "admin_command_updated", "command": command_row_to_admin_dict(row)},
            admin_only=True,
            required_perm="can_fetch_messages",
        )
    if q_dict:
        await feed_hub.broadcast({"event": "fetch_queue_updated", "queue": q_dict}, admin_only=True, required_perm="can_fetch_messages")
    await emit_log("warning", "command", f"إلغاء أمر الجلب {request_id}", actor=sess["username"])
    return {"ok": True}


@app.delete("/api/admin/commands/{request_id}")
async def admin_delete_command(request: Request, request_id: str):
    require_dashboard_api(request, "can_fetch_messages")
    with db_lock:
        db.execute("DELETE FROM admin_command_deposits WHERE request_id=?", (request_id,))
        db.execute("DELETE FROM admin_commands WHERE request_id=?", (request_id,))
        db.commit()
    return {"ok": True}


# ---- Wallets Custom Names ----
@app.get("/api/admin/wallets")
async def admin_list_wallets(request: Request):
    sess = require_dashboard_api(request)
    if not sess["permissions"].get("can_manage_wallets") and not sess["permissions"].get("can_fetch_messages"):
        raise HTTPException(status_code=403, detail="Missing wallet permission")
    with db_lock:
        aliases = db.execute("SELECT wallet_name, custom_name, color, updated_at FROM wallet_aliases").fetchall()
        stats_rows = db.execute(
            """SELECT wallet_name, MAX(wallet_custom_name) app_custom_name,
                      COUNT(*) cnt, COALESCE(SUM(amount), 0) total
               FROM deposits GROUP BY wallet_name"""
        ).fetchall()

    hide_counts = not sess["permissions"].get("can_view_counts", True)
    hide_totals = not sess["permissions"].get("can_view_totals", True)

    merged: dict[str, dict[str, Any]] = {}
    for a in aliases:
        w = a["wallet_name"]
        merged[w] = {
            "wallet_name": w,
            "custom_name": a["custom_name"] or "",
            "app_custom_name": "",
            "color": a["color"] or DEFAULT_WALLETS.get(w, {}).get("color") or "#64748b",
            "count": None if hide_counts else 0,
            "total": None if hide_totals else 0.0,
            "updated_at": a["updated_at"] or "",
        }
    for s in stats_rows:
        w = (s["wallet_name"] or "").strip()
        if not w:
            continue
        if w not in merged:
            merged[w] = {
                "wallet_name": w,
                "custom_name": "",
                "app_custom_name": s["app_custom_name"] or "",
                "color": DEFAULT_WALLETS.get(w, {}).get("color") or "#64748b",
                "count": None if hide_counts else s["cnt"],
                "total": None if hide_totals else s["total"],
                "updated_at": "",
            }
        else:
            merged[w]["app_custom_name"] = s["app_custom_name"] or ""
            merged[w]["count"] = None if hide_counts else s["cnt"]
            merged[w]["total"] = None if hide_totals else s["total"]

    return {"items": sorted(merged.values(), key=lambda x: (x["count"] or 0, x["wallet_name"]), reverse=True)}


@app.post("/api/admin/wallets")
async def admin_save_wallet(request: Request, body: WalletAliasIn):
    sess = require_dashboard_api(request, "can_manage_wallets")
    w_name = body.wallet_name.strip()
    if not w_name:
        raise HTTPException(status_code=400, detail="wallet_name is required")
    custom = (body.custom_name or "").strip()
    color = (body.color or "").strip() or DEFAULT_WALLETS.get(w_name, {}).get("color") or "#10b981"
    with db_lock:
        db.execute(
            """INSERT INTO wallet_aliases(wallet_name, custom_name, color, updated_at)
               VALUES (?,?,?,?)
               ON CONFLICT(wallet_name) DO UPDATE SET
                 custom_name=excluded.custom_name,
                 color=excluded.color,
                 updated_at=excluded.updated_at""",
            (w_name, custom, color, now_str()),
        )
        db.commit()
    await emit_log("info", "wallet", f"تخصيص اسم المحفظة: {w_name} -> {custom or 'افتراضي'}", actor=sess["username"])
    await feed_hub.broadcast({"event": "wallets_updated"})
    return {"ok": True, "wallet_name": w_name, "custom_name": custom, "color": color}


@app.delete("/api/admin/wallets/{wallet_name}")
async def admin_delete_wallet(request: Request, wallet_name: str):
    sess = require_dashboard_api(request, "can_manage_wallets")
    with db_lock:
        db.execute("DELETE FROM wallet_aliases WHERE wallet_name=?", (wallet_name,))
        db.commit()
    await emit_log("warning", "wallet", f"حذف تخصيص المحفظة: {wallet_name}", actor=sess["username"])
    await feed_hub.broadcast({"event": "wallets_updated"})
    return {"ok": True}


# ---- System Logs API ----
@app.get("/api/admin/logs")
async def admin_list_logs(
    request: Request,
    level: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    limit: int = Query(150, ge=1, le=500),
):
    require_dashboard_api(request, "can_view_logs")
    where, params = ["1=1"], []
    if level in ("info", "warning", "error"):
        where.append("level = ?")
        params.append(level)
    if category:
        where.append("category = ?")
        params.append(category)
    with db_lock:
        rows = db.execute(
            f"SELECT * FROM system_logs WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?",
            params + [limit],
        ).fetchall()
    items = []
    for r in rows:
        d = row_to_dict(r)
        try:
            d["details"] = json.loads(d.get("details_json") or "{}")
        except Exception:
            d["details"] = {}
        items.append(d)
    return {"items": items}


@app.delete("/api/admin/logs")
async def admin_clear_logs(request: Request):
    sess = require_app_manager_api(request)
    with db_lock:
        db.execute("DELETE FROM system_logs")
        db.commit()
    await emit_log("info", "system", "تم مسح سجل الأحداث السابق", actor=sess["username"])
    return {"ok": True}


# ------------------------- WebSockets -------------------------
@app.websocket("/ws/deposits")
async def ws_deposits(ws: WebSocket):
    if API_TOKEN:
        auth = ws.headers.get("authorization", "").replace("Bearer ", "").strip()
        if auth != API_TOKEN:
            await ws.close(code=4401)
            return
    q_device_id = (ws.query_params.get("device_id") or ws.headers.get("x-device-id") or "").strip()
    if q_device_id:
        try:
            check_device_approved(q_device_id)
        except HTTPException:
            await ws.close(code=4403)
            return
    await device_hub.connect(ws, q_device_id)
    try:
        while True:
            raw = await ws.receive_text()
            try:
                data = json.loads(raw)
            except Exception:
                continue

            did = (data.get("device_id") or q_device_id or "").strip()
            dev_row = None
            if did:
                try:
                    dev_row = check_device_approved(did)
                except HTTPException:
                    await ws.send_text(json.dumps({
                        "event": "device_revoked",
                        "authorized": False,
                        "status": "rejected",
                        "device_id": did,
                        "message": "الجهاز غير مخوّل",
                    }, ensure_ascii=False))
                    await ws.close(code=4403)
                    device_hub.disconnect(ws)
                    return
                device_hub.register(ws, did)
                touch_device_seen(did, device_tag=data.get("device_tag"), ts_millis=data.get("timestamp_millis"))

            event = data.get("event")
            if event == "ping":
                await ws.send_text(json.dumps({"event": "pong", "status": "pong", "server_time": now_millis()}))
                continue

            if event == "admin_fetch_response":
                res = await process_admin_fetch_response(data)
                await ws.send_text(json.dumps({"event": "admin_fetch_ack", **res}, ensure_ascii=False))
                continue

            if event == "deposit_extracted":
                if dev_row and not dev_row.get("can_send_deposits", 1):
                    await emit_log("warning", "deposit", f"تم رفض إيداع عبر WS لأن الإرسال موقوف للجهاز {did}", device_id=did, branch_id=dev_row.get("branch_id"))
                    await ws.send_text(json.dumps({"event": "error", "received": False, "message": "تم إيقاف استقبال الرسائل من هذا الجهاز"}, ensure_ascii=False))
                    continue

                p = DepositIn(**data)
                dev_branch_id = dev_row.get("branch_id") if dev_row else None
                is_new, dep_id, mh = store_deposit(p, branch_id=dev_branch_id)
                if is_new and dep_id is not None:
                    with db_lock:
                        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
                    dep_dict = enrich_deposit(row_to_dict(row))
                    await feed_hub.broadcast({"event": "new_deposit", "deposit": dep_dict}, branch_id=dep_dict.get("branch_id"))
                    await forward_deposit_to_receivers(dep_dict, did)
                    await emit_log(
                        "info",
                        "deposit",
                        f"إيداع جديد (WS): {p.amount} {p.currency or 'YER'} · {dep_dict.get('wallet_display_name')}",
                        {"deposit_id": dep_id, "reference_number": p.reference_number},
                        branch_id=dep_dict.get("branch_id"),
                        device_id=did,
                    )
                    await ws.send_text(json.dumps({"event": "deposit_ack", "received": True, "status": "ok", "id": dep_id, "message_hash": mh}))
                else:
                    await ws.send_text(json.dumps({"event": "duplicate", "received": True, "status": "duplicate", "message_hash": mh}))
    except WebSocketDisconnect:
        device_hub.disconnect(ws)


@app.websocket("/ws/feed")
async def ws_feed(ws: WebSocket):
    await feed_hub.connect(ws)
    authed = False
    try:
        while True:
            msg = await ws.receive_text()
            if not authed:
                try:
                    d = json.loads(msg)
                except Exception:
                    continue
                sess = resolve_session_from_token(d.get("token", ""))
                if sess:
                    authed = True
                    did_cookie = (ws.cookies.get("device_id") or "").strip()
                    if did_cookie:
                        sess["device_ids"] = list(set(sess.get("device_ids") or []) | {did_cookie})
                    feed_hub.set_session(ws, sess)
                    await ws.send_text(json.dumps({"event": "auth_ok", "role": sess["role"]}))
                    continue
                await ws.close(code=4401)
                return
    except WebSocketDisconnect:
        feed_hub.disconnect(ws)


@app.websocket("/ws/logs")
async def ws_logs(ws: WebSocket):
    await log_hub.connect(ws)
    authed = False
    try:
        while True:
            msg = await ws.receive_text()
            if not authed:
                try:
                    d = json.loads(msg)
                except Exception:
                    continue
                sess = resolve_session_from_token(d.get("token", ""))
                if sess and sess.get("permissions", {}).get("can_view_logs", False):
                    authed = True
                    log_hub.set_session(ws, sess)
                    await ws.send_text(json.dumps({"event": "auth_ok", "role": sess["role"]}))
                    continue
                await ws.close(code=4401)
                return
    except WebSocketDisconnect:
        log_hub.disconnect(ws)


# ------------------------- Web UI -------------------------
@app.get("/", response_class=HTMLResponse)
async def viewer_index(request: Request):
    sess = get_session(request)
    if not sess or sess["role"] not in ("app_manager", "branch_manager", "admin", "viewer"):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "bad": request.query_params.get("bad"),
                "denied": request.query_params.get("denied"),
                "disabled": request.query_params.get("disabled"),
                "pending": request.query_params.get("pending"),
                "next": request.query_params.get("next", ""),
                "mode": request.query_params.get("mode", ""),
            },
        )
    identity = get_current_user_device_info(request, sess)
    return templates.TemplateResponse(
        request=request,
        name="view.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "role": sess["role"],
            "username": sess["username"],
            "full_name": sess["full_name"],
            "branch_id": sess.get("branch_id"),
            "branch_name": identity["branch_name"],
            "identity": identity,
            "permissions_json": json.dumps(sess["permissions"]),
            "today": today_str(),
        },
    )


@app.get("/view")
async def legacy_viewer_redirect():
    return RedirectResponse("/", status_code=302)


@app.get("/dashboard", response_class=HTMLResponse)
async def admin_dashboard(request: Request):
    guard = require_dashboard_page(request, next_path="/dashboard")
    if guard:
        return guard
    sess = get_session(request)
    tab = request.query_params.get("tab", "operations")
    identity = get_current_user_device_info(request, sess)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "admin_user": sess["username"],
            "user_id": sess["user_id"],
            "role": sess["role"],
            "branch_id": sess["branch_id"],
            "identity": identity,
            "permissions_json": json.dumps(sess["permissions"]),
            "today": today_str(),
            "initial_tab": tab,
        },
    )


@app.get("/dashboard/days", response_class=HTMLResponse)
async def admin_days_page(request: Request):
    guard = require_dashboard_page(request, next_path="/dashboard/days")
    if guard:
        return guard
    sess = get_session(request)
    identity = get_current_user_device_info(request, sess)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "admin_user": sess["username"],
            "user_id": sess["user_id"],
            "role": sess["role"],
            "branch_id": sess["branch_id"],
            "identity": identity,
            "permissions_json": json.dumps(sess["permissions"]),
            "today": today_str(),
            "initial_tab": "days",
        },
    )


if __name__ == "__main__":
    import uvicorn

    is_frozen = getattr(sys, "frozen", False)
    if is_frozen:
        uvicorn.run(app, host="0.0.0.0", port=8080, reload=False)
    else:
        uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=True)
