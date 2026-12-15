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
from datetime import datetime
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


# ------------------------- Database -------------------------
db_lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL;")


def deduplicate_existing_deposits():
    """Remove any historical duplicate rows before enforcing unique indexes."""
    # 1. Deduplicate by (wallet_name, reference_number, amount) keeping earliest id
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
    # 2. Deduplicate by (wallet_name, amount, raw_message) keeping earliest id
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
        db.execute("""CREATE TABLE IF NOT EXISTS deposits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_hash TEXT UNIQUE,
            device_id TEXT,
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

        cols = {r["name"] for r in db.execute("PRAGMA table_info(deposits)").fetchall()}
        if "device_id" not in cols:
            db.execute("ALTER TABLE deposits ADD COLUMN device_id TEXT DEFAULT ''")
        if "wallet_custom_name" not in cols:
            db.execute("ALTER TABLE deposits ADD COLUMN wallet_custom_name TEXT DEFAULT ''")

        deduplicate_existing_deposits()

        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_wallet_ref_amt ON deposits(wallet_name, reference_number, amount)")
        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_deposits_wallet_ref_amt
            ON deposits(LOWER(TRIM(COALESCE(wallet_name, ''))), TRIM(COALESCE(reference_number, '')), amount)
            WHERE TRIM(COALESCE(reference_number, '')) != ''
        """)
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_device_id ON deposits(device_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_received_at ON deposits(received_at)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_deposits_tx_time ON deposits(transaction_time)")

        db.execute("""CREATE TABLE IF NOT EXISTS devices(
            device_id TEXT PRIMARY KEY,
            app_id TEXT DEFAULT '',
            device_tag TEXT DEFAULT '',
            device_model TEXT DEFAULT '',
            android_version TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            notes TEXT DEFAULT '',
            last_seen_at TEXT,
            last_seen_millis INTEGER,
            requested_at TEXT,
            approved_at TEXT,
            created_at TEXT,
            updated_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS admin_commands(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT UNIQUE NOT NULL,
            device_id TEXT DEFAULT '',
            command TEXT NOT NULL DEFAULT 'fetch_deposits',
            from_timestamp INTEGER,
            to_timestamp INTEGER,
            wallets_json TEXT DEFAULT '["ALL"]',
            status TEXT NOT NULL DEFAULT 'pending',
            result_count INTEGER DEFAULT 0,
            inserted_count INTEGER DEFAULT 0,
            duplicate_count INTEGER DEFAULT 0,
            created_by TEXT DEFAULT 'admin',
            created_at TEXT,
            sent_at TEXT,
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
        db.commit()


init_db()

INSERT_SQL = """INSERT OR IGNORE INTO deposits
(message_hash, device_id, source_type, sender, wallet_name, wallet_custom_name, wallet_display_name,
 amount, currency, payer_name, reference_number, balance_after,
 transaction_time, timestamp_millis, raw_message, device_tag, received_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""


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


def enrich_deposit(d: dict[str, Any], wmap: Optional[dict[str, dict[str, str]]] = None, for_viewer: bool = False) -> dict[str, Any]:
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
    return d


# ------------------------- WebSocket Hubs -------------------------
class FeedHub:
    """Broadcast hub for web UI clients (/ws/feed) with role-aware sanitization."""

    def __init__(self):
        self.clients: dict[WebSocket, str] = {}

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.clients[ws] = ""

    def set_role(self, ws: WebSocket, role: str):
        if ws in self.clients:
            self.clients[ws] = role

    def disconnect(self, ws: WebSocket):
        self.clients.pop(ws, None)

    async def broadcast(self, data: dict, admin_only: bool = False):
        dead = []
        today = today_str()
        for ws, role in list(self.clients.items()):
            if not role:
                continue
            if admin_only and role != "admin":
                continue
            try:
                payload = data
                if role == "viewer" and data.get("event") == "new_deposit" and isinstance(data.get("deposit"), dict):
                    dep = data["deposit"]
                    eff_date = (dep.get("transaction_time") or dep.get("received_at") or "")[:10]
                    if eff_date and eff_date != today:
                        continue
                    dep_copy = dict(dep)
                    dep_copy["raw_message"] = None
                    dep_copy["device_tag"] = None
                    dep_copy["device_id"] = None
                    payload = {**data, "deposit": dep_copy}
                await ws.send_text(json.dumps(payload, ensure_ascii=False))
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

    async def push_command(self, cmd_payload: dict, target_device_id: str = "") -> int:
        sent_count = 0
        dead = []
        target = (target_device_id or "").strip()
        send_all = target in ("", "ALL")
        msg = json.dumps(cmd_payload, ensure_ascii=False)
        for ws, did in list(self.clients.items()):
            if send_all or (did and did == target):
                try:
                    await ws.send_text(msg)
                    sent_count += 1
                except Exception:
                    dead.append(ws)
        for ws in dead:
            self.clients.pop(ws, None)
        return sent_count


feed_hub = FeedHub()
device_hub = DeviceHub()


# ------------------------- Auth (signed cookie) -------------------------
def sign(msg: str) -> str:
    return hmac.new(SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest()[:32]


def make_token(role: str, days: int = 7) -> str:
    exp = int(time.time()) + days * 86400
    return f"{role}:{exp}:{sign(f'{role}:{exp}')}"


def read_token(request: Request) -> Optional[str]:
    t = request.cookies.get(COOKIE_NAME, "")
    parts = t.split(":")
    if len(parts) != 3:
        return None
    role, exp, sig = parts
    if sig != sign(f"{role}:{exp}"):
        return None
    try:
        if int(exp) < int(time.time()):
            return None
    except ValueError:
        return None
    return role


def require_role(request: Request, roles=("admin",), next_path: str = ""):
    role = read_token(request)
    if role not in roles:
        q = []
        if role is not None:
            q.append("denied=1")
        if next_path:
            q.append(f"next={next_path}")
        suffix = ("?" + "&".join(q)) if q else ""
        return RedirectResponse(f"/login{suffix}", status_code=303)
    return None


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


class DeviceStatusIn(BaseModel):
    status: str
    notes: Optional[str] = ""


class AdminCommandCreateIn(BaseModel):
    device_id: Optional[str] = "ALL"
    from_timestamp: Optional[int] = None
    to_timestamp: Optional[int] = None
    wallets: list[str] = ["ALL"]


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
def check_device_approved(device_id: Optional[str]) -> None:
    """Enforce that any identified device is currently approved."""
    did = (device_id or "").strip()
    if not did:
        return
    with db_lock:
        row = db.execute("SELECT status FROM devices WHERE device_id=?", (did,)).fetchone()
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


def touch_device_seen(
    device_id: Optional[str],
    device_tag: Optional[str] = None,
    device_model: Optional[str] = None,
    app_id: Optional[str] = None,
    android_version: Optional[str] = None,
    ts_millis: Optional[int] = None,
):
    did = (device_id or "").strip()
    if not did:
        return
    now = now_str()
    millis = ts_millis or now_millis()
    with db_lock:
        existing = db.execute("SELECT * FROM devices WHERE device_id=?", (did,)).fetchone()
        if not existing:
            db.execute(
                """INSERT INTO devices(
                    device_id, app_id, device_tag, device_model, android_version,
                    status, last_seen_at, last_seen_millis, created_at, updated_at
                ) VALUES (?,?,?,?,?,'pending',?,?,?,?)""",
                (
                    did,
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
                    app_id = COALESCE(NULLIF(?, ''), app_id),
                    device_tag = COALESCE(NULLIF(?, ''), device_tag),
                    device_model = COALESCE(NULLIF(?, ''), device_model),
                    android_version = COALESCE(NULLIF(?, ''), android_version),
                    last_seen_at = ?,
                    last_seen_millis = ?,
                    updated_at = ?
                WHERE device_id = ?""",
                (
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
    """Check all strict uniqueness keys and return matching deposit id if duplicate."""
    wallet = (p.wallet_name or "").strip()
    ref = (p.reference_number or "").strip()
    raw_msg = (p.raw_message or "").strip()
    payer = (p.payer_name or "").strip()
    tx_date = ((p.transaction_time or "")[:10] or today_str()).strip()

    # 1. Exact message_hash
    dup_hash = db.execute("SELECT id FROM deposits WHERE message_hash = ? LIMIT 1", (mh,)).fetchone()
    if dup_hash:
        return dup_hash["id"]

    # 2. Strict (wallet_name, reference_number, amount)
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

    # 3. Fallback when reference_number is empty: raw_message + wallet + amount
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

    # 4. Fallback for ref-less SMS vs notification: same wallet + amount + balance_after on same day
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

    # 5. Fallback for ref-less without balance: same wallet + amount + payer within 2 minutes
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


def store_deposit(p: DepositIn) -> tuple[bool, Optional[int], str]:
    wallet = (p.wallet_name or "").strip()
    ref = (p.reference_number or "").strip()
    mh = (p.message_hash or "").strip() or compute_deterministic_hash(p)

    with db_lock:
        existing_id = find_existing_deposit_id(p, mh)
        if existing_id is not None:
            return False, existing_id, mh

        try:
            cur = db.execute(
                INSERT_SQL,
                (
                    mh,
                    (p.device_id or "").strip(),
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
    touch_device_seen(p.device_id, device_tag=p.device_tag, ts_millis=p.timestamp_millis)
    return True, dep_id, mh


def store_command_fetched_item(request_id: str, p: DepositIn, mh: str, dep_id: Optional[int], is_new: bool):
    """Store a deposit returned for a specific admin fetch command in the separate command table."""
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
    return d


async def process_admin_fetch_response(data: dict) -> dict[str, Any]:
    req_id = (data.get("request_id") or "").strip()
    parent_device_id = (data.get("device_id") or "").strip()
    parent_device_tag = (data.get("device_tag") or "").strip()
    touch_device_seen(parent_device_id, device_tag=parent_device_tag, ts_millis=data.get("timestamp_millis"))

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
        if is_new and dep_id is not None:
            inserted += 1
            with db_lock:
                row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
            if row:
                dep_dict = enrich_deposit(row_to_dict(row), wmap)
                await feed_hub.broadcast({"event": "new_deposit", "deposit": dep_dict})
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
                   ORDER BY COALESCE(NULLIF(transaction_time, ''), created_at) DESC, id DESC""",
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
    return " AND ".join(where), params


# ------------------------- Auth Pages -------------------------
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "bad": request.query_params.get("bad"),
            "denied": request.query_params.get("denied"),
            "next": request.query_params.get("next", ""),
            "mode": request.query_params.get("mode", ""),
        },
    )


@app.post("/login")
async def do_login(
    request: Request,
    mode: str = Form("admin"),
    username: str = Form(""),
    password: str = Form(""),
    next_url: str = Form("", alias="next"),
):
    uname = username.strip()
    login_mode = (mode or "").strip().lower()
    role = None

    if login_mode == "viewer":
        if password == VIEWER_PASS:
            role = "viewer"
    elif login_mode == "admin":
        # Admin requires BOTH exact username and password
        if uname == ADMIN_USER and password == ADMIN_PASS:
            role = "admin"
    else:
        if uname == ADMIN_USER and password == ADMIN_PASS:
            role = "admin"
        elif password == VIEWER_PASS and uname != ADMIN_USER:
            role = "viewer"

    if not role:
        q = ["bad=1"]
        if login_mode in ("admin", "viewer"):
            q.append(f"mode={login_mode}")
        if next_url:
            q.append(f"next={next_url}")
        return RedirectResponse("/login?" + "&".join(q), status_code=303)

    if role == "admin":
        target = safe_next_url(next_url, "/dashboard")
    else:
        target = "/"

    resp = RedirectResponse(target, status_code=303)
    resp.set_cookie(COOKIE_NAME, make_token(role), max_age=7 * 86400, httponly=True, samesite="lax")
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


@app.post("/api/device/authorize")
async def device_authorize(data: dict, authorization: Optional[str] = Header(None)):
    check_auth(authorization)
    event = (data.get("event") or "device_auth_check").strip()
    device_id = (data.get("device_id") or "").strip()
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required")

    app_id = (data.get("app_id") or "").strip()
    device_tag = (data.get("device_tag") or "").strip()
    device_model = (data.get("device_model") or "").strip()
    android_version = str(data.get("android_version") or "").strip()
    ts_millis = data.get("timestamp_millis") or now_millis()
    now = now_str()

    if event == "access_request":
        with db_lock:
            existing = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
            if not existing:
                db.execute(
                    """INSERT INTO devices(
                        device_id, app_id, device_tag, device_model, android_version,
                        status, last_seen_at, last_seen_millis, requested_at, created_at, updated_at
                    ) VALUES (?,?,?,?,?,'pending',?,?,?,?,?)""",
                    (device_id, app_id, device_tag, device_model, android_version, now, ts_millis, now, now, now),
                )
            else:
                new_status = "approved" if existing["status"] == "approved" else "pending"
                db.execute(
                    """UPDATE devices SET
                        app_id = COALESCE(NULLIF(?, ''), app_id),
                        device_tag = COALESCE(NULLIF(?, ''), device_tag),
                        device_model = COALESCE(NULLIF(?, ''), device_model),
                        android_version = COALESCE(NULLIF(?, ''), android_version),
                        status = ?,
                        last_seen_at = ?,
                        last_seen_millis = ?,
                        requested_at = ?,
                        updated_at = ?
                    WHERE device_id = ?""",
                    (app_id, device_tag, device_model, android_version, new_status, now, ts_millis, now, now, device_id),
                )
            db.commit()
            dev_row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()

        dev_dict = row_to_dict(dev_row) if dev_row else {"device_id": device_id}
        await feed_hub.broadcast({"event": "device_access_request", "device": dev_dict}, admin_only=True)
        is_approved = dev_dict.get("status") == "approved"
        return {
            "success": True,
            "authorized": is_approved,
            "status": dev_dict.get("status", "pending"),
            "message": "الجهاز مخوّل للعمل" if is_approved else "تم استلام طلب الوصول بنجاح، سيتم مراجعته من الإدارة",
        }

    if event == "device_auth_check":
        touch_device_seen(
            device_id,
            device_tag=device_tag,
            device_model=device_model,
            app_id=app_id,
            android_version=android_version,
            ts_millis=ts_millis,
        )
        with db_lock:
            dev_row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        dev_dict = row_to_dict(dev_row) if dev_row else {"device_id": device_id, "status": "pending"}
        status = dev_dict.get("status", "pending")
        await feed_hub.broadcast({"event": "device_updated", "device": dev_dict}, admin_only=True)

        if status == "approved":
            return {"authorized": True, "status": "approved", "message": "الجهاز مخوّل للعمل"}
        if status == "rejected":
            return {"authorized": False, "status": "rejected", "message": "تم رفض أو إيقاف صلاحية هذا الجهاز من الإدارة"}
        return {"authorized": False, "status": "pending", "message": "الجهاز بانتظار موافقة المزود"}

    raise HTTPException(status_code=400, detail="Unknown device authorize event")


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
    check_device_approved(p.device_id)
    is_new, dep_id, mh = store_deposit(p)
    if not is_new:
        return JSONResponse(
            status_code=200,
            content={"received": True, "status": "duplicate", "duplicate": True, "message_hash": mh},
        )

    with db_lock:
        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
    dep_dict = enrich_deposit(row_to_dict(row))
    await feed_hub.broadcast({"event": "new_deposit", "deposit": dep_dict})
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
    check_device_approved(did)
    if did:
        touch_device_seen(did)
    with db_lock:
        rows = db.execute(
            """SELECT * FROM admin_commands
               WHERE status IN ('pending', 'sent')
                 AND (device_id = ? OR device_id IS NULL OR device_id = '' OR device_id = 'ALL')
               ORDER BY id ASC""",
            (did,),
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
@app.get("/api/deposits")
async def list_deposits(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    currency: Optional[str] = Query(None),
    sort: str = Query("received_at"),
    order: str = Query("desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    role: str = Query(""),
):
    session_role = read_token(request)
    if not session_role and role != "internal":
        raise HTTPException(status_code=401, detail="Login required")

    is_viewer = session_role == "viewer"
    if is_viewer:
        # Viewer sees ONLY today's deposits (no historical range access)
        tday = today_str()
        date_from = tday
        date_to = tday

    allowed_sort = {"received_at", "amount", "transaction_time", "wallet_name", "sender", "payer_name", "id"}
    sort = sort if sort in allowed_sort else "received_at"
    order = "ASC" if order.lower() == "asc" else "DESC"

    cond, params = build_deposits_filter(search, wallet, date_from, date_to, currency)
    with db_lock:
        total = db.execute(f"SELECT COUNT(*) c FROM deposits WHERE {cond}", params).fetchone()["c"]
        rows = db.execute(
            f"SELECT * FROM deposits WHERE {cond} ORDER BY {sort} {order}, id {order} LIMIT ? OFFSET ?",
            params + [limit, (page - 1) * limit],
        ).fetchall()

    wmap = get_wallet_map()
    items = [enrich_deposit(row_to_dict(r), wmap, for_viewer=is_viewer) for r in rows]
    return {"total": total, "page": page, "limit": limit, "items": items, "today": today_str()}


@app.get("/api/deposits/{dep_id}")
async def deposit_detail(request: Request, dep_id: int):
    session_role = read_token(request)
    if not session_role:
        raise HTTPException(status_code=401, detail="Login required")
    with db_lock:
        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    return enrich_deposit(row_to_dict(row), for_viewer=(session_role == "viewer"))


@app.get("/api/stats")
async def stats(request: Request, date: Optional[str] = Query(None)):
    session_role = read_token(request)
    if not session_role:
        raise HTTPException(status_code=401, detail="Login required")
    today = today_str()
    filter_date = today if session_role == "viewer" else ((date or "").strip()[:10] if date else "")

    with db_lock:
        def one(sql, *args):
            r = db.execute(sql, args).fetchone()
            return r["c"] if r else 0

        t_count = one(f"SELECT COUNT(*) c FROM deposits WHERE {EFFECTIVE_DATE_EXPR} = ?", today)
        t_sum = one(f"SELECT COALESCE(SUM(amount),0) c FROM deposits WHERE {EFFECTIVE_DATE_EXPR} = ?", today)
        a_count = one("SELECT COUNT(*) c FROM deposits")
        a_sum = one("SELECT COALESCE(SUM(amount),0) c FROM deposits")

        if filter_date:
            raw_wallets = db.execute(
                f"""SELECT wallet_name, MAX(wallet_custom_name) wallet_custom_name,
                           MAX(wallet_display_name) wallet_display_name,
                           COUNT(*) cnt, COALESCE(SUM(amount),0) total
                    FROM deposits
                    WHERE {EFFECTIVE_DATE_EXPR} = ?
                    GROUP BY wallet_name ORDER BY total DESC""",
                (filter_date,),
            ).fetchall()
        else:
            raw_wallets = db.execute(
                """SELECT wallet_name, MAX(wallet_custom_name) wallet_custom_name,
                          MAX(wallet_display_name) wallet_display_name,
                          COUNT(*) cnt, COALESCE(SUM(amount),0) total
                   FROM deposits GROUP BY wallet_name ORDER BY total DESC"""
            ).fetchall()

        pending_devices = one("SELECT COUNT(*) c FROM devices WHERE status = 'pending'")
        pending_commands = one("SELECT COUNT(*) c FROM admin_commands WHERE status IN ('pending', 'sent')")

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
        by_wallet.append(d)

    if session_role == "viewer":
        return {
            "today": today,
            "today_count": t_count,
            "today_sum": t_sum,
            "all_count": t_count,
            "all_sum": t_sum,
            "by_wallet": by_wallet,
            "server_time": now_str(),
        }

    return {
        "today": today,
        "today_count": t_count,
        "today_sum": t_sum,
        "all_count": a_count,
        "all_sum": a_sum,
        "by_wallet": by_wallet,
        "pending_devices": pending_devices,
        "pending_commands": pending_commands,
        "connected_devices": len(device_hub.connected_device_ids()),
        "server_time": now_str(),
    }


@app.get("/api/reports/wallets")
async def wallet_matrix_report(
    request: Request,
    search: Optional[str] = Query(None),
    wallet: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    currency: Optional[str] = Query(None),
):
    session_role = read_token(request)
    if not session_role:
        raise HTTPException(status_code=401, detail="Login required")

    if session_role == "viewer":
        tday = today_str()
        date_from = tday
        date_to = tday

    cond, params = build_deposits_filter(search, wallet, date_from, date_to, currency)
    with db_lock:
        rows = db.execute(
            f"""SELECT id, wallet_name, wallet_custom_name, wallet_display_name,
                       amount, currency, payer_name, reference_number,
                       transaction_time, received_at
                FROM deposits
                WHERE {cond}
                ORDER BY COALESCE(NULLIF(transaction_time, ''), received_at) DESC, id DESC""",
            params,
        ).fetchall()

    wmap = get_wallet_map()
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

    return {
        "wallets": ordered_cols,
        "max_rows": max_rows,
        "grand_total": grand_total,
        "grand_count": grand_count,
        "generated_at": now_str(),
    }


# ------------------------- Admin-Only Management APIs -------------------------
def require_admin_api(request: Request):
    if read_token(request) != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")


@app.get("/api/admin/days")
async def admin_list_days(request: Request):
    require_admin_api(request)
    with db_lock:
        day_rows = db.execute(
            f"""SELECT {EFFECTIVE_DATE_EXPR} AS day_date,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(amount), 0) AS total
                FROM deposits
                WHERE {EFFECTIVE_DATE_EXPR} != ''
                GROUP BY day_date
                ORDER BY day_date DESC"""
        ).fetchall()
        wallet_rows = db.execute(
            f"""SELECT {EFFECTIVE_DATE_EXPR} AS day_date,
                       wallet_name,
                       MAX(wallet_custom_name) AS wallet_custom_name,
                       MAX(wallet_display_name) AS wallet_display_name,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(amount), 0) AS total
                FROM deposits
                WHERE {EFFECTIVE_DATE_EXPR} != ''
                GROUP BY day_date, wallet_name
                ORDER BY total DESC"""
        ).fetchall()

    wmap = get_wallet_map()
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
            "count": wr["cnt"],
            "total": wr["total"],
        })

    today = today_str()
    days = []
    for r in day_rows:
        d_date = r["day_date"]
        days.append({
            "date": d_date,
            "day_name": arabic_day_name(d_date),
            "is_today": d_date == today,
            "count": r["cnt"],
            "total": r["total"],
            "wallets": by_day_wallets.get(d_date, []),
        })
    return {"days": days, "today": today}


@app.get("/api/admin/devices")
async def admin_list_devices(request: Request):
    require_admin_api(request)
    connected = device_hub.connected_device_ids()
    with db_lock:
        rows = db.execute("SELECT * FROM devices ORDER BY updated_at DESC, created_at DESC").fetchall()
    items = []
    for r in rows:
        d = row_to_dict(r)
        d["online"] = d["device_id"] in connected
        items.append(d)
    return {"items": items}


@app.post("/api/admin/devices/{device_id}/status")
async def admin_update_device_status(request: Request, device_id: str, body: DeviceStatusIn):
    require_admin_api(request)
    status = body.status.strip().lower()
    if status not in ("approved", "rejected", "pending"):
        raise HTTPException(status_code=400, detail="Invalid status")
    now = now_str()
    with db_lock:
        row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        approved_at = now if status == "approved" else row["approved_at"]
        db.execute(
            "UPDATE devices SET status=?, notes=?, approved_at=?, updated_at=? WHERE device_id=?",
            (status, (body.notes or "").strip(), approved_at, now, device_id),
        )
        db.commit()
        updated = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
    if status != "approved":
        await device_hub.disconnect_device(device_id, "تم إلغاء تخويل هذا الجهاز من الإدارة")
    dev_dict = row_to_dict(updated)
    await feed_hub.broadcast({"event": "device_updated", "device": dev_dict}, admin_only=True)
    return {"ok": True, "device": dev_dict}


@app.delete("/api/admin/devices/{device_id}")
async def admin_delete_device(request: Request, device_id: str):
    require_admin_api(request)
    # 1. Always revoke authorization first before deleting
    with db_lock:
        row = db.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if row and row["status"] == "approved":
            db.execute(
                "UPDATE devices SET status='rejected', updated_at=? WHERE device_id=?",
                (now_str(), device_id),
            )
            db.commit()
    await device_hub.disconnect_device(device_id, "تم إلغاء تخويل الجهاز وحذفه من الإدارة")
    # 2. Now delete the device record
    with db_lock:
        db.execute("DELETE FROM devices WHERE device_id=?", (device_id,))
        db.commit()
    await feed_hub.broadcast({"event": "device_deleted", "device_id": device_id}, admin_only=True)
    return {"ok": True, "revoked_then_deleted": True}


@app.get("/api/admin/commands/history")
async def admin_commands_history(request: Request):
    require_admin_api(request)
    with db_lock:
        rows = db.execute("SELECT * FROM admin_commands ORDER BY id DESC LIMIT 100").fetchall()
    return {"items": [command_row_to_admin_dict(r) for r in rows]}


@app.get("/api/admin/commands/{request_id}/deposits")
async def admin_command_fetched_deposits(request: Request, request_id: str):
    require_admin_api(request)
    with db_lock:
        cmd_row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (request_id,)).fetchone()
        if not cmd_row:
            raise HTTPException(status_code=404, detail="Command not found")
        rows = db.execute(
            """SELECT * FROM admin_command_deposits
               WHERE request_id = ?
               ORDER BY COALESCE(NULLIF(transaction_time, ''), created_at) DESC, id DESC""",
            (request_id,),
        ).fetchall()
    wmap = get_wallet_map()
    items = [enrich_deposit(row_to_dict(r), wmap) for r in rows]
    total_sum = sum(float(it.get("amount") or 0.0) for it in items)
    return {
        "command": command_row_to_admin_dict(cmd_row),
        "items": items,
        "count": len(items),
        "total_sum": total_sum,
    }


@app.post("/api/admin/commands")
async def admin_create_command(request: Request, body: AdminCommandCreateIn):
    require_admin_api(request)
    req_id = f"cmd_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}"
    target_device = (body.device_id or "ALL").strip() or "ALL"
    wallets = [w.strip() for w in (body.wallets or ["ALL"]) if w and w.strip()]
    if not wallets:
        wallets = ["ALL"]
    now = now_str()

    with db_lock:
        db.execute(
            """INSERT INTO admin_commands(
                request_id, device_id, command, from_timestamp, to_timestamp,
                wallets_json, status, created_by, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                req_id,
                target_device,
                "fetch_deposits",
                body.from_timestamp,
                body.to_timestamp,
                json.dumps(wallets, ensure_ascii=False),
                "pending",
                ADMIN_USER,
                now,
            ),
        )
        db.commit()
        row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()

    ws_payload = command_row_to_payload(row)
    pushed = await device_hub.push_command(ws_payload, target_device_id=target_device)
    if pushed > 0:
        with db_lock:
            db.execute(
                "UPDATE admin_commands SET status='sent', sent_at=? WHERE request_id=?",
                (now_str(), req_id),
            )
            db.commit()
            row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (req_id,)).fetchone()

    cmd_dict = command_row_to_admin_dict(row)
    await feed_hub.broadcast({"event": "admin_command_updated", "command": cmd_dict}, admin_only=True)
    return {"ok": True, "pushed_ws": pushed, "command": cmd_dict}


@app.post("/api/admin/commands/{request_id}/cancel")
async def admin_cancel_command(request: Request, request_id: str):
    require_admin_api(request)
    with db_lock:
        db.execute("UPDATE admin_commands SET status='cancelled' WHERE request_id=?", (request_id,))
        db.commit()
        row = db.execute("SELECT * FROM admin_commands WHERE request_id=?", (request_id,)).fetchone()
    if row:
        await feed_hub.broadcast(
            {"event": "admin_command_updated", "command": command_row_to_admin_dict(row)},
            admin_only=True,
        )
    return {"ok": True}


@app.delete("/api/admin/commands/{request_id}")
async def admin_delete_command(request: Request, request_id: str):
    require_admin_api(request)
    with db_lock:
        db.execute("DELETE FROM admin_command_deposits WHERE request_id=?", (request_id,))
        db.execute("DELETE FROM admin_commands WHERE request_id=?", (request_id,))
        db.commit()
    return {"ok": True}


@app.get("/api/admin/wallets")
async def admin_list_wallets(request: Request):
    require_admin_api(request)
    with db_lock:
        aliases = db.execute("SELECT wallet_name, custom_name, color, updated_at FROM wallet_aliases").fetchall()
        stats_rows = db.execute(
            """SELECT wallet_name, MAX(wallet_custom_name) app_custom_name,
                      COUNT(*) cnt, COALESCE(SUM(amount), 0) total
               FROM deposits GROUP BY wallet_name"""
        ).fetchall()

    merged: dict[str, dict[str, Any]] = {}
    for a in aliases:
        w = a["wallet_name"]
        merged[w] = {
            "wallet_name": w,
            "custom_name": a["custom_name"] or "",
            "app_custom_name": "",
            "color": a["color"] or DEFAULT_WALLETS.get(w, {}).get("color") or "#64748b",
            "count": 0,
            "total": 0.0,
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
                "count": s["cnt"],
                "total": s["total"],
                "updated_at": "",
            }
        else:
            merged[w]["app_custom_name"] = s["app_custom_name"] or ""
            merged[w]["count"] = s["cnt"]
            merged[w]["total"] = s["total"]

    return {"items": sorted(merged.values(), key=lambda x: (x["count"], x["wallet_name"]), reverse=True)}


@app.post("/api/admin/wallets")
async def admin_save_wallet(request: Request, body: WalletAliasIn):
    require_admin_api(request)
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
    await feed_hub.broadcast({"event": "wallets_updated"})
    return {"ok": True, "wallet_name": w_name, "custom_name": custom, "color": color}


@app.delete("/api/admin/wallets/{wallet_name}")
async def admin_delete_wallet(request: Request, wallet_name: str):
    require_admin_api(request)
    with db_lock:
        db.execute("DELETE FROM wallet_aliases WHERE wallet_name=?", (wallet_name,))
        db.commit()
    await feed_hub.broadcast({"event": "wallets_updated"})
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
            if did:
                try:
                    check_device_approved(did)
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
                p = DepositIn(**data)
                is_new, dep_id, mh = store_deposit(p)
                if is_new and dep_id is not None:
                    with db_lock:
                        row = db.execute("SELECT * FROM deposits WHERE id=?", (dep_id,)).fetchone()
                    dep_dict = enrich_deposit(row_to_dict(row))
                    await feed_hub.broadcast({"event": "new_deposit", "deposit": dep_dict})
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
                t = d.get("token", "")
                parts = t.split(":")
                if len(parts) == 3 and parts[2] == sign(f"{parts[0]}:{parts[1]}"):
                    try:
                        if int(parts[1]) > int(time.time()):
                            authed = True
                            feed_hub.set_role(ws, parts[0])
                            await ws.send_text(json.dumps({"event": "auth_ok", "role": parts[0]}))
                            continue
                    except ValueError:
                        pass
                await ws.close(code=4401)
                return
    except WebSocketDisconnect:
        feed_hub.disconnect(ws)


# ------------------------- Web UI -------------------------
@app.get("/", response_class=HTMLResponse)
async def viewer_index(request: Request):
    role = read_token(request)
    if role not in ("admin", "viewer"):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "bad": request.query_params.get("bad"),
                "denied": request.query_params.get("denied"),
                "next": request.query_params.get("next", ""),
                "mode": request.query_params.get("mode", ""),
            },
        )
    return templates.TemplateResponse(
        request=request,
        name="view.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "role": role,
            "today": today_str(),
        },
    )


@app.get("/view")
async def legacy_viewer_redirect():
    return RedirectResponse("/", status_code=302)


@app.get("/dashboard", response_class=HTMLResponse)
async def admin_dashboard(request: Request):
    guard = require_role(request, ("admin",), next_path="/dashboard")
    if guard:
        return guard
    tab = request.query_params.get("tab", "operations")
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "admin_user": ADMIN_USER,
            "today": today_str(),
            "initial_tab": tab,
        },
    )


@app.get("/dashboard/days", response_class=HTMLResponse)
async def admin_days_page(request: Request):
    guard = require_role(request, ("admin",), next_path="/dashboard/days")
    if guard:
        return guard
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "token": request.cookies.get(COOKIE_NAME, ""),
            "admin_user": ADMIN_USER,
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
