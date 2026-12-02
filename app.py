import base64
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, Response, abort, jsonify, redirect, request, send_from_directory, session
from flask_socketio import SocketIO, disconnect, emit
from werkzeug.utils import secure_filename

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secret_link")

app = Flask(__name__)

# Render Environment Variables में SECRET_KEY, ENCRYPTION_KEY, APP_PASSWORD, ADMIN_PASSWORD सेट करें।
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.secret_key = SECRET_KEY


def _build_fernet():
    raw_key = (os.environ.get("ENCRYPTION_KEY") or "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:
            digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
    digest = hashlib.sha256(f"db-enc:{SECRET_KEY}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


cipher = _build_fernet()

app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_NAME"] = "__Host-secret_session" if os.environ.get("RENDER") else "secret_session"
if os.environ.get("FLASK_ENV") == "production" or os.environ.get("RENDER"):
    app.config["SESSION_COOKIE_SECURE"] = True

DEFAULT_USER_PASSWORD = os.environ.get("APP_PASSWORD") or secrets.token_urlsafe(14)
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME") or "Admin"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(16)

CUSTOM_USER_PASSWORDS = {}
if os.environ.get("CUSTOM_USERS_JSON"):
    try:
        parsed_users = json.loads(os.environ["CUSTOM_USERS_JSON"])
        if isinstance(parsed_users, dict):
            CUSTOM_USER_PASSWORDS = {
                str(k): str(v) for k, v in parsed_users.items() if isinstance(k, str) and v is not None
            }
    except Exception as exc:
        logger.warning("Invalid CUSTOM_USERS_JSON ignored: %s", exc)
        CUSTOM_USER_PASSWORDS = {}

DB_FILE = os.environ.get("DB_FILE") or "secret_link.db"
UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER") or "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_IMAGE_EXTS = {"png", "jpg", "jpeg", "gif", "webp"}
ALLOWED_VIDEO_EXTS = {"mp4", "webm", "ogg", "mov"}

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 180
MAX_MESSAGE_LEN = 2000

ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN") or "*"
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=ALLOWED_ORIGIN)

online_users = {}
socket_rate_tracker = {}
chat_locked = False


def encrypt_text(plain: str) -> str:
    if plain is None:
        plain = ""
    token = cipher.encrypt(str(plain).encode("utf-8")).decode("utf-8")
    return f"enc:{token}"


def decrypt_text(stored: str) -> str:
    if not stored:
        return ""
    if not str(stored).startswith("enc:"):
        return str(stored)
    try:
        return cipher.decrypt(str(stored)[4:].encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return "[Encrypted Data - Key Mismatch]"
    except Exception:
        return ""


@app.after_request
def apply_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.socket.io; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' blob: data:; "
        "media-src 'self' blob:; "
        "connect-src 'self' ws: wss: https://cdn.socket.io; "
        "frame-ancestors 'none'; "
        "base-uri 'self';"
    )
    return resp


@app.errorhandler(500)
def handle_500(err):
    logger.exception("Unhandled 500 error: %s", err)
    if request.path.startswith("/upload") or request.path.startswith("/export"):
        return jsonify({"ok": False, "error": "Server error occurred"}), 500
    return render_login_page("Server mein temporary error aayi hai. Kripya page refresh karke dobara try karein."), 500


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token(submitted: str) -> bool:
    expected = session.get("csrf_token") or ""
    if not expected or not submitted:
        return False
    return hmac.compare_digest(expected, submitted)


def detect_real_media_kind(file_storage, ext: str):
    head = file_storage.stream.read(32)
    file_storage.stream.seek(0)
    if not head:
        return None

    if ext in ALLOWED_IMAGE_EXTS:
        if ext == "png" and head.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image"
        if ext in {"jpg", "jpeg"} and head.startswith(b"\xff\xd8\xff"):
            return "image"
        if ext == "gif" and (head.startswith(b"GIF87a") or head.startswith(b"GIF89a")):
            return "image"
        if ext == "webp" and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            return "image"
        return None

    if ext in ALLOWED_VIDEO_EXTS:
        if ext in {"mp4", "mov"} and len(head) >= 8 and head[4:8] == b"ftyp":
            return "video"
        if ext == "webm" and head.startswith(b"\x1a\x45\xdf\xa3"):
            return "video"
        if ext == "ogg" and head.startswith(b"OggS"):
            return "video"
        return None

    return None


def now_str():
    return datetime.now().strftime("%I:%M %p").lower()


def get_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS state_kv (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS link_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL,
            by_user TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            msg_type TEXT NOT NULL,
            sender TEXT,
            color TEXT,
            text TEXT NOT NULL,
            media_url TEXT,
            media_kind TEXT,
            time_str TEXT NOT NULL,
            edited INTEGER NOT NULL DEFAULT 0,
            reactions_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            lock_key TEXT PRIMARY KEY,
            fail_count INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0
        )
    """)
    cols = {r["name"] for r in cur.execute("PRAGMA table_info(messages)").fetchall()}
    if "media_url" not in cols:
        cur.execute("ALTER TABLE messages ADD COLUMN media_url TEXT")
    if "media_kind" not in cols:
        cur.execute("ALTER TABLE messages ADD COLUMN media_kind TEXT")

    cur.execute("INSERT OR IGNORE INTO state_kv (k, v) VALUES ('secret_link', '')")
    conn.commit()
    conn.close()


try:
    init_db()
except Exception as exc:
    logger.exception("Database init failed: %s", exc)


def get_kv(key, default=""):
    conn = get_db()
    row = conn.execute("SELECT v FROM state_kv WHERE k = ?", (key,)).fetchone()
    conn.close()
    if not row or not row["v"]:
        return default
    return decrypt_text(row["v"])


def set_kv(key, val):
    enc_val = encrypt_text(str(val)) if val else ""
    conn = get_db()
    conn.execute(
        "INSERT INTO state_kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        (key, enc_val),
    )
    conn.commit()
    conn.close()


def get_secret_link():
    return get_kv("secret_link", "")


def add_link_history(value, by_user):
    conn = get_db()
    conn.execute(
        "INSERT INTO link_history (value, by_user, created_at) VALUES (?, ?, ?)",
        (encrypt_text(value), by_user, now_str()),
    )
    conn.execute("""
        DELETE FROM link_history
        WHERE id NOT IN (SELECT id FROM link_history ORDER BY id DESC LIMIT 15)
    """)
    conn.commit()
    conn.close()


def fetch_link_history():
    conn = get_db()
    rows = conn.execute(
        "SELECT value, by_user, created_at FROM link_history ORDER BY id DESC LIMIT 15"
    ).fetchall()
    conn.close()
    return [
        {"value": decrypt_text(r["value"]), "by": r["by_user"], "time": r["created_at"]}
        for r in rows
    ]


def row_to_message(r):
    try:
        reactions = json.loads(r["reactions_json"] or "{}")
    except Exception:
        reactions = {}
    return {
        "id": r["id"],
        "type": r["msg_type"],
        "sender": r["sender"],
        "color": r["color"],
        "text": decrypt_text(r["text"]),
        "media_url": r["media_url"],
        "media_kind": r["media_kind"],
        "time": r["time_str"],
        "edited": bool(r["edited"]),
        "reactions": reactions,
    }


def fetch_messages(limit=150):
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, msg_type, sender, color, text, media_url, media_kind, time_str, edited, reactions_json
        FROM (SELECT * FROM messages ORDER BY id DESC LIMIT ?)
        ORDER BY id ASC
        """,
        (limit,),
    ).fetchall()
    conn.close()
    return [row_to_message(r) for r in rows]


def insert_message(msg_type, text, sender=None, color=None, media_url=None, media_kind=None):
    t_str = now_str()
    enc_text = encrypt_text(text) if text else ""
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO messages (msg_type, sender, color, text, media_url, media_kind, time_str, edited, reactions_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, '{}')
        """,
        (msg_type, sender, color, enc_text, media_url, media_kind, t_str),
    )
    msg_id = cur.lastrowid
    conn.commit()
    conn.close()
    return {
        "id": msg_id,
        "type": msg_type,
        "sender": sender,
        "color": color,
        "text": text or "",
        "media_url": media_url,
        "media_kind": media_kind,
        "time": t_str,
        "edited": False,
        "reactions": {},
    }


def delete_media_file_if_exists(media_url):
    if not media_url or not media_url.startswith("/uploads/"):
        return
    fname = os.path.basename(media_url)
    fpath = os.path.join(UPLOAD_FOLDER, fname)
    if os.path.isfile(fpath):
        try:
            os.remove(fpath)
        except Exception:
            pass


def push_system_message(text):
    item = insert_message("system", text)
    socketio.emit("new_message", item)


def color_for_user(username):
    palette = [
        "#b91c1c", "#0369a1", "#15803d", "#7e22ce",
        "#c2410c", "#0f766e", "#be185d", "#4338ca",
    ]
    digest = hashlib.sha256((username or "user").encode("utf-8")).hexdigest()
    return palette[int(digest, 16) % len(palette)]


def active_password_for(username, role):
    if role == "admin" or username == ADMIN_USERNAME:
        return ADMIN_PASSWORD
    return CUSTOM_USER_PASSWORDS.get(username, DEFAULT_USER_PASSWORD)


def password_signature(username, role):
    secret = active_password_for(username, role)
    raw = f"{role}:{username}:{secret}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def current_username():
    return session.get("username")


def current_role():
    return session.get("role", "user")


def force_logout_current_session(reason="Session samapt ho gaya hai, dobara login karein."):
    username = session.get("username")
    if username and username in online_users:
        online_users.pop(username, None)
        push_system_message(f"{username} ka session logout ho gaya.")
        socketio.emit("online_users_updated", {"online_users": serialize_online_users()})
    session.clear()
    socketio.emit("force_logout", {"reason": reason})


def is_logged_in():
    if not (session.get("logged_in") and current_username()):
        return False
    uname = current_username()
    role = current_role()
    saved_sig = session.get("pwd_sig") or ""
    expected_sig = password_signature(uname, role)
    if not hmac.compare_digest(saved_sig, expected_sig):
        force_logout_current_session("Password badal gaya hai. Kripya naye password se login karein.")
        return False
    return True


def is_admin():
    return is_logged_in() and current_role() == "admin"


def authenticate_user(username, password):
    if not username or not password:
        return None
    if len(username) > 40 or len(password) > 128:
        return None
    if hmac.compare_digest(username, ADMIN_USERNAME):
        return "admin" if hmac.compare_digest(password, ADMIN_PASSWORD) else None
    expected_pass = CUSTOM_USER_PASSWORDS.get(username, DEFAULT_USER_PASSWORD)
    return "user" if hmac.compare_digest(password, expected_pass) else None


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def check_lockout(key):
    conn = get_db()
    row = conn.execute(
        "SELECT fail_count, locked_until FROM login_attempts WHERE lock_key = ?",
        (key,),
    ).fetchone()
    if not row:
        conn.close()
        return 0
    locked_until = float(row["locked_until"] or 0)
    rem = int(locked_until - time.time())
    if rem > 0:
        conn.close()
        return rem
    if locked_until > 0:
        conn.execute("DELETE FROM login_attempts WHERE lock_key = ?", (key,))
        conn.commit()
    conn.close()
    return 0


def record_failed_login(key):
    conn = get_db()
    row = conn.execute(
        "SELECT fail_count, locked_until FROM login_attempts WHERE lock_key = ?",
        (key,),
    ).fetchone()
    count = (row["fail_count"] if row else 0) + 1
    locked_until = 0.0
    if count >= MAX_FAILED_ATTEMPTS:
        locked_until = time.time() + LOCKOUT_SECONDS
        count = 0
    conn.execute(
        """
        INSERT INTO login_attempts (lock_key, fail_count, locked_until)
        VALUES (?, ?, ?)
        ON CONFLICT(lock_key) DO UPDATE SET
            fail_count = excluded.fail_count,
            locked_until = excluded.locked_until
        """,
        (key, count, locked_until),
    )
    conn.commit()
    conn.close()


def clear_failed_login(key):
    conn = get_db()
    conn.execute("DELETE FROM login_attempts WHERE lock_key = ?", (key,))
    conn.commit()
    conn.close()


def is_socket_rate_limited(sid, min_interval=0.25):
    now = time.time()
    last = socket_rate_tracker.get(sid, 0.0)
    if now - last < min_interval:
        return True
    socket_rate_tracker[sid] = now
    return False


def serialize_online_users():
    return [
        {
            "username": uname,
            "login_time": info["login_time"],
            "role": info["role"],
            "color": color_for_user(uname),
        }
        for uname, info in online_users.items()
    ]


def broadcast_online_users():
    socketio.emit("online_users_updated", {"online_users": serialize_online_users()})


def render_login_page(error_msg=""):
    csrf = get_csrf_token()
    err_html = f'<div class="err">{error_msg}</div>' if error_msg else ""
    return f"""
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Secure Login - My Secret Link</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; max-width: 420px; margin: 50px auto; padding: 20px; background: #efeae2; }}
    .card {{ background: #fff; border-radius: 14px; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }}
    label {{ display: block; margin-top: 8px; font-weight: bold; color: #111b21; }}
    input, button {{ width: 100%; padding: 11px; margin: 6px 0 12px 0; box-sizing: border-box; border-radius: 10px; border: 1px solid #d1d7db; font-size: 15px; }}
    button {{ cursor: pointer; font-weight: bold; background: #008069; color: #fff; border: none; }}
    .hint {{ background: #f0f2f5; padding: 10px; border-radius: 10px; font-size: 0.85em; color: #54656f; }}
    .err {{ background: #fee2e2; color: #991b1b; padding: 10px; border-radius: 10px; margin-bottom: 10px; font-size: 0.9em; }}
  </style>
</head>
<body>
  <div class="card">
    <h2 style="margin-top:0; color:#008069;">Secure Login</h2>
    {err_html}
    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <label for="username">Username</label>
      <input id="username" type="text" name="username" maxlength="40" placeholder="Apna username likhein" required>

      <label for="pass">Password</label>
      <input id="pass" type="password" name="pass" maxlength="128" placeholder="Password likhein" required>

      <button type="submit">Login</button>
    </form>
    <div class="hint">
      End-to-End Encrypted Storage &amp; Protected Access.
    </div>
  </div>
</body>
</html>
"""


DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>My Secret Link - Live</title>
  <script src="https://cdn.socket.io/4.7.5/socket.io.min.js"></script>
  <style>
    :root {
      --wa-teal: #008069;
      --wa-teal-dark: #005c4b;
      --wa-bg: #efeae2;
      --wa-out: #d9fdd3;
      --wa-in: #ffffff;
      --wa-sys: #e9edef;
      --wa-bar: #f0f2f5;
      --wa-text: #111b21;
      --wa-subtext: #667781;
      --wa-border: #d1d7db;
      --wa-dot: rgba(17, 27, 33, 0.055);
    }
    body.dark-mode {
      --wa-teal: #202c33;
      --wa-teal-dark: #111b21;
      --wa-bg: #0b141a;
      --wa-out: #005c4b;
      --wa-in: #202c33;
      --wa-sys: #182229;
      --wa-bar: #202c33;
      --wa-text: #e9edef;
      --wa-subtext: #8696a0;
      --wa-border: #2a3942;
      --wa-dot: rgba(233, 237, 239, 0.035);
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      max-width: 900px;
      margin: 14px auto;
      padding: 10px;
      background: #f0f2f5;
      color: var(--wa-text);
      transition: background 0.2s, color 0.2s;
    }
    body.dark-mode { background: #0a1014; }
    .topbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; background: #fff; padding: 10px 14px; border-radius: 12px; border: 1px solid #e2e8f0; }
    body.dark-mode .topbar { background: #111b21; border-color: var(--wa-border); }
    .topbar a { color: inherit; text-decoration: none; font-weight: 600; }
    .box { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 12px 14px; margin-top: 10px; }
    body.dark-mode .box { background: #111b21; border-color: var(--wa-border); }
    input[type="text"] { padding: 8px 12px; border: 1px solid var(--wa-border); border-radius: 8px; background: #fff; color: #111b21; }
    body.dark-mode input[type="text"] { background: #2a3942; color: #e9edef; }
    button { padding: 7px 12px; cursor: pointer; border-radius: 8px; border: 1px solid var(--wa-border); background: #fff; color: #111b21; }
    body.dark-mode button { background: #202c33; color: #e9edef; }
    .mini-btn { padding: 2px 7px; font-size: 0.76em; border-radius: 999px; background: rgba(255,255,255,0.82); color: #111b21; }
    body.dark-mode .mini-btn { background: rgba(11, 20, 26, 0.65); color: #e9edef; border-color: #3b4a54; }
    .badge { display: inline-block; background: #eef4ff; border: 1px solid #bcd0ff; padding: 4px 9px; border-radius: 999px; margin: 3px; font-size: 0.88em; }
    body.dark-mode .badge { background: #182229; border-color: #2a3942; }
    .blurred { filter: blur(7px); user-select: none; }
    .history-list { margin: 8px 0 0 0; padding-left: 18px; font-size: 0.88em; color: var(--wa-subtext); }
    .muted { color: var(--wa-subtext); font-size: 0.85em; }
    .wa-chat-shell { margin-top: 10px; border-radius: 16px; overflow: hidden; border: 1px solid var(--wa-border); background: var(--wa-bg); box-shadow: 0 3px 12px rgba(11, 20, 26, 0.08); display: flex; flex-direction: column; position: relative; }
    .wa-header { background: var(--wa-teal); color: #fff; padding: 10px 14px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
    .wa-header-left { display: flex; align-items: center; gap: 10px; }
    .wa-avatar { width: 40px; height: 40px; border-radius: 999px; background: #dfe5e7; color: #111b21; display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 16px; flex-shrink: 0; }
    .wa-title { margin: 0; font-size: 16px; font-weight: 600; }
    .wa-sub { font-size: 12px; opacity: 0.92; }
    .wa-header-actions button { background: rgba(255,255,255,0.16); color: #fff; border: 1px solid rgba(255,255,255,0.28); padding: 5px 9px; font-size: 12px; }
    .lock-banner { background: #fee2e2; border-bottom: 1px solid #fca5a5; color: #991b1b; padding: 7px 12px; font-size: 0.86em; display: none; }
    .alert-bar { background: #fff3cd; border-bottom: 1px solid #ffc107; color: #332701; padding: 7px 12px; font-size: 0.86em; display: none; cursor: pointer; }
    .wa-body-wrap { position: relative; }
    #chatBox { height: 500px; max-height: 72vh; overflow-y: auto; padding: 14px 12px 20px 12px; display: flex; flex-direction: column; gap: 7px; background-color: var(--wa-bg); background-image: radial-gradient(var(--wa-dot) 1px, transparent 0), radial-gradient(var(--wa-dot) 1px, transparent 0); background-size: 26px 26px; background-position: 0 0, 13px 13px; }
    .scroll-down-fab { display: none; position: absolute; right: 14px; bottom: 12px; width: 36px; height: 36px; border-radius: 999px; background: var(--wa-bar); color: var(--wa-subtext); border: 1px solid var(--wa-border); box-shadow: 0 2px 6px rgba(0,0,0,0.18); font-weight: 700; z-index: 5; }
    .scroll-down-fab.show { display: inline-flex; align-items: center; justify-content: center; }
    .sys-wrap { align-self: center; max-width: 85%; background: var(--wa-sys); color: var(--wa-subtext); font-size: 12px; padding: 5px 11px; border-radius: 8px; box-shadow: 0 1px 1px rgba(0,0,0,0.06); text-align: center; }
    .bubble-row { display: flex; flex-direction: column; max-width: 78%; }
    .bubble-row.incoming { align-self: flex-start; }
    .bubble-row.outgoing { align-self: flex-end; }
    .bubble { position: relative; padding: 7px 10px 6px 10px; border-radius: 10px; box-shadow: 0 1px 1.5px rgba(11, 20, 26, 0.16); word-break: break-word; }
    .bubble-row.incoming .bubble { background: var(--wa-in); border-top-left-radius: 2px; }
    .bubble-row.outgoing .bubble { background: var(--wa-out); border-top-right-radius: 2px; }
    .sender-name { font-size: 12.5px; font-weight: 700; margin-bottom: 2px; display: block; }
    .msg-content { font-size: 14.5px; line-height: 1.38; color: var(--wa-text); }
    .meta-inline { float: right; margin-left: 10px; margin-top: 3px; font-size: 11px; color: var(--wa-subtext); white-space: nowrap; }
    .wa-ticks { color: #53bdeb; font-weight: 700; margin-left: 2px; }
    .media-wrap { margin-top: 6px; }
    .chat-img { max-width: 310px; max-height: 250px; border-radius: 8px; display: block; cursor: zoom-in; }
    .chat-vid { max-width: 340px; max-height: 250px; border-radius: 8px; display: block; }
    .msg-actions { display: flex; gap: 4px; align-items: center; flex-wrap: wrap; margin-top: 4px; padding: 0 2px; }
    #typing { color: #00a884; font-size: 12.5px; font-weight: 600; min-height: 18px; padding: 0 14px 4px 14px; background: var(--wa-bg); }
    .media-preview-bar { display: none; align-items: center; justify-content: space-between; gap: 10px; padding: 8px 12px; background: var(--wa-bar); border-top: 1px solid var(--wa-border); }
    .media-preview-bar.open { display: flex; }
    .preview-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .preview-thumb-img { width: 54px; height: 54px; object-fit: cover; border-radius: 8px; border: 1px solid var(--wa-border); }
    .preview-thumb-vid { width: 78px; height: 54px; object-fit: cover; border-radius: 8px; border: 1px solid var(--wa-border); }
    .preview-name { font-size: 13px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cancel-preview-btn { width: 30px; height: 30px; border-radius: 999px; border: 1px solid var(--wa-border); background: rgba(0,0,0,0.08); color: var(--wa-text); font-size: 16px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; }
    .emoji-bar { display: none; gap: 8px; padding: 6px 12px; background: var(--wa-bar); border-top: 1px solid var(--wa-border); flex-wrap: wrap; }
    .emoji-bar.open { display: flex; }
    .emoji-pick { border: none; background: transparent; font-size: 20px; padding: 2px 6px; cursor: pointer; }
    .wa-input-bar { background: var(--wa-bar); padding: 8px 10px; display: flex; gap: 8px; align-items: center; border-top: 1px solid var(--wa-border); }
    .wa-pill { flex: 1; background: #fff; border-radius: 24px; display: flex; align-items: center; padding: 4px 12px; gap: 6px; box-shadow: 0 1px 1px rgba(0,0,0,0.04); }
    body.dark-mode .wa-pill { background: #2a3942; }
    .wa-pill input[type="text"] { border: none; outline: none; flex: 1; padding: 6px 4px; font-size: 14.5px; background: transparent; color: var(--wa-text); min-width: 90px; }
    .icon-btn { border: none; background: transparent; cursor: pointer; font-size: 19px; line-height: 1; padding: 4px; user-select: none; color: var(--wa-subtext); }
    .wa-send-btn { width: 44px; height: 44px; border-radius: 999px; background: #00a884; color: #fff; border: none; font-size: 17px; font-weight: 700; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
    .wa-send-btn:hover { background: var(--wa-teal-dark); }
    #photoModal { display: none; position: fixed; inset: 0; background: rgba(0, 0, 0, 0.9); z-index: 9999; justify-content: center; align-items: center; padding: 16px; }
    #photoModal.open { display: flex; }
    #photoModalImg { max-width: 94vw; max-height: 88vh; border-radius: 8px; box-shadow: 0 10px 30px rgba(0,0,0,0.6); object-fit: contain; }
    #photoModalClose { position: fixed; top: 16px; right: 20px; background: rgba(255, 255, 255, 0.18); color: #fff; border: 1px solid rgba(255, 255, 255, 0.35); border-radius: 999px; width: 40px; height: 40px; font-size: 22px; line-height: 1; cursor: pointer; }
  </style>
</head>
<body>
  <div class="topbar">
    <div><strong id="meInfo">Load ho raha hai...</strong></div>
    <div>
      <button id="themeBtn" onclick="toggleDarkMode()" title="Dark / Light Mode">🌙 Dark</button>
      <button onclick="togglePrivacy()" style="margin-left:6px;">Hide / Blur</button>
      <a id="exportJsonBtn" href="/export/json" style="display:none; margin-left:10px;">JSON</a>
      <a id="exportTxtBtn" href="/export/txt" style="display:none; margin-left:10px;">TXT</a>
      <a href="/logout" style="margin-left:10px;">Logout</a>
    </div>
  </div>

  <div class="box">
    <h3 style="margin-top:0; font-size:15px;">Kaun-Kaun Online Hai</h3>
    <div id="onlineUsersList">Abhi koi online nahi hai</div>
  </div>

  <div class="box">
    <h3 style="margin-top:0; font-size:15px;">Live Secret Link / Note (Encrypted)</h3>
    <div id="adminLinkControls" style="display:none; margin-bottom:8px;">
      <input type="text" id="secretInput" placeholder="Paste secret link or note..." style="width:72%;" onkeydown="if(event.key==='Enter') updateSecretLink()">
      <button onclick="updateSecretLink()">Update Link</button>
    </div>
    <div id="privacyArea">
      <p style="margin:4px 0;">
        <strong>Current Link/Note:</strong> <span id="secretDisplay">Koi link set nahi hai</span>
      </p>
      <div style="margin-top:6px;">
        <a id="openLinkBtn" href="#" target="_blank" rel="noopener noreferrer" style="display:none; margin-right:8px;">Open Link</a>
        <button onclick="copySecretLink()" style="padding:4px 9px; font-size:0.85em;">Copy</button>
        <span id="copyStatus" class="muted"></span>
      </div>
    </div>
    <div id="linkHistoryBox" class="muted" style="margin-top:8px;"></div>
  </div>

  <div class="wa-chat-shell">
    <div class="wa-header">
      <div class="wa-header-left">
        <div class="wa-avatar" id="waRoomAvatar">U</div>
        <div>
          <div class="wa-title" id="waRoomTitle">User Chat</div>
          <div class="wa-sub" id="waRoomSub">Online users load ho rahe hain...</div>
        </div>
      </div>
      <div class="wa-header-actions">
        <button id="lockChatBtn" onclick="toggleChatLock()" style="display:none;">Lock Chat</button>
        <button id="clearChatBtn" onclick="clearChat()" style="display:none;">Clear Chat</button>
      </div>
    </div>

    <div id="lockBanner" class="lock-banner">Chat abhi Admin ne Lock kiya hua hai (Read-only).</div>
    <div id="unreadAlert" class="alert-bar" onclick="scrollToBottom(true)"></div>

    <div class="wa-body-wrap">
      <div id="chatBox" onscroll="handleChatScroll()"></div>
      <button id="scrollFab" class="scroll-down-fab" onclick="scrollToBottom(true)" title="Neeche jayein">↓</button>
    </div>

    <div id="typing"></div>

    <div id="mediaPreviewBar" class="media-preview-bar">
      <div class="preview-left">
        <img id="previewImg" class="preview-thumb-img" src="" alt="Preview" style="display:none;">
        <video id="previewVid" class="preview-thumb-vid" src="" style="display:none;" muted></video>
        <span id="previewFileName" class="preview-name"></span>
      </div>
      <button type="button" class="cancel-preview-btn" onclick="clearSelectedMedia()" title="Cancel">×</button>
    </div>

    <div id="emojiBar" class="emoji-bar">
      <button class="emoji-pick" onclick="insertEmoji('😊')">😊</button>
      <button class="emoji-pick" onclick="insertEmoji('😂')">😂</button>
      <button class="emoji-pick" onclick="insertEmoji('❤️')">❤️</button>
      <button class="emoji-pick" onclick="insertEmoji('👍')">👍</button>
      <button class="emoji-pick" onclick="insertEmoji('🙏')">🙏</button>
      <button class="emoji-pick" onclick="insertEmoji('🔥')">🔥</button>
      <button class="emoji-pick" onclick="insertEmoji('✅')">✅</button>
    </div>

    <div class="wa-input-bar">
      <div class="wa-pill">
        <button class="icon-btn" type="button" onclick="toggleEmojiBar()" title="Emoji">😊</button>
        <input type="text" id="msgInput" maxlength="2000" placeholder="Message" oninput="sendTyping()" onkeydown="if(event.key==='Enter') sendMessage()">
        <label class="icon-btn" title="Photo ya Video chunein">
          📎
          <input type="file" id="mediaInput" accept="image/png,image/jpeg,image/gif,image/webp,video/mp4,video/webm,video/ogg,video/quicktime" style="display:none;" onchange="handleMediaSelected()">
        </label>
      </div>
      <button class="wa-send-btn" id="sendBtn" onclick="sendMessage()" title="Send">➤</button>
    </div>
    <div id="uploadStatus" class="muted" style="padding:2px 14px 6px 14px; background:var(--wa-bar);"></div>
  </div>

  <div id="photoModal" onclick="if(event.target === this) closePhotoModal()">
    <button id="photoModalClose" onclick="closePhotoModal()" title="Band karein">&times;</button>
    <img id="photoModalImg" src="" alt="Badi photo">
  </div>

  <script>
    const socket = io();
    const REACTION_EMOJIS = ["👍", "❤️", "😂", "✅"];
    const baseTitle = document.title;

    let typingTimer;
    let isBlurred = false;
    let currentUser = "";
    let currentRole = "user";
    let currentSecretVal = "";
    let csrfToken = "";
    let isChatLocked = false;
    let unreadCount = 0;
    let previewObjectUrl = null;

    socket.on("force_logout", (data) => {
      alert((data && data.reason) || "Session samapt ho gaya hai, dobara login karein.");
      window.location.href = "/";
    });

    function isSafeHttpUrl(val) {
      if (!val) return false;
      try {
        const u = new URL(val);
        return u.protocol === "http:" || u.protocol === "https:";
      } catch (e) {
        return false;
      }
    }

    function applyTheme(dark) {
      document.body.classList.toggle("dark-mode", Boolean(dark));
      const btn = document.getElementById("themeBtn");
      if (btn) btn.textContent = dark ? "☀️ Light" : "🌙 Dark";
      try { localStorage.setItem("waDarkMode", dark ? "1" : "0"); } catch (e) {}
    }

    function toggleDarkMode() {
      applyTheme(!document.body.classList.contains("dark-mode"));
    }

    try {
      if (localStorage.getItem("waDarkMode") === "1") applyTheme(true);
    } catch (e) {}

    function toggleEmojiBar() {
      document.getElementById("emojiBar").classList.toggle("open");
    }

    function insertEmoji(em) {
      const inp = document.getElementById("msgInput");
      inp.value = (inp.value || "") + em;
      inp.focus();
      sendTyping();
    }

    function clearSelectedMedia() {
      const fileInput = document.getElementById("mediaInput");
      fileInput.value = "";
      if (previewObjectUrl) {
        URL.revokeObjectURL(previewObjectUrl);
        previewObjectUrl = null;
      }
      const pImg = document.getElementById("previewImg");
      const pVid = document.getElementById("previewVid");
      pImg.style.display = "none";
      pImg.src = "";
      pVid.style.display = "none";
      pVid.src = "";
      document.getElementById("previewFileName").textContent = "";
      document.getElementById("mediaPreviewBar").classList.remove("open");
      document.getElementById("uploadStatus").textContent = "";
    }

    function handleMediaSelected() {
      const f = document.getElementById("mediaInput").files[0];
      if (!f) {
        clearSelectedMedia();
        return;
      }
      if (previewObjectUrl) URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = URL.createObjectURL(f);

      const pImg = document.getElementById("previewImg");
      const pVid = document.getElementById("previewVid");
      pImg.style.display = "none";
      pVid.style.display = "none";

      if (f.type.startsWith("image/")) {
        pImg.src = previewObjectUrl;
        pImg.style.display = "block";
      } else if (f.type.startsWith("video/")) {
        pVid.src = previewObjectUrl;
        pVid.style.display = "block";
      }

      document.getElementById("previewFileName").textContent = f.name;
      document.getElementById("mediaPreviewBar").classList.add("open");
    }

    function openPhotoModal(url) {
      if (!url || !url.startsWith("/uploads/")) return;
      const modal = document.getElementById("photoModal");
      const img = document.getElementById("photoModalImg");
      img.src = url;
      modal.classList.add("open");
    }

    function closePhotoModal() {
      const modal = document.getElementById("photoModal");
      const img = document.getElementById("photoModalImg");
      modal.classList.remove("open");
      img.src = "";
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closePhotoModal();
    });

    function isNearBottom() {
      const box = document.getElementById("chatBox");
      return box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    }

    function updateScrollFab() {
      document.getElementById("scrollFab").classList.toggle("show", !isNearBottom());
    }

    function scrollToBottom(clearUnread = false) {
      const box = document.getElementById("chatBox");
      box.scrollTop = box.scrollHeight;
      if (clearUnread) {
        unreadCount = 0;
        updateUnreadUI();
      }
      updateScrollFab();
    }

    function updateUnreadUI() {
      const bar = document.getElementById("unreadAlert");
      if (unreadCount > 0) {
        bar.style.display = "block";
        bar.textContent = `${unreadCount} naye messages aaye hain — neeche jaane ke liye click karein`;
        document.title = `(${unreadCount}) ${baseTitle}`;
      } else {
        bar.style.display = "none";
        document.title = baseTitle;
      }
    }

    function handleChatScroll() {
      updateScrollFab();
      if (isNearBottom() && unreadCount > 0) {
        unreadCount = 0;
        updateUnreadUI();
      }
    }

    window.addEventListener("focus", () => {
      if (isNearBottom() && unreadCount > 0) {
        unreadCount = 0;
        updateUnreadUI();
      }
    });

    function togglePrivacy() {
      isBlurred = !isBlurred;
      [document.getElementById("privacyArea"), document.getElementById("chatBox")].forEach(el => {
        el.classList.toggle("blurred", isBlurred);
      });
    }

    function renderSecret(val) {
      currentSecretVal = val || "";
      const el = document.getElementById("secretDisplay");
      const openBtn = document.getElementById("openLinkBtn");
      el.textContent = "";

      if (!currentSecretVal) {
        el.textContent = "Koi link set nahi hai";
        openBtn.style.display = "none";
        openBtn.href = "#";
        return;
      }
      if (isSafeHttpUrl(currentSecretVal)) {
        const a = document.createElement("a");
        a.href = currentSecretVal;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = currentSecretVal;
        el.appendChild(a);
        openBtn.href = currentSecretVal;
        openBtn.style.display = "inline-block";
      } else {
        el.textContent = currentSecretVal;
        openBtn.style.display = "none";
        openBtn.href = "#";
      }
    }

    function renderLinkHistory(list) {
      const box = document.getElementById("linkHistoryBox");
      box.textContent = "";
      if (!list || list.length === 0) return;

      const title = document.createElement("strong");
      title.textContent = "Pichhle Links/Notes:";
      box.appendChild(title);

      const ul = document.createElement("ul");
      ul.className = "history-list";
      list.forEach(h => {
        const li = document.createElement("li");
        li.textContent = `[${h.time}] ${h.by}: ${h.value}`;
        ul.appendChild(li);
      });
      box.appendChild(ul);
    }

    function copySecretLink() {
      const statusEl = document.getElementById("copyStatus");
      if (!currentSecretVal) {
        statusEl.textContent = "Copy karne ke liye kuch nahi hai";
        return;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(currentSecretVal).then(() => {
          statusEl.textContent = "Copied!";
          setTimeout(() => { statusEl.textContent = ""; }, 1800);
        }).catch(() => {
          statusEl.textContent = "Copy fail hua";
        });
      }
    }

    function renderOnlineUsers(users) {
      const box = document.getElementById("onlineUsersList");
      const sub = document.getElementById("waRoomSub");
      box.textContent = "";
      if (!users || users.length === 0) {
        box.textContent = "Abhi koi online nahi hai";
        sub.textContent = "Koi online nahi hai";
        return;
      }
      users.forEach((u, idx) => {
        const span = document.createElement("span");
        span.className = "badge";
        span.style.borderColor = u.color;

        const strong = document.createElement("strong");
        strong.style.color = u.color;
        strong.textContent = u.username + (u.role === "admin" ? " [Admin]" : "");

        span.appendChild(strong);
        span.appendChild(document.createTextNode(` (Login: ${u.login_time})`));
        box.appendChild(span);
        if (idx < users.length - 1) box.appendChild(document.createTextNode(" "));
      });
      sub.textContent = `Online: ${users.map(u => u.username).join(", ")}`;
    }

    function buildMessageElement(item) {
      const div = document.createElement("div");
      div.dataset.msgId = item.id;

      if (item.type === "system") {
        div.className = "sys-wrap";
        div.textContent = `${item.text} • ${item.time}`;
        return div;
      }

      const sender = item.sender || "Unknown";
      const isMine = sender === currentUser;
      const color = item.color || "#111b21";

      div.className = `bubble-row ${isMine ? "outgoing" : "incoming"}`;

      const bubble = document.createElement("div");
      bubble.className = "bubble";

      const nameEl = document.createElement("span");
      nameEl.className = "sender-name";
      nameEl.style.color = color;
      nameEl.textContent = isMine ? `You (${sender})` : sender;
      bubble.appendChild(nameEl);

      const metaSpan = document.createElement("span");
      metaSpan.className = "meta-inline";
      const edText = item.edited ? "edited • " : "";
      metaSpan.textContent = `${edText}${item.time} `;
      if (isMine) {
        const tickSpan = document.createElement("span");
        tickSpan.className = "wa-ticks";
        tickSpan.textContent = "✓✓";
        metaSpan.appendChild(tickSpan);
      }
      bubble.appendChild(metaSpan);

      if (item.text) {
        const bodySpan = document.createElement("span");
        bodySpan.className = "msg-content";
        bodySpan.textContent = item.text;
        bubble.appendChild(bodySpan);
      }

      if (item.media_url && item.media_url.startsWith("/uploads/")) {
        const mw = document.createElement("div");
        mw.className = "media-wrap";
        if (item.media_kind === "image") {
          const img = document.createElement("img");
          img.src = item.media_url;
          img.className = "chat-img";
          img.alt = "Photo";
          img.title = "Bada dekhne ke liye click karein";
          img.onclick = () => openPhotoModal(item.media_url);
          mw.appendChild(img);
        } else if (item.media_kind === "video") {
          const vid = document.createElement("video");
          vid.src = item.media_url;
          vid.className = "chat-vid";
          vid.controls = true;
          mw.appendChild(vid);
        }
        bubble.appendChild(mw);
      }

      div.appendChild(bubble);

      const actions = document.createElement("div");
      actions.className = "msg-actions";

      REACTION_EMOJIS.forEach(em => {
        const rBtn = document.createElement("button");
        rBtn.className = "mini-btn";
        rBtn.textContent = em;
        rBtn.onclick = () => socket.emit("toggle_reaction", { id: item.id, emoji: em });
        actions.appendChild(rBtn);
      });

      const rx = item.reactions || {};
      Object.entries(rx).forEach(([emoji, users]) => {
        if (Array.isArray(users) && users.length > 0) {
          const pill = document.createElement("button");
          pill.className = "mini-btn";
          pill.title = users.join(", ");
          pill.textContent = `${emoji} ${users.length}`;
          pill.onclick = () => socket.emit("toggle_reaction", { id: item.id, emoji });
          actions.appendChild(pill);
        }
      });

      if (isMine && !isChatLocked && item.text) {
        const editBtn = document.createElement("button");
        editBtn.className = "mini-btn";
        editBtn.textContent = "Edit";
        editBtn.onclick = () => {
          const updated = prompt("Naya message likhein:", item.text);
          if (updated && updated.trim()) {
            socket.emit("edit_message", { id: item.id, text: updated.trim() });
          }
        };
        actions.appendChild(editBtn);
      }

      if (currentRole === "admin") {
        const delBtn = document.createElement("button");
        delBtn.className = "mini-btn";
        delBtn.textContent = "Delete";
        delBtn.onclick = () => socket.emit("delete_message", { id: item.id });
        actions.appendChild(delBtn);
      }

      div.appendChild(actions);
      return div;
    }

    function appendChat(item) {
      const box = document.getElementById("chatBox");
      const shouldStick = isNearBottom() || item.sender === currentUser;
      box.appendChild(buildMessageElement(item));

      if (shouldStick) {
        scrollToBottom(true);
      } else {
        updateScrollFab();
        if (item.type === "chat" && item.sender !== currentUser) {
          unreadCount += 1;
          updateUnreadUI();
        }
      }
    }

    function applyLockUI(locked) {
      isChatLocked = Boolean(locked);
      document.getElementById("lockBanner").style.display = isChatLocked ? "block" : "none";
      const lockBtn = document.getElementById("lockChatBtn");
      if (lockBtn) lockBtn.textContent = isChatLocked ? "Unlock Chat" : "Lock Chat";

      const canSend = !isChatLocked || currentRole === "admin";
      document.getElementById("msgInput").disabled = !canSend;
      document.getElementById("mediaInput").disabled = !canSend;
      document.getElementById("sendBtn").disabled = !canSend;
      if (!canSend) clearSelectedMedia();
    }

    socket.on("init_state", (data) => {
      currentUser = data.current_user || "";
      currentRole = data.role || "user";
      csrfToken = data.csrf_token || "";
      document.getElementById("meInfo").textContent = `User: ${currentUser} (${currentRole.toUpperCase()})`;
      document.getElementById("waRoomAvatar").textContent = (currentUser || "U").charAt(0).toUpperCase();
      document.getElementById("waRoomTitle").textContent = currentUser ? `${currentUser} • Secret Chat` : "User Chat";

      if (currentRole === "admin") {
        document.getElementById("adminLinkControls").style.display = "block";
        document.getElementById("clearChatBtn").style.display = "inline-block";
        document.getElementById("lockChatBtn").style.display = "inline-block";
        document.getElementById("exportJsonBtn").style.display = "inline";
        document.getElementById("exportTxtBtn").style.display = "inline";
      }

      applyLockUI(data.chat_locked);
      renderOnlineUsers(data.online_users || []);
      renderSecret(data.secret_link);
      renderLinkHistory(data.link_history || []);

      const box = document.getElementById("chatBox");
      box.innerHTML = "";
      (data.messages || []).forEach(m => box.appendChild(buildMessageElement(m)));
      scrollToBottom(true);
    });

    socket.on("online_users_updated", (data) => renderOnlineUsers(data.online_users || []));
    socket.on("secret_link_updated", (data) => {
      renderSecret(data.secret_link);
      renderLinkHistory(data.link_history || []);
    });
    socket.on("chat_lock_updated", (data) => applyLockUI(data.locked));
    socket.on("new_message", (data) => appendChat(data));
    socket.on("message_updated", (data) => {
      const target = document.querySelector(`[data-msg-id="${data.id}"]`);
      if (target) target.replaceWith(buildMessageElement(data));
    });
    socket.on("message_deleted", (data) => {
      const target = document.querySelector(`[data-msg-id="${data.id}"]`);
      if (target) target.remove();
    });
    socket.on("chat_cleared", () => {
      document.getElementById("chatBox").innerHTML = "";
      unreadCount = 0;
      updateUnreadUI();
    });
    socket.on("user_typing", (data) => {
      const t = document.getElementById("typing");
      t.textContent = data.is_typing ? `${data.username || "Koi"} type kar raha hai...` : "";
    });

    function updateSecretLink() {
      const input = document.getElementById("secretInput");
      socket.emit("update_secret_link", { secret_link: input.value.trim() });
    }

    function toggleChatLock() {
      socket.emit("set_chat_lock", { locked: !isChatLocked });
    }

    function clearChat() {
      if (confirm("Kya aap sach me poori chat clear karna chahte hain?")) {
        socket.emit("clear_chat");
      }
    }

    async function sendMessage() {
      const input = document.getElementById("msgInput");
      const fileInput = document.getElementById("mediaInput");
      const statusEl = document.getElementById("uploadStatus");
      if (input.disabled) return;

      const text = input.value.trim();
      const file = fileInput.files && fileInput.files[0];
      if (!text && !file) return;

      let mediaUrl = null;
      let mediaKind = null;

      if (file) {
        statusEl.textContent = "Upload ho raha hai...";
        const formData = new FormData();
        formData.append("file", file);
        try {
          const res = await fetch("/upload", {
            method: "POST",
            headers: { "X-CSRF-Token": csrfToken },
            body: formData
          });
          const out = await res.json();
          if (!res.ok || !out.ok) {
            statusEl.textContent = out.error || "Upload fail hua";
            return;
          }
          mediaUrl = out.url;
          mediaKind = out.kind;
          statusEl.textContent = "";
        } catch (e) {
          statusEl.textContent = "Network error while uploading";
          return;
        }
      }

      socket.emit("send_message", { text, media_url: mediaUrl, media_kind: mediaKind });
      input.value = "";
      clearSelectedMedia();
      socket.emit("typing", { is_typing: false });
    }

    function sendTyping() {
      socket.emit("typing", { is_typing: true });
      clearTimeout(typingTimer);
      typingTimer = setTimeout(() => {
        socket.emit("typing", { is_typing: false });
      }, 1200);
    }
  </script>
</body>
</html>
"""


@app.route("/health")
def health_check():
    return jsonify({"status": "ok"}), 200


@app.route("/", methods=["GET", "POST"])
def home():
    client_ip = get_client_ip()
    if request.method == "POST":
        if not verify_csrf_token(request.form.get("csrf_token") or ""):
            return render_login_page("Security token expire ho gaya. Page refresh karke dobara try karein."), 400

        username = (request.form.get("username") or "").strip()
        password = (request.form.get("pass") or "").strip()
        lock_key = f"{client_ip}:{username.lower()}"

        rem = check_lockout(lock_key)
        if rem > 0:
            return render_login_page(f"Bahut zyada galat koshishein! {rem} second baad dobara try karein."), 429

        if not username or not password:
            return render_login_page("Username aur password dono zaroori hain!"), 400

        role = authenticate_user(username, password)
        if role:
            clear_failed_login(lock_key)
            session.clear()
            session["logged_in"] = True
            session["username"] = username
            session["role"] = role
            session["pwd_sig"] = password_signature(username, role)
            session["csrf_token"] = secrets.token_urlsafe(32)
            if username not in online_users:
                online_users[username] = {
                    "login_time": now_str(),
                    "role": role,
                    "sockets": set(),
                }
            push_system_message(f"{username} login hua.")
            return redirect("/")

        record_failed_login(lock_key)
        return render_login_page("Galat username ya password!"), 401

    if not is_logged_in():
        return render_login_page()

    return DASHBOARD_HTML


@app.route("/logout")
def logout():
    username = current_username()
    if is_logged_in() and username:
        online_users.pop(username, None)
        push_system_message(f"{username} logout ho gaya.")
        broadcast_online_users()
    session.clear()
    return redirect("/")


@app.route("/upload", methods=["POST"])
def upload_media():
    if not is_logged_in():
        return {"ok": False, "error": "Unauthorized"}, 401
    if not verify_csrf_token(request.headers.get("X-CSRF-Token") or ""):
        return {"ok": False, "error": "Invalid CSRF token"}, 403
    if chat_locked and not is_admin():
        return {"ok": False, "error": "Chat locked"}, 403

    file = request.files.get("file")
    if not file or not file.filename:
        return {"ok": False, "error": "Koi file nahi chuni gayi"}, 400

    safe_name = secure_filename(file.filename)
    ext = safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""

    if ext not in ALLOWED_IMAGE_EXTS and ext not in ALLOWED_VIDEO_EXTS:
        return {"ok": False, "error": "Sirf photo (png, jpg, gif, webp) ya video (mp4, webm, mov) allowed hai"}, 400

    real_kind = detect_real_media_kind(file, ext)
    if not real_kind:
        return {"ok": False, "error": "Invalid ya corrupted media file!"}, 400

    stored_name = f"{uuid.uuid4().hex}.{ext}"
    save_path = os.path.join(UPLOAD_FOLDER, stored_name)
    file.save(save_path)
    return {"ok": True, "url": f"/uploads/{stored_name}", "kind": real_kind}


@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    if not is_logged_in():
        return "Forbidden", 403
    safe_name = os.path.basename(filename)
    if safe_name != filename:
        abort(400)
    resp = send_from_directory(UPLOAD_FOLDER, safe_name)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, max-age=3600"
    return resp


@app.route("/export/json")
def export_json():
    if not is_admin():
        return "Forbidden", 403
    payload = {
        "exported_at": datetime.now().isoformat(),
        "secret_link": get_secret_link(),
        "link_history": fetch_link_history(),
        "messages": fetch_messages(limit=500),
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=2)
    return Response(
        raw,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=secret_link_backup.json"},
    )


@app.route("/export/txt")
def export_txt():
    if not is_admin():
        return "Forbidden", 403
    link = get_secret_link()
    msgs = fetch_messages(limit=500)
    buf = io.StringIO()
    buf.write(f"Current Secret Link/Note: {link}\n\n--- CHAT LOG ---\n")
    for m in msgs:
        if m["type"] == "system":
            buf.write(f"[{m['time']}] * {m['text']}\n")
        else:
            ed = " (edited)" if m.get("edited") else ""
            media_note = f" [Media: {m.get('media_url')}]" if m.get("media_url") else ""
            buf.write(f"[{m['time']}] {m.get('sender')}{ed}: {m['text']}{media_note}\n")
    return Response(
        buf.getvalue(),
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=secret_link_chat.txt"},
    )


@socketio.on("connect")
def handle_connect():
    if not is_logged_in():
        disconnect()
        return

    username = current_username()
    role = current_role()
    if username not in online_users:
        online_users[username] = {
            "login_time": now_str(),
            "role": role,
            "sockets": set(),
        }
    online_users[username]["sockets"].add(request.sid)

    emit("init_state", {
        "current_user": username,
        "role": role,
        "csrf_token": get_csrf_token(),
        "chat_locked": chat_locked,
        "online_users": serialize_online_users(),
        "secret_link": get_secret_link(),
        "link_history": fetch_link_history(),
        "messages": fetch_messages(),
    })
    broadcast_online_users()


@socketio.on("disconnect")
def handle_disconnect():
    socket_rate_tracker.pop(request.sid, None)
    username = current_username()
    if username and username in online_users:
        online_users[username]["sockets"].discard(request.sid)
        if not online_users[username]["sockets"]:
            online_users.pop(username, None)
            push_system_message(f"{username} offline ho gaya.")
            broadcast_online_users()


@socketio.on("update_secret_link")
def handle_update_secret_link(data):
    if not is_admin() or is_socket_rate_limited(request.sid, 0.3):
        return
    val = ((data or {}).get("secret_link") or "").strip()[:2048]
    set_kv("secret_link", val)
    if val:
        add_link_history(val, current_username())

    emit(
        "secret_link_updated",
        {
            "secret_link": get_secret_link(),
            "link_history": fetch_link_history(),
        },
        broadcast=True,
    )


@socketio.on("set_chat_lock")
def handle_set_chat_lock(data):
    if not is_admin():
        return
    global chat_locked
    chat_locked = bool((data or {}).get("locked", False))
    emit("chat_lock_updated", {"locked": chat_locked}, broadcast=True)
    push_system_message(
        f"{current_username()} ne chat {'lock' if chat_locked else 'unlock'} kar di."
    )


@socketio.on("send_message")
def handle_send_message(data):
    if not is_logged_in() or is_socket_rate_limited(request.sid, 0.25):
        return
    if chat_locked and not is_admin():
        return
    payload = data or {}
    text = (payload.get("text") or "").strip()[:MAX_MESSAGE_LEN]
    media_url = (payload.get("media_url") or "").strip() or None
    media_kind = (payload.get("media_kind") or "").strip() or None

    if media_url:
        if not media_url.startswith("/uploads/"):
            return
        safe_file = os.path.basename(media_url)
        if not os.path.isfile(os.path.join(UPLOAD_FOLDER, safe_file)):
            return
        media_url = f"/uploads/{safe_file}"
        if media_kind not in ("image", "video"):
            return

    if not text and not media_url:
        return

    sender = current_username()
    item = insert_message(
        "chat",
        text,
        sender=sender,
        color=color_for_user(sender),
        media_url=media_url,
        media_kind=media_kind,
    )
    emit("new_message", item, broadcast=True)


@socketio.on("edit_message")
def handle_edit_message(data):
    if not is_logged_in() or is_socket_rate_limited(request.sid, 0.25):
        return
    if chat_locked and not is_admin():
        return
    msg_id = (data or {}).get("id")
    new_text = ((data or {}).get("text") or "").strip()[:MAX_MESSAGE_LEN]
    if not isinstance(msg_id, int) or not new_text:
        return

    conn = get_db()
    row = conn.execute("SELECT * FROM messages WHERE id = ? AND msg_type = 'chat'", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return
    if row["sender"] != current_username() and not is_admin():
        conn.close()
        return

    conn.execute("UPDATE messages SET text = ?, edited = 1 WHERE id = ?", (encrypt_text(new_text), msg_id))
    conn.commit()
    updated_row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    conn.close()

    if updated_row:
        emit("message_updated", row_to_message(updated_row), broadcast=True)


@socketio.on("toggle_reaction")
def handle_toggle_reaction(data):
    if not is_logged_in() or is_socket_rate_limited(request.sid, 0.15):
        return
    msg_id = (data or {}).get("id")
    emoji = ((data or {}).get("emoji") or "").strip()
    if not isinstance(msg_id, int) or emoji not in ["👍", "❤️", "😂", "✅"]:
        return

    user = current_username()
    conn = get_db()
    row = conn.execute("SELECT * FROM messages WHERE id = ? AND msg_type = 'chat'", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return

    try:
        reactions = json.loads(row["reactions_json"] or "{}")
    except Exception:
        reactions = {}

    users_list = list(reactions.get(emoji, []))
    if user in users_list:
        users_list.remove(user)
    else:
        users_list.append(user)

    if users_list:
        reactions[emoji] = users_list
    else:
        reactions.pop(emoji, None)

    conn.execute(
        "UPDATE messages SET reactions_json = ? WHERE id = ?",
        (json.dumps(reactions, ensure_ascii=False), msg_id),
    )
    conn.commit()
    updated_row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    conn.close()

    if updated_row:
        emit("message_updated", row_to_message(updated_row), broadcast=True)


@socketio.on("delete_message")
def handle_delete_message(data):
    if not is_admin():
        return
    msg_id = (data or {}).get("id")
    if not isinstance(msg_id, int):
        return
    conn = get_db()
    row = conn.execute("SELECT media_url FROM messages WHERE id = ?", (msg_id,)).fetchone()
    conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
    conn.commit()
    conn.close()
    if row and row["media_url"]:
        delete_media_file_if_exists(row["media_url"])
    emit("message_deleted", {"id": msg_id}, broadcast=True)


@socketio.on("clear_chat")
def handle_clear_chat():
    if not is_admin():
        return
    conn = get_db()
    rows = conn.execute("SELECT media_url FROM messages WHERE media_url IS NOT NULL").fetchall()
    conn.execute("DELETE FROM messages")
    conn.commit()
    conn.close()
    for r in rows:
        delete_media_file_if_exists(r["media_url"])
    emit("chat_cleared", broadcast=True)
    push_system_message(f"{current_username()} ne chat clear kar di.")


@socketio.on("typing")
def handle_typing(data):
    if not is_logged_in() or is_socket_rate_limited(request.sid, 0.2):
        return
    is_typing = bool((data or {}).get("is_typing", False))
    emit(
        "user_typing",
        {"is_typing": is_typing, "username": current_username()},
        broadcast=True,
        include_self=False,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port)
