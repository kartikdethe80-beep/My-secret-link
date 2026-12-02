import hashlib
import io
import json
import os
import sqlite3
import time
from datetime import datetime
from flask import Flask, request, redirect, session, Response
from flask_socketio import SocketIO, emit, disconnect

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

DEFAULT_USER_PASSWORD = os.environ.get("APP_PASSWORD", "kartik@143#123")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "Admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

# यदि किसी खास सामान्य यूज़र का अलग पासवर्ड रखना हो तो यहाँ जोड़ें:
# CUSTOM_USER_PASSWORDS = {"1": "1111", "2": "2222"}
CUSTOM_USER_PASSWORDS = {}

DB_FILE = os.environ.get("DB_FILE", "secret_link.db")
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 120

socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

# {username: {"login_time": "HH:MM:SS", "role": "admin"|"user", "sockets": set()}}
online_users = {}
# {ip_or_user: {"count": int, "locked_until": float}}
failed_login_tracker = {}
chat_locked = False


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def get_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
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
            time_str TEXT NOT NULL,
            edited INTEGER NOT NULL DEFAULT 0,
            reactions_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    cur.execute("INSERT OR IGNORE INTO state_kv (k, v) VALUES ('secret_link', '')")
    conn.commit()
    conn.close()


init_db()


def get_kv(key, default=""):
    conn = get_db()
    row = conn.execute("SELECT v FROM state_kv WHERE k = ?", (key,)).fetchone()
    conn.close()
    return row["v"] if row else default


def set_kv(key, val):
    conn = get_db()
    conn.execute(
        "INSERT INTO state_kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        (key, str(val)),
    )
    conn.commit()
    conn.close()


def get_secret_link():
    return get_kv("secret_link", "")


def add_link_history(value, by_user):
    conn = get_db()
    conn.execute(
        "INSERT INTO link_history (value, by_user, created_at) VALUES (?, ?, ?)",
        (value, by_user, now_str()),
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
    return [{"value": r["value"], "by": r["by_user"], "time": r["created_at"]} for r in rows]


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
        "text": r["text"],
        "time": r["time_str"],
        "edited": bool(r["edited"]),
        "reactions": reactions,
    }


def fetch_messages(limit=150):
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, msg_type, sender, color, text, time_str, edited, reactions_json
        FROM (SELECT * FROM messages ORDER BY id DESC LIMIT ?)
        ORDER BY id ASC
        """,
        (limit,),
    ).fetchall()
    conn.close()
    return [row_to_message(r) for r in rows]


def insert_message(msg_type, text, sender=None, color=None):
    t_str = now_str()
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO messages (msg_type, sender, color, text, time_str, edited, reactions_json)
        VALUES (?, ?, ?, ?, ?, 0, '{}')
        """,
        (msg_type, sender, color, text, t_str),
    )
    msg_id = cur.lastrowid
    conn.commit()
    conn.close()
    return {
        "id": msg_id,
        "type": msg_type,
        "sender": sender,
        "color": color,
        "text": text,
        "time": t_str,
        "edited": False,
        "reactions": {},
    }


def push_system_message(text):
    item = insert_message("system", text)
    socketio.emit("new_message", item)


def color_for_user(username):
    palette = [
        "#b91c1c", "#0369a1", "#15803d", "#7e22ce",
        "#c2410c", "#0f766e", "#be185d", "#4338ca",
    ]
    digest = hashlib.md5((username or "user").encode("utf-8")).hexdigest()
    return palette[int(digest, 16) % len(palette)]


def current_username():
    return session.get("username")


def current_role():
    return session.get("role", "user")


def is_admin():
    return is_logged_in() and current_role() == "admin"


def is_logged_in():
    return bool(session.get("logged_in") and current_username())


def authenticate_user(username, password):
    if not username or not password:
        return None
    if username == ADMIN_USERNAME:
        return "admin" if password == ADMIN_PASSWORD else None
    expected_pass = CUSTOM_USER_PASSWORDS.get(username, DEFAULT_USER_PASSWORD)
    return "user" if password == expected_pass else None


def check_lockout(key):
    entry = failed_login_tracker.get(key)
    if not entry:
        return 0
    locked_until = entry.get("locked_until", 0)
    rem = int(locked_until - time.time())
    if rem > 0:
        return rem
    if locked_until > 0:
        failed_login_tracker.pop(key, None)
    return 0


def record_failed_login(key):
    entry = failed_login_tracker.get(key, {"count": 0, "locked_until": 0})
    entry["count"] += 1
    if entry["count"] >= MAX_FAILED_ATTEMPTS:
        entry["locked_until"] = time.time() + LOCKOUT_SECONDS
        entry["count"] = 0
    failed_login_tracker[key] = entry


def clear_failed_login(key):
    failed_login_tracker.pop(key, None)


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


LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login - My Secret Link</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 420px; margin: 50px auto; padding: 20px; }
    label { display: block; margin-top: 8px; font-weight: bold; }
    input, button { width: 100%; padding: 10px; margin: 6px 0 12px 0; box-sizing: border-box; }
    button { cursor: pointer; font-weight: bold; }
    .hint { background: #f4f6f8; padding: 10px; border-radius: 6px; font-size: 0.85em; color: #444; }
  </style>
</head>
<body>
  <h2>Login</h2>
  <form method="POST">
    <label for="username">Username (Naam ya 1, 2, Admin)</label>
    <input id="username" type="text" name="username" placeholder="Apna username likhein" required>

    <label for="pass">Password</label>
    <input id="pass" type="password" name="pass" placeholder="Password likhein" required>

    <button type="submit">Login</button>
  </form>
  <div class="hint">
    Normal user default password: <strong>1234</strong> | Admin username: <strong>Admin</strong>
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
    body { font-family: Arial, sans-serif; max-width: 820px; margin: 20px auto; padding: 15px; }
    .topbar { display:flex; justify-content:space-between; align-items:center; gap: 10px; flex-wrap: wrap; }
    .box { border: 1px solid #ddd; border-radius: 8px; padding: 12px; margin-bottom: 16px; }
    #chatBox { height: 270px; overflow-y: auto; border: 1px solid #eee; padding: 8px; margin-bottom: 8px; background: #fafafa; position: relative; }
    .msg { margin: 7px 0; padding: 6px 8px; border-radius: 6px; background: #fff; border: 1px solid #f0f0f0; }
    .msg-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
    .msg-actions { display: flex; gap: 4px; align-items: center; flex-wrap: wrap; margin-top: 4px; }
    .sys { color: #555; font-style: italic; font-size: 0.9em; background: transparent; border: none; padding: 2px 0; }
    input[type="text"] { padding: 8px; }
    button { padding: 7px 11px; cursor: pointer; }
    .mini-btn { padding: 2px 6px; font-size: 0.78em; }
    #typing { color: #0066cc; font-size: 0.85em; min-height: 18px; margin-bottom: 6px; }
    .badge { display: inline-block; background: #eef4ff; border: 1px solid #bcd0ff; padding: 4px 8px; border-radius: 6px; margin: 3px; font-size: 0.9em; }
    .blurred { filter: blur(7px); user-select: none; }
    .history-list { margin: 8px 0 0 0; padding-left: 18px; font-size: 0.9em; color: #444; }
    .muted { color: #666; font-size: 0.88em; }
    .alert-bar { background: #fff3cd; border: 1px solid #ffc107; padding: 6px 10px; border-radius: 6px; margin-bottom: 8px; font-size: 0.88em; display: none; cursor: pointer; }
    .lock-banner { background: #fee2e2; border: 1px solid #fca5a5; color: #991b1b; padding: 6px 10px; border-radius: 6px; margin-bottom: 8px; font-size: 0.88em; display: none; }
  </style>
</head>
<body>
  <div class="topbar">
    <div>
      <h1 style="margin:0;">Swagat hai! Link 24/7 chal raha hai</h1>
      <small id="meInfo">Load ho raha hai...</small>
    </div>
    <div>
      <button onclick="togglePrivacy()">Hide / Blur</button>
      <a id="exportJsonBtn" href="/export/json" style="display:none; margin-left:8px;">Export JSON</a>
      <a id="exportTxtBtn" href="/export/txt" style="display:none; margin-left:8px;">Export TXT</a>
      <a href="/logout" style="margin-left:8px;">Logout</a>
    </div>
  </div>

  <div class="box" style="margin-top:12px;">
    <h3 style="margin-top:0;">Kaun-Kaun Online Hai</h3>
    <div id="onlineUsersList">Abhi koi online nahi hai</div>
  </div>

  <div class="box">
    <h3 style="margin-top:0;">Live Secret Link / Note (Permanent)</h3>
    <div id="adminLinkControls" style="display:none; margin-bottom:8px;">
      <input type="text" id="secretInput" placeholder="Paste secret link or note..." style="width:72%;" onkeydown="if(event.key==='Enter') updateSecretLink()">
      <button onclick="updateSecretLink()">Update Link</button>
    </div>
    <div id="privacyArea">
      <p style="margin:6px 0;">
        <strong>Current Link/Note:</strong> <span id="secretDisplay">Koi link set nahi hai</span>
      </p>
      <div style="margin-top:6px;">
        <a id="openLinkBtn" href="#" target="_blank" rel="noopener noreferrer" style="display:none; margin-right:8px;">Open Link</a>
        <button onclick="copySecretLink()" style="padding:4px 8px; font-size:0.85em;">Copy</button>
        <span id="copyStatus" class="muted"></span>
      </div>
    </div>
    <div id="linkHistoryBox" class="muted" style="margin-top:8px;"></div>
  </div>

  <div class="box">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
      <h3 style="margin:0;">Live Chat</h3>
      <div>
        <button id="lockChatBtn" onclick="toggleChatLock()" style="display:none; padding:4px 8px; font-size:0.85em;">Lock Chat</button>
        <button id="clearChatBtn" onclick="clearChat()" style="display:none; padding:4px 8px; font-size:0.85em;">Clear Chat</button>
      </div>
    </div>

    <div id="lockBanner" class="lock-banner">Chat abhi Admin ne Lock kiya hua hai (Read-only).</div>
    <div id="unreadAlert" class="alert-bar" onclick="scrollToBottom(true)"></div>
    <div id="chatBox" onscroll="handleChatScroll()"></div>
    <div id="typing"></div>

    <input type="text" id="msgInput" placeholder="Type a message (Enter to send)..." style="width:74%;" oninput="sendTyping()" onkeydown="if(event.key==='Enter') sendMessage()">
    <button id="sendBtn" onclick="sendMessage()">Send</button>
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
    let isChatLocked = false;
    let unreadCount = 0;

    function isNearBottom() {
      const box = document.getElementById("chatBox");
      return box.scrollHeight - box.scrollTop - box.clientHeight < 45;
    }

    function scrollToBottom(clearUnread = false) {
      const box = document.getElementById("chatBox");
      box.scrollTop = box.scrollHeight;
      if (clearUnread) {
        unreadCount = 0;
        updateUnreadUI();
      }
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

      if (!currentSecretVal) {
        el.textContent = "Koi link set nahi hai";
        openBtn.style.display = "none";
        openBtn.href = "#";
        return;
      }
      if (currentSecretVal.startsWith("http://") || currentSecretVal.startsWith("https://")) {
        el.innerHTML = `<a href="${currentSecretVal}" target="_blank" rel="noopener noreferrer">${currentSecretVal}</a>`;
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
      if (!list || list.length === 0) {
        box.textContent = "";
        return;
      }
      const items = list.map(h => `<li>[${h.time}] ${h.by}: ${h.value}</li>`).join("");
      box.innerHTML = `<strong>Pichhle Links/Notes:</strong><ul class="history-list">${items}</ul>`;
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
      if (!users || users.length === 0) {
        box.textContent = "Abhi koi online nahi hai";
        return;
      }
      box.innerHTML = users.map(u => {
        const tag = u.role === "admin" ? " [Admin]" : "";
        return `<span class="badge" style="border-color:${u.color};"><strong style="color:${u.color};">${u.username}${tag}</strong> (Login: ${u.login_time})</span>`;
      }).join(" ");
    }

    function buildMessageElement(item) {
      const div = document.createElement("div");
      div.dataset.msgId = item.id;

      if (item.type === "system") {
        div.className = "msg sys";
        div.textContent = `[${item.time}] ${item.text}`;
        return div;
      }

      div.className = "msg";
      const sender = item.sender || "Unknown";
      const color = item.color || "#111";

      const top = document.createElement("div");
      top.className = "msg-top";

      const left = document.createElement("span");
      const editedTag = item.edited ? ' <em class="muted">(edited)</em>' : "";
      left.innerHTML = `[${item.time}] <strong style="color:${color};">${sender}:</strong> ${editedTag}`;

      const bodySpan = document.createElement("span");
      bodySpan.className = "msg-body";
      bodySpan.textContent = " " + item.text;
      left.appendChild(bodySpan);
      top.appendChild(left);
      div.appendChild(top);

      const actions = document.createElement("div");
      actions.className = "msg-actions";

      REACTION_EMOJIS.forEach(em => {
        const rBtn = document.createElement("button");
        rBtn.className = "mini-btn";
        rBtn.textContent = em;
        rBtn.onclick = () => socket.emit("toggle_reaction", { id: item.id, emoji: em });
        actions.appendChild(rBtn);
      });

      const activeReacts = document.createElement("span");
      activeReacts.className = "msg-reactions";
      const rx = item.reactions || {};
      Object.entries(rx).forEach(([emoji, users]) => {
        if (Array.isArray(users) && users.length > 0) {
          const pill = document.createElement("button");
          pill.className = "mini-btn";
          pill.title = users.join(", ");
          pill.textContent = `${emoji} ${users.length}`;
          pill.onclick = () => socket.emit("toggle_reaction", { id: item.id, emoji });
          activeReacts.appendChild(pill);
        }
      });
      actions.appendChild(activeReacts);

      if (sender === currentUser && !isChatLocked) {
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
      const el = buildMessageElement(item);
      box.appendChild(el);

      if (shouldStick) {
        scrollToBottom(true);
      } else if (item.type === "chat" && item.sender !== currentUser) {
        unreadCount += 1;
        updateUnreadUI();
      }
    }

    function applyLockUI(locked) {
      isChatLocked = Boolean(locked);
      document.getElementById("lockBanner").style.display = isChatLocked ? "block" : "none";
      const lockBtn = document.getElementById("lockChatBtn");
      if (lockBtn) lockBtn.textContent = isChatLocked ? "Unlock Chat" : "Lock Chat";

      const canSend = !isChatLocked || currentRole === "admin";
      document.getElementById("msgInput").disabled = !canSend;
      document.getElementById("sendBtn").disabled = !canSend;
    }

    socket.on("init_state", (data) => {
      currentUser = data.current_user || "";
      currentRole = data.role || "user";
      document.getElementById("meInfo").textContent =
        `Aap logged in hain: ${currentUser} (${currentRole.toUpperCase()})`;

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

    socket.on("online_users_updated", (data) => {
      renderOnlineUsers(data.online_users || []);
    });

    socket.on("secret_link_updated", (data) => {
      renderSecret(data.secret_link);
      renderLinkHistory(data.link_history || []);
    });

    socket.on("chat_lock_updated", (data) => {
      applyLockUI(data.locked);
    });

    socket.on("new_message", (data) => {
      appendChat(data);
    });

    socket.on("message_updated", (data) => {
      const target = document.querySelector(`[data-msg-id="${data.id}"]`);
      if (target) {
        target.replaceWith(buildMessageElement(data));
      }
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
      socket.emit("clear_chat");
    }

    function sendMessage() {
      const input = document.getElementById("msgInput");
      if (input.disabled) return;
      const text = input.value.trim();
      if (!text) return;
      socket.emit("send_message", { text });
      input.value = "";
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


@app.route("/", methods=["GET", "POST"])
def home():
    client_ip = request.remote_addr or "unknown"
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("pass") or ""
        lock_key = f"{client_ip}:{username.lower()}"

        rem = check_lockout(lock_key)
        if rem > 0:
            return f"Bahut zyada galat koshishein! {rem} second baad dobara try karein. <a href='/'>Wapas</a>"

        if not username or not password:
            return "Username aur password dono zaroori hain! <a href='/'>Dobara koshish karein</a>"

        role = authenticate_user(username, password)
        if role:
            clear_failed_login(lock_key)
            session["logged_in"] = True
            session["username"] = username
            session["role"] = role
            if username not in online_users:
                online_users[username] = {
                    "login_time": now_str(),
                    "role": role,
                    "sockets": set(),
                }
            push_system_message(f"{username} login hua.")
            return redirect("/")

        record_failed_login(lock_key)
        return "Galat username ya password! <a href='/'>Dobara koshish karein</a>"

    if not is_logged_in():
        return LOGIN_HTML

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
            buf.write(f"[{m['time']}] {m.get('sender')}{ed}: {m['text']}\n")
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
        "chat_locked": chat_locked,
        "online_users": serialize_online_users(),
        "secret_link": get_secret_link(),
        "link_history": fetch_link_history(),
        "messages": fetch_messages(),
    })
    broadcast_online_users()


@socketio.on("disconnect")
def handle_disconnect():
    username = current_username()
    if username and username in online_users:
        online_users[username]["sockets"].discard(request.sid)
        if not online_users[username]["sockets"]:
            online_users.pop(username, None)
            push_system_message(f"{username} offline ho gaya.")
            broadcast_online_users()


@socketio.on("update_secret_link")
def handle_update_secret_link(data):
    if not is_admin():
        return
    val = ((data or {}).get("secret_link") or "").strip()
    set_kv("secret_link", val)
    if val:
        add_link_history(val, current_username())

    link = get_secret_link()
    emit(
        "secret_link_updated",
        {
            "secret_link": link,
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
    if not is_logged_in():
        return
    if chat_locked and not is_admin():
        return
    text = ((data or {}).get("text") or "").strip()
    if not text:
        return
    sender = current_username()
    item = insert_message("chat", text, sender=sender, color=color_for_user(sender))
    emit("new_message", item, broadcast=True)


@socketio.on("edit_message")
def handle_edit_message(data):
    if not is_logged_in():
        return
    if chat_locked and not is_admin():
        return
    msg_id = (data or {}).get("id")
    new_text = ((data or {}).get("text") or "").strip()
    if not msg_id or not new_text:
        return

    conn = get_db()
    row = conn.execute("SELECT * FROM messages WHERE id = ? AND msg_type = 'chat'", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return
    if row["sender"] != current_username() and not is_admin():
        conn.close()
        return

    conn.execute("UPDATE messages SET text = ?, edited = 1 WHERE id = ?", (new_text, msg_id))
    conn.commit()
    updated_row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    conn.close()

    if updated_row:
        emit("message_updated", row_to_message(updated_row), broadcast=True)


@socketio.on("toggle_reaction")
def handle_toggle_reaction(data):
    if not is_logged_in():
        return
    msg_id = (data or {}).get("id")
    emoji = ((data or {}).get("emoji") or "").strip()
    if not msg_id or emoji not in ["👍", "❤️", "😂", "✅"]:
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
    if msg_id is None:
        return
    conn = get_db()
    conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
    conn.commit()
    conn.close()
    emit("message_deleted", {"id": msg_id}, broadcast=True)


@socketio.on("clear_chat")
def handle_clear_chat():
    if not is_admin():
        return
    conn = get_db()
    conn.execute("DELETE FROM messages")
    conn.commit()
    conn.close()
    emit("chat_cleared", broadcast=True)
    push_system_message(f"{current_username()} ne chat clear kar di.")


@socketio.on("typing")
def handle_typing(data):
    if not is_logged_in():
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
