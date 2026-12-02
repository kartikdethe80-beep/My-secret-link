import os
from datetime import datetime
from flask import Flask, request, redirect, session
from flask_socketio import SocketIO, emit, disconnect

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")
PASSWORD = os.environ.get("APP_PASSWORD", "kartik@143#123")

# वैकल्पिक: यदि हर यूज़र के लिए अलग पासवर्ड रखना हो, तो नीचे अनकमेंट करें:
# USER_PASSWORDS = {
#     "1": "1111",
#     "2": "2222",
#     "Admin": "admin123",
# }

socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

# लाइव डेटा मेमोरी में (सर्वर रीस्टार्ट होने पर रीसेट हो सकता है)
latest_secret_link = ""
messages_history = []
# {username: {"login_time": "HH:MM:SS", "sockets": set()}}
online_users = {}


LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login - My Secret Link</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }
    label { display: block; margin-top: 8px; font-weight: bold; }
    input, button { width: 100%; padding: 10px; margin: 6px 0 10px 0; box-sizing: border-box; }
    button { cursor: pointer; }
  </style>
</head>
<body>
  <h2>Login</h2>
  <form method="POST">
    <label for="username">Username (Naam ya 1, 2)</label>
    <input id="username" type="text" name="username" placeholder="Apna username likhein" required>

    <label for="pass">Password</label>
    <input id="pass" type="password" name="pass" placeholder="Password likhein" required>

    <button type="submit">Login</button>
  </form>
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
    body { font-family: Arial, sans-serif; max-width: 720px; margin: 20px auto; padding: 15px; }
    .box { border: 1px solid #ddd; border-radius: 8px; padding: 12px; margin-bottom: 16px; }
    #chatBox { height: 220px; overflow-y: auto; border: 1px solid #eee; padding: 8px; margin-bottom: 8px; background: #fafafa; }
    .msg { margin: 5px 0; }
    .sys { color: #555; font-style: italic; font-size: 0.9em; }
    input[type="text"] { width: 75%; padding: 8px; }
    button { padding: 8px 12px; cursor: pointer; }
    #typing { color: #0066cc; font-size: 0.85em; min-height: 18px; }
    .badge { display: inline-block; background: #eef4ff; border: 1px solid #bcd0ff; padding: 4px 8px; border-radius: 6px; margin: 3px; font-size: 0.9em; }
  </style>
</head>
<body>
  <div style="display:flex; justify-content:space-between; align-items:center;">
    <div>
      <h1 style="margin:0;">Swagat hai! Link 24/7 chal raha hai</h1>
      <small id="meInfo">Aapka naam load ho raha hai...</small>
    </div>
    <a href="/logout">Logout</a>
  </div>

  <div class="box" style="margin-top:12px;">
    <h3 style="margin-top:0;">Kaun-Kaun Online Hai (Live Users)</h3>
    <div id="onlineUsersList">Abhi koi online nahi hai</div>
  </div>

  <div class="box">
    <h3 style="margin-top:0;">Live Secret Link / Note</h3>
    <input type="text" id="secretInput" placeholder="Paste secret link or note...">
    <button onclick="updateSecretLink()">Update Link</button>
    <p><strong>Current Link/Note:</strong> <span id="secretDisplay">Koi link set nahi hai</span></p>
  </div>

  <div class="box">
    <h3 style="margin-top:0;">Live Chat</h3>
    <div id="chatBox"></div>
    <div id="typing"></div>
    <input type="text" id="msgInput" placeholder="Type a message..." oninput="sendTyping()">
    <button onclick="sendMessage()">Send</button>
  </div>

  <script>
    const socket = io();
    let typingTimer;

    function renderSecret(val) {
      const el = document.getElementById("secretDisplay");
      if (!val) {
        el.textContent = "Koi link set nahi hai";
        return;
      }
      if (val.startsWith("http://") || val.startsWith("https://")) {
        el.innerHTML = `<a href="${val}" target="_blank" rel="noopener noreferrer">${val}</a>`;
      } else {
        el.textContent = val;
      }
    }

    function renderOnlineUsers(users) {
      const box = document.getElementById("onlineUsersList");
      if (!users || users.length === 0) {
        box.textContent = "Abhi koi online nahi hai";
        return;
      }
      box.innerHTML = users
        .map(u => `<span class="badge"><strong>${u.username}</strong> (Login: ${u.login_time})</span>`)
        .join(" ");
    }

    function appendChat(item) {
      const box = document.getElementById("chatBox");
      const div = document.createElement("div");
      if (item.type === "system") {
        div.className = "msg sys";
        div.textContent = `[${item.time}] ${item.text}`;
      } else {
        const sender = item.sender || "Unknown";
        div.className = "msg";
        div.textContent = `[${item.time}] ${sender}: ${item.text}`;
      }
      box.appendChild(div);
      box.scrollTop = box.scrollHeight;
    }

    socket.on("init_state", (data) => {
      if (data.current_user) {
        document.getElementById("meInfo").textContent = `Aap logged in hain: ${data.current_user}`;
      }
      renderOnlineUsers(data.online_users || []);
      renderSecret(data.secret_link);
      document.getElementById("chatBox").innerHTML = "";
      (data.messages || []).forEach(appendChat);
    });

    socket.on("online_users_updated", (data) => {
      renderOnlineUsers(data.online_users || []);
    });

    socket.on("secret_link_updated", (data) => {
      renderSecret(data.secret_link);
    });

    socket.on("new_message", (data) => {
      appendChat(data);
    });

    socket.on("user_typing", (data) => {
      const t = document.getElementById("typing");
      if (data.is_typing) {
        const who = data.username || "Koi";
        t.textContent = `${who} type kar raha hai...`;
      } else {
        t.textContent = "";
      }
    });

    function updateSecretLink() {
      const input = document.getElementById("secretInput");
      socket.emit("update_secret_link", { secret_link: input.value.trim() });
    }

    function sendMessage() {
      const input = document.getElementById("msgInput");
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


def current_username():
    return session.get("username")


def is_logged_in():
    return bool(session.get("logged_in") and current_username())


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def serialize_online_users():
    return [
        {"username": uname, "login_time": info["login_time"]}
        for uname, info in online_users.items()
    ]


def broadcast_online_users():
    socketio.emit("online_users_updated", {"online_users": serialize_online_users()})


def push_system_message(text):
    item = {"type": "system", "text": text, "time": now_str()}
    messages_history.append(item)
    if len(messages_history) > 100:
        messages_history.pop(0)
    socketio.emit("new_message", item)


def verify_credentials(username, password):
    if not username or not password:
        return False
    return password == PASSWORD


@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("pass") or ""

        if not username:
            return "Username likhna zaroori hai! <a href='/'>Dobara koshish karein</a>"

        if not password:
            return "Password likhna zaroori hai! <a href='/'>Dobara koshish karein</a>"

        if verify_credentials(username, password):
            session["logged_in"] = True
            session["username"] = username
            if username not in online_users:
                online_users[username] = {"login_time": now_str(), "sockets": set()}
            push_system_message(f"{username} login hua.")
            return redirect("/")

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


@socketio.on("connect")
def handle_connect():
    if not is_logged_in():
        disconnect()
        return

    username = current_username()
    if username not in online_users:
        online_users[username] = {"login_time": now_str(), "sockets": set()}
    online_users[username]["sockets"].add(request.sid)

    emit("init_state", {
        "current_user": username,
        "online_users": serialize_online_users(),
        "secret_link": latest_secret_link,
        "messages": messages_history,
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
    if not is_logged_in():
        return
    global latest_secret_link
    latest_secret_link = (data or {}).get("secret_link", "").strip()
    emit("secret_link_updated", {"secret_link": latest_secret_link}, broadcast=True)


@socketio.on("send_message")
def handle_send_message(data):
    if not is_logged_in():
        return
    text = (data or {}).get("text", "").strip()
    if not text:
        return
    item = {
        "type": "chat",
        "sender": current_username(),
        "text": text,
        "time": now_str(),
    }
    messages_history.append(item)
    if len(messages_history) > 100:
        messages_history.pop(0)
    emit("new_message", item, broadcast=True)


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
