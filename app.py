import os
from datetime import datetime
from flask import Flask, request, redirect, session
from flask_socketio import SocketIO, emit, disconnect

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")
PASSWORD = os.environ.get("APP_PASSWORD", "1234")

socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")


# à¤²à¤¾à¤‡à¤µ à¤¡à¥‡à¤Ÿà¤¾ à¤®à¥‡à¤®à¥‹à¤°à¥€ à¤®à¥‡à¤‚ (à¤¸à¤°à¥à¤µà¤° à¤°à¥€à¤¸à¥à¤Ÿà¤¾à¤°à¥à¤Ÿ à¤¹à¥‹à¤¨à¥‡ à¤ªà¤° à¤°à¥€à¤¸à¥‡à¤Ÿ à¤¹à¥‹ à¤¸à¤•à¤¤à¤¾ à¤¹à¥ˆ)
latest_secret_link = ""
messages_history = []

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login - My Secret Link</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }
    input, button { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
    button { cursor: pointer; }
  </style>
</head>
<body>
  <h2>Login</h2>
  <form method="POST">
    <input type="password" name="pass" placeholder="Enter password" required>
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
    body { font-family: Arial, sans-serif; max-width: 700px; margin: 20px auto; padding: 15px; }
    .box { border: 1px solid #ddd; border-radius: 8px; padding: 12px; margin-bottom: 16px; }
    #chatBox { height: 220px; overflow-y: auto; border: 1px solid #eee; padding: 8px; margin-bottom: 8px; background: #fafafa; }
    .msg { margin: 5px 0; }
    .sys { color: #555; font-style: italic; font-size: 0.9em; }
    input[type="text"] { width: 75%; padding: 8px; }
    button { padding: 8px 12px; cursor: pointer; }
    #typing { color: #0066cc; font-size: 0.85em; min-height: 18px; }
  </style>
</head>
<body>
  <div style="display:flex; justify-content:space-between; align-items:center;">
    <h1>Swagat hai! Link 24/7 chal raha hai</h1>
    <a href="/logout">Logout</a>
  </div>

  <div class="box">
    <h3>Live Secret Link / Note</h3>
    <input type="text" id="secretInput" placeholder="Paste secret link or note...">
    <button onclick="updateSecretLink()">Update Link</button>
    <p><strong>Current Link/Note:</strong> <span id="secretDisplay">Koi link set nahi hai</span></p>
  </div>

  <div class="box">
    <h3>Live Chat</h3>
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

    function appendChat(item) {
      const box = document.getElementById("chatBox");
      const div = document.createElement("div");
      if (item.type === "system") {
        div.className = "msg sys";
        div.textContent = `[${item.time}] ${item.text}`;
      } else {
        div.className = "msg";
        div.textContent = `[${item.time}] User: ${item.text}`;
      }
      box.appendChild(div);
      box.scrollTop = box.scrollHeight;
    }

    socket.on("init_state", (data) => {
      renderSecret(data.secret_link);
      document.getElementById("chatBox").innerHTML = "";
      (data.messages || []).forEach(appendChat);
    });

    socket.on("secret_link_updated", (data) => {
      renderSecret(data.secret_link);
    });

    socket.on("new_message", (data) => {
      appendChat(data);
    });

    socket.on("user_typing", (data) => {
      const t = document.getElementById("typing");
      t.textContent = data.is_typing ? "Koi type kar raha hai..." : "";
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


def is_logged_in():
    return bool(session.get("logged_in"))


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def push_system_message(text):
    item = {"type": "system", "text": text, "time": now_str()}
    messages_history.append(item)
    if len(messages_history) > 100:
        messages_history.pop(0)
    socketio.emit("new_message", item)


@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        if request.form.get("pass") == PASSWORD:
            session["logged_in"] = True
            push_system_message("Ek user login hua.")
            return redirect("/")
        return "Galat password! <a href='/'>Dobara koshish karein</a>"

    if not is_logged_in():
        return LOGIN_HTML

    return DASHBOARD_HTML


@app.route("/logout")
def logout():
    if is_logged_in():
        push_system_message("Ek user logout ho gaya.")
    session.clear()
    return redirect("/")


@socketio.on("connect")
def handle_connect():
    if not is_logged_in():
        disconnect()
        return
    emit("init_state", {
        "secret_link": latest_secret_link,
        "messages": messages_history,
    })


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
    item = {"type": "chat", "text": text, "time": now_str()}
    messages_history.append(item)
    if len(messages_history) > 100:
        messages_history.pop(0)
    emit("new_message", item, broadcast=True)


@socketio.on("typing")
def handle_typing(data):
    if not is_logged_in():
        return
    is_typing = bool((data or {}).get("is_typing", False))
    emit("user_typing", {"is_typing": is_typing}, broadcast=True, include_self=False)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port)
