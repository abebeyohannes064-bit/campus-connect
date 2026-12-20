import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, send_from_directory,
    jsonify, session, redirect, url_for
)
from flask_socketio import SocketIO, emit, join_room, leave_room
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "campus-connect-change-this-in-production")
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024  # 15 MB max

ALLOWED_EXTENSIONS = {"pdf", "pptx", "docx", "xlsx", "txt", "zip", "png", "jpg", "jpeg"}
UV_ID_PATTERN = re.compile(r"^[A-Za-z0-9/-]{4,20}$")
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,20}$")
DB_PATH = "campus.db"

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
socketio = SocketIO(app, cors_allowed_origins="*")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uv_id TEXT UNIQUE NOT NULL,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            department TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS rooms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            room_type TEXT NOT NULL CHECK(room_type IN ('group', 'channel', 'dm')),
            is_private INTEGER DEFAULT 0,
            invite_code TEXT UNIQUE NOT NULL,
            owner_uv_id TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS room_members (
            room_id INTEGER NOT NULL,
            uv_id TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            joined_at TEXT NOT NULL,
            PRIMARY KEY (room_id, uv_id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_id INTEGER NOT NULL,
            sender_id TEXT NOT NULL,
            sender_name TEXT NOT NULL,
            text TEXT,
            file_name TEXT,
            original_file_name TEXT,
            created_at TEXT NOT NULL,
            date_label TEXT NOT NULL
        )
    """)

    count = c.execute("SELECT COUNT(*) FROM rooms WHERE owner_uv_id = 'SYSTEM'").fetchone()[0]
    if count == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        defaults = [
            ("General Campus", "Main chat for all university students", "group", 0, "CAMPUS01", "SYSTEM"),
            ("Announcements", "Official campus notices & exam updates", "channel", 0, "NEWS0001", "SYSTEM"),
            ("Handouts & Past Exams", "Share PDFs, slides, and study guides", "group", 0, "FILES001", "SYSTEM"),
        ]
        for name, desc, rtype, priv, code, owner in defaults:
            c.execute(
                "INSERT OR IGNORE INTO rooms (name, description, room_type, is_private, invite_code, owner_uv_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (name, desc, rtype, priv, code, owner, now),
            )

    conn.commit()
    conn.close()


def ensure_default_rooms(uv_id):
    conn = get_db()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    defaults = conn.execute("SELECT id FROM rooms WHERE owner_uv_id = 'SYSTEM'").fetchall()
    for r in defaults:
        conn.execute(
            "INSERT OR IGNORE INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'member', ?)",
            (r["id"], uv_id, now),
        )
    conn.commit()
    conn.close()


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def can_post(room, role):
    if room["room_type"] in ("group", "dm"):
        return True
    return role == "admin"


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_uv_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Not logged in"}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated


# ---------- AUTH ----------
@app.route("/login")
def login_page():
    if "user_uv_id" in session:
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    uv_id = data.get("uv_id", "").strip().upper()
    username = data.get("username", "").strip().lstrip("@").lower()
    full_name = data.get("full_name", "").strip()
    department = data.get("department", "").strip() or "General"
    password = data.get("password", "")

    if not UV_ID_PATTERN.match(uv_id):
        return jsonify({"error": "Invalid University ID format (e.g. BDU1601234)"}), 400
    if not USERNAME_PATTERN.match(username):
        return jsonify({"error": "Username must be 3-20 letters, numbers, or _"}), 400
    if len(full_name) < 2:
        return jsonify({"error": "Please enter your full name"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    pw_hash = generate_password_hash(password)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO users (uv_id, username, full_name, department, password_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (uv_id, username, full_name, department, pw_hash, now),
        )
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({"error": "University ID or @username is already taken"}), 409

    ensure_default_rooms(uv_id)
    session["user_uv_id"] = uv_id
    session["user_username"] = username
    session["user_name"] = full_name
    session["user_dept"] = department
    return jsonify({"ok": True})


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    identifier = data.get("uv_id", "").strip()
    password = data.get("password", "")

    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE uv_id = ? OR LOWER(username) = ?",
        (identifier.upper(), identifier.lstrip("@").lower()),
    ).fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Wrong ID/username or password"}), 401

    ensure_default_rooms(user["uv_id"])
    session["user_uv_id"] = user["uv_id"]
    session["user_username"] = user["username"]
    session["user_name"] = user["full_name"]
    session["user_dept"] = user["department"]
    return jsonify({"ok": True})


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


# ---------- MAIN PAGE ----------
@app.route("/")
@login_required
def index():
    ensure_default_rooms(session["user_uv_id"])
    return render_template(
        "index.html",
        user_uv_id=session["user_uv_id"],
        user_username=session["user_username"],
        user_name=session["user_name"],
        user_dept=session["user_dept"],
    )


# ---------- PROFILE (SELF & OTHER STUDENTS) ----------
@app.route("/api/profile", methods=["GET", "POST"])
@login_required
def profile():
    me = session["user_uv_id"]
    conn = get_db()

    if request.method == "POST":
        data = request.get_json() or {}
        full_name = data.get("full_name", "").strip()
        department = data.get("department", "").strip() or "General"
        if len(full_name) < 2:
            conn.close()
            return jsonify({"error": "Name must be at least 2 characters"}), 400
        conn.execute(
            "UPDATE users SET full_name = ?, department = ? WHERE uv_id = ?",
            (full_name, department, me),
        )
        conn.commit()
        session["user_name"] = full_name
        session["user_dept"] = department

    user = conn.execute(
        "SELECT uv_id, username, full_name, department, created_at FROM users WHERE uv_id = ?",
        (me,),
    ).fetchone()
    conn.close()
    return jsonify(dict(user))


@app.route("/api/users/<uv_id>", methods=["GET"])
@login_required
def get_user_profile(uv_id):
    conn = get_db()
    user = conn.execute(
        "SELECT uv_id, username, full_name, department, created_at FROM users WHERE uv_id = ?",
        (uv_id.strip().upper(),),
    ).fetchone()
    conn.close()
    if not user:
        return jsonify({"error": "Student not found"}), 404
    return jsonify(dict(user))


# ---------- ROOMS (GROUPS, CHANNELS, PRIVATE DMs) ----------
@app.route("/api/rooms", methods=["GET"])
@login_required
def list_my_rooms():
    me = session["user_uv_id"]
    conn = get_db()
    rows = conn.execute("""
        SELECT r.*, rm.role,
               (SELECT COUNT(*) FROM room_members WHERE room_id = r.id) AS member_count,
               (SELECT text FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1) AS last_text,
               (SELECT original_file_name FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1) AS last_file,
               (SELECT created_at FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1) AS last_time,
               (SELECT sender_id FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1) AS last_sender,
               (SELECT sender_name FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1) AS last_sender_name
        FROM rooms r
        JOIN room_members rm ON r.id = rm.room_id
        WHERE rm.uv_id = ?
        ORDER BY COALESCE((SELECT id FROM messages WHERE room_id = r.id ORDER BY id DESC LIMIT 1), 0) DESC, r.id DESC
    """, (me,)).fetchall()

    result = []
    for r in rows:
        item = dict(r)
        if item["room_type"] == "dm":
            other = conn.execute("""
                SELECT u.full_name, u.username, u.department, u.uv_id
                FROM room_members m
                JOIN users u ON m.uv_id = u.uv_id
                WHERE m.room_id = ? AND m.uv_id != ?
            """, (item["id"], me)).fetchone()
            if other:
                item["display_name"] = other["full_name"]
                item["display_sub"] = f"@{other['username']} • {other['department']}"
                item["other_uv_id"] = other["uv_id"]
            else:
                item["display_name"] = item["name"]
                item["display_sub"] = "Private chat"
                item["other_uv_id"] = None
        else:
            item["display_name"] = item["name"]
            item["display_sub"] = item["description"] or f"{item['member_count']} members"
            item["other_uv_id"] = None
        result.append(item)

    conn.close()
    return jsonify(result)


@app.route("/api/rooms/discover", methods=["GET"])
@login_required
def discover_rooms():
    q = f"%{request.args.get('q', '').strip()}%"
    me = session["user_uv_id"]
    conn = get_db()
    rows = conn.execute("""
        SELECT r.id, r.name, r.description, r.room_type,
               (SELECT COUNT(*) FROM room_members WHERE room_id = r.id) AS member_count,
               EXISTS(SELECT 1 FROM room_members WHERE room_id = r.id AND uv_id = ?) AS joined
        FROM rooms r
        WHERE r.is_private = 0 AND r.room_type IN ('group', 'channel')
          AND (r.name LIKE ? OR r.description LIKE ?)
        ORDER BY member_count DESC
        LIMIT 30
    """, (me, q, q)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/rooms", methods=["POST"])
@login_required
def create_room():
    data = request.get_json() or {}
    name = data.get("name", "").strip()
    description = data.get("description", "").strip()
    room_type = data.get("room_type", "group")
    is_private = 0

    if len(name) < 2:
        return jsonify({"error": "Name must be at least 2 characters"}), 400
    if room_type not in ("group", "channel"):
        return jsonify({"error": "Invalid type"}), 400

    me = session["user_uv_id"]
    invite_code = secrets.token_hex(4).upper()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO rooms (name, description, room_type, is_private, invite_code, owner_uv_id, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (name, description, room_type, is_private, invite_code, me, now),
    )
    room_id = cur.lastrowid
    cur.execute(
        "INSERT INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'admin', ?)",
        (room_id, me, now),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "room_id": room_id}), 201


@app.route("/api/rooms/join", methods=["POST"])
@login_required
def join_room_route():
    data = request.get_json() or {}
    room_id = data.get("room_id")
    me = session["user_uv_id"]
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    conn = get_db()
    room = conn.execute(
        "SELECT * FROM rooms WHERE id = ? AND is_private = 0 AND room_type IN ('group', 'channel')",
        (room_id,),
    ).fetchone()
    if not room:
        conn.close()
        return jsonify({"error": "Room not found"}), 404

    conn.execute(
        "INSERT OR IGNORE INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'member', ?)",
        (room["id"], me, now),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "room_id": room["id"]})


# ---------- ROOM MEMBERS (VIEW, ADD & MESSAGE PRIVATELY) ----------
@app.route("/api/rooms/<int:room_id>/members", methods=["GET"])
@login_required
def get_room_members(room_id):
    me = session["user_uv_id"]
    conn = get_db()
    in_room = conn.execute(
        "SELECT 1 FROM room_members WHERE room_id = ? AND uv_id = ?", (room_id, me)
    ).fetchone()
    if not in_room:
        conn.close()
        return jsonify({"error": "Not a member of this room"}), 403

    rows = conn.execute("""
        SELECT u.uv_id, u.username, u.full_name, u.department, rm.role
        FROM room_members rm
        JOIN users u ON rm.uv_id = u.uv_id
        WHERE rm.room_id = ?
        ORDER BY rm.role DESC, u.full_name ASC
    """, (room_id,)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/rooms/<int:room_id>/members/add", methods=["POST"])
@login_required
def add_room_member(room_id):
    me = session["user_uv_id"]
    data = request.get_json() or {}
    target_id = data.get("uv_id", "").strip().upper()
    if not target_id:
        return jsonify({"error": "Missing student ID"}), 400

    conn = get_db()
    room = conn.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()
    member = conn.execute(
        "SELECT role FROM room_members WHERE room_id = ? AND uv_id = ?", (room_id, me)
    ).fetchone()
    if not room or room["room_type"] == "dm" or not member:
        conn.close()
        return jsonify({"error": "Cannot add members to this chat"}), 403

    target = conn.execute("SELECT uv_id, full_name FROM users WHERE uv_id = ?", (target_id,)).fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "Student not found"}), 404

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn.execute(
        "INSERT OR IGNORE INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'member', ?)",
        (room_id, target_id, now),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------- FIND PEOPLE BY @USERNAME OR ID & START PRIVATE DM ----------
@app.route("/api/users/search", methods=["GET"])
@login_required
def search_users():
    raw_q = request.args.get("q", "").strip().lstrip("@")
    q = f"%{raw_q}%"
    me = session["user_uv_id"]
    conn = get_db()
    rows = conn.execute("""
        SELECT uv_id, username, full_name, department
        FROM users
        WHERE uv_id != ? AND (username LIKE ? OR full_name LIKE ? OR uv_id LIKE ? OR department LIKE ?)
        ORDER BY full_name ASC
        LIMIT 30
    """, (me, q, q, q, q)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/dm", methods=["POST"])
@login_required
def start_dm():
    data = request.get_json() or {}
    target_id = data.get("uv_id", "").strip().upper()
    me = session["user_uv_id"]

    if not target_id or target_id == me:
        return jsonify({"error": "Invalid student"}), 400

    conn = get_db()
    target = conn.execute(
        "SELECT uv_id, full_name, username FROM users WHERE uv_id = ?", (target_id,)
    ).fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "Student not found"}), 404

    pair = sorted([me, target_id])
    dm_code = f"DM_{pair[0]}_{pair[1]}"

    existing = conn.execute("SELECT id FROM rooms WHERE invite_code = ?", (dm_code,)).fetchone()
    if existing:
        room_id = existing["id"]
    else:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        room_name = f"{session['user_name']} & {target['full_name']}"
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO rooms (name, description, room_type, is_private, invite_code, owner_uv_id, created_at) "
            "VALUES (?, 'Private chat', 'dm', 1, ?, ?, ?)",
            (room_name, dm_code, me, now),
        )
        room_id = cur.lastrowid
        cur.execute(
            "INSERT INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'member', ?)",
            (room_id, me, now),
        )
        cur.execute(
            "INSERT INTO room_members (room_id, uv_id, role, joined_at) VALUES (?, ?, 'member', ?)",
            (room_id, target_id, now),
        )
        conn.commit()

    conn.close()
    return jsonify({"ok": True, "room_id": room_id})


# ---------- MESSAGES & FILES ----------
@app.route("/api/rooms/<int:room_id>/messages")
@login_required
def get_messages(room_id):
    me = session["user_uv_id"]
    conn = get_db()
    member = conn.execute(
        "SELECT role FROM room_members WHERE room_id = ? AND uv_id = ?", (room_id, me)
    ).fetchone()
    if not member:
        conn.close()
        return jsonify({"error": "You do not have access to this private chat"}), 403

    rows = conn.execute(
        "SELECT * FROM messages WHERE room_id = ? ORDER BY id ASC LIMIT 300", (room_id,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/upload", methods=["POST"])
@login_required
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file selected"}), 400
    file = request.files["file"]
    room_id = int(request.form.get("room_id", 0))
    me = session["user_uv_id"]

    conn = get_db()
    room = conn.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()
    member = conn.execute(
        "SELECT role FROM room_members WHERE room_id = ? AND uv_id = ?", (room_id, me)
    ).fetchone()
    if not room or not member:
        conn.close()
        return jsonify({"error": "Unauthorized"}), 403
    if not can_post(room, member["role"]):
        conn.close()
        return jsonify({"error": "Only channel admins can post files"}), 403
    if file.filename == "" or not allowed_file(file.filename):
        conn.close()
        return jsonify({"error": "File type not allowed"}), 400

    original_name = secure_filename(file.filename)
    stored_name = f"{int(datetime.now().timestamp())}_{original_name}"
    file.save(os.path.join(app.config["UPLOAD_FOLDER"], stored_name))

    now_time = datetime.now().strftime("%I:%M %p").lstrip("0")
    date_label = datetime.now().strftime("%B %d")
    sender_name = session["user_name"]

    conn.execute(
        "INSERT INTO messages (room_id, sender_id, sender_name, text, file_name, original_file_name, created_at, date_label) "
        "VALUES (?, ?, ?, '', ?, ?, ?, ?)",
        (room_id, me, sender_name, stored_name, original_name, now_time, date_label),
    )
    conn.commit()
    conn.close()

    msg = {
        "room_id": room_id,
        "sender_id": me,
        "sender_name": sender_name,
        "text": "",
        "file_name": stored_name,
        "original_file_name": original_name,
        "created_at": now_time,
        "date_label": date_label,
    }
    socketio.emit("new_message", msg, to=f"room_{room_id}")
    return jsonify(msg)


@app.route("/uploads/<filename>")
@login_required
def download_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)


# ---------- SOCKET.IO ----------
@socketio.on("join")
def on_join(data):
    if "user_uv_id" not in session:
        return
    room_id = data.get("room_id")
    if not room_id:
        return
    conn = get_db()
    member = conn.execute(
        "SELECT 1 FROM room_members WHERE room_id = ? AND uv_id = ?",
        (room_id, session["user_uv_id"]),
    ).fetchone()
    conn.close()
    if member:
        join_room(f"room_{room_id}")


@socketio.on("leave")
def on_leave(data):
    room_id = data.get("room_id")
    if room_id:
        leave_room(f"room_{room_id}")


@socketio.on("send_message")
def handle_send_message(data):
    if "user_uv_id" not in session:
        return
    room_id = data.get("room_id")
    text = data.get("text", "").strip()
    if not room_id or not text:
        return

    me = session["user_uv_id"]
    conn = get_db()
    room = conn.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()
    member = conn.execute(
        "SELECT role FROM room_members WHERE room_id = ? AND uv_id = ?", (room_id, me)
    ).fetchone()
    if not room or not member or not can_post(room, member["role"]):
        conn.close()
        return

    now_time = datetime.now().strftime("%I:%M %p").lstrip("0")
    date_label = datetime.now().strftime("%B %d")
    sender_name = session["user_name"]

    conn.execute(
        "INSERT INTO messages (room_id, sender_id, sender_name, text, file_name, original_file_name, created_at, date_label) "
        "VALUES (?, ?, ?, ?, '', '', ?, ?)",
        (room_id, me, sender_name, text, now_time, date_label),
    )
    conn.commit()
    conn.close()

    emit(
        "new_message",
        {
            "room_id": room_id,
            "sender_id": me,
            "sender_name": sender_name,
            "text": text,
            "file_name": "",
            "original_file_name": "",
            "created_at": now_time,
            "date_label": date_label,
        },
        to=f"room_{room_id}",
    )


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port, debug=False)