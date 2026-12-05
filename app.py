import base64
import io
import os
import re
import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import qrcode
from flask import Flask, abort, jsonify, redirect, render_template, request, session

from otp_mail import send_code
from otp_store import AuthStore, valid_email

ROOT = Path(__file__).resolve().parent
SECRET = os.environ.get("SESSION_SECRET_KEY", "")
if len(SECRET) < 32:
    raise RuntimeError("Set SESSION_SECRET_KEY to a random value of at least 32 characters")
app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") != "0",
                  MAX_CONTENT_LENGTH=16384)
auth = AuthStore(os.environ.get("FOOD_FEST_DB_PATH", str(ROOT / "database.db")), SECRET)
ROLES = {"student", "manager"}
EVENTS = {"food", "dj"}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
EVENT_ZONE = timezone(timedelta(minutes=int(os.environ.get("EVENT_UTC_OFFSET_MINUTES", "330"))))


def init_db():
    with closing(auth.connect()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, role TEXT);
            CREATE TABLE IF NOT EXISTS qr_codes (
                token TEXT PRIMARY KEY, email TEXT, event TEXT, status TEXT, created_at TIMESTAMP
            );
        """)
        for role in sorted(ROLES):
            email = os.environ.get("FOOD_FEST_" + role.upper() + "_EMAIL", "").strip().casefold()
            if email:
                if not valid_email(email):
                    raise RuntimeError("Invalid configured Food Fest user email")
                db.execute("INSERT OR IGNORE INTO users VALUES (?, ?)", (email, role))


init_db()


def account_role(email):
    with closing(auth.connect()) as db:
        roles = db.execute("SELECT role FROM users WHERE lower(email)=?", (email,)).fetchall()
        return roles[0][0] if len(roles) == 1 and roles[0][0] in ROLES else None


def current_account(role):
    email = auth.identity(session.get("sid"))
    return email if email and account_role(email) == role else None


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_form():
    expected = session.get("csrf")
    supplied = request.form.get("csrf", "")
    if not expected or not supplied.isascii() or not secrets.compare_digest(expected, supplied):
        abort(400)


@app.after_request
def prevent_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return render_template("index.html")


def login_page(role, step="enter", email="", error=None, notice=None, status=200):
    return render_template("login.html", role=role, step=step, email=email,
                           error=error, notice=notice, csrf=csrf_token()), status


@app.route("/login/<role>", methods=["GET", "POST"])
def login(role):
    if role not in ROLES:
        abort(404)
    if request.method == "GET":
        return login_page(role)
    check_form()
    email = request.form.get("email", "").strip().casefold()
    if not valid_email(email):
        return login_page(role, error="Enter a valid email address.", status=400)
    if not auth.reserve("send", email, request.remote_addr or ""):
        return login_page(role, error="Too many requests. Try again later.", status=429)
    if session.get("challenge"):
        auth.discard(session.pop("challenge"))
    if account_role(email) == role:
        ident, code = auth.issue(email, role)
        try:
            send_code(email, code)
        except Exception:
            auth.discard(ident)
            app.logger.warning("OTP mail delivery failed")
        else:
            session["challenge"] = ident
    return login_page(role, "verify", email, notice="If the details match, a sign-in code will be sent.")


@app.post("/verify")
def verify():
    check_form()
    email = request.form.get("email", "").strip().casefold()
    view = request.form.get("role")
    view = view if view in ROLES else "student"
    if not valid_email(email):
        return login_page(view, error="Enter a valid email address.", status=400)
    if not auth.reserve("verify", email, request.remote_addr or ""):
        return login_page(view, "verify", email, "Too many attempts. Try again later.", status=429)
    role = auth.verify(session.get("challenge"), email, request.form.get("otp"))
    if role not in ROLES or account_role(email) != role:
        return login_page(view, "verify", email, "Invalid or expired sign-in code.", status=400)
    auth.end_session(session.get("sid"))
    session.clear()
    session["sid"] = auth.start_session(email)
    return redirect("/dashboard" if role == "student" else "/scanner")


@app.get("/dashboard")
def dashboard():
    email = current_account("student")
    if not email:
        return redirect("/")
    return render_template("dashboard.html", email=email, csrf=csrf_token())


@app.post("/generate-qr/<event>")
def generate_qr(event):
    email = current_account("student")
    if not email:
        return jsonify(error="Unauthorized"), 401
    if not request.is_json:
        abort(415)
    if event not in EVENTS:
        return jsonify(error="Unknown event"), 404
    now = datetime.now(timezone.utc)
    hour = now.astimezone(EVENT_ZONE).hour
    if event == "food" and hour >= 18:
        return jsonify(error="Lunch QR closed after 6 PM"), 403
    if event == "dj" and hour != 17:
        return jsonify(error="DJ QR only available between 5 PM and 6 PM"), 403
    cutoff = (now - timedelta(hours=6)).timestamp()
    with closing(auth.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT token FROM qr_codes WHERE email=? AND event=? AND status='unused' "
            "AND typeof(created_at) IN ('real', 'integer') AND created_at>?",
            (email, event, cutoff),
        ).fetchone()
        token = existing[0] if existing else secrets.token_urlsafe(32)
        if not existing:
            db.execute("INSERT INTO qr_codes VALUES (?, ?, ?, ?, ?)",
                       (token, email, event, "unused", now.timestamp()))
    image = io.BytesIO()
    qrcode.make(token).save(image, format="PNG")
    return jsonify(qr="data:image/png;base64," + base64.b64encode(image.getvalue()).decode("ascii"))


@app.get("/scanner")
def scanner():
    if not current_account("manager"):
        return redirect("/")
    return render_template("scanner.html", csrf=csrf_token())


@app.post("/validate")
def validate():
    if not current_account("manager"):
        return jsonify(error="Unauthorized"), 401
    data = request.get_json(silent=True)
    token = data.get("token") if isinstance(data, dict) else None
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        return jsonify(status="Invalid QR")
    now = datetime.now(timezone.utc)
    with closing(auth.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT email, event, status, created_at FROM qr_codes WHERE token=?",
                         (token,)).fetchone()
        if not row:
            return jsonify(status="Not Found")
        email, event, status, created = row
        if not isinstance(created, (int, float)) or created <= now.timestamp() - 21600:
            return jsonify(status="Expired QR")
        if status == "used":
            return jsonify(status="Already Used", student=email)
        db.execute("UPDATE qr_codes SET status='used' WHERE token=?", (token,))
    return jsonify(status="Accepted", student=email, event=event,
                   time=now.astimezone(EVENT_ZONE).isoformat())


@app.post("/logout")
def logout():
    check_form()
    auth.end_session(session.get("sid"))
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", "5000")))
