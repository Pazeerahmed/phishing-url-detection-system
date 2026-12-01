"""PhishGuard Flask application."""
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from phishguard.detector import analyze

DB_PATH = Path(os.environ.get("PHISHGUARD_DB", str(Path(__file__).resolve().parent / "instance" / "phishguard.sqlite3")))

def database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
                      MAX_CONTENT_LENGTH=16384, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax")
    if test_config:
        app.config.update(test_config)
    with database() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, url TEXT NOT NULL,
                risk_score INTEGER NOT NULL, classification TEXT NOT NULL,
                scanned_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id)
            );
        """)

    @app.before_request
    def csrf_setup():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(24)

    def valid_csrf():
        return bool(session.get("csrf_token")) and secrets.compare_digest(
            request.form.get("csrf_token", ""), session["csrf_token"])

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "form-action 'self'; base-uri 'self'; object-src 'none'")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def add_user():
        return {"current_user": session.get("username")}

    @app.get("/")
    def index():
        return render_template("index.html", result=None)

    @app.post("/scan")
    def scan():
        if not valid_csrf():
            return "Invalid CSRF token", 400
        try:
            result = analyze(request.form.get("url", ""))
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("index"))
        if session.get("user_id"):
            with database() as con:
                con.execute(
                    "INSERT INTO scans(user_id,url,risk_score,classification,scanned_at) VALUES (?,?,?,?,?)",
                    (session["user_id"], result["url"], result["risk_score"],
                     result["classification"], datetime.now(timezone.utc).isoformat()))
                con.commit()
        return render_template("index.html", result=result)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            if not valid_csrf():
                return "Invalid CSRF token", 400
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not 3 <= len(username) <= 32 or not username.replace("_", "").isalnum():
                flash("Username must have 3–32 letters, numbers or underscores.", "error")
            elif not 12 <= len(password) <= 128:
                flash("Password must be 12–128 characters.", "error")
            else:
                try:
                    with database() as con:
                        con.execute("INSERT INTO users(username,password_hash) VALUES (?,?)",
                                    (username, generate_password_hash(password)))
                        con.commit()
                    flash("Account created. Please log in.", "success")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("That username is unavailable.", "error")
        return render_template("auth.html", action="register")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if not valid_csrf():
                return "Invalid CSRF token", 400
            with database() as con:
                user = con.execute("SELECT * FROM users WHERE username=?",
                                   (request.form.get("username", "").strip(),)).fetchone()
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear()
                session.update(user_id=user["id"], username=user["username"],
                               csrf_token=secrets.token_hex(24))
                return redirect(url_for("history"))
            flash("Invalid username or password.", "error")
        return render_template("auth.html", action="login")

    @app.post("/logout")
    def logout():
        if not valid_csrf():
            return "Invalid CSRF token", 400
        session.clear()
        return redirect(url_for("index"))

    @app.get("/history")
    def history():
        if not session.get("user_id"):
            return redirect(url_for("login"))
        with database() as con:
            records = con.execute(
                "SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 50",
                (session["user_id"],)).fetchall()
        return render_template("history.html", scans=records)

    return app

app = create_app()
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
