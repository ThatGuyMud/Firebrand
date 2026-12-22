"""Firebrand - a small Flask app for a superhero mission board.

Heroes log in and see ONLY their own missions. They can propose a mission,
accept an assigned mission, or abort one. The commander (admin) sees every
mission, assigns missions to heroes and changes mission status.
A hero's secret identity (real name) is stored encrypted.

Three NEW security concepts each have an ON/OFF switch (config flags) so we can
demonstrate the attack working (OFF) and being blocked (ON):
    RBAC_ON     - role-based access control (hero vs commander)
    CSRF_ON     - CSRF token on every POST form
    HEADERS_ON  - security headers (clickjacking / content-type / CSP)
The switches exist ONLY for the demo and the tests. Real deployments keep all ON.
"""
import logging
import os
import re
import secrets
import sqlite3
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, abort, current_app, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()  # reads SECRET_KEY and FERNET_KEY from .env (never committed)
except ImportError:  # pragma: no cover
    pass

# ---------------------------------------------------------------------------
# Allowlists: we describe what GOOD input looks like and reject everything else
# ---------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
REALNAME_RE = re.compile(r"^[A-Za-z ]{2,40}$")
TITLE_RE = re.compile(r"^[A-Za-z0-9 .,!?\-]{3,50}$")
SEARCH_RE = re.compile(r"^[A-Za-z0-9 .,!?\-]{0,40}$")
CITIES = {"metro_city", "star_harbor", "iron_valley"}      # invented cities
DANGER_LEVELS = {"1", "2", "3", "4", "5"}
STATUSES = {"proposed", "assigned", "accepted", "completed", "aborted"}

# Used so that a login for an unknown user takes about as long as for a real one
DUMMY_HASH = generate_password_hash("not-a-real-password")


def env_flag(name):
    """Defence switch read from .env. Anything except 0/false/off/no means ON.
    Only change a switch to false for the live demo, then put it back to true."""
    return os.environ.get(name, "true").strip().lower() not in ("0", "false", "off", "no")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT UNIQUE NOT NULL,       -- the hero name
    password_hash    TEXT NOT NULL,
    real_name_enc    TEXT NOT NULL,              -- secret identity, Fernet-encrypted
    role             TEXT NOT NULL DEFAULT 'hero'
);
CREATE TABLE IF NOT EXISTS missions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    hero_id   INTEGER NOT NULL REFERENCES users(id),
    title     TEXT NOT NULL,
    city      TEXT NOT NULL,
    danger    INTEGER NOT NULL,
    briefing  TEXT NOT NULL,
    status    TEXT NOT NULL DEFAULT 'proposed'
);
"""


# ---------------------------------------------------------------------------
# Database helpers (every query uses ? placeholders = parameterized queries)
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def find_missions(db, hero_id, q=""):
    """Search ONE hero's missions by title. The search text is passed as a
    parameter, never glued into the SQL string, so it can never change the query."""
    return db.execute(
        "SELECT id, title, city, danger, status FROM missions "
        "WHERE hero_id = ? AND title LIKE ? ORDER BY id",
        (hero_id, f"%{q}%"),
    ).fetchall()


def clean_for_log(text):
    """Keep only harmless characters so attackers cannot forge log lines."""
    return re.sub(r"[^A-Za-z0-9_.\-]", "?", text or "")[:30]


def seed_db(app):
    """Create invented demo heroes and missions (only if the DB is empty)."""
    fernet = Fernet(app.config["FERNET_KEY"])
    with app.app_context():
        db = get_db()
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        users = [
            ("nightowl", "Night-pass-123", "Omar Nightingale", "hero"),
            ("stormfront", "Storm-pass-456", "Sara Stormborn", "hero"),
            ("commander", "Cmdr-pass-789", "Chief Commander", "commander"),
        ]
        for name, pw, real, role in users:
            db.execute(
                "INSERT INTO users (username, password_hash, real_name_enc, role) "
                "VALUES (?, ?, ?, ?)",
                (name, generate_password_hash(pw),
                 fernet.encrypt(real.encode()).decode(), role),
            )
        missions = [
            (1, "Stop the Clock Tower Heist", "metro_city", 3, "Thieves are after the great clock.", "assigned"),
            (1, "Rescue the Runaway Balloon", "star_harbor", 2, "A festival balloon drifts out to sea.", "assigned"),
            (2, "Defend the Iron Bridge", "iron_valley", 4, "A giant robot approaches the bridge.", "assigned"),
        ]
        db.executemany(
            "INSERT INTO missions (hero_id, title, city, danger, briefing, status) "
            "VALUES (?, ?, ?, ?, ?, ?)", missions)
        db.commit()


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------
def create_app(test_config=None):
    app = Flask(__name__)
    base = os.path.dirname(os.path.abspath(__file__))
    app.config.update(
        # Secrets come from the environment (.env), never from the source code
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        FERNET_KEY=os.environ.get("FERNET_KEY"),
        DATABASE=os.path.join(base, "Firebrand.db"),
        LOG_FILE=os.path.join(base, "app.log"),
        # Secure session cookie
        SESSION_COOKIE_HTTPONLY=True,    # JavaScript cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",   # not sent on cross-site POSTs
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",  # true behind HTTPS
        PERMANENT_SESSION_LIFETIME=1800, # session expires after 30 minutes
        # New-concept switches (keep ALL True in real use)
        RBAC_ON=env_flag("RBAC_ON"),
        CSRF_ON=env_flag("CSRF_ON"),
        HEADERS_ON=env_flag("HEADERS_ON"),
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"] or not app.config["FERNET_KEY"]:
        raise RuntimeError("Set SECRET_KEY and FERNET_KEY in .env (see .env.example)")
    app.debug = False  # debug mode would expose an interactive console

    fernet = Fernet(app.config["FERNET_KEY"])

    # ---- Safe logging: to a file, no passwords, no raw user text ----------
    app.logger.handlers.clear()
    handler = logging.FileHandler(app.config["LOG_FILE"])
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        get_db().executescript(SCHEMA)

    # ---- Who is logged in? Always re-read from the DB, never trust the cookie
    @app.before_request
    def load_user():
        g.user = None
        uid = session.get("uid")
        if uid is not None:
            g.user = get_db().execute(
                "SELECT id, username, role FROM users WHERE id = ?", (uid,)
            ).fetchone()

    # ======================= NEW CONCEPT 1: CSRF ===========================
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def csrf_protect():
        if not app.config["CSRF_ON"]:
            return
        if request.method == "POST":
            sent = request.form.get("csrf_token", "").encode()
            expected = session.get("csrf", "").encode()
            if not expected or not secrets.compare_digest(sent, expected):
                app.logger.warning("CSRF check failed on %s", request.path)
                abort(400)

    # ================= NEW CONCEPT 2: security headers =====================
    @app.after_request
    def add_security_headers(resp):
        if app.config["HEADERS_ON"]:
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; object-src 'none'; "
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    # ==================== decorators: login and RBAC =======================
    def login_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapper

    # =============== NEW CONCEPT 3: role-based access control ==============
    def commander_required(view):
        @wraps(view)
        @login_required
        def wrapper(*args, **kwargs):
            if app.config["RBAC_ON"] and g.user["role"] != "commander":
                app.logger.warning("RBAC denied user_id=%s path=%s", g.user["id"], request.path)
                abort(403)
            return view(*args, **kwargs)
        return wrapper

    # ============================== routes ==================================
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("register.html")
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        real_name = request.form.get("real_name", "")
        if not USERNAME_RE.fullmatch(username):
            return render_template("register.html", error="Hero name: 3-20 chars, a-z 0-9 _ only."), 400
        if not 8 <= len(password) <= 64:
            return render_template("register.html", error="Password must be 8-64 characters."), 400
        if not REALNAME_RE.fullmatch(real_name):
            return render_template("register.html", error="Secret identity: 2-40 letters and spaces."), 400
        try:
            get_db().execute(
                "INSERT INTO users (username, password_hash, real_name_enc) VALUES (?, ?, ?)",
                (username, generate_password_hash(password),
                 fernet.encrypt(real_name.encode()).decode()))
            get_db().commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="That hero name is not available."), 400
        app.logger.info("New hero registered: %s", clean_for_log(username))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not USERNAME_RE.fullmatch(username):
            app.logger.warning("Login rejected (bad format): %s", clean_for_log(username))
            return render_template("login.html", error="Invalid hero name or password."), 400
        user = get_db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        # Always run one hash check so timing does not reveal if the user exists
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
        if not (user and ok):
            app.logger.warning("Login failed for: %s", clean_for_log(username))
            return render_template("login.html", error="Invalid hero name or password."), 401
        session.clear()              # new session on login (prevents fixation)
        session["uid"] = user["id"]
        session.permanent = True
        app.logger.info("Login ok: user_id=%s", user["id"])
        return redirect(url_for("missions"))

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/missions")
    @login_required
    def missions():
        q = request.args.get("q", "")
        if not SEARCH_RE.fullmatch(q):
            abort(400)
        rows = find_missions(get_db(), g.user["id"], q)   # only MY missions
        return render_template("missions.html", missions=rows, q=q)

    @app.route("/missions/new", methods=["GET", "POST"])
    @login_required
    def new_mission():
        form_data = {"cities": sorted(CITIES), "levels": sorted(DANGER_LEVELS)}
        if request.method == "GET":
            return render_template("new_mission.html", **form_data)
        title = request.form.get("title", "")
        city = request.form.get("city", "")
        danger = request.form.get("danger", "")
        briefing = request.form.get("briefing", "")
        error = None
        if not TITLE_RE.fullmatch(title):
            error = "Title: 3-50 letters, digits, spaces and . , ! ? -"
        elif city not in CITIES:
            error = "Choose a city from the list."
        elif danger not in DANGER_LEVELS:
            error = "Choose a danger level from the list."
        elif not 1 <= len(briefing) <= 300:
            error = "Briefing must be 1-300 characters."
        if error:
            return render_template("new_mission.html", error=error, **form_data), 400
        get_db().execute(
            "INSERT INTO missions (hero_id, title, city, danger, briefing, status) "
            "VALUES (?, ?, ?, ?, ?, 'proposed')",
            (g.user["id"], title, city, int(danger), briefing))
        get_db().commit()
        return redirect(url_for("missions"))

    @app.route("/missions/<int:mission_id>")
    @login_required
    def mission_detail(mission_id):
        # Ownership check is IN the query: "id = ? AND hero_id = ?"
        row = get_db().execute(
            "SELECT * FROM missions WHERE id = ? AND hero_id = ?",
            (mission_id, g.user["id"])).fetchone()
        if row is None:
            abort(404)   # 404 (not 403) so we do not reveal that it exists
        return render_template("mission.html", m=row)

    @app.route("/missions/<int:mission_id>/accept", methods=["POST"])
    @login_required
    def accept_mission(mission_id):
        get_db().execute(
            "UPDATE missions SET status = 'accepted' "
            "WHERE id = ? AND hero_id = ? AND status = 'assigned'",
            (mission_id, g.user["id"]))
        get_db().commit()
        return redirect(url_for("missions"))

    @app.route("/missions/<int:mission_id>/abort", methods=["POST"])
    @login_required
    def abort_mission(mission_id):
        get_db().execute(
            "UPDATE missions SET status = 'aborted' "
            "WHERE id = ? AND hero_id = ? AND status IN ('proposed', 'assigned', 'accepted')",
            (mission_id, g.user["id"]))
        get_db().commit()
        return redirect(url_for("missions"))

    @app.route("/profile")
    @login_required
    def profile():
        row = get_db().execute(
            "SELECT real_name_enc FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        try:
            real_name = fernet.decrypt(row["real_name_enc"].encode()).decode()
        except InvalidToken:
            real_name = "(unreadable)"
        return render_template("profile.html", real_name=real_name)

    @app.route("/admin")
    @commander_required
    def admin():
        rows = get_db().execute(
            "SELECT m.id, m.title, m.city, m.danger, m.status, u.username "
            "FROM missions m JOIN users u ON u.id = m.hero_id ORDER BY m.id").fetchall()
        return render_template("admin.html", missions=rows, statuses=sorted(STATUSES))

    @app.route("/admin/missions/<int:mission_id>/status", methods=["POST"])
    @commander_required
    def set_status(mission_id):
        status = request.form.get("status", "")
        if status not in STATUSES:
            abort(400)
        get_db().execute("UPDATE missions SET status = ? WHERE id = ?", (status, mission_id))
        get_db().commit()
        return redirect(url_for("admin"))

    @app.route("/admin/assign", methods=["GET", "POST"])
    @commander_required
    def assign():
        heroes = get_db().execute(
            "SELECT username FROM users WHERE role = 'hero' ORDER BY username").fetchall()
        form_data = {"heroes": [h["username"] for h in heroes],
                     "cities": sorted(CITIES), "levels": sorted(DANGER_LEVELS)}
        if request.method == "GET":
            return render_template("assign.html", **form_data)
        hero = request.form.get("hero", "")
        title = request.form.get("title", "")
        city = request.form.get("city", "")
        danger = request.form.get("danger", "")
        briefing = request.form.get("briefing", "")
        target = get_db().execute(
            "SELECT id FROM users WHERE username = ? AND role = 'hero'", (hero,)).fetchone()
        error = None
        if target is None:
            error = "Choose a hero from the list."
        elif not TITLE_RE.fullmatch(title):
            error = "Title: 3-50 letters, digits, spaces and . , ! ? -"
        elif city not in CITIES:
            error = "Choose a city from the list."
        elif danger not in DANGER_LEVELS:
            error = "Choose a danger level from the list."
        elif not 1 <= len(briefing) <= 300:
            error = "Briefing must be 1-300 characters."
        if error:
            return render_template("assign.html", error=error, **form_data), 400
        get_db().execute(
            "INSERT INTO missions (hero_id, title, city, danger, briefing, status) "
            "VALUES (?, ?, ?, ?, ?, 'assigned')",
            (target["id"], title, city, int(danger), briefing))
        get_db().commit()
        app.logger.info("Mission assigned by user_id=%s to hero_id=%s", g.user["id"], target["id"])
        return redirect(url_for("admin"))

    # ======== ONE error page for everything; details go to the log only =====
    @app.errorhandler(Exception)
    def handle_error(err):
        if isinstance(err, HTTPException):
            code = err.code
        else:
            code = 500
            app.logger.exception("Unhandled error")  # traceback -> log file only
        messages = {400: "Bad request.", 403: "You are not allowed to do that.",
                    404: "Page not found.", 405: "Method not allowed."}
        return render_template("error.html", code=code,
                               message=messages.get(code, "Something went wrong.")), code

    return app


if __name__ == "__main__":
    application = create_app()
    seed_db(application)
    application.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)
