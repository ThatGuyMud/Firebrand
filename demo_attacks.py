"""Live demo: runs each attack with the defence OFF, then ON, and prints a table.
Uses a temporary database, so it never touches your real data.

    python demo_attacks.py
"""
import os
import re
import tempfile

from cryptography.fernet import Fernet

from app import create_app, get_db, seed_db


def build(**flags):
    d = tempfile.mkdtemp()
    app = create_app({"DATABASE": os.path.join(d, "demo.db"), "LOG_FILE": os.path.join(d, "demo.log"),
                      "SECRET_KEY": "demo-secret", "FERNET_KEY": Fernet.generate_key().decode(), **flags})
    seed_db(app)
    return app


def token(c, path):
    html = c.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(c, user, pw):
    c.post("/login", data={"username": user, "password": pw, "csrf_token": token(c, "/login")})


def value(app, sql):
    with app.app_context():
        return get_db().execute(sql).fetchone()[0]


def rbac(on):
    app = build(RBAC_ON=on)
    c = app.test_client()
    login(c, "stormfront", "Storm-pass-456")             # a normal hero, not the commander
    page = c.get("/admin").status_code
    c.post("/admin/missions/1/status", data={"status": "completed", "csrf_token": token(c, "/missions")})
    status = value(app, "SELECT status FROM missions WHERE id=1")
    return f"GET /admin -> {page}; nightowl's mission 1 status = {status}"


def csrf(on):
    app = build(CSRF_ON=on)
    c = app.test_client()
    login(c, "nightowl", "Night-pass-123")
    code = c.post("/missions/1/abort").status_code       # forged request: no token
    status = value(app, "SELECT status FROM missions WHERE id=1")
    return f"forged POST -> {code}; mission 1 status = {status}"


def headers(on):
    app = build(HEADERS_ON=on)
    h = app.test_client().get("/login").headers
    return f"X-Frame-Options = {h.get('X-Frame-Options', 'MISSING')}"


for name, fn in [("RBAC (Elevation of privilege)", rbac),
                 ("CSRF (Spoofing / Tampering)", csrf),
                 ("Security headers (Clickjacking)", headers)]:
    print(f"\n=== {name} ===")
    print("  defence OFF:", fn(False), " <-- attack WORKS")
    print("  defence ON :", fn(True), " <-- attack BLOCKED")
