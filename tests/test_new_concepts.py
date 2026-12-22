"""The 3 NEW concepts. For each: attack with the defence OFF (works),
then ON (blocked)."""
from app import get_db
from conftest import login_as, post


def status_of(app, mission_id):
    with app.app_context():
        return get_db().execute("SELECT status FROM missions WHERE id=?", (mission_id,)).fetchone()[0]


def mission_count(app):
    with app.app_context():
        return get_db().execute("SELECT COUNT(*) FROM missions").fetchone()[0]


ASSIGN = {"hero": "stormfront", "title": "Free Mission For Me", "city": "iron_valley",
          "danger": "1", "briefing": "Easy."}

# ===================== CONCEPT 1: Role-based access control ==================
# Attack: stormfront is a normal hero. He tries to use the commander's pages.

def test_rbac_OFF_hero_can_use_commander_pages(make_app):
    app = make_app(RBAC_ON=False)
    c = app.test_client()
    login_as(c, "stormfront")
    assert c.get("/admin").status_code == 200                       # attack works
    post(c, "/admin/missions/1/status", {"status": "completed"}, token_from="/missions")
    assert status_of(app, 1) == "completed"                         # nightowl's mission changed!
    post(c, "/admin/assign", ASSIGN, token_from="/missions")
    assert mission_count(app) == 4                                  # he assigned himself a mission


def test_rbac_ON_hero_is_blocked(make_app):
    app = make_app(RBAC_ON=True)
    c = app.test_client()
    login_as(c, "stormfront")
    assert c.get("/admin").status_code == 403                       # attack blocked
    r = post(c, "/admin/missions/1/status", {"status": "completed"}, token_from="/missions")
    assert r.status_code == 403
    assert status_of(app, 1) == "assigned"
    r = post(c, "/admin/assign", ASSIGN, token_from="/missions")
    assert r.status_code == 403
    assert mission_count(app) == 3


def test_rbac_ON_commander_still_allowed(make_app):
    app = make_app(RBAC_ON=True)
    c = app.test_client()
    login_as(c, "commander")
    assert c.get("/admin").status_code == 200
    post(c, "/admin/missions/1/status", {"status": "completed"}, token_from="/missions")
    assert status_of(app, 1) == "completed"
    post(c, "/admin/assign", ASSIGN, token_from="/missions")
    assert mission_count(app) == 4


def test_commander_assign_validates_hero(make_app):
    app = make_app()
    c = app.test_client()
    login_as(c, "commander")
    r = post(c, "/admin/assign", {**ASSIGN, "hero": "commander"}, token_from="/missions")
    assert r.status_code == 400                                     # can only assign to heroes


# ============================ CONCEPT 2: CSRF ================================
# Attack: a hostile page makes nightowl's browser send a POST without our token.
# We simulate that forged request by sending the POST with NO csrf_token.

def test_csrf_OFF_forged_abort_works(make_app):
    app = make_app(CSRF_ON=False)
    c = app.test_client()
    login_as(c, "nightowl")
    c.post("/missions/1/abort")                                     # forged, no token
    assert status_of(app, 1) == "aborted"                           # attack works


def test_csrf_ON_forged_abort_blocked(make_app):
    app = make_app(CSRF_ON=True)
    c = app.test_client()
    login_as(c, "nightowl")
    r = c.post("/missions/1/abort")                                 # forged, no token
    assert r.status_code == 400
    assert status_of(app, 1) == "assigned"                          # attack blocked


def test_csrf_ON_wrong_token_blocked(make_app):
    app = make_app(CSRF_ON=True)
    c = app.test_client()
    login_as(c, "nightowl")
    r = c.post("/missions/1/abort", data={"csrf_token": "guessed-value"})
    assert r.status_code == 400 and status_of(app, 1) == "assigned"


def test_csrf_ON_real_form_still_works(make_app):
    app = make_app(CSRF_ON=True)
    c = app.test_client()
    login_as(c, "nightowl")
    post(c, "/missions/1/abort", {}, token_from="/missions")        # token from our own page
    assert status_of(app, 1) == "aborted"


def test_csrf_OFF_cross_site_request_with_evil_origin_works(make_app):
    """Closer to a real attack: the browser sends the victim's cookie AND an Origin of the attacker's site."""
    app = make_app(CSRF_ON=False)
    c = app.test_client()
    login_as(c, "nightowl")
    c.post("/missions/1/abort", headers={"Origin": "http://evil.example"})
    assert status_of(app, 1) == "aborted"                           # attack works


def test_csrf_ON_cross_site_request_with_evil_origin_blocked(make_app):
    app = make_app(CSRF_ON=True)
    c = app.test_client()
    login_as(c, "nightowl")
    r = c.post("/missions/1/abort", headers={"Origin": "http://evil.example"})
    assert r.status_code == 400 and status_of(app, 1) == "assigned"  # attack blocked


# ======================= CONCEPT 3: Security headers =========================
# Attack: clickjacking - an attacker puts our page in an invisible <iframe>.
# Without X-Frame-Options / frame-ancestors the browser allows it.

def test_headers_OFF_page_can_be_framed(make_app):
    app = make_app(HEADERS_ON=False)
    r = app.test_client().get("/login")
    assert "X-Frame-Options" not in r.headers                       # attack works
    assert "Content-Security-Policy" not in r.headers


def test_headers_ON_framing_forbidden(make_app):
    app = make_app(HEADERS_ON=True)
    r = app.test_client().get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"                   # attack blocked
    csp = r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_headers_on_error_pages_too(app):
    assert app.test_client().get("/nope").headers["X-Frame-Options"] == "DENY"
