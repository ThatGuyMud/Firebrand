"""Tests for the controls taught in the labs."""
from app import clean_for_log, find_missions, get_db
from conftest import login, login_as, post

GOOD = {"title": "Catch the Pie Thief", "city": "metro_city", "danger": "2",
        "briefing": "Someone keeps stealing pies."}


def propose(client, **changes):
    return post(client, "/missions/new", {**GOOD, **changes}, token_from="/missions/new")


def status_of(app, mission_id):
    with app.app_context():
        return get_db().execute("SELECT status FROM missions WHERE id=?", (mission_id,)).fetchone()[0]


# --------------------------- input validation ------------------------------

def test_login_sql_injection_rejected_by_allowlist(client):
    assert login(client, "nightowl' --", "x").status_code == 400    # never reaches the DB


def test_good_mission_is_accepted(client):
    login_as(client, "nightowl")
    assert propose(client).status_code == 302


def test_city_allowlist(client):
    login_as(client, "nightowl")
    assert propose(client, city="<script>").status_code == 400


def test_title_allowlist(client):
    login_as(client, "nightowl")
    assert propose(client, title="bad;DROP TABLE").status_code == 400


def test_danger_allowlist(client):
    login_as(client, "nightowl")
    assert propose(client, danger="99").status_code == 400
    assert propose(client, danger="1; DROP").status_code == 400


def test_briefing_length_limit(client):
    login_as(client, "nightowl")
    assert propose(client, briefing="x" * 301).status_code == 400
    assert propose(client, briefing="").status_code == 400


def test_register_real_name_allowlist(client):
    r = post(client, "/register", {"username": "newhero", "password": "Long-pass-1",
                                   "real_name": "Bad<script>"}, token_from="/register")
    assert r.status_code == 400


def test_search_input_allowlist(client):
    login_as(client, "nightowl")
    assert client.get("/missions?q=' OR '1'='1").status_code == 400


# ------------------------- parameterized queries ---------------------------

def test_parameterized_query_ignores_injection(app):
    """Even if bad text reached the query layer, it is only DATA, not SQL."""
    with app.app_context():
        db = get_db()
        hero_id = db.execute("SELECT id FROM users WHERE username='nightowl'").fetchone()[0]
        assert find_missions(db, hero_id, "' OR '1'='1") == []
        assert len(find_missions(db, hero_id, "")) == 2        # only nightowl's own 2


# ------------------------------ XSS / Jinja --------------------------------

def test_stored_xss_is_escaped(client):
    login_as(client, "nightowl")
    propose(client, briefing="<script>alert(1)</script>")
    html = client.get("/missions/4").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


# --------------------- passwords, sessions, logout -------------------------

def test_password_is_hashed(app):
    with app.app_context():
        h = get_db().execute("SELECT password_hash FROM users WHERE username='nightowl'").fetchone()[0]
    assert "Night-pass-123" not in h
    assert h.startswith(("scrypt:", "pbkdf2:"))


def test_wrong_password_is_rejected(client):
    assert login(client, "nightowl", "wrong-password").status_code == 401
    assert client.get("/missions").status_code == 302          # still not logged in


def test_session_cookie_flags(client):
    cookie = login_as(client, "nightowl").headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_logout_ends_session(client):
    login_as(client, "nightowl")
    assert client.get("/missions").status_code == 200
    post(client, "/logout", {}, token_from="/missions")
    assert client.get("/missions").status_code == 302


def test_login_required(client):
    assert client.get("/missions").status_code == 302
    assert client.get("/profile").status_code == 302


# ----------------------- each user sees only own data ----------------------

def test_hero_cannot_open_other_heros_mission(client):
    login_as(client, "stormfront")
    assert client.get("/missions/1").status_code == 404        # mission 1 is nightowl's
    assert client.get("/missions/3").status_code == 200        # mission 3 is stormfront's


def test_hero_cannot_abort_other_heros_mission(app, client):
    login_as(client, "stormfront")
    post(client, "/missions/1/abort", {}, token_from="/missions")
    assert status_of(app, 1) == "assigned"                     # unchanged


def test_hero_can_accept_own_mission(app, client):
    login_as(client, "nightowl")
    post(client, "/missions/1/accept", {}, token_from="/missions")
    assert status_of(app, 1) == "accepted"


def test_mission_list_shows_only_own(client):
    login_as(client, "stormfront")
    html = client.get("/missions").get_data(as_text=True)
    assert "Iron Bridge" in html and "Clock Tower" not in html


# ------------------------------ encrypted field ----------------------------

def test_secret_identity_is_encrypted_at_rest(app, client):
    with app.app_context():
        raw = get_db().execute("SELECT real_name_enc FROM users WHERE username='nightowl'").fetchone()[0]
    assert "Omar" not in raw and "Nightingale" not in raw
    login_as(client, "nightowl")
    assert "Omar Nightingale" in client.get("/profile").get_data(as_text=True)


# --------------------- debug off, one error page, safe logs ----------------

def test_debug_is_off(app):
    assert app.debug is False


def test_404_uses_the_one_error_page(client):
    r = client.get("/no-such-page")
    assert r.status_code == 404 and "Page not found" in r.get_data(as_text=True)


def test_500_hides_details(make_app):
    app = make_app()

    @app.route("/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    r = app.test_client().get("/boom")
    body = r.get_data(as_text=True)
    assert r.status_code == 500 and "Something went wrong" in body
    assert "secret internal detail" not in body and "Traceback" not in body


def test_logs_have_no_passwords_and_no_forged_lines(app, client, tmp_path):
    login(client, "evil\nFORGED LOG LINE", "SuperSecret!!")
    login(client, "nightowl", "SuperSecret!!")
    log = (tmp_path / "test.log").read_text()
    assert "SuperSecret!!" not in log
    assert not any(line.startswith("FORGED") for line in log.splitlines())


def test_clean_for_log():
    assert "\n" not in clean_for_log("a\nb")


def test_secrets_not_in_source():
    src = open("app.py").read()
    assert "gAAAA" not in src
    assert 'SECRET_KEY="' not in src.replace(" ", "")
