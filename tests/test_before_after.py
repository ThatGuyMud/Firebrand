"""MEASURED before/after evidence for the lab controls.

'BEFORE' = a deliberately UNSAFE version written only inside this test file
           (it is never used by the app). It shows the attack really works.
'AFTER'  = the real app code. It shows the attack is blocked.
"""
import io
import logging

from jinja2 import Environment

from app import find_missions, get_db
from conftest import login_as


# ---------------------------- SQL injection --------------------------------

def unsafe_find_missions(db, hero_id, q):
    """UNSAFE ON PURPOSE: the search text is glued into the SQL string."""
    sql = f"SELECT id, title FROM missions WHERE hero_id = {hero_id} AND title LIKE '%{q}%'"
    return db.execute(sql).fetchall()


PAYLOAD = "' OR 1=1 --"


def test_sql_injection_BEFORE_string_built_query_leaks_every_mission(app):
    with app.app_context():
        rows = unsafe_find_missions(get_db(), 1, PAYLOAD)     # hero 1 = nightowl
        assert len(rows) == 3                                  # attack works: sees ALL heroes' missions


def test_sql_injection_AFTER_parameterized_query_returns_nothing(app):
    with app.app_context():
        assert find_missions(get_db(), 1, PAYLOAD) == []       # attack blocked


# ------------------------ IDOR (reading other's data) ----------------------

def test_idor_BEFORE_id_only_query_shows_other_heros_mission(app):
    with app.app_context():
        # UNSAFE ON PURPOSE: looks up by id only, no owner check
        row = get_db().execute("SELECT * FROM missions WHERE id = ?", (1,)).fetchone()
        assert row["hero_id"] == 1                             # stormfront could read nightowl's mission


def test_idor_AFTER_ownership_in_query_gives_404(client):
    login_as(client, "stormfront")
    assert client.get("/missions/1").status_code == 404        # attack blocked


# ------------------------------- XSS ---------------------------------------

def test_xss_BEFORE_autoescape_off_runs_script():
    html = Environment(autoescape=False).from_string("<p>{{ x }}</p>").render(x="<script>alert(1)</script>")
    assert "<script>alert(1)</script>" in html                 # attack works: raw script in page


def test_xss_AFTER_flask_autoescape_on(client):
    login_as(client, "nightowl")
    from conftest import post
    post(client, "/missions/new", {"title": "XSS check", "city": "metro_city", "danger": "1",
                                   "briefing": "<script>alert(1)</script>"}, token_from="/missions/new")
    html = client.get("/missions/4").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


# --------------------------- log forging -----------------------------------

def test_log_forging_BEFORE_raw_username_creates_fake_log_line():
    stream = io.StringIO()
    logger = logging.getLogger("unsafe-demo")
    logger.handlers.clear()
    logger.addHandler(logging.StreamHandler(stream))
    logger.setLevel(logging.INFO)
    logger.info("Login failed for: %s", "evil\nFORGED LOG LINE")   # raw, not cleaned
    assert any(line.startswith("FORGED") for line in stream.getvalue().splitlines())   # attack works
