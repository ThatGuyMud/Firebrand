import os
import re
import sys

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app, seed_db  # noqa: E402


@pytest.fixture
def make_app(tmp_path):
    """Build a fresh app with its own temporary database.
    Pass flags like RBAC_ON=False to switch a defence off."""
    def _make(**flags):
        app = create_app({
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.db"),
            "LOG_FILE": str(tmp_path / "test.log"),
            "SECRET_KEY": "test-secret-key",
            "FERNET_KEY": Fernet.generate_key().decode(),
            **flags,
        })
        seed_db(app)
        return app
    return _make


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def get_token(client, path="/login"):
    """Read the hidden CSRF token out of a page, like a browser would."""
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return match.group(1) if match else ""


def post(client, path, data, token_from="/login", with_token=True):
    data = dict(data)
    if with_token:
        data["csrf_token"] = get_token(client, token_from)
    return client.post(path, data=data)


def login(client, username, password):
    return post(client, "/login", {"username": username, "password": password})


PASSWORDS = {"nightowl": "Night-pass-123", "stormfront": "Storm-pass-456", "commander": "Cmdr-pass-789"}


def login_as(client, username):
    return login(client, username, PASSWORDS[username])
