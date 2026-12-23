# Firebrand

A small Flask app for a superhero mission board. Heroes see only their own missions: they can
propose a mission, accept an assigned one, or abort one. The commander (admin) sees every mission,
assigns missions to heroes and changes mission status. A hero's secret identity (real name) is
stored encrypted. Built for the secure-design mini project. Invented data only; test on localhost only.

Stack: Python, Flask, Jinja, SQLite, pytest.

## Run it

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env              # Windows: copy .env.example .env
```

Open `.env` and put in your own keys (the commands to generate them are written inside the file).

```bash
python app.py                     # creates Firebrand.db, seeds demo users, serves http://127.0.0.1:5000
```

## Test accounts (invented)

| Hero name  | Password       | Role      |
|------------|----------------|-----------|
| nightowl   | Night-pass-123 | hero      |
| stormfront | Storm-pass-456 | hero      |
| commander  | Cmdr-pass-789  | commander |

## Tests and demo

```bash
python -m pytest -v               # 46 tests
python demo_attacks.py            # each attack with the defence OFF, then ON
```

## Where things are

| Concept | Place in `app.py` | Tests |
|---|---|---|
| Allowlist validation | `*_RE` regexes, `CITIES`, `DANGER_LEVELS`, `STATUSES`, checks in each route | `test_base_controls.py`, `test_before_after.py` |
| Parameterized queries | every `db.execute(... ?, (...))`, `find_missions()` | `test_parameterized_query_ignores_injection` |
| Debug off, one error page, safe logs | `app.debug = False`, `handle_error()`, `clean_for_log()` | `test_500_hides_details`, `test_logs_have_no_passwords...` |
| Secrets in .env, encrypted field | `os.environ`, `Fernet` (`users.real_name_enc`) | `test_secret_identity_is_encrypted_at_rest` |
| Hashed passwords, session, logout | `generate_password_hash`, cookie config, `login()`, `logout()` | password / cookie / logout tests |
| Each user sees only own data | `WHERE id = ? AND hero_id = ?` | `test_hero_cannot_open_other_heros_mission` |
| NEW 1: Role-based access control | `commander_required` | `test_rbac_*` |
| NEW 2: CSRF tokens | `csrf_token()`, `csrf_protect()` | `test_csrf_*` |
| NEW 3: Security headers | `add_security_headers()` | `test_headers_*` |

The flags `RBAC_ON`, `CSRF_ON`, `HEADERS_ON` exist only so the demo and tests can switch a defence off.

## Live demo in the browser (defence OFF, then ON)

1. **RBAC:** in `.env` set `RBAC_ON=false`, restart `python app.py`, log in as `stormfront` and open
   `/admin` (it works). Set `RBAC_ON=true`, restart, open `/admin` again (403 page).
2. **Headers:** set `HEADERS_ON=false`, restart, run `curl -I http://127.0.0.1:5000/login` (no
   `X-Frame-Options`). Set it to `true`, restart, run it again (`X-Frame-Options: DENY`).
   Browser version: open `demo/clickjack.html` in your browser while the app runs. With
   `HEADERS_ON=false` the login page appears inside the red frame; with `true` the frame is blocked.
3. **CSRF:** run `python demo_attacks.py`, which sends a forged request with no token with the
   defence OFF (works) and ON (400). A real browser also sends the SameSite cookie rule, so the
   script is the clearest proof.
Docker
Build with docker build -t myapp:v1 . and run with
docker run -p 5000:5000 --env-file .env myapp:v1.
Secrets are given at run time and are not stored in the image.

Pipeline
GitHub Actions installs the requirements and runs pytest on every push
and pull request, with read-only permissions.

Kubernetes
Create the secret with kubectl create secret generic firebrand-secrets --from-env-file=.env,
then run kubectl apply -f deployment.yaml -f service.yaml and
kubectl port-forward service/firebrand 5000:5000.

i forgot to do the 5th commit..