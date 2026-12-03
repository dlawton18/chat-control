"""Chat Control server.

Serves the dashboard and handles Google sign-in.

Sign-in flow: /auth/login sends the browser to Google, Google sends it back to
/auth/callback, and the server checks the email against the Access list before
starting a session. Roles are looked up on every request, so a role change or
removal takes effect immediately.

Settings come from /home/ubuntu/app/.env (loaded by systemd, and by python-dotenv
when run by hand). Never commit .env.
"""
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).with_name(".env"))
except ImportError:
    pass

APP_DIR = Path(__file__).resolve().parent
BASE_URL = os.getenv("BASE_URL", "https://ttvchatcontrol.tradeify.co").rstrip("/")
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
# Accounts that are always admins and can't be changed or removed from the dashboard (lock-out protection)
ADMIN_EMAILS = {e.strip().lower() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()}
ACCESS_FILE = Path(os.getenv("ACCESS_FILE", str(APP_DIR / "data" / "access.json")))

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
REDIRECT_URI = BASE_URL + "/auth/callback"
SESSION_DAYS = 7

ROLES = ("admin", "producer", "host", "mod")
# Server-side copy of the permissions the server enforces (matches the User Permissions tab)
SERVER_PERMS = {
    "access.view": {"admin", "producer"},
    "access.edit": {"admin"},
}
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

if not SESSION_SECRET:
    # Sessions still work but reset on every restart; set SESSION_SECRET in .env
    SESSION_SECRET = secrets.token_urlsafe(48)
    print("WARNING: SESSION_SECRET is not set; sign-ins will reset when the server restarts.")


# ---- Access list storage (a JSON file until the database is set up) ----
_access_lock = threading.Lock()


def _load_access():
    try:
        with open(ACCESS_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_access(data):
    ACCESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ACCESS_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, ACCESS_FILE)


def role_for(email):
    """Current role for an email, or None if it has no access."""
    email = (email or "").lower()
    if email in ADMIN_EMAILS:
        return "admin"
    entry = _load_access().get(email)
    return entry.get("role") if entry and entry.get("role") in ROLES else None


def access_list():
    data = _load_access()
    rows = []
    for email in sorted(ADMIN_EMAILS):
        e = data.get(email, {})
        rows.append({"email": email, "name": e.get("name", ""), "role": "admin",
                     "status": "connected" if e.get("lastLogin") else "pre", "locked": True})
    for email, e in sorted(data.items()):
        if email in ADMIN_EMAILS:
            continue
        rows.append({"email": email, "name": e.get("name", ""), "role": e.get("role"),
                     "status": "connected" if e.get("lastLogin") else "pre", "locked": False})
    return rows


# ---- Google calls (standard library only) ----
def _post_form(url, fields):
    body = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def _get_json(url, token):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def google_exchange_code(code):
    """Trade the one-time code from Google for the user's verified profile."""
    tokens = _post_form(GOOGLE_TOKEN_URL, {
        "code": code,
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI,
        "grant_type": "authorization_code",
    })
    return _get_json(GOOGLE_USERINFO_URL, tokens["access_token"])


# ---- Helpers ----
def current_user(request):
    """Signed-in user with their current role, or None. Clears the session if access was removed."""
    user = request.session.get("user")
    if not user:
        return None
    role = role_for(user.get("email"))
    if not role:
        request.session.clear()
        return None
    return {**user, "role": role}


def same_origin(request):
    """Reject state-changing requests that come from another site."""
    origin = request.headers.get("origin")
    return origin is None or origin.rstrip("/") == BASE_URL


def forbidden(msg="You don't have permission to do that."):
    return JSONResponse({"error": msg}, status_code=403)


def require(request, perm):
    user = current_user(request)
    if not user:
        return None, JSONResponse({"error": "Not signed in."}, status_code=401)
    if user["role"] not in SERVER_PERMS[perm]:
        return None, forbidden()
    return user, None


# ---- Routes ----
async def root(request):
    # no-cache: browsers check for a newer page each visit, so updates show without a hard refresh
    return FileResponse(APP_DIR / "index.html", headers={"Cache-Control": "no-cache"})


async def health(request):
    return JSONResponse({"status": "ok"})


async def auth_login(request):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return RedirectResponse("/?login_error=not_configured", status_code=303)
    state = secrets.token_urlsafe(24)
    request.session["oauth_state"] = state
    params = urllib.parse.urlencode({
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    })
    return RedirectResponse(GOOGLE_AUTH_URL + "?" + params, status_code=303)


async def auth_callback(request):
    expected = request.session.pop("oauth_state", None)
    state = request.query_params.get("state")
    code = request.query_params.get("code")
    if request.query_params.get("error"):
        return RedirectResponse("/?login_error=cancelled", status_code=303)
    if not expected or not state or not secrets.compare_digest(expected, state) or not code:
        return RedirectResponse("/?login_error=expired", status_code=303)
    try:
        profile = await run_in_threadpool(google_exchange_code, code)
    except (urllib.error.URLError, KeyError, ValueError, TimeoutError) as e:
        print("Google sign-in failed:", repr(e))
        return RedirectResponse("/?login_error=google", status_code=303)

    email = (profile.get("email") or "").lower()
    if not email or not profile.get("email_verified"):
        return RedirectResponse("/?login_error=unverified", status_code=303)
    role = role_for(email)
    request.session.clear()  # fresh session on every sign-in
    if not role:
        return RedirectResponse("/?" + urllib.parse.urlencode({"login_error": "not_approved", "email": email}), status_code=303)

    with _access_lock:
        data = _load_access()
        entry = data.get(email, {"role": role})
        entry["name"] = profile.get("name", "")
        entry["lastLogin"] = int(time.time())
        data[email] = entry
        _save_access(data)

    request.session["user"] = {
        "email": email,
        "name": profile.get("name", "") or email.split("@")[0],
        "picture": profile.get("picture", ""),
        "signedInAt": int(time.time()),
    }
    return RedirectResponse("/", status_code=303)


async def auth_logout(request):
    if not same_origin(request):
        return forbidden()
    request.session.clear()
    return JSONResponse({"ok": True})


async def api_me(request):
    user = current_user(request)
    if not user:
        return JSONResponse({"error": "Not signed in."}, status_code=401)
    return JSONResponse({k: user.get(k, "") for k in ("email", "name", "picture", "role")})


async def api_access(request):
    if request.method == "GET":
        _, err = require(request, "access.view")
        return err or JSONResponse({"accounts": access_list()})

    # POST: pre-approve an email
    if not same_origin(request):
        return forbidden()
    _, err = require(request, "access.edit")
    if err:
        return err
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "Bad request."}, status_code=400)
    email = str(body.get("email", "")).strip().lower()
    role = body.get("role")
    if not EMAIL_RE.match(email) or len(email) > 254:
        return JSONResponse({"error": "Enter a valid email address."}, status_code=400)
    if role not in ROLES:
        return JSONResponse({"error": "Pick an access level."}, status_code=400)
    with _access_lock:
        data = _load_access()
        if email in data or email in ADMIN_EMAILS:
            return JSONResponse({"error": "That email already has access."}, status_code=409)
        data[email] = {"role": role, "name": "", "addedAt": int(time.time())}
        _save_access(data)
    return JSONResponse({"accounts": access_list()})


async def api_access_one(request):
    if not same_origin(request):
        return forbidden()
    _, err = require(request, "access.edit")
    if err:
        return err
    email = request.path_params["email"].strip().lower()
    if email in ADMIN_EMAILS:
        return forbidden("This account is set as a permanent admin on the server and can't be changed here.")
    with _access_lock:
        data = _load_access()
        if email not in data:
            return JSONResponse({"error": "No such account."}, status_code=404)
        if request.method == "DELETE":
            del data[email]
        else:
            try:
                body = await request.json()
            except ValueError:
                return JSONResponse({"error": "Bad request."}, status_code=400)
            if body.get("role") not in ROLES:
                return JSONResponse({"error": "Pick an access level."}, status_code=400)
            data[email]["role"] = body["role"]
        _save_access(data)
    return JSONResponse({"accounts": access_list()})


routes = [
    Route("/", root),
    Route("/health", health),
    Route("/auth/login", auth_login),
    Route("/auth/callback", auth_callback),
    Route("/auth/logout", auth_logout, methods=["POST"]),
    Route("/api/me", api_me),
    Route("/api/access", api_access, methods=["GET", "POST"]),
    Route("/api/access/{email}", api_access_one, methods=["PATCH", "DELETE"]),
]

app = Starlette(routes=routes, middleware=[
    Middleware(
        SessionMiddleware,
        secret_key=SESSION_SECRET,
        session_cookie="cc_session",
        max_age=SESSION_DAYS * 24 * 60 * 60,
        same_site="lax",
        https_only=BASE_URL.startswith("https://"),
    ),
])

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", 8000)))
