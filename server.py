"""Chat Control server.

Serves the dashboard, handles Google sign-in, and stores everything in a SQLite
file (data/chatcontrol.db). Every write is checked against the signed-in user's
role on the server, using the same permission list the dashboard shows
(PERMISSION_ROWS in index.html), so the two can never disagree.

Settings come from /home/ubuntu/app/.env (loaded by systemd, and by python-dotenv
when run by hand). Never commit .env or the data folder.
"""
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import FileResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

import asyncio
import contextlib

from db import DB, now_ms
from youtube import SCOPE as YT_SCOPE, YouTube, YouTubeError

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
DATA_DIR = Path(os.getenv("DATA_DIR", str(APP_DIR / "data")))

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
REDIRECT_URI = BASE_URL + "/auth/callback"
SESSION_DAYS = 7

ROLES = ("admin", "producer", "host", "mod")
ROLE_LETTER = {"admin": "A", "producer": "P", "host": "H", "mod": "M"}
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

if not SESSION_SECRET:
    SESSION_SECRET = secrets.token_urlsafe(48)
    print("WARNING: SESSION_SECRET is not set; sign-ins will reset when the server restarts.")


# ---- Permissions: read from the dashboard's PERMISSION_ROWS so there is one source of truth ----
def load_permissions():
    html = (APP_DIR / "index.html").read_text(encoding="utf-8")
    block = html[html.index("const PERMISSION_ROWS = ["):]
    block = block[:block.index("\n];")]
    perms = {}
    for key, letters in re.findall(r",\s*'([A-Za-z.]+)',\s*'([APHM]*)'", block):
        perms[key] = set(letters)
    needed = ["chat.delete", "chat.timeout", "chat.ban", "chat.strike", "display", "profile.unban", "profile.history",
              "notes.view", "notes.add", "notes.editOwn", "notes.editAny", "mods.addFromProfile",
              "mods.removeFromProfile", "mods.manage", "bans.manage", "hof.view", "hof.edit", "polls.end",
              "polls.runTemplate", "polls.runNew", "polls.viewTemplates", "polls.recent", "polls.createTemplate",
              "polls.editTemplate", "polls.deleteTemplate", "settings.words", "settings.newAcct", "settings.spam",
              "access.view", "access.edit", "modlog.view", "youtube.connect", "chat.view", "queue.view", "queue.act",
              "send.channel", "send.own", "settings.stream"]
    missing = [k for k in needed if k not in perms]
    if missing:
        raise RuntimeError("Permission list in index.html is missing: " + ", ".join(missing))
    return perms


PERMS = load_permissions()
db = DB(DATA_DIR / "chatcontrol.db", legacy_access_json=DATA_DIR / "access.json")
yt = YouTube(db, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)


async def yt_do(fn, *args):
    """Run a (blocking) YouTube call in a worker thread."""
    return await run_in_threadpool(fn, *args)


def yt_error(e):
    return err(str(e), 502)


def has(user, *keys):
    """True if the user's role has any of the given permissions."""
    letter = ROLE_LETTER.get(user["role"]) if user else None
    return bool(letter) and any(letter in PERMS.get(k, ()) for k in keys)


# ---- Access ----
def role_for(email):
    email = (email or "").lower()
    if email in ADMIN_EMAILS:
        return "admin"
    row = db.access_get(email)
    return row["role"] if row and row["role"] in ROLES else None


def access_list():
    rows = {r["email"]: r for r in db.access_all()}
    out = []
    for email in sorted(ADMIN_EMAILS):
        r = rows.get(email, {})
        out.append({"email": email, "name": r.get("name") or "", "role": "admin",
                    "status": "connected" if r.get("last_login") else "pre", "locked": True})
    for email, r in rows.items():
        if email in ADMIN_EMAILS:
            continue
        out.append({"email": email, "name": r["name"] or "", "role": r["role"],
                    "status": "connected" if r["last_login"] else "pre", "locked": False})
    return out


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
        "code": code, "client_id": GOOGLE_CLIENT_ID, "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI, "grant_type": "authorization_code",
    })
    return _get_json(GOOGLE_USERINFO_URL, tokens["access_token"])


# ---- Request helpers ----
def current_user(request):
    user = request.session.get("user")
    if not user:
        return None
    role = role_for(user.get("email"))
    if not role:
        request.session.clear()
        return None
    return {**user, "role": role}


def same_origin(request):
    origin = request.headers.get("origin")
    return origin is None or origin.rstrip("/") == BASE_URL


def err(msg, status):
    return JSONResponse({"error": msg}, status_code=status)


def forbidden(msg="You don't have permission to do that."):
    return err(msg, 403)


async def guard(request, *perms, write=True):
    """Signed-in user with any of perms, or an error response. Writes must come from this site."""
    if write and not same_origin(request):
        return None, forbidden()
    user = current_user(request)
    if not user:
        return None, err("Not signed in.", 401)
    if perms and not has(user, *perms):
        return None, forbidden()
    return user, None


async def body_json(request):
    try:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def s(data, key, limit, default=""):
    """String field from a request body, trimmed and length-limited."""
    v = data.get(key, default)
    if v is None:
        return default
    return str(v).strip()[:limit]


def url_or_none(data, key):
    v = s(data, key, 500)
    return v if v.startswith("https://") else None


def saved():
    return JSONResponse({"ok": True, "version": db.version()})


# ---- Pages and sign-in ----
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
        "client_id": GOOGLE_CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
        "scope": "openid email profile", "state": state, "prompt": "select_account",
    })
    return RedirectResponse(GOOGLE_AUTH_URL + "?" + params, status_code=303)


async def auth_youtube(request):
    """Admin connects the TradeifyTV channel (asks Google for YouTube access that lasts)."""
    user = current_user(request)
    if not user or not has(user, "youtube.connect"):
        return RedirectResponse("/?yt_error=forbidden", status_code=303)
    state = secrets.token_urlsafe(24)
    request.session["oauth_state"] = state
    request.session["oauth_purpose"] = "youtube"
    params = urllib.parse.urlencode({
        "client_id": GOOGLE_CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
        "scope": YT_SCOPE, "state": state, "access_type": "offline", "prompt": "consent select_account",
    })
    return RedirectResponse(GOOGLE_AUTH_URL + "?" + params, status_code=303)


async def auth_youtube_me(request):
    """Anyone who can post connects their own YouTube account, so they can post as themselves."""
    user = current_user(request)
    if not user or not has(user, "send.own"):
        return RedirectResponse("/?yt_error=forbidden_me", status_code=303)
    state = secrets.token_urlsafe(24)
    request.session["oauth_state"] = state
    request.session["oauth_purpose"] = "youtube_me"
    params = urllib.parse.urlencode({
        "client_id": GOOGLE_CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
        "scope": YT_SCOPE, "state": state, "access_type": "offline", "prompt": "consent select_account",
    })
    return RedirectResponse(GOOGLE_AUTH_URL + "?" + params, status_code=303)


async def youtube_me_callback(request, code):
    user = current_user(request)
    if not user or not has(user, "send.own"):
        return RedirectResponse("/?yt_error=forbidden_me", status_code=303)
    try:
        tokens = await yt_do(yt.exchange_code, code, REDIRECT_URI)
        if not tokens.get("refresh_token"):
            return RedirectResponse("/?yt_error=no_refresh", status_code=303)
        channel = await yt_do(yt.my_channel, tokens["access_token"])
        await yt_do(yt.save_user_login, user["email"], tokens, channel)
    except YouTubeError as e:
        print("Personal YouTube connect failed:", e)
        return RedirectResponse("/?" + urllib.parse.urlencode({"yt_error": "failed", "detail": str(e)[:200]}), status_code=303)
    db.write(lambda conn: DB.log(conn, "admin", "Connected own YouTube account", user, channel.get("id", ""),
                                 channel.get("snippet", {}).get("title", "")))
    return RedirectResponse("/?yt=me_connected", status_code=303)


async def youtube_callback(request, code):
    user = current_user(request)
    if not user or not has(user, "youtube.connect"):
        return RedirectResponse("/?yt_error=forbidden", status_code=303)
    try:
        tokens = await yt_do(yt.exchange_code, code, REDIRECT_URI)
        if not tokens.get("refresh_token"):
            return RedirectResponse("/?yt_error=no_refresh", status_code=303)
        channel = await yt_do(yt.my_channel, tokens["access_token"])
        await yt_do(yt.save_login, tokens, user, channel)
    except YouTubeError as e:
        print("YouTube connect failed:", e)
        return RedirectResponse("/?" + urllib.parse.urlencode({"yt_error": "failed", "detail": str(e)[:200]}), status_code=303)
    return RedirectResponse("/?yt=connected", status_code=303)


async def auth_callback(request):
    expected = request.session.pop("oauth_state", None)
    purpose = request.session.pop("oauth_purpose", None)
    state = request.query_params.get("state")
    code = request.query_params.get("code")
    if request.query_params.get("error"):
        return RedirectResponse("/?login_error=cancelled", status_code=303)
    if not expected or not state or not secrets.compare_digest(expected, state) or not code:
        return RedirectResponse("/?login_error=expired", status_code=303)
    if purpose == "youtube":
        return await youtube_callback(request, code)
    if purpose == "youtube_me":
        return await youtube_me_callback(request, code)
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

    name = profile.get("name", "") or email.split("@")[0]

    def record_login(conn):
        conn.execute("""INSERT INTO access (email, role, name, added_at, last_login) VALUES (?,?,?,?,?)
                        ON CONFLICT(email) DO UPDATE SET name=excluded.name, last_login=excluded.last_login""",
                     (email, role, name, int(time.time()), int(time.time())))
    db.write(record_login)

    request.session["user"] = {"email": email, "name": name, "picture": profile.get("picture", ""),
                               "signedInAt": int(time.time())}
    return RedirectResponse("/", status_code=303)


async def auth_logout(request):
    if not same_origin(request):
        return forbidden()
    request.session.clear()
    return JSONResponse({"ok": True})


async def api_me(request):
    user = current_user(request)
    if not user:
        return err("Not signed in.", 401)
    me = {k: user.get(k, "") for k in ("email", "name", "picture", "role")}
    me["youtube"] = yt.user_account(user["email"])  # their own YouTube account, if connected
    return JSONResponse(me)


async def api_me_youtube_disconnect(request):
    user, e = await guard(request)
    if e:
        return e
    await yt_do(yt.forget_user, user["email"])
    return JSONResponse({"ok": True})


# ---- Access list ----
async def api_access(request):
    if request.method == "GET":
        _, e = await guard(request, "access.view", write=False)
        return e or JSONResponse({"accounts": access_list()})
    user, e = await guard(request, "access.edit")
    if e:
        return e
    data = await body_json(request)
    email = s(data, "email", 254).lower()
    role = data.get("role")
    if not EMAIL_RE.match(email):
        return err("Enter a valid email address.", 400)
    if role not in ROLES:
        return err("Pick an access level.", 400)
    if email in ADMIN_EMAILS or db.access_get(email):
        return err("That email already has access.", 409)

    def add(conn):
        conn.execute("INSERT INTO access (email, role, name, added_at) VALUES (?,?,?,?)", (email, role, "", int(time.time())))
        DB.log(conn, "admin", "Access pre-approved", user, name=email, notes="As " + role)
    db.write(add)
    return JSONResponse({"accounts": access_list()})


async def api_access_one(request):
    user, e = await guard(request, "access.edit")
    if e:
        return e
    email = request.path_params["email"].strip().lower()
    if email in ADMIN_EMAILS:
        return forbidden("This account is set as a permanent admin on the server and can't be changed here.")
    row = db.access_get(email)
    if not row:
        return err("No such account.", 404)
    if request.method == "DELETE":
        def remove(conn):
            conn.execute("DELETE FROM access WHERE email=?", (email,))
            conn.execute("DELETE FROM user_yt WHERE email=?", (email,))
            DB.log(conn, "admin", "Access removed", user, name=row["name"] or email, notes=email)
        db.write(remove)
    else:
        role = (await body_json(request)).get("role")
        if role not in ROLES:
            return err("Pick an access level.", 400)

        def change(conn):
            conn.execute("UPDATE access SET role=? WHERE email=?", (role, email))
            DB.log(conn, "admin", "Access level changed", user, name=row["name"] or email, notes=row["role"] + " → " + role)
        db.write(change)
    return JSONResponse({"accounts": access_list()})


# ---- Shared state ----
def log_row(r):
    return {"id": r["id"], "kind": r["kind"], "channelId": r["channel_id"], "name": r["name"], "action": r["action"],
            "reason": r["reason"], "notes": r["notes"], "msg": r["msg"], "isStrike": bool(r["is_strike"]),
            "blacklistWord": r["blacklist_word"], "vodUrl": r["vod_url"], "vodTime": r["vod_time"],
            "by": r["by_name"] or "", "byEmail": r["by_email"], "at": r["created_at"]}


async def api_version(request):
    _, e = await guard(request, write=False)
    return e or JSONResponse({"version": db.version()})


async def api_state(request):
    user, e = await guard(request, write=False)
    if e:
        return e
    state = {"version": db.version()}
    state["modLog"] = [log_row(r) for r in db.q("SELECT * FROM mod_log WHERE kind='mod' ORDER BY created_at DESC, id DESC LIMIT 5000")]
    if has(user, "modlog.view"):
        state["adminLog"] = [log_row(r) for r in db.q("SELECT * FROM mod_log WHERE kind='admin' ORDER BY created_at DESC, id DESC LIMIT 5000")]
    state["bans"] = [{"channelId": r["channel_id"], "name": r["name"], "reason": r["reason"], "by": r["by_name"],
                      "at": r["created_at"], "ytBanId": r["yt_ban_id"]} for r in db.q("SELECT * FROM bans ORDER BY created_at DESC")]
    state["mods"] = [{"channelId": r["channel_id"], "name": r["name"]} for r in db.q("SELECT * FROM mods ORDER BY name")]
    if has(user, "notes.view"):
        state["notes"] = [{"id": r["id"], "channelId": r["channel_id"], "name": r["name"], "text": r["text"],
                           "by": r["by_name"], "byEmail": r["by_email"], "at": r["created_at"], "edited": bool(r["edited"]),
                           "vodUrl": r["vod_url"], "vodTime": r["vod_time"]}
                          for r in db.q("SELECT * FROM notes ORDER BY created_at DESC, id DESC")]
    if has(user, "hof.view"):
        state["hof"] = [{"id": r["id"], "channelId": r["channel_id"], "name": r["name"], "avatarUrl": r["avatar_url"],
                         "text": r["text"], "at": r["created_at"], "vodUrl": r["vod_url"], "vodTime": r["vod_time"]}
                        for r in db.q("SELECT * FROM hof ORDER BY created_at DESC, id DESC")]
    if has(user, "polls.viewTemplates"):
        state["templates"] = db.templates_with_stats()
    if has(user, "polls.recent"):
        state["pollHistory"] = [{"id": r["id"], "q": r["question"], "options": json.loads(r["options"]), "at": r["created_at"]}
                                for r in db.q("SELECT * FROM poll_history ORDER BY created_at DESC LIMIT 20")]
    state["settings"] = {r["key"]: json.loads(r["value"]) for r in db.q("SELECT key, value FROM settings")}
    if has(user, "queue.view"):
        rows = db.q("SELECT q.*, c.published_at AS msg_at FROM review_queue q LEFT JOIN chat_messages c ON c.id = q.message_id "
                    "WHERE q.status='open' ORDER BY q.created_at DESC LIMIT 500")
        spam = state["settings"].get("spam") or {}
        spam_window = max(int(spam.get("r1Window") or 60), int(spam.get("r2Window") or 10)) * 1000
        state["queue"] = []
        for r in rows:
            before = json.loads(r["before"] or "[]")
            msg_at = r["msg_at"] or r["created_at"]
            if r["type"] == "spam" and not any(isinstance(b, dict) and b.get("own") for b in before):
                # flagged before the evidence was saved with the item: look up the user's own messages instead
                with db.lock:
                    own = yt.own_messages(db.conn, r["channel_id"], r["message_id"], msg_at, spam_window)
                if own:
                    before = own
            state["queue"].append({"id": r["id"], "type": r["type"], "channelId": r["channel_id"], "name": r["name"],
                                   "avatarUrl": r["avatar_url"], "word": r["word"], "msg": r["msg"], "messageId": r["message_id"],
                                   "before": before, "after": json.loads(r["after"] or "[]"), "at": r["created_at"], "msgAt": msg_at})
    return JSONResponse(state)


# ---- Mod actions ----
ACTION_PERM = {"timeout": "chat.timeout", "delete": "chat.delete", "ban": "chat.ban"}


async def api_actions(request):
    data = await body_json(request)
    kind = data.get("type")
    if kind not in ACTION_PERM:
        return err("Unknown action.", 400)
    user, e = await guard(request, ACTION_PERM[kind])
    if e:
        return e
    channel_id = s(data, "channelId", 100)
    name = s(data, "name", 100)
    reason = s(data, "reason", 300)
    if not channel_id or not reason:
        return err("A channel and a reason are required.", 400)
    strike = bool(data.get("isStrike")) and kind in ("timeout", "delete")
    if strike and not has(user, "chat.strike"):
        return forbidden("You don't have permission to issue strikes.")
    label = {"timeout": "Timeout " + s(data, "duration", 30, "10 min"), "delete": "Delete", "ban": "Banned"}[kind]
    message_id = s(data, "messageId", 200)
    seconds = data.get("durationSeconds")

    # Do it on YouTube first; only record it if YouTube accepted it
    ban_id, pending = None, False
    try:
        if kind == "delete":
            if not message_id:
                return err("Missing message.", 400)
            await yt_do(yt.delete_message, message_id)
        elif kind == "timeout":
            if not isinstance(seconds, int) or not 10 <= seconds <= 7 * 86400:
                return err("Pick a timeout length.", 400)
            await yt_do(yt.ban, channel_id, seconds)
        else:
            if yt.connected() and yt.live_chat_id():
                ban_id = await yt_do(yt.ban, channel_id)
            else:
                pending = True  # sent to YouTube as soon as a stream is live
    except YouTubeError as ex:
        return yt_error(ex)

    def write(conn):
        DB.log(conn, "mod", label, user, channel_id, name, reason, s(data, "notes", 2000), s(data, "msg", 1000),
               strike, s(data, "blacklistWord", 100) or None, url_or_none(data, "vodUrl"), s(data, "vodTime", 20) or None)
        if kind == "delete":
            yt.set_message_status(conn, message_id, "deleted")
        elif kind == "timeout":
            yt.set_channel_status(conn, channel_id, "timed_out", now_ms() + seconds * 1000)
        else:
            conn.execute("""INSERT INTO bans (channel_id, name, reason, by_name, by_email, created_at, yt_ban_id, yt_pending)
                            VALUES (?,?,?,?,?,?,?,?)
                            ON CONFLICT(channel_id) DO UPDATE SET name=excluded.name, reason=excluded.reason, by_name=excluded.by_name,
                            by_email=excluded.by_email, created_at=excluded.created_at, yt_ban_id=excluded.yt_ban_id,
                            yt_pending=excluded.yt_pending""",
                         (channel_id, name, reason, user["name"], user["email"], now_ms(), ban_id, 1 if pending else 0))
            yt.set_channel_status(conn, channel_id, "banned")
        if isinstance(data.get("queueId"), int):
            conn.execute("UPDATE review_queue SET status='done' WHERE id=?", (data["queueId"],))
    db.write(write)
    return JSONResponse({"ok": True, "version": db.version(), "pending": pending})


async def api_unban(request):
    user, e = await guard(request, "profile.unban", "bans.manage")
    if e:
        return e
    data = await body_json(request)
    channel_id = s(data, "channelId", 100)
    if not channel_id:
        return err("Missing channel.", 400)
    row = db.one("SELECT * FROM bans WHERE channel_id=?", (channel_id,))
    if not row:
        if db.one("SELECT 1 AS x FROM chat_messages WHERE channel_id=? AND status='banned'", (channel_id,)):
            return err("This ban was made in YouTube directly, so Chat Control doesn't have its ban ID. Lift it in YouTube Studio.", 409)
        return err("That channel isn't banned.", 404)
    # Lift it on YouTube using this channel's own ban ID; report success only if YouTube confirms
    if row["yt_ban_id"]:
        try:
            await yt_do(yt.unban, row["yt_ban_id"])
        except YouTubeError as ex:
            return yt_error(ex)

    def write(conn):
        conn.execute("DELETE FROM bans WHERE channel_id=?", (channel_id,))
        yt.set_channel_status(conn, channel_id, "normal")
        DB.log(conn, "mod", "Unbanned", user, channel_id, s(data, "name", 100) or row["name"], "Unbanned by moderator", s(data, "notes", 2000))
    db.write(write)
    return saved()


async def api_bans(request):
    user, e = await guard(request, "bans.manage")
    if e:
        return e
    data = await body_json(request)
    channel_id, name = s(data, "channelId", 100), s(data, "name", 100)
    if not channel_id:
        return err("Missing channel.", 400)
    ban_id, pending = None, True
    try:
        if yt.connected():
            channel_id, real_name = await yt_do(yt.resolve_channel, channel_id)
            name = real_name or name
            if yt.live_chat_id():
                ban_id = await yt_do(yt.ban, channel_id)
                pending = False
        elif channel_id.startswith("handle:"):
            return err("Connect the YouTube channel first so @name links can be looked up.", 409)
    except YouTubeError as ex:
        return yt_error(ex)
    if db.one("SELECT 1 AS x FROM bans WHERE channel_id=?", (channel_id,)):
        return err(name + " is already banned.", 409)

    def write(conn):
        conn.execute("""INSERT INTO bans (channel_id, name, reason, by_name, by_email, created_at, yt_ban_id, yt_pending)
                        VALUES (?,?,?,?,?,?,?,?)""",
                     (channel_id, name, "Added from the Banned Users panel", user["name"], user["email"], now_ms(), ban_id, 1 if pending else 0))
        yt.set_channel_status(conn, channel_id, "banned")
        DB.log(conn, "mod", "Banned", user, channel_id, name, "Added from the Banned Users panel")
    db.write(write)
    return JSONResponse({"ok": True, "version": db.version(), "pending": pending})


async def api_mods(request):
    if request.method == "POST":
        user, e = await guard(request, "mods.manage", "mods.addFromProfile")
        if e:
            return e
        data = await body_json(request)
        channel_id, name = s(data, "channelId", 100), s(data, "name", 100)
        if not channel_id:
            return err("Missing channel.", 400)
        mod_id, pending = None, True
        try:
            if yt.connected():
                channel_id, real_name = await yt_do(yt.resolve_channel, channel_id)
                name = real_name or name
                if db.one("SELECT 1 AS x FROM mods WHERE channel_id=?", (channel_id,)):
                    return err(name + " is already a mod.", 409)
                if yt.live_chat_id():
                    mod_id = await yt_do(yt.add_moderator, channel_id)
                    pending = False
            elif channel_id.startswith("handle:"):
                return err("Connect the YouTube channel first so @name links can be looked up.", 409)
        except YouTubeError as ex:
            return yt_error(ex)
        if db.one("SELECT 1 AS x FROM mods WHERE channel_id=?", (channel_id,)):
            return err(name + " is already a mod.", 409)

        def write(conn):
            conn.execute("INSERT INTO mods (channel_id, name, by_name, created_at, yt_mod_id, yt_pending) VALUES (?,?,?,?,?,?)",
                         (channel_id, name, user["name"], now_ms(), mod_id, 1 if pending else 0))
            DB.log(conn, "admin", "Added as Mod", user, channel_id, name, notes=s(data, "via", 60))
        db.write(write)
        return JSONResponse({"ok": True, "version": db.version(), "pending": pending})
    return err("Method not allowed.", 405)


async def api_mods_one(request):
    user, e = await guard(request, "mods.manage", "mods.removeFromProfile")
    if e:
        return e
    channel_id = request.path_params["channel_id"]
    row = db.one("SELECT * FROM mods WHERE channel_id=?", (channel_id,))
    if not row:
        return err("Not a mod.", 404)
    if row["yt_mod_id"]:
        try:
            await yt_do(yt.remove_moderator, row["yt_mod_id"])
        except YouTubeError as ex:
            return yt_error(ex)

    def write(conn):
        conn.execute("DELETE FROM mods WHERE channel_id=?", (channel_id,))
        DB.log(conn, "admin", "Removed as Mod", user, channel_id, row["name"])
    db.write(write)
    return saved()


# ---- Notes ----
async def api_notes(request):
    user, e = await guard(request, "notes.add")
    if e:
        return e
    data = await body_json(request)
    channel_id, text = s(data, "channelId", 100), s(data, "text", 1000)
    if not channel_id or not text:
        return err("Write a note first.", 400)

    def write(conn):
        conn.execute("""INSERT INTO notes (channel_id, name, text, by_email, by_name, created_at, vod_url, vod_time)
                        VALUES (?,?,?,?,?,?,?,?)""",
                     (channel_id, s(data, "name", 100), text, user["email"], user["name"], now_ms(),
                      url_or_none(data, "vodUrl"), s(data, "vodTime", 20) or None))
        DB.log(conn, "admin", "Note added", user, channel_id, s(data, "name", 100), notes=text[:80])
    db.write(write)
    return saved()


async def api_notes_one(request):
    user, e = await guard(request, "notes.editOwn", "notes.editAny")
    if e:
        return e
    note = db.one("SELECT * FROM notes WHERE id=?", (request.path_params["id"],))
    if not note:
        return err("That note no longer exists.", 404)
    if not (has(user, "notes.editAny") or (has(user, "notes.editOwn") and note["by_email"] == user["email"])):
        return forbidden("You can only change your own notes.")
    if request.method == "DELETE":
        def write(conn):
            conn.execute("DELETE FROM notes WHERE id=?", (note["id"],))
            DB.log(conn, "admin", "Note deleted", user, note["channel_id"], note["name"], notes=note["text"][:80])
    else:
        text = s(await body_json(request), "text", 1000)
        if not text:
            return err("A note can't be empty.", 400)

        def write(conn):
            conn.execute("UPDATE notes SET text=?, edited=1 WHERE id=?", (text, note["id"]))
            DB.log(conn, "admin", "Note edited", user, note["channel_id"], note["name"], notes=text[:80])
    db.write(write)
    return saved()


# ---- Hall of Fame ----
async def api_hof(request):
    user, e = await guard(request, "hof.edit")
    if e:
        return e
    data = await body_json(request)
    text = s(data, "text", 1000)
    if not text:
        return err("Missing message.", 400)
    avatar = s(data, "avatarUrl", 500)
    db.write(lambda conn: conn.execute(
        "INSERT INTO hof (channel_id, name, avatar_url, text, by_name, created_at, vod_url, vod_time) VALUES (?,?,?,?,?,?,?,?)",
        (s(data, "channelId", 100), s(data, "name", 100), avatar if avatar.startswith("https://") else "", text,
         user["name"], now_ms(), url_or_none(data, "vodUrl"), s(data, "vodTime", 20) or None)))
    return saved()


async def api_hof_one(request):
    user, e = await guard(request, "hof.edit")
    if e:
        return e
    db.write(lambda conn: conn.execute("DELETE FROM hof WHERE id=?", (request.path_params["id"],)))
    return saved()


# ---- Polls ----
def clean_options(data):
    opts = data.get("options")
    if not isinstance(opts, list):
        return None
    opts = [str(o).strip()[:35] for o in opts if str(o).strip()][:4]
    return opts if len(opts) >= 2 else None


async def api_templates(request):
    user, e = await guard(request, "polls.createTemplate")
    if e:
        return e
    data = await body_json(request)
    name, opts = s(data, "name", 100), clean_options(data)
    if not name or not opts:
        return err("A template needs a question and at least two options.", 400)

    def write(conn):
        sort = conn.execute("SELECT COALESCE(MAX(sort), 0) + 1 FROM poll_templates").fetchone()[0]
        conn.execute("INSERT INTO poll_templates (name, options, created_at, sort) VALUES (?,?,?,?)",
                     (name, json.dumps(opts, ensure_ascii=False), now_ms(), sort))
        DB.log(conn, "admin", "Poll template created", user, name=name)
    db.write(write)
    return saved()


async def api_templates_one(request):
    tid = request.path_params["id"]
    row = db.one("SELECT * FROM poll_templates WHERE id=?", (tid,))
    if request.method == "DELETE":
        user, e = await guard(request, "polls.deleteTemplate")
        if e:
            return e
        if not row:
            return err("That template no longer exists.", 404)

        def write(conn):
            conn.execute("DELETE FROM poll_templates WHERE id=?", (tid,))
            DB.log(conn, "admin", "Poll template deleted", user, name=row["name"])
        db.write(write)
        return saved()
    user, e = await guard(request, "polls.editTemplate")
    if e:
        return e
    if not row:
        return err("That template no longer exists.", 404)
    data = await body_json(request)
    name, opts = s(data, "name", 100), clean_options(data)
    if not name or not opts:
        return err("A template needs a question and at least two options.", 400)

    def write(conn):
        conn.execute("UPDATE poll_templates SET name=?, options=? WHERE id=?", (name, json.dumps(opts, ensure_ascii=False), tid))
        DB.log(conn, "admin", "Poll template edited", user, name=name)
    db.write(write)
    return saved()


async def api_poll_history(request):
    # Recorded by the person who ran the poll when it ends (one-off polls are never recorded)
    user, e = await guard(request, "polls.runTemplate", "polls.end")
    if e:
        return e
    data = await body_json(request)
    q = s(data, "question", 100)
    tid = data.get("templateId")
    if not isinstance(tid, int) or not db.one("SELECT 1 AS x FROM poll_templates WHERE id=?", (tid,)):
        return err("Only template polls are saved.", 400)
    raw = data.get("options") if isinstance(data.get("options"), list) else []
    opts = [{"label": str(o.get("label", ""))[:35], "votes": max(0, int(o.get("votes") or 0))}
            for o in raw[:4] if isinstance(o, dict)]
    if not q or len(opts) < 2:
        return err("Missing poll results.", 400)
    db.write(lambda conn: conn.execute(
        "INSERT INTO poll_history (template_id, question, options, by_name, created_at) VALUES (?,?,?,?,?)",
        (tid, q, json.dumps(opts, ensure_ascii=False), user["name"], now_ms())))
    return saved()


# ---- Settings ----
SETTING_PERM = {"wordLists": "settings.words", "newAcct": "settings.newAcct", "spam": "settings.spam"}
SETTING_LABEL = {"wordLists": "Word lists updated", "newAcct": "New account threshold changed", "spam": "Auto-timeout settings changed"}


async def api_settings(request):
    key = request.path_params["key"]
    if key not in SETTING_PERM:
        return err("Unknown setting.", 404)
    user, e = await guard(request, SETTING_PERM[key])
    if e:
        return e
    value = (await body_json(request)).get("value")
    encoded = json.dumps(value, ensure_ascii=False)
    if value is None or len(encoded) > 20000:
        return err("That setting is empty or too large.", 400)

    def write(conn):
        conn.execute("""INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
                        ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
                     (key, encoded, now_ms()))
        DB.log(conn, "admin", SETTING_LABEL[key], user)
    db.write(write)
    return saved()


# ---- YouTube connection, stream and live chat ----
async def api_yt_status(request):
    _, e = await guard(request, write=False)
    return e or JSONResponse(yt.status())


async def api_yt_disconnect(request):
    user, e = await guard(request, "youtube.connect")
    if e:
        return e
    await yt_do(yt.disconnect, user)
    return JSONResponse(yt.status())


async def api_yt_stream(request):
    user, e = await guard(request, "settings.stream")
    if e:
        return e
    data = await body_json(request)
    if not yt.connected():
        return err("Connect the YouTube channel first (Settings → YouTube).", 409)
    try:
        if data.get("stop"):
            await yt_do(yt.set_stream, None, None)
        elif "autoFind" in data:
            db.write(lambda c: db.yt_set(c, "auto_find", bool(data["autoFind"])))
        elif data.get("find"):
            found = await yt_do(yt.find_live, user)
            if not found:
                return err("No live stream found on the channel right now.", 404)
        else:
            await yt_do(yt.connect_video, s(data, "url", 500), user)
    except YouTubeError as ex:
        return yt_error(ex)
    return JSONResponse(yt.status())


async def api_yt_streaming(request):
    """Turn the streaming chat test on or off (admins)."""
    user, e = await guard(request, "youtube.connect")
    if e:
        return e
    data = await body_json(request)
    await run_in_threadpool(yt.set_streaming, bool(data.get("enabled")), user)
    return JSONResponse(yt.status())


async def api_yt_stream_report(request):
    """Download the streaming test data (counts and timings only) for review."""
    _, e = await guard(request, "youtube.connect", write=False)
    if e:
        return e
    try:
        hours = min(24 * 14, max(1, float(request.query_params.get("hours", "24"))))
    except ValueError:
        hours = 24
    report = await run_in_threadpool(yt.stream_report, hours)
    name = "chat-control-stream-report-" + time.strftime("%Y-%m-%d-%H%M") + ".json"
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                         "Cache-Control": "no-store"})


def chat_row(r):
    created = r["created_at"]
    return {"id": r["id"], "seq": r["seq"], "channelId": r["channel_id"], "name": r["name"], "avatarUrl": r["avatar_url"],
            "text": r["text"], "type": r["type"], "ts": r["published_at"], "status": r["status"], "timeoutEnd": r["timeout_end"],
            "isMod": bool(r["is_mod"]), "isOwner": bool(r["is_owner"]), "isMember": bool(r["is_member"]),
            "acctAge": int((now_ms() - created) / 86400000) if created else None}


async def api_chat(request):
    _, e = await guard(request, "chat.view", write=False)
    if e:
        return e
    try:
        after = int(request.query_params.get("after", "0"))
    except ValueError:
        after = 0
    stream = db.yt_get("stream")
    chat_id = stream.get("liveChatId") if stream else None
    limit = 1000
    top = db.one("SELECT value FROM meta WHERE key='chat_seq'")
    seq = int(top["value"]) if top else 0
    base = "SELECT m.*, c.created_at FROM chat_messages m LEFT JOIN channel_info c ON c.channel_id = m.channel_id "
    if not chat_id:
        rows = []
    elif after == 0:
        # first load: the newest messages (the dashboard keeps at most 1000), then updates from here on
        rows = db.q(base + "WHERE m.live_chat_id = ? AND m.seq <= ? ORDER BY m.published_at DESC LIMIT ?", (chat_id, seq, limit))[::-1]
    else:
        rows = db.q(base + "WHERE m.seq > ? AND m.live_chat_id = ? ORDER BY m.seq LIMIT ?", (after, chat_id, limit))
        if len(rows) == limit:
            seq = rows[-1]["seq"]  # more to come: continue from here next time instead of skipping ahead
    return JSONResponse({"messages": [chat_row(r) for r in rows], "seq": seq,
                         "liveChatId": chat_id, "status": yt.status()})


async def api_chat_send(request):
    user, e = await guard(request, "send.own", "send.channel")
    if e:
        return e
    data = await body_json(request)
    text = s(data, "text", 200)
    if not text:
        return err("Type a message first.", 400)
    as_channel = bool(data.get("asChannel"))
    if as_channel and not has(user, "send.channel"):
        return forbidden("You can't post as the TradeifyTV channel.")
    if not as_channel and not has(user, "send.own"):
        return forbidden()
    if not as_channel and not yt.user_account(user["email"]):
        return err("Posting as your own YouTube account isn't set up yet.", 409)
    try:
        await yt_do(yt.send_message, text, None if as_channel else user["email"])
    except YouTubeError as ex:
        return yt_error(ex)
    return saved()


async def api_queue_dismiss(request):
    user, e = await guard(request, "queue.act")
    if e:
        return e
    qid = request.path_params["id"]

    def write(conn):
        conn.execute("UPDATE review_queue SET status='dismissed' WHERE id=?", (qid,))
    db.write(write)
    return saved()


routes = [
    Route("/", root),
    Route("/health", health),
    Route("/auth/login", auth_login),
    Route("/auth/callback", auth_callback),
    Route("/auth/logout", auth_logout, methods=["POST"]),
    Route("/api/me", api_me),
    Route("/api/access", api_access, methods=["GET", "POST"]),
    Route("/api/access/{email}", api_access_one, methods=["PATCH", "DELETE"]),
    Route("/api/version", api_version),
    Route("/api/state", api_state),
    Route("/api/actions", api_actions, methods=["POST"]),
    Route("/api/unban", api_unban, methods=["POST"]),
    Route("/api/bans", api_bans, methods=["POST"]),
    Route("/api/mods", api_mods, methods=["POST"]),
    Route("/api/mods/{channel_id}", api_mods_one, methods=["DELETE"]),
    Route("/api/notes", api_notes, methods=["POST"]),
    Route("/api/notes/{id:int}", api_notes_one, methods=["PATCH", "DELETE"]),
    Route("/api/hof", api_hof, methods=["POST"]),
    Route("/api/hof/{id:int}", api_hof_one, methods=["DELETE"]),
    Route("/api/templates", api_templates, methods=["POST"]),
    Route("/api/templates/{id:int}", api_templates_one, methods=["PUT", "DELETE"]),
    Route("/api/polls/history", api_poll_history, methods=["POST"]),
    Route("/api/settings/{key}", api_settings, methods=["PUT"]),
    Route("/auth/youtube", auth_youtube),
    Route("/auth/youtube/me", auth_youtube_me),
    Route("/api/me/youtube/disconnect", api_me_youtube_disconnect, methods=["POST"]),
    Route("/api/yt/status", api_yt_status),
    Route("/api/yt/disconnect", api_yt_disconnect, methods=["POST"]),
    Route("/api/yt/stream", api_yt_stream, methods=["POST"]),
    Route("/api/yt/streaming", api_yt_streaming, methods=["POST"]),
    Route("/api/yt/stream-report", api_yt_stream_report),
    Route("/api/chat", api_chat),
    Route("/api/chat/send", api_chat_send, methods=["POST"]),
    Route("/api/queue/{id:int}/dismiss", api_queue_dismiss, methods=["POST"]),
]


@contextlib.asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(yt.run(run_in_threadpool))  # reads live chat in the background
    try:
        yield
    finally:
        task.cancel()
        yt.stop_stream()

app = Starlette(routes=routes, lifespan=lifespan, middleware=[
    Middleware(SessionMiddleware, secret_key=SESSION_SECRET, session_cookie="cc_session",
               max_age=SESSION_DAYS * 24 * 60 * 60, same_site="lax", https_only=BASE_URL.startswith("https://")),
])

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", 8000)))
