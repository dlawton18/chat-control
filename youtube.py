"""YouTube connection for Chat Control.

The TradeifyTV channel is connected once by an admin (OAuth, offline access). The
server then makes every YouTube call as the channel: it finds the live stream,
reads live chat every few seconds, runs AutoMod (blacklist and spam), and carries
out mod actions. Each call's quota cost is counted so the daily use is visible.
"""
import asyncio
import codecs
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from db import DB, DEFAULT_WORD_LISTS, now_ms

API = "https://www.googleapis.com/youtube/v3"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"

DAILY_QUOTA = 10000
# Quota units per call (YouTube's published costs)
COST = {
    ("GET", "liveChat/messages"): 5, ("GET", "liveChat/messages/stream"): 5, ("POST", "liveChat/messages"): 20, ("DELETE", "liveChat/messages"): 20,
    ("POST", "liveChat/bans"): 200, ("DELETE", "liveChat/bans"): 200,
    ("GET", "liveChat/moderators"): 50, ("POST", "liveChat/moderators"): 200, ("DELETE", "liveChat/moderators"): 200,
    ("GET", "liveBroadcasts"): 1, ("GET", "videos"): 1, ("GET", "channels"): 1,
}
MIN_POLL_SECONDS = 10      # never read chat more often than this (quota)
# As the day's quota runs low, read chat less often so it lasts and leaves room for bans and deletes:
# (share of the daily quota used, seconds between reads)
QUOTA_STEPS = [(0.60, 20), (0.75, 30), (0.90, 60)]
STREAM_MAX_QUOTA = 0.60    # streaming reconnects about every 10 seconds, so it pauses once 60% of the quota is used
QUOTA_OUT_RECHECK = 1800   # after YouTube says the quota is used up, wait this long before trying again
FIND_LIVE_EVERY = 120      # seconds between automatic checks for a live stream
KEEP_MESSAGES = 20000      # chat messages kept in the database (newest by time; about 3 long streams)
AUTOMOD_MAX_AGE_MS = 10 * 60 * 1000  # AutoMod ignores messages older than this (e.g. history on the first read)
SPAM_MAX_AGE_MS = 2 * 60 * 1000      # and only times people out for spam from the last 2 minutes

# Streaming chat (liveChatMessages.streamList): YouTube pushes messages over one open connection.
# Off by default and switched on in Settings → YouTube; the regular reads take over whenever it isn't working.
STREAM_PATH = "liveChat/messages/stream"
STREAM_IDLE_TIMEOUT = 120   # reconnect if an open connection sends nothing for this long
STREAM_CHECK_EVERY = 300    # while streaming, one regular read every 5 minutes to catch anything streaming missed
STREAM_RETRY = [60, 300, 900]  # wait before trying streaming again after it fails (1, 5, then 15 min)
STREAM_GRACE_MS = 20000     # a message the check finds is only counted as missed if streaming had this long to deliver it
STREAM_KEEP_DAYS = 14       # streaming test data kept for the report


def term_pattern(term):
    """Whole-word match for a list term, also catching plurals (s / es / z). Spaces match any spacing."""
    parts = [re.escape(p) for p in term.lower().split()]
    return r"(?<!\w)" + r"[\s._-]*".join(parts) + r"(?:s|es|z)?(?!\w)"


def find_term(text, word_list):
    """The list word whose term (or a variant) appears in text, or None."""
    for w in word_list or []:
        for term in [w.get("word", "")] + list(w.get("variants") or []):
            if term and re.search(term_pattern(term), text, re.IGNORECASE):
                return w.get("word")
    return None


class YouTubeError(Exception):
    def __init__(self, message, status=None, reason=None):
        super().__init__(message)
        self.status, self.reason = status, reason


PACIFIC = ZoneInfo("America/Los_Angeles")


def pacific_day():
    # Google resets the daily quota at midnight Pacific time
    return datetime.now(PACIFIC).strftime("%Y-%m-%d")


def next_quota_reset_ms():
    now = datetime.now(PACIFIC)
    midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return int(midnight.timestamp() * 1000)


def parse_time(s):
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1000)
    except (ValueError, AttributeError):
        return now_ms()


def video_id_from(url):
    url = (url or "").strip()
    if re.fullmatch(r"[\w-]{11}", url):
        return url
    try:
        u = urllib.parse.urlparse(url if re.match(r"https?://", url, re.I) else "https://" + url)
    except ValueError:
        return None
    host = (u.hostname or "").lower().removeprefix("www.").removeprefix("m.")
    if host == "youtu.be":
        vid = u.path.strip("/").split("/")[0]
        return vid if re.fullmatch(r"[\w-]{11}", vid) else None
    if not host.endswith("youtube.com"):
        return None
    v = urllib.parse.parse_qs(u.query).get("v", [""])[0]
    if re.fullmatch(r"[\w-]{11}", v):
        return v
    parts = [p for p in u.path.split("/") if p]
    if len(parts) >= 2 and parts[0] in ("live", "embed", "shorts") and re.fullmatch(r"[\w-]{11}", parts[1]):
        return parts[1]
    return None


class YouTube:
    def __init__(self, db: DB, client_id, client_secret):
        self.db = db
        self.client_id = client_id
        self.client_secret = client_secret
        self.api = API
        self.token_url = TOKEN_URL
        self._access = None       # (token, expires_at)
        self._user_access = {}    # email → (token, expires_at) for people posting as themselves
        self.last_error = None
        self._next_find = 0
        self._recent = {}         # channel_id → [(ts, text)] for spam checks
        self.wake = asyncio.Event()
        self.loop = None
        self._store_lock = threading.Lock()  # chat can arrive from the streaming thread and the regular reads at once
        # streaming chat
        self._st_thread = None
        self._st_stop = threading.Event()
        self._st_resp = None
        self._st_chat = None
        self._st_state = "off"      # off | connecting | live | waiting (failed, retrying later)
        self._st_since = None
        self._st_error = None
        self._st_failures = 0
        self._st_retry_at = 0
        self._next_check = 0

    def poke(self):
        """Wake the chat reader now (safe to call from any thread)."""
        if self.loop:
            self.loop.call_soon_threadsafe(self.wake.set)

    # ---------- connection state ----------
    def connected(self):
        return bool(self.db.yt_get("refresh_token"))

    def status(self):
        stream = self.db.yt_get("stream")
        used = self.db.one("SELECT units FROM quota WHERE day=?", (pacific_day(),))
        return {
            "connected": self.connected(),
            "needsReconnect": bool(self.db.yt_get("needs_reconnect")),
            "channelTitle": self.db.yt_get("channel_title"),
            "channelId": self.db.yt_get("channel_id"),
            "connectedBy": self.db.yt_get("connected_by"),
            "stream": stream,
            "autoFind": self.db.yt_get("auto_find", True),
            "quotaUsed": used["units"] if used else 0,
            "quotaLimit": DAILY_QUOTA,
            "quotaOut": self.quota_out(),
            "quotaResetAt": next_quota_reset_ms(),
            "readEvery": self.read_every(),
            "lastError": self.last_error,
            "streaming": self.streaming_status(),
        }

    def save_login(self, tokens, user, channel):
        def w(conn):
            if tokens.get("refresh_token"):
                self.db.yt_set(conn, "refresh_token", tokens["refresh_token"])
            self.db.yt_set(conn, "channel_id", channel.get("id"))
            self.db.yt_set(conn, "channel_title", channel.get("snippet", {}).get("title"))
            self.db.yt_set(conn, "connected_by", user.get("name"))
            self.db.yt_set(conn, "needs_reconnect", None)
            DB.log(conn, "admin", "YouTube channel connected", user, channel.get("id", ""), channel.get("snippet", {}).get("title", ""))
        self.db.write(w)
        self._access = (tokens["access_token"], time.time() + int(tokens.get("expires_in", 3600)) - 60)
        self.last_error = None
        self._next_find = 0
        self.poke()

    def disconnect(self, user):
        def w(conn):
            for k in ("refresh_token", "channel_id", "channel_title", "connected_by", "needs_reconnect", "stream", "page_token"):
                self.db.yt_set(conn, k, None)
            DB.log(conn, "admin", "YouTube channel disconnected", user)
        self.db.write(w)
        self._access = None

    # ---------- HTTP ----------
    def _http(self, method, url, body=None, headers=None):
        data = None
        headers = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = r.read().decode()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raise self._http_error(e)
        except (urllib.error.URLError, TimeoutError) as e:
            raise YouTubeError("Couldn't reach YouTube: " + str(getattr(e, "reason", e)))

    @staticmethod
    def _http_error(e):
        raw = e.read().decode(errors="replace")
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list) and parsed:  # streaming wraps errors in a list
                parsed = parsed[0]
            err = parsed.get("error", {})
        except (ValueError, AttributeError):
            err = {}
        reason = None
        if isinstance(err, dict):
            errs = err.get("errors") or [{}]
            reason = errs[0].get("reason") or err.get("status")
            message = err.get("message") or raw[:200]
        else:
            message = str(err) or raw[:200]
        return YouTubeError(message, e.code, reason)

    def exchange_code(self, code, redirect_uri):
        return self._post_form({
            "code": code, "client_id": self.client_id, "client_secret": self.client_secret,
            "redirect_uri": redirect_uri, "grant_type": "authorization_code"})

    def _post_form(self, fields):
        req = urllib.request.Request(self.token_url, data=urllib.parse.urlencode(fields).encode(),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read().decode())
            except ValueError:
                err = {}
            raise YouTubeError(err.get("error_description") or err.get("error") or "Token request failed", e.code, err.get("error"))
        except (urllib.error.URLError, TimeoutError) as e:
            raise YouTubeError("Couldn't reach Google: " + str(getattr(e, "reason", e)))

    def _token(self):
        if self._access and self._access[1] > time.time():
            return self._access[0]
        refresh = self.db.yt_get("refresh_token")
        if not refresh:
            raise YouTubeError("The YouTube channel isn't connected. An admin can connect it in Settings → YouTube.", reason="notConnected")
        try:
            t = self._post_form({"client_id": self.client_id, "client_secret": self.client_secret,
                                 "refresh_token": refresh, "grant_type": "refresh_token"})
        except YouTubeError as e:
            if e.reason == "invalid_grant":
                self.db.write(lambda c: self.db.yt_set(c, "needs_reconnect", True))
                raise YouTubeError("The YouTube connection expired. An admin needs to reconnect it in Settings → YouTube.", reason="needsReconnect")
            raise
        self._access = (t["access_token"], time.time() + int(t.get("expires_in", 3600)) - 60)
        return self._access[0]

    def call(self, method, path, params=None, body=None, token=None):
        """One YouTube API call as the connected channel, with its quota cost recorded."""
        url = f"{self.api}/{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        if self.quota_out():
            raise self._quota_error()  # don't keep knocking (YouTube would refuse anyway)
        self._count(COST.get((method, path), 1), f"{method} {path}")
        try:
            return self._http(method, url, body, {"Authorization": "Bearer " + (token or self._token())})
        except YouTubeError as e:
            if e.status == 401:
                self._access = None
            if e.reason in ("quotaExceeded", "dailyLimitExceeded"):
                self._mark_quota_out()
                raise self._quota_error()
            raise

    # ---------- daily quota ----------
    def quota_used(self):
        row = self.db.one("SELECT units FROM quota WHERE day=?", (pacific_day(),))
        return row["units"] if row else 0

    def quota_out(self):
        """True while YouTube has said today's quota is used up (rechecked every 30 minutes, in case it was raised)."""
        out = getattr(self, "_quota_out", None)
        return bool(out and out[0] == pacific_day() and time.time() < out[1])

    def _mark_quota_out(self):
        self._quota_out = (pacific_day(), time.time() + QUOTA_OUT_RECHECK)
        day = pacific_day()
        with self.db.lock, self.db.conn:  # show it as used up even if Google counted more than Chat Control did
            self.db.conn.execute("INSERT INTO quota (day, units) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET units = MAX(units, ?)",
                                 (day, DAILY_QUOTA, DAILY_QUOTA))

    def _quota_error(self):
        reset = datetime.fromtimestamp(next_quota_reset_ms() / 1000, ZoneInfo("America/Chicago")).strftime("%-I:%M %p")
        return YouTubeError(f"YouTube's daily API limit is used up, so Chat Control can't read chat or act on YouTube until it resets "
                            f"at {reset} Central (midnight Pacific).", 403, "quotaExceeded")

    def read_every(self):
        """Seconds between regular chat reads, stretched as the day's quota runs low."""
        frac = self.quota_used() / DAILY_QUOTA
        secs = MIN_POLL_SECONDS
        for limit, s in QUOTA_STEPS:
            if frac >= limit:
                secs = s
        return secs

    def _count(self, cost, what="other"):
        day = pacific_day()
        with self.db.lock, self.db.conn:
            self.db.conn.execute("INSERT INTO quota (day, units) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET units = units + ?",
                                 (day, cost, cost))
            # which kinds of calls the quota goes to (for the stream report)
            self.db.conn.execute("INSERT INTO quota_by (day, what, calls, units) VALUES (?, ?, 1, ?) "
                                 "ON CONFLICT(day, what) DO UPDATE SET calls = calls + 1, units = units + ?", (day, what, cost, cost))

    def my_channel(self, token):
        r = self.call("GET", "channels", {"part": "snippet", "mine": "true"}, token=token)
        items = r.get("items") or []
        if not items:
            raise YouTubeError("That Google account doesn't have a YouTube channel. Sign in with the account that runs TradeifyTV.")
        return items[0]

    def resolve_channel(self, channel_id):
        """Turn 'handle:@name' into a real channel ID (and name). Real IDs pass through."""
        if not channel_id.startswith("handle:"):
            return channel_id, None
        handle = channel_id.split(":", 1)[1]
        r = self.call("GET", "channels", {"part": "snippet", "forHandle": handle})
        items = r.get("items") or []
        if not items:
            raise YouTubeError(f"No YouTube channel found for {handle}.")
        return items[0]["id"], items[0]["snippet"]["title"]

    # ---------- stream ----------
    def live_chat_id(self):
        s = self.db.yt_get("stream")
        return s.get("liveChatId") if s else None

    def set_stream(self, stream, user=None):
        def w(conn):
            self.db.yt_set(conn, "stream", stream)
            self.db.yt_set(conn, "page_token", None)
            if user and stream:
                DB.log(conn, "admin", "Stream connected", user, notes=stream.get("title", ""))
        self.db.write(w)
        self._recent = {}
        self.poke()

    def connect_video(self, url, user):
        vid = video_id_from(url)
        if not vid:
            raise YouTubeError("That isn't a YouTube video link. Paste the live stream link (youtube.com/watch?v=… or youtube.com/live/…).")
        r = self.call("GET", "videos", {"part": "snippet,liveStreamingDetails", "id": vid})
        items = r.get("items") or []
        if not items:
            raise YouTubeError("YouTube couldn't find that video.")
        v = items[0]
        details = v.get("liveStreamingDetails", {})
        chat = details.get("activeLiveChatId")
        upcoming = v.get("snippet", {}).get("liveBroadcastContent") == "upcoming"
        if not chat:
            # A scheduled (not yet live) stream on the connected channel still has a chat ID on its broadcast
            b = self.call("GET", "liveBroadcasts", {"part": "snippet,status", "id": vid})
            bitems = b.get("items") or []
            if bitems and bitems[0].get("status", {}).get("lifeCycleStatus") not in ("complete", "revoked"):
                chat = bitems[0].get("snippet", {}).get("liveChatId")
        if not chat:
            if not details:
                raise YouTubeError("That video isn't a live stream.")
            if details.get("actualEndTime"):
                raise YouTubeError("That stream has already ended.")
            raise YouTubeError("That stream doesn't have a live chat Chat Control can reach. Check that chat is turned on, "
                               "and that the stream belongs to the connected channel.")
        stream = {"videoId": vid, "liveChatId": chat, "title": v["snippet"].get("title", ""), "source": "link",
                  "scheduled": upcoming,
                  "startedAt": parse_time(details.get("actualStartTime") or details.get("scheduledStartTime") or "")}
        self.set_stream(stream, user)
        self.apply_pending()
        return stream

    def find_live(self, user=None):
        # broadcastStatus already limits results to the connected channel; it can't be combined with "mine"
        r = self.call("GET", "liveBroadcasts", {"part": "snippet", "broadcastStatus": "active", "broadcastType": "all"})
        items = r.get("items") or []
        if not items:
            return None
        b = items[0]
        sn = b.get("snippet", {})
        stream = {"videoId": b["id"], "liveChatId": sn.get("liveChatId"), "title": sn.get("title", ""), "source": "auto",
                  "startedAt": parse_time(sn.get("actualStartTime", ""))}
        if not stream["liveChatId"]:
            return None
        current = self.db.yt_get("stream")
        if not current or current.get("liveChatId") != stream["liveChatId"]:
            self.set_stream(stream, user)
            self.sync_moderators()
            self.apply_pending()
        return stream

    # ---------- actions ----------
    def require_chat(self):
        chat = self.live_chat_id()
        if not chat:
            raise YouTubeError("No live stream is connected, so YouTube can't take that action right now.", reason="noLiveChat")
        return chat

    def delete_message(self, message_id):
        self.require_chat()
        try:
            self.call("DELETE", "liveChat/messages", {"id": message_id})
        except YouTubeError as e:
            if e.status != 404:  # already gone is fine
                raise

    def ban(self, channel_id, seconds=None):
        chat = self.require_chat()
        snippet = {"liveChatId": chat, "type": "temporary" if seconds else "permanent",
                   "bannedUserDetails": {"channelId": channel_id}}
        if seconds:
            snippet["banDurationSeconds"] = int(seconds)
        r = self.call("POST", "liveChat/bans", {"part": "snippet"}, {"snippet": snippet})
        return r.get("id")

    def unban(self, ban_id):
        try:
            self.call("DELETE", "liveChat/bans", {"id": ban_id})
        except YouTubeError as e:
            if e.status != 404:
                raise

    def add_moderator(self, channel_id):
        chat = self.require_chat()
        r = self.call("POST", "liveChat/moderators", {"part": "snippet"},
                      {"snippet": {"liveChatId": chat, "moderatorDetails": {"channelId": channel_id}}})
        return r.get("id")

    def remove_moderator(self, mod_id):
        try:
            self.call("DELETE", "liveChat/moderators", {"id": mod_id})
        except YouTubeError as e:
            if e.status != 404:
                raise

    def send_message(self, text, email=None):
        """Post to live chat as the channel, or as the person with this email if given."""
        chat = self.require_chat()
        token = self.user_token(email) if email else None
        self.call("POST", "liveChat/messages", {"part": "snippet"},
                  {"snippet": {"liveChatId": chat, "type": "textMessageEvent", "textMessageDetails": {"messageText": text}}},
                  token=token)
        self.poke()  # show it in chat soon

    # ---------- each person's own YouTube account ----------
    def user_account(self, email):
        row = self.db.one("SELECT channel_id, channel_title, needs_reconnect FROM user_yt WHERE email=?", (email,))
        if not row:
            return None
        return {"channelId": row["channel_id"], "channelTitle": row["channel_title"], "needsReconnect": bool(row["needs_reconnect"])}

    def save_user_login(self, email, tokens, channel):
        self.db.write(lambda c: c.execute(
            """INSERT INTO user_yt (email, refresh_token, channel_id, channel_title, connected_at, needs_reconnect) VALUES (?,?,?,?,?,0)
               ON CONFLICT(email) DO UPDATE SET refresh_token=excluded.refresh_token, channel_id=excluded.channel_id,
               channel_title=excluded.channel_title, connected_at=excluded.connected_at, needs_reconnect=0""",
            (email, tokens["refresh_token"], channel.get("id"), channel.get("snippet", {}).get("title"), now_ms())))
        self._user_access[email] = (tokens["access_token"], time.time() + int(tokens.get("expires_in", 3600)) - 60)

    def forget_user(self, email):
        self.db.write(lambda c: c.execute("DELETE FROM user_yt WHERE email=?", (email,)))
        self._user_access.pop(email, None)

    def user_token(self, email):
        cached = self._user_access.get(email)
        if cached and cached[1] > time.time():
            return cached[0]
        row = self.db.one("SELECT refresh_token, needs_reconnect FROM user_yt WHERE email=?", (email,))
        if not row:
            raise YouTubeError("Posting as your own YouTube account isn't set up yet.", reason="notConnected")
        if row["needs_reconnect"]:
            raise YouTubeError("Your YouTube connection expired. Click Reconnect next to the chat box.", reason="needsReconnect")
        try:
            t = self._post_form({"client_id": self.client_id, "client_secret": self.client_secret,
                                 "refresh_token": row["refresh_token"], "grant_type": "refresh_token"})
        except YouTubeError as e:
            if e.reason == "invalid_grant":
                self.db.write(lambda c: c.execute("UPDATE user_yt SET needs_reconnect=1 WHERE email=?", (email,)))
                raise YouTubeError("Your YouTube connection expired. Click Reconnect next to the chat box.", reason="needsReconnect")
            raise
        self._user_access[email] = (t["access_token"], time.time() + int(t.get("expires_in", 3600)) - 60)
        return t["access_token"]

    def sync_moderators(self):
        """Copy the channel's existing YouTube moderators into the Mods list (once per stream)."""
        chat = self.live_chat_id()
        if not chat:
            return
        token = None
        found = []
        for _ in range(10):
            params = {"part": "snippet", "liveChatId": chat, "maxResults": 50}
            if token:
                params["pageToken"] = token
            r = self.call("GET", "liveChat/moderators", params)
            for m in r.get("items", []):
                d = m.get("snippet", {}).get("moderatorDetails", {})
                if d.get("channelId"):
                    found.append((d["channelId"], d.get("displayName", ""), m.get("id")))
            token = r.get("nextPageToken")
            if not token:
                break

        def w(conn):
            for cid, name, mid in found:
                conn.execute("""INSERT INTO mods (channel_id, name, by_name, created_at, yt_mod_id, yt_pending) VALUES (?,?,?,?,?,0)
                                ON CONFLICT(channel_id) DO UPDATE SET yt_mod_id=excluded.yt_mod_id, yt_pending=0""",
                             (cid, name, "YouTube", now_ms(), mid))
        if found:
            self.db.write(w)

    def apply_pending(self):
        """Bans and mods added while no stream was live are sent to YouTube once one is."""
        if not self.live_chat_id():
            return
        for b in self.db.q("SELECT * FROM bans WHERE yt_pending=1"):
            try:
                ban_id = self.ban(b["channel_id"])
                self.db.write(lambda c, b=b, ban_id=ban_id: c.execute(
                    "UPDATE bans SET yt_ban_id=?, yt_pending=0 WHERE channel_id=?", (ban_id, b["channel_id"])))
            except YouTubeError as e:
                self.last_error = f"Couldn't apply the saved ban for {b['name']}: {e}"
        for m in self.db.q("SELECT * FROM mods WHERE yt_pending=1"):
            try:
                mod_id = self.add_moderator(m["channel_id"])
                self.db.write(lambda c, m=m, mod_id=mod_id: c.execute(
                    "UPDATE mods SET yt_mod_id=?, yt_pending=0 WHERE channel_id=?", (mod_id, m["channel_id"])))
            except YouTubeError as e:
                self.last_error = f"Couldn't add {m['name']} as a mod on YouTube: {e}"

    # ---------- message status (shared with the dashboard through seq) ----------
    def set_channel_status(self, conn, channel_id, status, timeout_end=None):
        for (mid,) in conn.execute("SELECT id FROM chat_messages WHERE channel_id=? AND status IN ('normal','timed_out','banned')",
                                   (channel_id,)).fetchall():
            conn.execute("UPDATE chat_messages SET status=?, timeout_end=?, seq=? WHERE id=?",
                         (status, timeout_end, self.db.next_seq(conn), mid))

    def set_message_status(self, conn, message_id, status):
        conn.execute("UPDATE chat_messages SET status=?, seq=? WHERE id=?", (status, self.db.next_seq(conn), message_id))

    # ---------- reading chat ----------
    def poll_once(self, check=False):
        """Read new chat messages. Returns seconds to wait before the next read.
        check=True is the occasional read made while streaming, to spot messages streaming missed."""
        chat = self.live_chat_id()
        if not chat:
            return min(30, FIND_LIVE_EVERY)
        params = {"liveChatId": chat, "part": "snippet,authorDetails", "maxResults": 2000}
        page = self.db.yt_get("page_token")
        if page:
            params["pageToken"] = page
        try:
            r = self.call("GET", "liveChat/messages", params)
        except YouTubeError as e:
            if e.reason in ("quotaExceeded", "dailyLimitExceeded"):
                raise
            if e.reason in ("liveChatEnded", "liveChatNotFound", "liveChatDisabled") or e.status in (403, 404) and "chat" in str(e).lower():
                self.set_stream(None)
                self.last_error = ("Live chat is turned off for that stream." if e.reason == "liveChatDisabled"
                                   else "The live chat ended.")
                return min(30, FIND_LIVE_EVERY)
            raise
        self.db.write(lambda c: self.db.yt_set(c, "page_token", r.get("nextPageToken")))
        items = r.get("items", [])
        # The first read of a chat (no page token) returns recent history, which would skew the delay numbers
        new = self.store(items, chat, "check" if check else ("poll" if page else "history")) if items else []
        if check:
            self._record_check(items, new)
        return max(self.read_every(), int(r.get("pollingIntervalMillis", 0)) / 1000)

    def store(self, items, chat, source="poll"):
        """Save chat items (deduplicated by ID) and run AutoMod on new messages. Returns the new messages."""
        with self._store_lock:
            return self._store(items, chat, source)

    def _store(self, items, chat, source):
        settings = {row["key"]: json.loads(row["value"]) for row in self.db.q("SELECT key, value FROM settings")}
        new_msgs = []
        received = now_ms()
        types = {}
        for it in items:
            t = (it.get("snippet") or {}).get("type") or "unknown"
            types[t] = types.get(t, 0) + 1

        def w(conn):
            for it in items:
                sn, au = it.get("snippet", {}), it.get("authorDetails", {})
                kind = sn.get("type")
                if kind == "messageDeletedEvent":
                    did = sn.get("messageDeletedDetails", {}).get("deletedMessageId")
                    if did:
                        self.set_message_status(conn, did, "deleted")
                    continue
                if kind == "userBannedEvent":
                    d = sn.get("userBannedDetails", {})
                    cid = d.get("bannedUserDetails", {}).get("channelId")
                    if cid:
                        if d.get("banType") == "temporary":
                            self.set_channel_status(conn, cid, "timed_out", now_ms() + int(d.get("banDurationSeconds", 0)) * 1000)
                        else:
                            self.set_channel_status(conn, cid, "banned")
                    continue
                text = sn.get("displayMessage")
                if not text or not au.get("channelId"):
                    continue
                if conn.execute("SELECT 1 FROM chat_messages WHERE id=?", (it["id"],)).fetchone():
                    continue
                msg = {"id": it["id"], "channel_id": au["channelId"], "name": au.get("displayName", ""),
                       "avatar_url": au.get("profileImageUrl", ""), "text": text, "type": kind,
                       "published_at": parse_time(sn.get("publishedAt", "")),
                       "is_mod": 1 if au.get("isChatModerator") else 0, "is_owner": 1 if au.get("isChatOwner") else 0,
                       "is_member": 1 if au.get("isChatSponsor") else 0}
                banned = conn.execute("SELECT 1 FROM bans WHERE channel_id=?", (msg["channel_id"],)).fetchone()
                conn.execute("""INSERT INTO chat_messages (id, seq, live_chat_id, channel_id, name, avatar_url, text, type,
                                published_at, is_mod, is_owner, is_member, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                             (msg["id"], self.db.next_seq(conn), chat, msg["channel_id"], msg["name"], msg["avatar_url"],
                              text, kind, msg["published_at"], msg["is_mod"], msg["is_owner"], msg["is_member"],
                              "banned" if banned else "normal"))
                new_msgs.append(msg)
            # keep the table from growing forever
            # (by time, not by seq: status changes also advance seq, which used to clear out far more than intended)
            if new_msgs:
                conn.execute("DELETE FROM chat_messages WHERE id IN (SELECT id FROM chat_messages ORDER BY published_at DESC "
                             f"LIMIT -1 OFFSET {KEEP_MESSAGES})")
        self.db.write(w)
        # test data for the stream report: how long each new message took to arrive, and which event types came in
        self.stream_events([("types", {"src": source, "counts": types})] +
                           [("msg", {"src": source, "lat": received - m["published_at"]}) for m in new_msgs])
        self.fetch_channel_ages([m["channel_id"] for m in new_msgs])
        for m in new_msgs:
            self.automod(m, settings)
        return new_msgs

    def fetch_channel_ages(self, channel_ids):
        """Look up when new chatters' channels were created (1 unit per 50 channels)."""
        known = {r["channel_id"] for r in self.db.q("SELECT channel_id FROM channel_info")}
        todo = sorted(set(channel_ids) - known)
        for i in range(0, len(todo), 50):
            batch = todo[i:i + 50]
            try:
                r = self.call("GET", "channels", {"part": "snippet", "id": ",".join(batch), "maxResults": 50})
            except YouTubeError:
                return
            rows = [(c["id"], parse_time(c.get("snippet", {}).get("publishedAt", ""))) for c in r.get("items", [])]
            self.db.write(lambda c, rows=rows: c.executemany(
                "INSERT OR REPLACE INTO channel_info (channel_id, created_at, fetched_at) VALUES (?,?,?)",
                [(cid, ts, now_ms()) for cid, ts in rows]))

    # ---------- streaming chat ----------
    def stream_events(self, events):
        """Record test data for the stream report. Counts and timings only: no message text or names.
        Written without bumping the dashboard's version, so it doesn't make every screen reload."""
        if not events:
            return
        ts = now_ms()
        with self.db.lock, self.db.conn:
            self.db.conn.executemany("INSERT INTO stream_events (ts, kind, data) VALUES (?,?,?)",
                                     [(ts, k, json.dumps(d)) for k, d in events])

    def stream_event(self, kind, **data):
        self.stream_events([(kind, data)])

    def streaming_enabled(self):
        return bool(self.db.yt_get("streaming", False))

    def set_streaming(self, enabled, user):
        def w(conn):
            self.db.yt_set(conn, "streaming", bool(enabled))
            DB.log(conn, "admin", "Turned streaming chat " + ("on" if enabled else "off"), user)
        self.db.write(w)
        self.stream_event("switch", on=bool(enabled))
        self._st_failures, self._st_retry_at, self._st_error = 0, 0, None
        self.poke()

    def streaming_status(self):
        # timestamps rather than countdowns, so the status only changes when something actually happens
        paused = self.streaming_enabled() and (self.quota_out() or self.quota_used() >= STREAM_MAX_QUOTA * DAILY_QUOTA)
        return {"enabled": self.streaming_enabled(), "state": self._st_state, "pausedForQuota": bool(paused),
                "since": int(self._st_since * 1000) if self._st_since else None, "error": self._st_error or None,
                "retryAt": int(self._st_retry_at * 1000) if self._st_state == "waiting" else None}

    def _st_set(self, state, error=None):
        if state != self._st_state:
            self._st_since = time.time()
        self._st_state = state
        if error is not None:
            self._st_error = error

    def stream_live(self, chat):
        alive = self._st_thread is not None and self._st_thread.is_alive()
        return alive and self._st_chat == chat and self._st_state == "live"

    def manage_stream(self, chat):
        """Start or stop the streaming connection to match the switch and the current chat. No network calls."""
        alive = self._st_thread is not None and self._st_thread.is_alive()
        want = (bool(chat) and self.streaming_enabled() and self.connected() and not self.db.yt_get("needs_reconnect")
                and not self.quota_out() and self.quota_used() < STREAM_MAX_QUOTA * DAILY_QUOTA)
        if alive and (not want or self._st_chat != chat):
            self.stop_stream()
            alive = False
        if not want:
            if self._st_state != "off":
                self._st_set("off")
            return
        if not alive and time.time() >= self._st_retry_at and time.time() - getattr(self, "_st_last_start", 0) >= MIN_POLL_SECONDS:
            self._st_last_start = time.time()
            self._st_stop = threading.Event()
            self._st_chat = chat
            self._st_set("connecting")
            self._st_thread = threading.Thread(target=self._stream_worker, args=(chat, self._st_stop), daemon=True,
                                               name="yt-stream")
            self._st_thread.start()

    def stop_stream(self):
        self._st_stop.set()
        resp = self._st_resp
        if resp is not None:
            try:
                resp.close()  # interrupts a read that's waiting for data
            except Exception:
                pass

    def _open_stream(self, chat, page_token):
        params = {"liveChatId": chat, "part": "snippet,authorDetails"}
        if page_token:
            params["pageToken"] = page_token
        url = f"{self.api}/{STREAM_PATH}?" + urllib.parse.urlencode(params)
        if self.quota_out():
            raise self._quota_error()
        self._count(COST[("GET", STREAM_PATH)], "GET " + STREAM_PATH)
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self._token(), "Accept": "application/json"})
        try:
            return urllib.request.urlopen(req, timeout=STREAM_IDLE_TIMEOUT)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._access = None
            err = self._http_error(e)
            if err.reason in ("quotaExceeded", "dailyLimitExceeded"):
                self._mark_quota_out()
                raise self._quota_error()
            raise err
        except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
            raise YouTubeError("Couldn't reach YouTube: " + str(getattr(e, "reason", e)))

    @staticmethod
    def iter_stream(resp, stop):
        """Yield each JSON object from a streamed response as soon as it is complete. Accepts a JSON array sent
        piece by piece, objects one after another (one per line or not), or server-sent events ("data: {...}")."""
        dec, text = json.JSONDecoder(), codecs.getincrementaldecoder("utf-8")(errors="replace")
        buf = ""
        while not stop.is_set():
            chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
            if not chunk:
                return
            buf += text.decode(chunk)
            while True:
                i, n = 0, len(buf)
                while i < n:
                    if buf[i] in " \t\r\n,[]":
                        i += 1
                    elif buf.startswith("data:", i):
                        i += 5
                    elif buf[i] == ":":  # SSE comment / keep-alive line
                        j = buf.find("\n", i)
                        if j < 0:
                            break
                        i = j + 1
                    else:
                        break
                buf = buf[i:]
                if not buf or buf[0] == ":":
                    break
                if buf[0] != "{":
                    raise YouTubeError("Streaming sent something other than chat data: " + buf[:80].strip())
                try:
                    obj, end = dec.raw_decode(buf)
                except ValueError:
                    if len(buf) > 5_000_000:
                        raise YouTubeError("Streaming sent data Chat Control couldn't read.")
                    break  # wait for the rest of this object
                buf = buf[end:]
                yield obj

    def _stream_worker(self, chat, stop):
        page_token = None
        first_ms = None
        while not stop.is_set() and self.live_chat_id() == chat:
            opened = time.time()
            responses = messages = 0
            reason, error, status, ereason = "server closed", None, None, None
            resumed = bool(page_token)
            self.stream_event("open", resumed=resumed)
            resp = None
            try:
                resp = self._open_stream(chat, page_token)
                self._st_resp = resp
                self.stream_event("connected", ms=int((time.time() - opened) * 1000),
                                  contentType=resp.headers.get("Content-Type", ""))
                for obj in self.iter_stream(resp, stop):
                    if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
                        e = obj["error"]
                        raise YouTubeError(e.get("message") or "Streaming error", e.get("code"),
                                           ((e.get("errors") or [{}])[0].get("reason")) or e.get("status"))
                    if not isinstance(obj, dict):
                        continue
                    responses += 1
                    if responses == 1:
                        first_ms = first_ms or now_ms()
                        self._st_first_ms = first_ms
                        self._st_failures = 0
                        self._st_set("live", error="")
                        self.stream_event("first", ms=int((time.time() - opened) * 1000))
                    page_token = obj.get("nextPageToken") or page_token
                    items = obj.get("items") or []
                    if items:
                        # a fresh connection's first response is recent history, not live delivery
                        src = "history" if responses == 1 and not resumed else "stream"
                        messages += len(self.store(items, chat, src))
                    if obj.get("offlineAt"):
                        reason = "stream offline"
                        break
                if stop.is_set():
                    reason = "stopped"
            except (socket.timeout, TimeoutError):
                reason = "idle timeout"
            except YouTubeError as e:
                reason, error, status, ereason = "error", str(e)[:300], e.status, e.reason
            except Exception as e:  # includes a read interrupted by stop_stream()
                if stop.is_set():
                    reason = "stopped"
                else:
                    reason, error = "error", repr(e)[:300]
            finally:
                self._st_resp = None
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
            seconds = round(time.time() - opened, 1)
            self.stream_event("close", seconds=seconds, responses=responses, messages=messages, reason=reason,
                              error=error, status=status, errorReason=ereason)
            if reason == "error" and ereason in ("liveChatEnded", "liveChatNotFound", "liveChatDisabled", "LIVE_CHAT_ENDED", "LIVE_CHAT_DISABLED"):
                reason = "chat ended"  # not a streaming problem: the chat itself is over
            if reason in ("stopped", "stream offline", "chat ended") or stop.is_set():
                if reason in ("stream offline", "chat ended"):
                    # The broadcast went offline: leave it to the regular reads to confirm the chat ended,
                    # and don't open new streaming connections for a while (each would just say "offline" again)
                    self._st_retry_at = time.time() + STREAM_RETRY[1]
                    self.poke()
                break
            if responses == 0 and reason in ("error", "server closed", "idle timeout"):
                # Streaming isn't working: go back to regular reads and try again later
                self._st_failures += 1
                wait = STREAM_RETRY[min(self._st_failures, len(STREAM_RETRY)) - 1]
                self._st_retry_at = time.time() + wait
                self._st_set("waiting", error=error or f"Streaming connected but sent no chat data ({reason}).")
                self.stream_event("fallback", error=error, status=status, retryIn=wait)
                self.poke()
                return
            # Connection ended normally (or after working for a while): reconnect where it left off.
            # Never reconnect faster than a regular read would, so a bad connection can't use more quota than reading.
            if seconds < MIN_POLL_SECONDS:
                stop.wait(MIN_POLL_SECONDS - seconds)
        if self._st_state in ("live", "connecting"):
            self._st_set("off")
        self.poke()

    def _record_check(self, items, new):
        """Compare a regular read made while streaming with what streaming delivered."""
        start = getattr(self, "_st_first_ms", None)
        covered = [m for m in new if start and m["published_at"] >= start]
        missed = [m for m in covered if now_ms() - m["published_at"] > STREAM_GRACE_MS]
        self.stream_event("check", items=len(items), new=len(new), missed=len(missed),
                          late=len(covered) - len(missed), missedAgeS=[int((now_ms() - m["published_at"]) / 1000) for m in missed][:50])

    def stream_report(self, hours=24):
        since = now_ms() - int(hours * 3600 * 1000)
        with self.db.lock, self.db.conn:  # tidy up old test data
            self.db.conn.execute("DELETE FROM stream_events WHERE ts < ?", (now_ms() - STREAM_KEEP_DAYS * 86400000,))
        rows = self.db.q("SELECT ts, kind, data FROM stream_events WHERE ts >= ? ORDER BY id", (since,))
        ev = [{"ts": r["ts"], "kind": r["kind"], **json.loads(r["data"])} for r in rows]

        def stats(xs):
            xs = sorted(xs)
            if not xs:
                return {"count": 0}
            pick = lambda p: xs[min(len(xs) - 1, int(p * len(xs)))]
            return {"count": len(xs), "min": xs[0], "median": pick(0.5), "p90": pick(0.9), "max": xs[-1]}

        by = lambda k: [e for e in ev if e["kind"] == k]
        closes, opens, checks = by("close"), by("open"), by("check")
        reasons = {}
        for c in closes:
            reasons[c["reason"]] = reasons.get(c["reason"], 0) + 1
        types = {}
        for e in by("types"):
            d = types.setdefault(e["src"], {})
            for t, n in e["counts"].items():
                d[t] = d.get(t, 0) + n
        latency = {src: stats([e["lat"] for e in by("msg") if e["src"] == src]) for src in ("stream", "poll", "check")}
        streamed_s = sum(c["seconds"] for c in closes if c["responses"])
        report = {
            "report": "Chat Control streaming test",
            "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "hours": hours,
            "note": "Counts and timings only; no message text or usernames. Latency is milliseconds from YouTube's "
                    "publish time to the server receiving the message.",
            "switch": [{"ts": e["ts"], "on": e["on"]} for e in by("switch")],
            "current": self.streaming_status(),
            "connections": {
                "opened": len(opens), "resumed": sum(1 for o in opens if o.get("resumed")),
                "withData": sum(1 for c in closes if c["responses"]),
                "secondsOpen": stats([c["seconds"] for c in closes if c["responses"]]),
                "responsesPer": stats([c["responses"] for c in closes if c["responses"]]),
                "messagesPer": stats([c["messages"] for c in closes if c["responses"]]),
                "closeReasons": reasons,
                "timeToFirstDataMs": stats([e["ms"] for e in by("first")]),
                "contentTypes": sorted({e.get("contentType", "") for e in by("connected")}),
                "errors": [{"ts": c["ts"], "status": c.get("status"), "error": c.get("error")} for c in closes if c.get("error")][:100],
            },
            "fallbacks": [{"ts": e["ts"], "status": e.get("status"), "error": e.get("error"), "retryInS": e.get("retryIn")} for e in by("fallback")],
            "quota": {
                "streamingUnits": len(opens) * COST[("GET", STREAM_PATH)],
                "checkUnits": len(checks) * COST[("GET", "liveChat/messages")],
                "streamingSecondsWithData": round(streamed_s),
                "regularReadsWouldHaveCost": int(streamed_s / MIN_POLL_SECONDS) * COST[("GET", "liveChat/messages")],
                "caveat": "Units as counted by Chat Control (5 per connection). Compare with Google Cloud's quota page for the same day "
                          "in case Google charges more for long connections.",
            },
            "quotaByCall": {r["day"]: {} for r in self.db.q("SELECT DISTINCT day FROM quota_by ORDER BY day DESC LIMIT 3")},
            "latencyMs": latency,
            "eventTypes": types,
            "missedCheck": {
                "checks": len(checks), "missed": sum(c["missed"] for c in checks), "late": sum(c["late"] for c in checks),
                "missedAgeS": [a for c in checks for a in c["missedAgeS"]][:200],
            },
            "events": [e for e in ev if e["kind"] not in ("msg", "types")][-3000:],
        }
        for day in report["quotaByCall"]:
            report["quotaByCall"][day] = {r["what"]: {"calls": r["calls"], "units": r["units"]} for r in self.db.q(
                "SELECT what, calls, units FROM quota_by WHERE day=? ORDER BY units DESC", (day,))}
        return report

    # ---------- AutoMod ----------
    AUTOMOD = {"email": None, "name": "🤖 AutoMod"}

    def automod(self, m, settings):
        if m["is_mod"] or m["is_owner"] or m["channel_id"] == self.db.yt_get("channel_id"):
            return
        age = now_ms() - m["published_at"]
        if age > AUTOMOD_MAX_AGE_MS:
            return  # old chat (history on first read, or a message re-sent by YouTube): too late to act on
        text_l = m["text"].lower()
        words = (settings.get("wordLists") or DEFAULT_WORD_LISTS).get("black")
        hit = find_term(m["text"], words)
        if hit:
            try:
                self.delete_message(m["id"])
                deleted = True
            except YouTubeError as e:
                self.last_error = f"AutoMod couldn't delete a message: {e}"
                deleted = False

            def w(conn):
                if deleted:
                    self.set_message_status(conn, m["id"], "deleted")
                self.queue_item(conn, "blacklist", m, word=hit)
                DB.log(conn, "mod", "Delete", self.AUTOMOD, m["channel_id"], m["name"], "Blacklisted word",
                       msg=m["text"], blacklist_word=hit)
            self.db.write(w)
            return

        spam = settings.get("spam") or {}
        if spam.get("enabled", True) in (False, "false"):
            return
        r1c, r1w = int(spam.get("r1Count") or 3), int(spam.get("r1Window") or 60)
        r2c, r2w = int(spam.get("r2Count") or 3), int(spam.get("r2Window") or 10)
        if age > SPAM_MAX_AGE_MS:
            return  # only time someone out for spam that is happening now
        now = m["published_at"]
        # abs(): messages can arrive out of order (a check read can find one streaming missed)
        hist = [(t, x) for t, x in self._recent.get(m["channel_id"], []) if abs(now - t) < max(r1w, r2w) * 1000]
        hist.append((now, text_l))
        self._recent[m["channel_id"]] = hist
        same = sum(1 for t, x in hist if x == text_l and abs(now - t) < r1w * 1000)
        burst = sum(1 for t, x in hist if abs(now - t) < r2w * 1000)
        if same >= r1c or burst >= r2c:
            self._recent[m["channel_id"]] = []
            reason = (f"same message {same} times in {r1w}s" if same >= r1c else f"{burst} messages in {r2w}s")
            window = (r1w if same >= r1c else r2w) * 1000
            label = str(spam.get("timeout") or "10 min")
            mins = int(re.match(r"\d+", label).group()) if re.match(r"\d+", label) else 10
            seconds = mins * 3600 if "hour" in label else mins * 60
            try:
                self.ban(m["channel_id"], seconds)
                timed_out = True
            except YouTubeError as e:
                self.last_error = f"AutoMod couldn't time out {m['name']}: {e}"
                timed_out = False

            def w(conn):
                if timed_out:
                    self.set_channel_status(conn, m["channel_id"], "timed_out", now_ms() + seconds * 1000)
                self.queue_item(conn, "spam", m, word=reason, window_ms=window)
                DB.log(conn, "mod", "Timeout " + label, self.AUTOMOD, m["channel_id"], m["name"], "Spam", msg=m["text"])
            self.db.write(w)

    @staticmethod
    def own_messages(conn, channel_id, message_id, at, window_ms):
        """The user's own messages in the spam window before the flagged one: the evidence for a spam flag."""
        return [{"name": r[0], "text": r[1], "ts": r[2], "avatarUrl": r[3], "own": True} for r in conn.execute(
            "SELECT name, text, published_at, avatar_url FROM chat_messages WHERE channel_id=? AND id != ? "
            "AND published_at BETWEEN ? AND ? ORDER BY published_at DESC LIMIT 20",
            (channel_id, message_id, at - window_ms, at))][::-1]

    def queue_item(self, conn, kind, m, word=None, window_ms=None):
        if kind == "spam":
            before = self.own_messages(conn, m["channel_id"], m["id"], m["published_at"], window_ms or 60000)
        else:
            before = [{"name": r[0], "text": r[1], "ts": r[2], "avatarUrl": r[3]} for r in conn.execute(
                "SELECT name, text, published_at, avatar_url FROM chat_messages WHERE live_chat_id=(SELECT live_chat_id FROM chat_messages WHERE id=?) "
                "AND published_at <= ? AND id != ? ORDER BY published_at DESC LIMIT 3", (m["id"], m["published_at"], m["id"]))][::-1]
        if kind == "spam" and conn.execute("SELECT 1 FROM review_queue WHERE channel_id=? AND type='spam' AND status='open'",
                                           (m["channel_id"],)).fetchone():
            return
        conn.execute("""INSERT INTO review_queue (type, channel_id, name, avatar_url, word, msg, message_id, before, after, created_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (kind, m["channel_id"], m["name"], m["avatar_url"], word, m["text"], m["id"],
                      json.dumps(before), "[]", now_ms()))

    # ---------- background loop ----------
    async def run(self, run_in_threadpool):
        self.loop = asyncio.get_running_loop()
        while True:
            wait = min(30, FIND_LIVE_EVERY)  # with no stream, come back in time for the next live check
            try:
                if self.connected() and not self.db.yt_get("needs_reconnect"):
                    if not self.live_chat_id() and self.db.yt_get("auto_find", True) and time.time() >= self._next_find:
                        self._next_find = time.time() + FIND_LIVE_EVERY
                        await run_in_threadpool(self.find_live)
                    chat = self.live_chat_id()
                    self.manage_stream(chat)
                    if chat and self.stream_live(chat):
                        # Streaming is delivering chat; only an occasional regular read to check it isn't missing anything
                        if time.time() >= self._next_check:
                            self._next_check = time.time() + STREAM_CHECK_EVERY
                            await run_in_threadpool(self.poll_once, True)
                        wait = 15
                    elif chat:
                        self._next_check = time.time() + STREAM_CHECK_EVERY
                        wait = await run_in_threadpool(self.poll_once)
                        self.last_error = None if self.last_error == "The live chat ended." else self.last_error
                else:
                    self.manage_stream(None)
            except YouTubeError as e:
                self.last_error = str(e)
                wait = 300 if e.reason in ("quotaExceeded", "dailyLimitExceeded") else 30
            except Exception as e:  # keep the loop alive no matter what
                self.last_error = "Unexpected error reading chat: " + repr(e)[:200]
                wait = 30
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass
