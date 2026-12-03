"""YouTube connection for Chat Control.

The TradeifyTV channel is connected once by an admin (OAuth, offline access). The
server then makes every YouTube call as the channel: it finds the live stream,
reads live chat every few seconds, runs AutoMod (blacklist and spam), and carries
out mod actions. Each call's quota cost is counted so the daily use is visible.
"""
import asyncio
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from db import DB, DEFAULT_WORD_LISTS, now_ms

API = "https://www.googleapis.com/youtube/v3"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"

DAILY_QUOTA = 10000
# Quota units per call (YouTube's published costs)
COST = {
    ("GET", "liveChat/messages"): 5, ("POST", "liveChat/messages"): 20, ("DELETE", "liveChat/messages"): 20,
    ("POST", "liveChat/bans"): 200, ("DELETE", "liveChat/bans"): 200,
    ("GET", "liveChat/moderators"): 50, ("POST", "liveChat/moderators"): 200, ("DELETE", "liveChat/moderators"): 200,
    ("GET", "liveBroadcasts"): 1, ("GET", "videos"): 1, ("GET", "channels"): 1,
}
MIN_POLL_SECONDS = 10      # never read chat more often than this (quota)
FIND_LIVE_EVERY = 120      # seconds between automatic checks for a live stream
KEEP_MESSAGES = 3000       # chat messages kept in the database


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


def pacific_day():
    # Google resets the daily quota at midnight Pacific time; -8h is close enough year-round for display
    return (datetime.now(timezone.utc) - timedelta(hours=8)).strftime("%Y-%m-%d")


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
            "lastError": self.last_error,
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
            raw = e.read().decode(errors="replace")
            try:
                err = json.loads(raw).get("error", {})
            except ValueError:
                err = {}
            reason = None
            if isinstance(err, dict):
                errs = err.get("errors") or [{}]
                reason = errs[0].get("reason")
                message = err.get("message") or raw[:200]
            else:
                message = str(err) or raw[:200]
            raise YouTubeError(message, e.code, reason)
        except (urllib.error.URLError, TimeoutError) as e:
            raise YouTubeError("Couldn't reach YouTube: " + str(getattr(e, "reason", e)))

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
        cost = COST.get((method, path), 1)
        day = pacific_day()

        def count(conn):
            conn.execute("INSERT INTO quota (day, units) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET units = units + ?",
                         (day, cost, cost))
        with self.db.lock, self.db.conn:
            count(self.db.conn)
        try:
            return self._http(method, url, body, {"Authorization": "Bearer " + (token or self._token())})
        except YouTubeError as e:
            if e.status == 401:
                self._access = None
            if e.reason in ("quotaExceeded", "dailyLimitExceeded"):
                raise YouTubeError("YouTube's daily API limit is used up. It resets at midnight Pacific time.", e.status, e.reason)
            raise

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
    def poll_once(self):
        """Read new chat messages. Returns seconds to wait before the next read."""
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
            if e.reason in ("liveChatEnded", "liveChatNotFound", "liveChatDisabled") or e.status in (403, 404) and "chat" in str(e).lower():
                self.set_stream(None)
                self.last_error = ("Live chat is turned off for that stream." if e.reason == "liveChatDisabled"
                                   else "The live chat ended.")
                return min(30, FIND_LIVE_EVERY)
            raise
        self.db.write(lambda c: self.db.yt_set(c, "page_token", r.get("nextPageToken")))
        items = r.get("items", [])
        if items:
            self.store(items, chat)
        return max(MIN_POLL_SECONDS, int(r.get("pollingIntervalMillis", 0)) / 1000)

    def store(self, items, chat):
        settings = {row["key"]: json.loads(row["value"]) for row in self.db.q("SELECT key, value FROM settings")}
        new_msgs = []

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
            conn.execute(f"DELETE FROM chat_messages WHERE seq < (SELECT COALESCE(MAX(seq), 0) - {KEEP_MESSAGES} FROM chat_messages)")
        self.db.write(w)
        self.fetch_channel_ages([m["channel_id"] for m in new_msgs])
        for m in new_msgs:
            self.automod(m, settings)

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

    # ---------- AutoMod ----------
    AUTOMOD = {"email": None, "name": "🤖 AutoMod"}

    def automod(self, m, settings):
        if m["is_mod"] or m["is_owner"] or m["channel_id"] == self.db.yt_get("channel_id"):
            return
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
        now = m["published_at"]
        hist = [(t, x) for t, x in self._recent.get(m["channel_id"], []) if now - t < max(r1w, r2w) * 1000]
        hist.append((now, text_l))
        self._recent[m["channel_id"]] = hist
        same = sum(1 for t, x in hist if x == text_l and now - t < r1w * 1000)
        burst = sum(1 for t, x in hist if now - t < r2w * 1000)
        if same >= r1c or burst >= r2c:
            self._recent[m["channel_id"]] = []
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
                self.queue_item(conn, "spam", m)
                DB.log(conn, "mod", "Timeout " + label, self.AUTOMOD, m["channel_id"], m["name"], "Spam", msg=m["text"])
            self.db.write(w)

    def queue_item(self, conn, kind, m, word=None):
        before = [{"name": r[0], "text": r[1]} for r in conn.execute(
            "SELECT name, text FROM chat_messages WHERE live_chat_id=(SELECT live_chat_id FROM chat_messages WHERE id=?) "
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
                    if self.live_chat_id():
                        wait = await run_in_threadpool(self.poll_once)
                        self.last_error = None if self.last_error == "The live chat ended." else self.last_error
            except YouTubeError as e:
                self.last_error = str(e)
                wait = 60 if e.reason in ("quotaExceeded", "dailyLimitExceeded") else 30
            except Exception as e:  # keep the loop alive no matter what
                self.last_error = "Unexpected error reading chat: " + repr(e)[:200]
                wait = 30
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=wait)
            except asyncio.TimeoutError:
                pass
