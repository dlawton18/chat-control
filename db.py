"""SQLite storage for Chat Control.

One file on the server (data/chatcontrol.db, git-ignored). Every write bumps a
version number so dashboards can tell cheaply when something changed.
"""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS access (
  email TEXT PRIMARY KEY, role TEXT NOT NULL, name TEXT DEFAULT '',
  added_at INTEGER, last_login INTEGER
);
CREATE TABLE IF NOT EXISTS mod_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,                -- 'mod' (shows in user history) or 'admin' (mod action log only)
  channel_id TEXT DEFAULT '', name TEXT DEFAULT '', action TEXT NOT NULL,
  reason TEXT DEFAULT '', notes TEXT DEFAULT '', msg TEXT DEFAULT '',
  is_strike INTEGER DEFAULT 0, blacklist_word TEXT,
  vod_url TEXT, vod_time TEXT,
  by_email TEXT, by_name TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mod_log_channel ON mod_log(channel_id);
CREATE TABLE IF NOT EXISTS bans (
  channel_id TEXT PRIMARY KEY, name TEXT DEFAULT '', reason TEXT DEFAULT '',
  by_name TEXT, by_email TEXT, created_at INTEGER, yt_ban_id TEXT
);
CREATE TABLE IF NOT EXISTS mods (
  channel_id TEXT PRIMARY KEY, name TEXT DEFAULT '', by_name TEXT, created_at INTEGER
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, channel_id TEXT NOT NULL, name TEXT DEFAULT '',
  text TEXT NOT NULL, by_email TEXT, by_name TEXT, created_at INTEGER NOT NULL,
  edited INTEGER DEFAULT 0, vod_url TEXT, vod_time TEXT
);
CREATE TABLE IF NOT EXISTS hof (
  id INTEGER PRIMARY KEY AUTOINCREMENT, channel_id TEXT DEFAULT '', name TEXT DEFAULT '',
  avatar_url TEXT DEFAULT '', text TEXT NOT NULL, by_name TEXT, created_at INTEGER NOT NULL,
  vod_url TEXT, vod_time TEXT
);
CREATE TABLE IF NOT EXISTS poll_templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, options TEXT NOT NULL,
  created_at INTEGER, sort INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS poll_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, template_id INTEGER, question TEXT NOT NULL,
  options TEXT NOT NULL, by_name TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER);
-- Live chat messages read from YouTube. seq increases on every insert or status change,
-- so dashboards can ask for "everything after seq N".
CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY, seq INTEGER NOT NULL, live_chat_id TEXT, channel_id TEXT, name TEXT,
  avatar_url TEXT, text TEXT, type TEXT, published_at INTEGER,
  is_mod INTEGER DEFAULT 0, is_owner INTEGER DEFAULT 0, is_member INTEGER DEFAULT 0,
  status TEXT DEFAULT 'normal', timeout_end INTEGER
);
CREATE INDEX IF NOT EXISTS chat_seq ON chat_messages(seq);
CREATE INDEX IF NOT EXISTS chat_time ON chat_messages(published_at);
CREATE INDEX IF NOT EXISTS chat_channel ON chat_messages(channel_id, published_at);
CREATE INDEX IF NOT EXISTS chat_channel ON chat_messages(channel_id);
-- When each viewer's channel was created (for the new-account badge)
CREATE TABLE IF NOT EXISTS channel_info (channel_id TEXT PRIMARY KEY, created_at INTEGER, fetched_at INTEGER);
CREATE TABLE IF NOT EXISTS review_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, channel_id TEXT, name TEXT, avatar_url TEXT,
  word TEXT, msg TEXT, message_id TEXT, before TEXT, after TEXT, created_at INTEGER NOT NULL,
  status TEXT DEFAULT 'open'
);
-- YouTube channel login and current stream (key/value)
CREATE TABLE IF NOT EXISTS yt (key TEXT PRIMARY KEY, value TEXT);
-- YouTube API units used per day (Pacific time, matching Google's daily reset)
CREATE TABLE IF NOT EXISTS quota (day TEXT PRIMARY KEY, units INTEGER NOT NULL);
-- Each person's own YouTube account (for posting as themselves), keyed by their Chat Control email
CREATE TABLE IF NOT EXISTS user_yt (
  email TEXT PRIMARY KEY, refresh_token TEXT NOT NULL, channel_id TEXT, channel_title TEXT,
  connected_at INTEGER, needs_reconnect INTEGER DEFAULT 0
);
-- Test data for the streaming chat report: connection timings, delays and counts (no message text or names)
CREATE TABLE IF NOT EXISTS stream_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, data TEXT);
CREATE INDEX IF NOT EXISTS stream_events_ts ON stream_events (ts);
-- Quota spent per kind of YouTube call per day (Pacific), to see where the daily limit goes
CREATE TABLE IF NOT EXISTS quota_by (day TEXT NOT NULL, what TEXT NOT NULL, calls INTEGER DEFAULT 0, units INTEGER DEFAULT 0,
  PRIMARY KEY (day, what));
"""

# Columns added after the first release; added to existing databases on startup
MIGRATIONS = [
    ("bans", "yt_pending", "INTEGER DEFAULT 0"),
    ("mods", "yt_mod_id", "TEXT"),
    ("mods", "yt_pending", "INTEGER DEFAULT 0"),
]

# Starting poll templates on a brand-new database (no fake history or stats)
DEFAULT_TEMPLATES = [
    ("Bull or Bear Today?", ["🐂 Bull", "🐻 Bear"]),
    ("Best Trade Setup?", ["Breakout", "Pullback", "Range"]),
    ("Top Sector This Week?", ["Tech", "Energy", "Financials", "Healthcare"]),
    ("Whats your sentiment today?", ["🐂 Bullish", "🐻 Bearish", "🔪 Chop"]),
    ("How are you doing today?", ["🟩 Green", "🟥 Red", "➖ Flat"]),
]


# Starting word lists. Blacklist: slurs and their common misspellings (auto-deleted).
# Greylist: empty. Matching is whole-word and also catches plurals (…s / …es / …z),
# so variants only need to cover spelling tricks. Admins and Producers edit these in Settings.
DEFAULT_WORD_LISTS = {
    "black": [
        {"word": "nigger", "variants": ["nigga", "niggah", "nigguh", "n1gger", "n1gga", "nigg3r", "n1gg3r", "niqqer", "niqqa",
                                        "nlgger", "nlgga", "n!gger", "n!gga", "nibba", "n1bba", "sandnigger"]},
        {"word": "faggot", "variants": ["fag", "f4g", "fagg0t", "f4ggot", "f4gg0t", "faggit", "fagot", "phaggot", "fgt"]},
        {"word": "retard", "variants": ["retarded", "r3tard", "ret4rd", "r3t4rd", "tard"]},
        {"word": "tranny", "variants": ["trannie", "tr4nny", "trannies"]},
        {"word": "dyke", "variants": ["dyk3"]},
        {"word": "kike", "variants": ["k1ke", "kyke"]},
        {"word": "chink", "variants": ["ch1nk", "chinky"]},
        {"word": "spic", "variants": ["spick", "sp1c"]},
        {"word": "wetback", "variants": ["w3tback"]},
        {"word": "beaner", "variants": ["b3aner"]},
        {"word": "gook", "variants": ["g00k"]},
        {"word": "coon", "variants": ["c00n"]},
        {"word": "jigaboo", "variants": ["jiggaboo"]},
        {"word": "porch monkey", "variants": ["porchmonkey"]},
        {"word": "raghead", "variants": ["rag head"]},
        {"word": "towelhead", "variants": ["towel head"]},
        {"word": "paki", "variants": ["p4ki"]},
    ],
    "grey": [],
}
# The placeholder lists from the demo; replaced by the defaults above if still unchanged
_OLD_PLACEHOLDER = {"black": [{"word": "bitches", "variants": []}],
                    "grey": [{"word": "dump", "variants": ["d-u-m-p", "dum.p"]}, {"word": "moon", "variants": ["m00n", "mooon"]},
                             {"word": "rug", "variants": ["rugg", "r.u.g"]}]}


def now_ms():
    return int(time.time() * 1000)


class DB:
    def __init__(self, path, legacy_access_json=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new_file = not self.path.exists()
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        for table, col, decl in MIGRATIONS:
            cols = [r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")]
            if col not in cols:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        self.conn.commit()
        if new_file:
            os.chmod(self.path, 0o600)
        with self.lock, self.conn:
            if not self.conn.execute("SELECT 1 FROM meta WHERE key='version'").fetchone():
                self.conn.execute("INSERT INTO meta VALUES ('version', '1')")
                for i, (name, opts) in enumerate(DEFAULT_TEMPLATES):
                    self.conn.execute("INSERT INTO poll_templates (name, options, created_at, sort) VALUES (?,?,?,?)",
                                      (name, json.dumps(opts, ensure_ascii=False), now_ms(), i))
        # Fill in the default blacklist if there's none, it's empty, or it's still the old demo placeholder.
        # Clear the greylist if it's still the old demo one. Anything someone actually set up is kept.
        row = self.conn.execute("SELECT value FROM settings WHERE key='wordLists'").fetchone()
        saved = json.loads(row[0]) if row else {}
        lists = {"black": saved.get("black") or [], "grey": saved.get("grey") or []}
        if not lists["black"] or lists["black"] == _OLD_PLACEHOLDER["black"]:
            lists["black"] = DEFAULT_WORD_LISTS["black"]
        if lists["grey"] == _OLD_PLACEHOLDER["grey"]:
            lists["grey"] = []
        if lists != saved:
            with self.lock, self.conn:
                self.conn.execute("""INSERT INTO settings (key, value, updated_at) VALUES ('wordLists', ?, ?)
                                     ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
                                  (json.dumps(lists), now_ms()))
                self.conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key='version'")
        if legacy_access_json:
            self._import_access_json(Path(legacy_access_json))

    def _import_access_json(self, p):
        """One-time move of the old access.json into the database."""
        if not p.exists():
            return
        try:
            data = json.loads(p.read_text())
        except ValueError:
            return
        with self.lock, self.conn:
            for email, e in data.items():
                self.conn.execute(
                    "INSERT OR IGNORE INTO access (email, role, name, added_at, last_login) VALUES (?,?,?,?,?)",
                    (email, e.get("role"), e.get("name", ""), e.get("addedAt"), e.get("lastLogin")))
        p.rename(p.with_suffix(".json.imported"))

    # ---- helpers ----
    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def write(self, fn):
        """Run fn(conn) in one transaction and bump the version. Returns fn's result."""
        with self.lock, self.conn:
            result = fn(self.conn)
            self.conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key='version'")
            return result

    def next_seq(self, conn):
        row = conn.execute("SELECT value FROM meta WHERE key='chat_seq'").fetchone()
        n = int(row[0]) + 1 if row else 1
        conn.execute("INSERT INTO meta (key, value) VALUES ('chat_seq', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(n),))
        return n

    def yt_get(self, key, default=None):
        row = self.one("SELECT value FROM yt WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def yt_set(self, conn, key, value):
        if value is None:
            conn.execute("DELETE FROM yt WHERE key=?", (key,))
        else:
            conn.execute("INSERT INTO yt (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (key, json.dumps(value)))

    def version(self):
        return int(self.one("SELECT value FROM meta WHERE key='version'")["value"])

    # ---- access ----
    def access_get(self, email):
        return self.one("SELECT * FROM access WHERE email=?", (email,))

    def access_all(self):
        return self.q("SELECT * FROM access ORDER BY email")

    # ---- logging ----
    @staticmethod
    def log(conn, kind, action, user, channel_id="", name="", reason="", notes="", msg="",
            is_strike=False, blacklist_word=None, vod_url=None, vod_time=None):
        cur = conn.execute(
            """INSERT INTO mod_log (kind, channel_id, name, action, reason, notes, msg, is_strike, blacklist_word,
               vod_url, vod_time, by_email, by_name, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (kind, channel_id or "", name or "", action, reason or "", notes or "", msg or "", 1 if is_strike else 0,
             blacklist_word, vod_url, vod_time, user.get("email"), user.get("name"), now_ms()))
        return cur.lastrowid

    # ---- polls ----
    def templates_with_stats(self):
        templates = self.q("SELECT * FROM poll_templates ORDER BY sort, id")
        history = self.q("SELECT template_id, options, created_at FROM poll_history WHERE template_id IS NOT NULL")
        t_now = time.localtime()
        now = now_ms()
        day = 86400000
        week_start = int(time.mktime((t_now.tm_year, t_now.tm_mon, t_now.tm_mday - t_now.tm_wday, 0, 0, 0, 0, 0, -1)) * 1000)
        month_start = int(time.mktime((t_now.tm_year, t_now.tm_mon, 1, 0, 0, 0, 0, 0, -1)) * 1000)
        periods = {"week": week_start, "month": month_start, "7d": now - 7 * day, "30d": now - 30 * day,
                   "90d": now - 90 * day, "year": now - 365 * day, "all": 0}
        out = []
        for t in templates:
            opts = json.loads(t["options"])
            runs = [h for h in history if h["template_id"] == t["id"]]
            stats = {}
            for key, since in periods.items():
                sel = [h for h in runs if h["created_at"] >= since]
                votes = [0] * len(opts)
                total = 0
                for h in sel:
                    for o in json.loads(h["options"]):
                        v = int(o.get("votes") or 0)
                        total += v
                        if o.get("label") in opts:
                            votes[opts.index(o["label"])] += v
                stats[key] = {"runs": len(sel), "totalVotes": total, "optionVotes": votes}
            last = max((h["created_at"] for h in runs), default=None)
            out.append({"id": t["id"], "name": t["name"], "options": opts, "runs": len(runs),
                        "lastRunAt": last, "periodStats": stats})
        return out
