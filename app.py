#!/usr/bin/env python3
"""
mikrotik-logcenter — dashboard log akses (login/logout/gagal) perangkat MikroTik.

Satu proses: syslog receiver (UDP+TCP) + web dashboard + SQLite.
Stdlib saja: tidak ada dependency, image kecil, RAM rendah.

Keamanan: login wajib, scrypt password, session HttpOnly+SameSite, CSRF token,
rate-limit login, CSP ketat, tanpa inline script/style, allow-list IP web,
cap body request, parameterized SQL, output HTML di-escape.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ------------------------------------------------------------------ config --

DB_PATH = os.environ.get("DB_PATH", "/data/logcenter.db")
WEB_PORT = int(os.environ.get("WEB_PORT", "8098"))
WEB_BIND = os.environ.get("WEB_BIND", "0.0.0.0")
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "5514"))
RETENTION_DAYS = max(1, int(os.environ.get("RETENTION_DAYS", "30")))
TZ_OFFSET_HOURS = int(os.environ.get("TZ_OFFSET_HOURS", "7"))
SITE_NAME = os.environ.get("SITE_NAME", "MikroTik Log Center")
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
COOKIE_NAME = "lc_session"

TZ = timezone(timedelta(hours=TZ_OFFSET_HOURS))
MAX_BODY = 16 * 1024
SESSION_TTL = 7 * 86400          # 7 hari, diperpanjang otomatis (sliding)
LOGIN_CSRF_TTL = 86400           # cookie token form login: 1 hari
LOGIN_MAX_FAIL = 5
LOGIN_WINDOW = 600
LOGIN_BLOCK = 900
MAX_LOGIN_LEN = 64
MAX_PW_LEN = 200
PAGE_SIZE = 50

# Anti-spam: klien API (monitoring/poller) login-logout tiap beberapa detik.
# Simpan paling banyak satu baris per jendela waktu per perangkat+user+IP+aksi.
NOISY_METHODS = tuple(m.strip().lower()
                      for m in os.environ.get("NOISY_METHODS", "api").split(",") if m.strip())
NOISY_DEDUPE_SECONDS = max(0, int(os.environ.get("NOISY_DEDUPE_SECONDS", "3600")))


def _cidrs(env_name: str, default: str):
    raw = os.environ.get(env_name, default)
    out = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            print(f"config: CIDR tidak valid diabaikan: {part}", flush=True)
    return out


SYSLOG_ALLOW = _cidrs("ALLOW_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32")
WEB_ALLOW = _cidrs("WEB_ALLOW_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32")

# ----------------------------------------------------------------- schema ---

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  identity TEXT NOT NULL UNIQUE,
  ip TEXT,
  note TEXT,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  dev_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  user TEXT,
  src TEXT,
  method TEXT,
  action TEXT NOT NULL,
  message TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_dev ON events(dev_id, ts DESC);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  pw TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  ip TEXT,
  created_at INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires);
"""

_local = threading.local()
_init_lock = threading.Lock()
_initialized = False


def conn() -> sqlite3.Connection:
    c = getattr(_local, "c", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA busy_timeout=8000")
        c.execute("PRAGMA foreign_keys=ON")
        _local.c = c
    return c


def init_db():
    global _initialized
    with _init_lock:
        if _initialized:
            return
        os.makedirs(os.path.dirname(DB_PATH) or "/data", exist_ok=True)
        c = conn()
        c.executescript(SCHEMA)
        _initialized = True


# --------------------------------------------------------------- password ---

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                        p=SCRYPT_P, dklen=32, maxmem=64 * 1024 * 1024)
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N, SCRYPT_R, SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        want = base64.b64decode(hash_b64)
        got = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=int(n), r=int(r),
                             p=int(p), dklen=len(want), maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(got, want)
    except (ValueError, TypeError):
        return False


def ensure_admin():
    """Buat user admin dari env kalau tabel users masih kosong."""
    username = (os.environ.get("ADMIN_USER") or "admin").strip()
    password = os.environ.get("ADMIN_PASSWORD") or ""
    c = conn()
    row = c.execute("SELECT COUNT(*) AS n FROM users").fetchone()
    if row["n"] > 0:
        return
    if len(password) < 10:
        print("FATAL: ADMIN_PASSWORD wajib di-set minimal 10 karakter "
              "(atau buat user lewat subcommand reset-password)", flush=True)
        sys.exit(2)
    c.execute("INSERT INTO users(username, pw, must_change, created_at) VALUES(?,?,?,?)",
              (username, hash_password(password), 0, int(time.time())))
    print(f"bootstrap: user '{username}' dibuat", flush=True)


# ------------------------------------------------------------- ros parsing --

RE_PRI = re.compile(r"^<\d{1,3}>")
RE_RFC3164 = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
RE_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$")
RE_TOPICS = re.compile(
    r"^(?:(?:[a-z][a-z0-9\-]*)(?:,(?:[a-z][a-z0-9\-]*))+:?\s+"
    r"|(?:account|system|error|critical|warning|info|firewall|hotspot|dhcp|dns|pppoe|ppp"
    r"|wireless|script|interface|l2tp|pptp|ipsec|radius):?\s+)", re.I)

P_IN = re.compile(r"user (\S+) logged in(?: from (\S+))? via (\S+)")
P_OUT = re.compile(r"user (\S+) logged out(?: from (\S+))? via (\S+)")
P_FAIL = re.compile(r"login failure for user (\S+) from (\S+) via (\S+)")


def _now_pair():
    n = datetime.now(TZ)
    return n.isoformat(timespec="seconds"), int(n.timestamp())


def _epoch_of(text: str) -> int:
    text = text.strip().replace("Z", "+0000")
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=TZ)
            return int(dt.timestamp())
        except ValueError:
            continue
    return int(time.time())


def _epoch_rfc3164(text: str) -> int:
    now = datetime.now(TZ)
    try:
        dt = datetime.strptime(text, "%b %d %H:%M:%S").replace(year=now.year, tzinfo=TZ)
        if dt > now + timedelta(days=1):
            dt = dt.replace(year=now.year - 1)
        return int(dt.timestamp())
    except ValueError:
        return int(time.time())


def parse_routeros(raw: str, default_identity: str):
    """Kembalikan dict {ts, identity, user, src, method, action} atau None."""
    line = RE_PRI.sub("", raw.strip(), count=1)
    identity = default_identity
    ts = int(time.time())
    m = RE_ISO.match(line)
    if m:
        ts = _epoch_of(m.group(1))
        identity, line = m.group(2), m.group(3)
    else:
        m = RE_RFC3164.match(line)
        if m:
            ts = _epoch_rfc3164(m.group(1))
            identity, line = m.group(2), m.group(3)
    body = RE_TOPICS.sub("", line, count=1).strip()

    m = P_FAIL.search(body)
    if m:
        return dict(ts=ts, identity=identity, user=m.group(1), src=m.group(2),
                    method=m.group(3), action="fail", message=body[:500])
    m = P_IN.search(body)
    if m:
        return dict(ts=ts, identity=identity, user=m.group(1), src=m.group(2) or "",
                    method=m.group(3), action="in", message=body[:500])
    m = P_OUT.search(body)
    if m:
        return dict(ts=ts, identity=identity, user=m.group(1), src=m.group(2) or "",
                    method=m.group(3), action="out", message=body[:500])
    return None


def store_event(ev: dict, sender_ip: str):
    c = conn()
    now = int(time.time())
    ts = ev["ts"]
    # Router tanpa NTP bisa mengirim waktu melenceng; jangan biarkan merusak urutan.
    if ts > now + 300 or ts < now - 400 * 86400:
        ts = now
    ident = (ev["identity"] or sender_ip or "unknown")[:64]
    row = c.execute("SELECT id FROM devices WHERE identity=?", (ident,)).fetchone()
    if row:
        dev_id = row["id"]
        c.execute("UPDATE devices SET last_seen=?, ip=COALESCE(NULLIF(?,''), ip) WHERE id=?",
                  (now, sender_ip, dev_id))
    else:
        cur = c.execute(
            "INSERT INTO devices(identity, ip, note, created_at, last_seen) VALUES(?,?,?,?,?)",
            (ident, sender_ip, "", now, now))
        dev_id = cur.lastrowid
    user = (ev["user"] or "")[:64]
    src = (ev["src"] or "")[:64]
    method = (ev["method"] or "")[:32]
    if (NOISY_DEDUPE_SECONDS and ev["action"] in ("in", "out")
            and method.lower() in NOISY_METHODS):
        dup = c.execute(
            "SELECT 1 FROM events WHERE dev_id=? AND action=? AND method=?"
            " AND COALESCE(user,'')=? AND COALESCE(src,'')=? AND ts>=? LIMIT 1",
            (dev_id, ev["action"], method, user, src,
             ts - NOISY_DEDUPE_SECONDS)).fetchone()
        if dup:
            return
    c.execute("INSERT INTO events(ts, dev_id, user, src, method, action, message) "
              "VALUES(?,?,?,?,?,?,?)",
              (ts, dev_id, user, src, method, ev["action"], ev["message"]))


RE_PRI_START = re.compile(rb"<\d{1,3}>")


def split_pri(buf: bytes):
    """Pisahkan stream syslog RouterOS: tiap pesan diawali <PRI>, tanpa newline."""
    idx = [m.start() for m in RE_PRI_START.finditer(buf)]
    if len(idx) < 2:
        return [], buf
    return [buf[idx[i]:idx[i + 1]] for i in range(len(idx) - 1)], buf[idx[-1]:]


# --------------------------------------------------------------- ACL utils --

def ip_allowed(ip: str, allow) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in allow)


# ---------------------------------------------------------------- syslog ----

class SyslogServer:
    def __init__(self):
        self.stop_flag = threading.Event()

    def start(self):
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def _udp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", SYSLOG_PORT))
        print(f"syslog UDP :{SYSLOG_PORT} siap", flush=True)
        while not self.stop_flag.is_set():
            try:
                data, addr = s.recvfrom(65535)
            except OSError:
                continue
            if not ip_allowed(addr[0], SYSLOG_ALLOW):
                continue
            for line in data.decode("utf-8", "replace").splitlines():
                self._ingest(line, addr[0])

    def _tcp(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", SYSLOG_PORT))
        srv.listen(32)
        print(f"syslog TCP :{SYSLOG_PORT} siap", flush=True)
        while not self.stop_flag.is_set():
            try:
                client, addr = srv.accept()
            except OSError:
                continue
            if not ip_allowed(addr[0], SYSLOG_ALLOW):
                client.close()
                continue
            threading.Thread(target=self._conn, args=(client, addr), daemon=True).start()

    def _conn(self, client: socket.socket, addr):
        client.settimeout(2.0)
        buf = b""
        try:
            while not self.stop_flag.is_set():
                try:
                    chunk = client.recv(8192)
                except socket.timeout:
                    # RouterOS tidak mengirim newline: flush pesan terakhir saat idle
                    if buf.strip():
                        self._ingest(buf.decode("utf-8", "replace").strip(), addr[0])
                        buf = b""
                    continue
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 256 * 1024:
                    buf = b""
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    self._ingest(line.decode("utf-8", "replace"), addr[0])
                msgs, buf = split_pri(buf)
                for m in msgs:
                    self._ingest(m.decode("utf-8", "replace"), addr[0])
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _ingest(self, line: str, sender: str):
        ev = parse_routeros(line, sender)
        if not ev:
            return
        try:
            store_event(ev, sender)
        except sqlite3.Error as exc:
            print(f"db error simpan event: {exc}", flush=True)


# ---------------------------------------------------------------- helpers ---

def fmt_ts(epoch: int, full: bool = False) -> str:
    dt = datetime.fromtimestamp(epoch, TZ)
    return dt.strftime("%Y-%m-%d %H:%M:%S") if full else dt.strftime("%d %b %H:%M:%S")


def ago(epoch: int) -> str:
    d = max(0, int(time.time()) - epoch)
    if d < 60:
        return f"{d}s lalu"
    if d < 3600:
        return f"{d // 60}m lalu"
    if d < 86400:
        return f"{d // 3600}j lalu"
    return f"{d // 86400}h lalu"


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


SORT_ARROW = {"asc": "▲", "desc": "▼"}


def _qs(**kw) -> str:
    """Query string helper: lewati nilai kosong dan escape nilai."""
    parts = []
    for key, val in kw.items():
        if val in (None, ""):
            continue
        parts.append(f"{key}={urllib.parse.quote(str(val), safe='')}")
    return "&".join(parts)


def _search_clause(q: str, cols) -> tuple:
    """LIKE aman (escape %/_/\\\\) untuk pencarian bebas di beberapa kolom."""
    if not q:
        return "", []
    pat = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    part = "(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")"
    return " AND " + part, [pat] * len(cols)


def _sort_cols(query, mapping, default="ts") -> tuple:
    """Kembalikan (nama kolom logis, arah, ekspresi SQL) — ekspresi selalu dari whitelist."""
    sort = (query.get("sort", [default])[0] or default).lower()
    if sort not in mapping:
        sort = default
    order = (query.get("order", ["desc"])[0] or "desc").lower()
    if order not in ("asc", "desc"):
        order = "desc"
    return sort, order, mapping[sort]


def _th(label, key, sort, order, base, params) -> str:
    """Header kolom yang bisa diklik untuk mengurutkan (toggle asc/desc)."""
    nxt = "asc" if (sort == key and order == "desc") else "desc"
    p = dict(params)
    p.update(sort=key, order=nxt)
    cls = " class='sorted'" if sort == key else ""
    arrow = f"<span class='arrow'>{SORT_ARROW[order]}</span>" if sort == key else ""
    return f"<th{cls}><a href='{base}?{_qs(**p)}'>{label}{arrow}</a></th>"


def _sort_bar(base, params, sort, order, fields) -> str:
    """Kontrol urutkan untuk HP (header tabel tersembunyi di layar kecil)."""
    opts = "".join(f"<option value='{k}'{' selected' if k == sort else ''}>{v}</option>"
                   for k, v in fields)
    hidden = "".join(f"<input type='hidden' name='{k}' value='{esc(v)}'>"
                     for k, v in params.items() if v not in (None, ""))
    asc_sel = " selected" if order == "asc" else ""
    desc_sel = "" if order == "asc" else " selected"
    return (f"<form class='searchbar sortbar' method='get' action='{base}'>{hidden}"
            f"<select name='sort' aria-label='Urutkan kolom'>{opts}</select>"
            f"<select name='order' aria-label='Arah urutan'>"
            f"<option value='desc'{desc_sel}>Turun</option>"
            f"<option value='asc'{asc_sel}>Naik</option></select>"
            f"<button type='submit'>Urutkan</button></form>")


ACTION_LABEL = {"in": "MASUK", "out": "KELUAR", "fail": "GAGAL"}
ACTION_CLASS = {"in": "ok", "out": "out", "fail": "bad"}


def _action_badge(action: str, dev_id=None, fail_href: bool = False) -> str:
    """Badge arah akses; badge GAGAL bisa diklik ke riwayat gagal perangkat."""
    cls = ACTION_CLASS.get(action, "")
    label = ACTION_LABEL.get(action, action)
    if fail_href and action == "fail" and dev_id:
        return (f"<a class='badge {cls}' href='/device/{dev_id}?dir=fail&hours=24' "
                f"title='Lihat akses gagal perangkat ini'>{label} &rsaquo;</a>")
    return f"<span class='badge {cls}'>{label}</span>"


CSS = """
:root{--bg:#0e1116;--panel:#161b22;--line:#232a35;--txt:#e6edf3;--dim:#8b949e;
--ok:#3fb950;--bad:#f85149;--warn:#d29922;--acc:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:12px 16px;border-bottom:1px solid var(--line);background:var(--panel);
position:sticky;top:0;z-index:10}
.brand{font-weight:600;letter-spacing:.2px;white-space:nowrap}
.brand span{color:var(--dim);font-weight:400;margin-left:6px;font-size:12px}
.nav-toggle{display:none}
.hamburger{display:inline-flex;align-items:center;justify-content:center;width:40px;height:36px;
border:1px solid var(--line);border-radius:9px;font-size:18px;line-height:1;cursor:pointer;
color:var(--txt);user-select:none}
.hamburger:active{background:#1b2028}
/* menu SELALU hamburger: konsisten di semua halaman & lebar layar */
.menu{display:none;position:absolute;right:12px;top:calc(100% + 6px);flex-direction:column;
align-items:stretch;gap:0;background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:6px;min-width:210px;box-shadow:0 10px 24px #00000066;z-index:30}
.nav-toggle:checked ~ .menu{display:flex}
.menu .who{padding:8px 12px;border-bottom:1px solid var(--line);margin-bottom:4px;font-size:12px;
color:var(--dim)}
.menu a,.menu .aslink{color:var(--acc);font-size:14.5px}
/* form logout jangan mewarisi style form utama (border/kotak) */
.menu form{display:block;width:100%;margin:0;padding:0;background:none;border:0;max-width:none}
.menu button.aslink{background:none;border:0;padding:0;margin:0;font:inherit;
color:var(--acc);cursor:pointer;text-align:left;width:auto}
.menu a,.menu button.aslink{display:block;width:100%;padding:10px 12px;border-radius:8px}
.menu a:hover,.menu button.aslink:hover{background:#1b2028;text-decoration:none}
.menu a:active,.menu button.aslink:active{background:#1b2028}
.searchbar{display:flex;gap:8px;margin:10px 0;max-width:none;background:none;border:0;padding:0}
.searchbar input[type=search]{flex:1;min-width:0}
.searchbar button{margin:0;white-space:nowrap}
.searchbar select{width:auto;flex:0 0 auto;padding:9px 8px;background:#0d1117;
border:1px solid var(--line);border-radius:8px;color:var(--txt);font-size:13.5px}
.sortbar{display:none}
th a{color:inherit;text-decoration:none}
th a:hover{color:var(--acc);text-decoration:none}
th.sorted a{color:var(--acc)}
th .arrow{font-size:9px;vertical-align:middle;margin-left:2px}
.wrap{max-width:1080px;margin:0 auto;padding:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px}
.card .k{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.4px}
.card .v{font-size:24px;font-weight:600;margin-top:4px}
.card .v.bad{color:var(--bad)}
h1{font-size:18px;margin:16px 0 8px}
h2{font-size:15px;margin:18px 0 8px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.4px;font-weight:600}
tr:last-child td{border-bottom:0}
tbody tr:hover{background:#1b2028}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:600;
border:1px solid currentColor}
.badge.ok{color:var(--ok)}.badge.out{color:var(--warn)}.badge.bad{color:var(--bad)}
a.badge{text-decoration:none}a.badge:hover{text-decoration:underline}
a.card-link{display:block;color:inherit;text-decoration:none}
a.card-link:hover{border-color:#1f6feb66;background:#1b2028}
.card .v.v-sm{font-size:16px;line-height:1.4}
a.v-fail{border-bottom:1px dashed currentColor}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.dim{color:var(--dim)}
.filters{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}
.filters a{padding:5px 10px;border:1px solid var(--line);border-radius:8px;font-size:13px;color:var(--txt)}
.filters a.on{background:#1f6feb33;border-color:#1f6feb66;color:var(--acc)}
.empty{padding:18px;text-align:center;color:var(--dim);background:var(--panel);
border:1px dashed var(--line);border-radius:10px}
form{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;max-width:420px}
label{display:block;font-size:12px;color:var(--dim);margin:10px 0 4px}
input{width:100%;padding:9px 10px;background:#0d1117;border:1px solid var(--line);
border-radius:8px;color:var(--txt);font-size:14px}
button{margin-top:14px;padding:9px 14px;background:#1f6feb;border:0;border-radius:8px;
color:#fff;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#2b7ff5}
.err{background:#f851491a;border:1px solid #f8514940;color:#ffb4ae;padding:9px 12px;
border-radius:8px;margin-bottom:12px;font-size:13px}
.center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.foot{color:var(--dim);font-size:12px;margin:18px 0 6px}
.tw{overflow-x:auto;border-radius:10px}
@media(max-width:780px){
 header{padding:10px 12px}
 .wrap{padding:12px}
 .cards{grid-template-columns:1fr 1fr;gap:8px}
 .card{padding:10px}
 .card .v{font-size:21px}
 .brand span{display:none}
 .menu{left:12px;right:12px;min-width:0}
 .sortbar{display:flex}
 .sorthelp{display:none}
 /* tabel -> kartu bertumpuk, tanpa scroll horizontal */
 .tw{overflow:visible}
 table.mobile-cards{background:none;border:0;border-radius:0}
 table.mobile-cards thead{display:none}
 table.mobile-cards,table.mobile-cards tbody{display:block;width:100%}
 table.mobile-cards tr{display:block;background:var(--panel);border:1px solid var(--line);
  border-radius:10px;margin-bottom:8px;padding:6px 0}
 table.mobile-cards td{display:flex;justify-content:space-between;align-items:baseline;
  gap:14px;border:0;padding:4px 12px;white-space:normal;font-size:13.5px;text-align:right;
  overflow-wrap:anywhere;word-break:break-word}
 table.mobile-cards td::before{content:attr(data-label);color:var(--dim);font-size:11px;
  letter-spacing:.5px;text-transform:uppercase;flex:0 0 auto;text-align:left}
 h1{font-size:17px}
 .filters a{padding:6px 10px;font-size:12.5px}
}
.inline-form{display:inline}
.linkbtn{margin:0;padding:0;background:none;border:0;color:var(--acc);font:inherit;cursor:pointer}
.linkbtn:hover{text-decoration:underline}
.brand-lg{font-size:18px;margin-bottom:14px}
.v-mono{font-size:16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.note{background:#1f6feb1a;border:1px solid #1f6feb40;color:#9ecbff;padding:9px 12px;
border-radius:8px;margin-bottom:12px;font-size:13px}
.ok-banner{background:#3fb9501a;border:1px solid #3fb95040;color:#7ee787;padding:9px 12px;
border-radius:8px;margin-bottom:12px;font-size:13px}
.v-fail{color:var(--bad)}
"""

CSS_VER = hashlib.sha256(CSS.encode("utf-8")).hexdigest()[:10]

# ------------------------------------------------------------- html pages ---

def layout(title: str, body: str, user: str = "", refresh: int = 0, csrf: str = "") -> str:
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    head_right = ""
    if user:
        head_right = (f'<input type="checkbox" id="nav-toggle" class="nav-toggle">'
                      f'<label class="hamburger" for="nav-toggle" aria-label="Menu">&#9776;</label>'
                      f'<nav class="menu"><span class="who">{esc(user)}</span>'
                      f'<a href="/">Beranda</a><a href="/logs">Semua log</a><a href="/failures">Gagal</a>'
                      f'<a href="/account">Akun</a>'
                      f'<form method="post" action="/logout">'
                      f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                      f'<button type="submit" class="aslink">Keluar</button></form></nav>')
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">{meta}
<title>{esc(title)} — {esc(SITE_NAME)}</title>
<link rel="stylesheet" href="/static/app.css?v={CSS_VER}"></head><body>
<header><div class="brand">{esc(SITE_NAME)}<span>akses perangkat</span></div>{head_right}</header>
<div class="wrap">{body}<div class="foot">{esc(SITE_NAME)} · zona WIB</div></div>
</body></html>"""


def csrf_field(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{esc(token)}">'


def login_page(error: str = "", pre_csrf: str = "", username: str = "",
               notice: str = "") -> str:
    err = f'<div class="err">{esc(error)}</div>' if error else ""
    note = f'<div class="note">{esc(notice)}</div>' if notice else ""
    body = f"""<div class="center"><div>
<div class="brand brand-lg">{esc(SITE_NAME)}</div>
<form method="post" action="/login">
{note}
{err}
<input type="hidden" name="csrf" value="{esc(pre_csrf)}">
<label for="u">Username</label>
<input id="u" name="username" autocomplete="username" maxlength="{MAX_LOGIN_LEN}"
 value="{esc(username)}" required autofocus>
<label for="p">Password</label>
<input id="p" name="password" type="password" autocomplete="current-password"
 maxlength="{MAX_PW_LEN}" required>
<button type="submit">Masuk</button>
</form>
<div class="foot">Akses hanya untuk admin jaringan.</div></div></div>"""
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Masuk — {esc(SITE_NAME)}</title>
<link rel="stylesheet" href="/static/app.css?v={CSS_VER}"></head><body>{body}</body></html>"""


def _fail_link(dev_id, n_fail: int) -> str:
    """Sel 'Gagal 24j' bisa diklik → riwayat perangkat difilter ke gagal."""
    if not n_fail:
        return "0"
    return (f"<a class='v-fail' href='/device/{dev_id}?dir=fail&hours=24' "
            f"title='Lihat {n_fail} akses gagal 24 jam terakhir'>{n_fail}</a>")


def dashboard(body_rows: list, devices: list, stats: dict) -> str:
    if body_rows:
        rows = "".join(
            f"<tr><td class='mono' data-label='Waktu'>{esc(fmt_ts(r['ts']))}</td>"
            f"<td data-label='Perangkat'><a href='/device/{r['dev_id']}'>{esc(r['identity'])}</a></td>"
            f"<td data-label='Arah'>{_action_badge(r['action'], r['dev_id'], fail_href=True)}</td>"
            f"<td data-label='User'>{esc(r['user'])}</td>"
            f"<td class='mono' data-label='IP'>{esc(r['src'] or '-')}</td>"
            f"<td data-label='Via'>{esc(r['method'])}</td></tr>"
            for r in body_rows)
        latest = f"<div class='tw'><table class='mobile-cards'><thead><tr><th>Waktu</th>" \
                 f"<th>Perangkat</th><th>Arah</th><th>User</th><th>IP</th><th>Via</th>" \
                 f"</tr></thead><tbody>{rows}</tbody></table></div>"
    else:
        latest = ("<div class='empty'>Belum ada log. Arahkan syslog MikroTik ke "
                  "host ini (lihat panduan).</div>")

    if devices:
        drows = "".join(
            f"<tr><td data-label='Perangkat'><a href='/device/{d['id']}'>{esc(d['identity'])}</a></td>"
            f"<td class='mono' data-label='IP sumber'>{esc(d['ip'] or '-')}</td>"
            f"<td data-label='Masuk 24j'>{d['n_in']}</td>"
            f"<td data-label='Keluar 24j'>{d['n_out']}</td>"
            f"<td class='{'v-fail' if d['n_fail'] else ''}' data-label='Gagal 24j'>"
            f"{_fail_link(d['id'], d['n_fail'])}</td>"
            f"<td class='dim' data-label='Terakhir'>{esc(ago(d['last_seen']))}</td></tr>"
            for d in devices)
        dtable = f"<div class='tw'><table class='mobile-cards'><thead><tr><th>Perangkat</th>" \
                 f"<th>IP sumber</th><th>Masuk 24j</th><th>Keluar 24j</th><th>Gagal 24j</th>" \
                 f"<th>Terakhir</th></tr></thead><tbody>{drows}</tbody></table></div>"
    else:
        dtable = "<div class='empty'>Belum ada perangkat yang terdeteksi.</div>"

    cards = f"""<div class="cards">
<div class="card"><div class="k">Total perangkat</div><div class="v">{stats['devices']}</div></div>
<div class="card"><div class="k">Aktif 24 jam</div><div class="v">{stats['active']}</div></div>
<div class="card"><div class="k">Masuk 24 jam</div><div class="v">{stats['n_in']}</div></div>
<a class="card card-link" href="/failures?hours=24" title="Lihat daftar akses gagal">
<div class="k">Gagal 24 jam &rsaquo;</div>
<div class="v {'bad' if stats['n_fail'] else ''}">{stats['n_fail']}</div></a>
</div>"""
    return layout("Beranda", cards + "<h1>Perangkat dipantau</h1>" + dtable +
                  "<h2>Akses terkini</h2>" + latest +
                  "<div class='filters'><a href='/logs'>Lihat semua log &rsaquo;</a></div>",
                  user=stats["user"], refresh=30, csrf=stats["csrf"])


def failures_page(rows, per_dev, hours, page, total, stats, csrf, user,
                  q: str = "", sort: str = "ts", order: str = "desc") -> str:
    base = "/failures"
    params = {"hours": hours, "q": q}
    if rows:
        body = "".join(
            f"<tr><td class='mono' data-label='Waktu'>{esc(fmt_ts(r['ts'], full=True))}</td>"
            f"<td data-label='Perangkat'><a href='/device/{r['dev_id']}?dir=fail&hours={hours}'>"
            f"{esc(r['identity'])}</a></td>"
            f"<td data-label='User'>{esc(r['user'] or '-')}</td>"
            f"<td class='mono' data-label='IP'>{esc(r['src'] or '-')}</td>"
            f"<td data-label='Via'>{esc(r['method'])}</td></tr>" for r in rows)
        table = f"<div class='tw'><table class='mobile-cards'><thead><tr>" \
                f"{_th('Waktu', 'ts', sort, order, base, params)}" \
                f"{_th('Perangkat', 'device', sort, order, base, params)}" \
                f"{_th('User', 'user', sort, order, base, params)}" \
                f"{_th('IP', 'src', sort, order, base, params)}" \
                f"{_th('Via', 'method', sort, order, base, params)}" \
                f"</tr></thead><tbody>{body}</tbody></table></div>"
    else:
        table = ("<div class='empty'>Tidak ada akses gagal pada filter/pencarian ini.</div>")

    def flt(label, val):
        on = " on" if hours == val else ""
        return f"<a class='{on.strip()}' href='{base}?{_qs(**dict(params, hours=val))}'>{label}</a>"

    filters = flt("24 jam", 24) + flt("7 hari", 168) + flt("30 hari", 720)

    search = (f"<form class='searchbar' method='get' action='{base}'>"
              f"<input type='hidden' name='hours' value='{hours}'>"
              f"<input type='search' name='q' value='{esc(q)}' maxlength='80' "
              f"placeholder='Cari perangkat, user, IP, atau via'>"
              f"<button type='submit'>Cari</button></form>")

    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    nav = ""
    pp = dict(params, sort=sort, order=order)
    if pages > 1:
        prev = (f"<a href='{base}?{_qs(**dict(pp, page=page - 1))}'>&laquo; sebelumnya</a>"
                if page > 1 else "<span class='dim'>&laquo; sebelumnya</span>")
        nxt = (f"<a href='{base}?{_qs(**dict(pp, page=page + 1))}'>berikutnya &raquo;</a>"
               if page < pages else "<span class='dim'>berikutnya &raquo;</span>")
        nav = f"<div class='filters'>{prev}<span class='dim'>hal {page}/{pages} · " \
              f"{total} baris</span>{nxt}</div>"
    elif total:
        nav = f"<div class='filters'><span class='dim'>{total} baris</span></div>"

    hint = ""
    if q:
        hint = (f"<div class='note'>Hasil pencarian untuk <b>{esc(q)}</b> — "
                f"<a href='{base}?{_qs(**params)}'>hapus pencarian</a></div>")

    top_ip = "-"
    if stats.get("top_ip"):
        top_ip = (f"<span class='v-mono'>{esc(stats['top_ip']['src'])}</span>"
                  f" <span class='dim'>({stats['top_ip']['n']}x)</span>")
    chips = ""
    if per_dev:
        chips = "<div class='filters'>" + "".join(
            f"<a href='/device/{d['id']}?dir=fail&hours={hours}'>{esc(d['identity'])}"
            f" <span class='dim'>· {d['n']}</span></a>" for d in per_dev) + "</div>"

    sortbar = _sort_bar(base, params, sort, order,
                        [("ts", "Waktu"), ("device", "Perangkat"), ("user", "User"),
                         ("src", "IP"), ("method", "Via")])
    head = f"""<h1>Login gagal</h1>
<div class="cards">
<div class="card"><div class="k">Total gagal</div><div class="v bad">{stats['total']}</div></div>
<div class="card"><div class="k">Perangkat terdampak</div><div class="v">{stats['devices']}</div></div>
<div class="card"><div class="k">IP paling sering</div><div class="v v-sm">{top_ip}</div></div>
</div>
<div class="dim">Klik nama perangkat (atau chip di bawah) untuk riwayat lengkapnya.</div>
<div class="filters">{filters}</div>{search}{sortbar}{hint}{chips}"""
    return layout("Login gagal", head + "<h2>Daftar akses gagal</h2>" + table + nav,
                  refresh=60, csrf=csrf, user=user)


def logs_page(rows, hours, page, total, stats, csrf, user, flt: str = "all",
              q: str = "", sort: str = "ts", order: str = "desc") -> str:
    base = "/logs"
    params = {"dir": flt, "hours": hours, "q": q}
    if rows:
        body = "".join(
            f"<tr><td class='mono' data-label='Waktu'>{esc(fmt_ts(r['ts'], full=True))}</td>"
            f"<td data-label='Perangkat'><a href='/device/{r['dev_id']}'>"
            f"{esc(r['identity'])}</a></td>"
            f"<td data-label='Arah'><span class='badge {ACTION_CLASS[r['action']]}'>"
            f"{ACTION_LABEL[r['action']]}</span></td>"
            f"<td data-label='User'>{esc(r['user'] or '-')}</td>"
            f"<td class='mono' data-label='IP'>{esc(r['src'] or '-')}</td>"
            f"<td data-label='Via'>{esc(r['method'])}</td></tr>" for r in rows)
        table = f"<div class='tw'><table class='mobile-cards'><thead><tr>" \
                f"{_th('Waktu', 'ts', sort, order, base, params)}" \
                f"{_th('Perangkat', 'device', sort, order, base, params)}" \
                f"{_th('Arah', 'action', sort, order, base, params)}" \
                f"{_th('User', 'user', sort, order, base, params)}" \
                f"{_th('IP', 'src', sort, order, base, params)}" \
                f"{_th('Via', 'method', sort, order, base, params)}" \
                f"</tr></thead><tbody>{body}</tbody></table></div>"
    else:
        table = "<div class='empty'>Tidak ada log untuk filter/pencarian ini.</div>"

    def flt_link(label, key, val):
        on = " on" if (key == "dir" and flt == val) or (key == "hours" and hours == val) else ""
        p = dict(params)
        p[key] = val
        return f"<a class='{on.strip()}' href='{base}?{_qs(**p)}'>{label}</a>"

    filters = (flt_link("Semua", "dir", "all") + flt_link("Masuk", "dir", "in") +
               flt_link("Keluar", "dir", "out") + flt_link("Gagal", "dir", "fail") +
               flt_link("24 jam", "hours", 24) + flt_link("7 hari", "hours", 168) +
               flt_link("30 hari", "hours", 720))
    search = (f"<form class='searchbar' method='get' action='{base}'>"
              f"<input type='hidden' name='dir' value='{esc(flt)}'>"
              f"<input type='hidden' name='hours' value='{hours}'>"
              f"<input type='search' name='q' value='{esc(q)}' maxlength='80' "
              f"placeholder='Cari perangkat, user, IP, atau via'>"
              f"<button type='submit'>Cari</button></form>")

    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    nav = ""
    pp = dict(params, sort=sort, order=order)
    if pages > 1:
        prev = (f"<a href='{base}?{_qs(**dict(pp, page=page - 1))}'>&laquo; sebelumnya</a>"
                if page > 1 else "<span class='dim'>&laquo; sebelumnya</span>")
        nxt = (f"<a href='{base}?{_qs(**dict(pp, page=page + 1))}'>berikutnya &raquo;</a>"
               if page < pages else "<span class='dim'>berikutnya &raquo;</span>")
        nav = f"<div class='filters'>{prev}<span class='dim'>hal {page}/{pages} · " \
              f"{total} baris</span>{nxt}</div>"
    elif total:
        nav = f"<div class='filters'><span class='dim'>{total} baris</span></div>"

    hint = ""
    if q:
        hint = (f"<div class='note'>Hasil pencarian untuk <b>{esc(q)}</b> — "
                f"<a href='{base}?{_qs(**dict(params, dir=flt, hours=hours))}'>"
                f"hapus pencarian</a></div>")

    sortbar = _sort_bar(base, params, sort, order,
                        [("ts", "Waktu"), ("device", "Perangkat"), ("action", "Arah"),
                         ("user", "User"), ("src", "IP"), ("method", "Via")])
    head = f"""<h1>Semua log akses</h1>
<div class="cards">
<div class="card"><div class="k">Total baris</div><div class="v">{stats['total']}</div></div>
<div class="card"><div class="k">Masuk</div><div class="v">{stats['in']}</div></div>
<div class="card"><div class="k">Keluar</div><div class="v">{stats['out']}</div></div>
<div class="card"><div class="k">Gagal</div>
<div class="v {'bad' if stats['fail'] else ''}">{stats['fail']}</div></div>
</div>
<div class="dim sorthelp">Klik judul kolom untuk mengurutkan, atau cari user/IP/perangkat.</div>
<div class="filters">{filters}</div>{search}{sortbar}{hint}"""
    return layout("Semua log", head + table + nav, refresh=0, csrf=csrf, user=user)


def device_page(dev, rows, counts, flt: str, hours: int, page: int, total: int,
                csrf: str, user: str, q: str = "", sort: str = "ts",
                order: str = "desc") -> str:
    base = f"/device/{dev['id']}"
    params = {"dir": flt, "hours": hours, "q": q}

    def f_link(label, key, val):
        on = " on" if (key == "dir" and flt == val) or (key == "hours" and hours == val) else ""
        p = dict(params)
        p[key] = val
        return f"<a class='{on.strip()}' href='{base}?{_qs(**p)}'>{label}</a>"

    filters = (f_link("Semua", "dir", "all") + f_link("Masuk", "dir", "in") +
               f_link("Keluar", "dir", "out") + f_link("Gagal", "dir", "fail") +
               f_link("24 jam", "hours", 24) + f_link("7 hari", "hours", 168) +
               f_link("30 hari", "hours", 720))
    search = (f"<form class='searchbar' method='get' action='{base}'>"
              f"<input type='hidden' name='dir' value='{esc(flt)}'>"
              f"<input type='hidden' name='hours' value='{hours}'>"
              f"<input type='search' name='q' value='{esc(q)}' maxlength='80' "
              f"placeholder='Cari user, IP sumber, atau via (ssh/api/winbox)'>"
              f"<button type='submit'>Cari</button></form>")
    if rows:
        body = "".join(
            f"<tr><td class='mono' data-label='Waktu'>{esc(fmt_ts(r['ts'], full=True))}</td>"
            f"<td data-label='Arah'><span class='badge {ACTION_CLASS[r['action']]}'>"
            f"{ACTION_LABEL[r['action']]}</span></td>"
            f"<td data-label='User'>{esc(r['user'] or '-')}</td>"
            f"<td class='mono' data-label='IP'>{esc(r['src'] or '-')}</td>"
            f"<td data-label='Via'>{esc(r['method'])}</td></tr>" for r in rows)
        table = f"<div class='tw'><table class='mobile-cards'><thead><tr>" \
                f"{_th('Waktu', 'ts', sort, order, base, params)}" \
                f"{_th('Arah', 'action', sort, order, base, params)}" \
                f"{_th('User', 'user', sort, order, base, params)}" \
                f"{_th('IP', 'src', sort, order, base, params)}" \
                f"{_th('Via', 'method', sort, order, base, params)}" \
                f"</tr></thead><tbody>{body}</tbody></table></div>"
    else:
        table = ("<div class='empty'>Tidak ada data untuk filter/pencarian ini.</div>")

    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    nav = ""
    if pages > 1:
        pp = dict(params, sort=sort, order=order)
        prev = (f"<a href='{base}?{_qs(**dict(pp, page=page - 1))}'>&laquo; sebelumnya</a>"
                if page > 1 else "<span class='dim'>&laquo; sebelumnya</span>")
        nxt = (f"<a href='{base}?{_qs(**dict(pp, page=page + 1))}'>berikutnya &raquo;</a>"
               if page < pages else "<span class='dim'>berikutnya &raquo;</span>")
        nav = f"<div class='filters'>{prev}<span class='dim'>hal {page}/{pages} · " \
              f"{total} baris</span>{nxt}</div>"
    elif total:
        nav = f"<div class='filters'><span class='dim'>{total} baris</span></div>"

    hint = ""
    if q:
        hint = (f"<div class='note'>Hasil pencarian untuk <b>{esc(q)}</b> — "
                f"<a href='{base}?{_qs(**params)}'>hapus pencarian</a></div>")
    sortbar = _sort_bar(base, params, sort, order,
                        [("ts", "Waktu"), ("action", "Arah"), ("user", "User"),
                         ("src", "IP"), ("method", "Via")])

    head = f"""<h1>{esc(dev['identity'])}</h1>
<div class="cards">
<div class="card"><div class="k">IP sumber</div><div class="v v-mono">
{esc(dev['ip'] or '-')}</div></div>
<div class="card"><div class="k">Masuk (total)</div><div class="v">{counts['in']}</div></div>
<div class="card"><div class="k">Keluar (total)</div><div class="v">{counts['out']}</div></div>
<div class="card"><div class="k">Gagal (total)</div>
<div class="v {'bad' if counts['fail'] else ''}">{counts['fail']}</div></div>
</div>
<div class="dim">Terakhir terlihat {esc(ago(dev['last_seen']))} ·
terdaftar {esc(fmt_ts(dev['created_at'], full=True))}</div>"""
    return layout(dev["identity"], head + "<h2>Riwayat akses</h2><div class='filters'>" +
                  filters + "</div>" + search + sortbar + hint + table + nav, refresh=60,
                  csrf=csrf, user=user)


def account_page(user, csrf, msg="", err="") -> str:
    banner = f"<div class='ok-banner'>{esc(msg)}</div>" if msg else ""
    if err:
        banner += f"<div class='err'>{esc(err)}</div>"
    body = f"""<h1>Akun</h1>{banner}
<form method="post" action="/account">
{csrf_field(csrf)}
<label for="old">Password lama</label>
<input id="old" name="old" type="password" autocomplete="current-password" required>
<label for="new">Password baru (min. 10 karakter)</label>
<input id="new" name="new" type="password" autocomplete="new-password" minlength="10" required>
<label for="new2">Ulangi password baru</label>
<input id="new2" name="new2" type="password" autocomplete="new-password" minlength="10" required>
<button type="submit">Simpan</button>
</form>
<p class="dim">Mengganti password memutus semua sesi lain akun ini.</p>"""
    return layout("Akun", body, user=user, csrf=csrf)


# ------------------------------------------------------------------ http ----

LOGIN_FAILS: dict[str, list] = {}
LOGIN_BLOCKS: dict[str, float] = {}
_rl_lock = threading.Lock()


def client_ip(handler) -> str:
    if TRUST_PROXY:
        hdr = handler.headers.get("X-Forwarded-For", "")
        if hdr:
            return hdr.split(",")[0].strip()
    return handler.client_address[0]


def login_blocked(ip: str) -> bool:
    with _rl_lock:
        until = LOGIN_BLOCKS.get(ip, 0)
        return until > time.time()


def note_login_fail(ip: str):
    now = time.time()
    with _rl_lock:
        arr = [t for t in LOGIN_FAILS.get(ip, []) if now - t < LOGIN_WINDOW]
        arr.append(now)
        LOGIN_FAILS[ip] = arr
        if len(arr) >= LOGIN_MAX_FAIL:
            LOGIN_BLOCKS[ip] = now + LOGIN_BLOCK
            LOGIN_FAILS.pop(ip, None)


def note_login_ok(ip: str):
    with _rl_lock:
        LOGIN_FAILS.pop(ip, None)
        LOGIN_BLOCKS.pop(ip, None)


class App(BaseHTTPRequestHandler):
    server_version = "logcenter"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- util --
    @property
    def _cookies_bag(self):
        bag = getattr(self, "_bag", None)
        if bag is None:
            bag = []
            self._bag = bag
        return bag

    def _headers(self, extra=None, cookies=None, ctype="text/html; charset=utf-8",
                 cache="no-store"):
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; img-src 'self' data:; "
                         "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        for c in list(cookies or []) + self._cookies_bag:
            self.send_header("Set-Cookie", c)
        for k, v in (extra or {}).items():
            self.send_header(k, v)

    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8", cookies=None,
              cache="no-store", extra=None):
        self.send_response(code)
        self._headers(extra=extra, cookies=cookies, ctype=ctype, cache=cache)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code, text, cookies=None):
        self._send(code, text.encode("utf-8"), cookies=cookies)

    def _redirect(self, to, cookies=None):
        self._send(302, b"", cookies=cookies, extra={"Location": to})

    def _read_form(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return {}
        raw = self.rfile.read(length)
        data = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[0][:MAX_PW_LEN] for k, v in data.items() if v}

    def _cookie(self, name: str) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return ""

    def _set_cookie(self, name, value, max_age, http_only=True):
        bits = [f"{name}={value}", "Path=/", f"Max-Age={max_age}", "SameSite=Lax"]
        if http_only:
            bits.append("HttpOnly")
        if COOKIE_SECURE:
            bits.append("Secure")
        return "; ".join(bits)

    # -- session --
    def session(self):
        if getattr(self, "_sess_loaded", False):
            return self._sess
        self._sess_loaded = True
        self._sess = None
        token = self._cookie(COOKIE_NAME)
        if not token or len(token) > 200:
            return None
        th = hashlib.sha256(token.encode()).hexdigest()
        row = conn().execute(
            "SELECT s.token_hash, s.csrf, s.expires, u.username, u.id AS uid "
            "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
            (th,)).fetchone()
        if not row or row["expires"] < int(time.time()):
            return None
        # sliding: perpanjang sesi & refresh cookie kalau sisa < separuh TTL
        remain = row["expires"] - int(time.time())
        if remain < SESSION_TTL // 2:
            new_exp = int(time.time()) + SESSION_TTL
            conn().execute("UPDATE sessions SET expires=? WHERE token_hash=?", (new_exp, th))
            self._cookies_bag.append(self._set_cookie(COOKIE_NAME, token, SESSION_TTL))
            row = conn().execute(
                "SELECT s.token_hash, s.csrf, s.expires, u.username, u.id AS uid "
                "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                (th,)).fetchone()
        self._sess = row
        return row

    def login_required(self):
        if self.session():
            return True
        self._redirect("/login?expired=1")
        return False

    # -- routing --
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            self._route_get()
        except Exception as exc:  # noqa: BLE001
            print(f"error GET {self.path}: {exc!r}", flush=True)
            self._error_page(500)
        finally:
            self._close_db()

    def do_POST(self):
        try:
            self._route_post()
        except Exception as exc:  # noqa: BLE001
            print(f"error POST {self.path}: {exc!r}", flush=True)
            self._error_page(500)
        finally:
            self._close_db()

    def _close_db(self):
        c = getattr(_local, "c", None)
        if c is not None:
            try:
                c.close()
            except sqlite3.Error:
                pass
            _local.c = None

    def _error_page(self, code, msg="Terjadi kesalahan."):
        self._html(code, layout("Error", f"<h1>{code}</h1><p class='dim'>{esc(msg)}</p>"))

    def _route_get(self):
        ip = client_ip(self)
        if not ip_allowed(ip, WEB_ALLOW):
            self._send(403, b"forbidden", ctype="text/plain; charset=utf-8")
            return
        path = urllib.parse.urlparse(self.path).path
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

        if path == "/static/app.css":
            self._send(200, CSS.encode(), ctype="text/css; charset=utf-8",
                       cache="no-cache")
            return
        if path == "/healthz":
            n = conn().execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
            self._send(200, f"ok events={n}\n".encode(), ctype="text/plain; charset=utf-8")
            return
        if path == "/favicon.ico":
            self._send(204, b"")
            return
        if path == "/login":
            if self.session():
                self._redirect("/")
                return
            pre = self._cookie("lc_login_csrf")
            newcookie = None
            if not pre or len(pre) < 20:
                pre = secrets.token_urlsafe(24)
                newcookie = self._set_cookie("lc_login_csrf", pre, LOGIN_CSRF_TTL)
            notice = ""
            if "expired" in query:
                notice = "Sesi berakhir (atau belum login). Silakan masuk lagi."
            self._html(200, login_page(pre_csrf=pre, notice=notice),
                       cookies=[newcookie] if newcookie else None)
            return
        if not self.login_required():
            return
        if path == "/":
            self._render_dashboard()
        elif path == "/logs":
            self._render_logs(query)
        elif path == "/failures":
            self._render_failures(query)
        elif path.startswith("/device/"):
            dev_id = path[len("/device/"):].strip("/")
            if not dev_id.isdigit():
                self._error_page(404, "Perangkat tidak ditemukan.")
                return
            self._render_device(int(dev_id), query)
        elif path == "/account":
            s = self.session()
            self._html(200, account_page(s["username"], s["csrf"]))
        elif path == "/logout":
            self._redirect("/")
        else:
            self._error_page(404, "Halaman tidak ada.")

    def _render_dashboard(self):
        c = conn()
        now = int(time.time())
        since = now - 86400
        devices = c.execute(
            "SELECT d.id, d.identity, d.ip, d.last_seen,"
            " COALESCE(SUM(CASE WHEN e.action='in' AND e.ts>=? THEN 1 ELSE 0 END),0) n_in,"
            " COALESCE(SUM(CASE WHEN e.action='out' AND e.ts>=? THEN 1 ELSE 0 END),0) n_out,"
            " COALESCE(SUM(CASE WHEN e.action='fail' AND e.ts>=? THEN 1 ELSE 0 END),0) n_fail"
            " FROM devices d LEFT JOIN events e ON e.dev_id=d.id"
            " GROUP BY d.id ORDER BY d.last_seen DESC LIMIT 100", (since, since, since)).fetchall()
        latest = c.execute(
            "SELECT e.ts, e.dev_id, e.user, e.src, e.method, e.action, d.identity"
            " FROM events e JOIN devices d ON d.id=e.dev_id"
            " ORDER BY e.ts DESC, e.id DESC LIMIT 40").fetchall()
        stats = {
            "devices": c.execute("SELECT COUNT(*) n FROM devices").fetchone()["n"],
            "active": c.execute("SELECT COUNT(*) n FROM devices WHERE last_seen>=?",
                                (since,)).fetchone()["n"],
            "n_in": c.execute("SELECT COUNT(*) n FROM events WHERE action='in' AND ts>=?",
                              (since,)).fetchone()["n"],
            "n_fail": c.execute("SELECT COUNT(*) n FROM events WHERE action='fail' AND ts>=?",
                                (since,)).fetchone()["n"],
            "user": self.session()["username"],
            "csrf": self.session()["csrf"],
        }
        self._html(200, dashboard(latest, devices, stats))

    def _render_logs(self, query: dict):
        c = conn()
        try:
            hours = int(query.get("hours", ["24"])[0])
        except ValueError:
            hours = 24
        hours = hours if hours in (24, 168, 720) else 24
        flt = (query.get("dir", ["all"])[0] or "all").lower()
        if flt not in ("all", "in", "out", "fail"):
            flt = "all"
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        q = (query.get("q", [""])[0] or "").strip()[:80]
        sort, order, sort_col = _sort_cols(query, {"ts": "e.ts", "device": "d.identity",
                                                   "action": "e.action", "user": "e.user",
                                                   "src": "e.src", "method": "e.method"})

        since = int(time.time()) - hours * 3600
        where = "e.ts>=?"
        args: list = [since]
        if flt != "all":
            where += " AND e.action=?"
            args.append(flt)
        clause, cargs = _search_clause(q, ["d.identity", "e.user", "e.src", "e.method"])
        where += clause
        args += cargs
        base_from = " FROM events e JOIN devices d ON d.id=e.dev_id"
        total = c.execute(f"SELECT COUNT(*) n{base_from} WHERE {where}", args).fetchone()["n"]
        rows = c.execute(
            "SELECT e.ts, e.dev_id, e.user, e.src, e.method, e.action, d.identity"
            f"{base_from} WHERE {where}"
            f" ORDER BY {sort_col} {order.upper()}, e.id DESC LIMIT ? OFFSET ?",
            args + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
        agg = c.execute(
            "SELECT SUM(e.action='in') i, SUM(e.action='out') o, SUM(e.action='fail') f"
            f"{base_from} WHERE {where}", args).fetchone()
        stats = {"total": total, "in": agg["i"] or 0, "out": agg["o"] or 0,
                 "fail": agg["f"] or 0}
        self._html(200, logs_page(rows, hours, page, total, stats,
                                  self.session()["csrf"], self.session()["username"],
                                  flt=flt, q=q, sort=sort, order=order))

    def _render_failures(self, query: dict):
        c = conn()
        try:
            hours = int(query.get("hours", ["24"])[0])
        except ValueError:
            hours = 24
        hours = hours if hours in (24, 168, 720) else 24
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
        except ValueError:
            page = 1

        since = int(time.time()) - hours * 3600
        q = (query.get("q", [""])[0] or "").strip()[:80]
        sort, order, sort_col = _sort_cols(query, {"ts": "e.ts", "device": "d.identity",
                                                   "user": "e.user", "src": "e.src",
                                                   "method": "e.method"})
        where = "e.action='fail' AND e.ts>=?"
        args: list = [since]
        clause, cargs = _search_clause(q, ["d.identity", "e.user", "e.src", "e.method"])
        where += clause
        args += cargs
        joined = " FROM events e JOIN devices d ON d.id=e.dev_id"
        total = c.execute(f"SELECT COUNT(*) n{joined} WHERE {where}",
                          args).fetchone()["n"]
        rows = c.execute(
            "SELECT e.ts, e.dev_id, e.user, e.src, e.method, d.identity"
            f"{joined} WHERE {where}"
            f" ORDER BY {sort_col} {order.upper()}, e.id DESC LIMIT ? OFFSET ?",
            args + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
        per_dev = c.execute(
            "SELECT d.id, d.identity, COUNT(*) n" + joined +
            f" WHERE {where} GROUP BY d.id ORDER BY n DESC LIMIT 12",
            args).fetchall()
        n_dev = c.execute(f"SELECT COUNT(DISTINCT e.dev_id) n{joined} WHERE {where}",
                          args).fetchone()["n"]
        top_ip = c.execute(
            f"SELECT e.src, COUNT(*) n{joined} WHERE {where}"
            " AND e.src IS NOT NULL AND e.src<>''"
            " GROUP BY e.src ORDER BY n DESC LIMIT 1", args).fetchone()
        stats = {"total": total, "devices": n_dev, "top_ip": top_ip}
        self._html(200, failures_page(rows, per_dev, hours, page, total, stats,
                                      self.session()["csrf"], self.session()["username"],
                                      q=q, sort=sort, order=order))

    def _render_device(self, dev_id: int, query: dict):
        c = conn()
        dev = c.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
        if not dev:
            self._error_page(404, "Perangkat tidak ditemukan.")
            return
        flt = (query.get("dir", ["all"])[0] or "all").lower()
        if flt not in ("all", "in", "out", "fail"):
            flt = "all"
        try:
            hours = int(query.get("hours", ["24"])[0])
        except ValueError:
            hours = 24
        hours = hours if hours in (24, 168, 720) else 24
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
        except ValueError:
            page = 1

        since = int(time.time()) - hours * 3600
        q = (query.get("q", [""])[0] or "").strip()[:80]
        sort, order, sort_col = _sort_cols(query, {"ts": "ts", "action": "action", "user": "user",
                                                   "src": "src", "method": "method"})
        where = "dev_id=? AND ts>=?"
        args: list = [dev_id, since]
        if flt != "all":
            where += " AND action=?"
            args.append(flt)
        clause, cargs = _search_clause(q, ["user", "src", "method"])
        where += clause
        args += cargs
        total = c.execute(f"SELECT COUNT(*) n FROM events WHERE {where}", args).fetchone()["n"]
        rows = c.execute(
            f"SELECT ts, user, src, method, action FROM events WHERE {where}"
            f" ORDER BY {sort_col} {order.upper()}, id DESC LIMIT ? OFFSET ?",
            args + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
        counts = c.execute(
            "SELECT SUM(action='in') i, SUM(action='out') o, SUM(action='fail') f"
            " FROM events WHERE dev_id=?", (dev_id,)).fetchone()
        counts = {"in": counts["i"] or 0, "out": counts["o"] or 0, "fail": counts["f"] or 0}
        self._html(200, device_page(dev, rows, counts, flt, hours, page, total,
                                    self.session()["csrf"], self.session()["username"],
                                    q=q, sort=sort, order=order))

    def _origin_ok(self) -> bool:
        """Tolak POST lintas-origin (anti login-CSRF), selain itu biarkan header kosong."""
        host = (self.headers.get("Host") or "").strip()
        for hdr in ("Origin", "Referer"):
            val = self.headers.get(hdr)
            if not val:
                continue
            netloc = urllib.parse.urlparse(val).netloc
            if netloc and host and netloc != host:
                return False
        return True

    def _route_post(self):
        ip = client_ip(self)
        if not ip_allowed(ip, WEB_ALLOW):
            self._send(403, b"forbidden", ctype="text/plain; charset=utf-8")
            return
        if not self._origin_ok():
            self._error_page(403, "Permintaan ditolak (origin tidak cocok).")
            return
        path = urllib.parse.urlparse(self.path).path
        form = self._read_form()

        if path == "/login":
            self._do_login(ip, form)
            return
        sess = self.session()
        if not sess:
            self._redirect("/login")
            return
        if not hmac.compare_digest(str(form.get("csrf", "")), sess["csrf"]):
            self._error_page(400, "Token CSRF tidak valid. Muat ulang halaman.")
            return
        if path == "/logout":
            conn().execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
            self._redirect("/login", cookies=[self._set_cookie(COOKIE_NAME, "", 0)])
        elif path == "/account":
            self._do_change_password(sess, form)
        else:
            self._error_page(404, "Halaman tidak ada.")

    def _do_login(self, ip: str, form: dict):
        username = (form.get("username") or "").strip()[:MAX_LOGIN_LEN]
        password = (form.get("password") or "")[:MAX_PW_LEN]
        if login_blocked(ip):
            self._html(429, login_page("Terlalu banyak percobaan. Coba lagi 15 menit lagi.",
                                       username=username))
            return
        pre = self._cookie("lc_login_csrf")
        if not pre or not hmac.compare_digest(str(form.get("csrf", "")), pre):
            # form basi (tab lama / cookie terhapus): beri token baru, user cukup klik lagi
            token = secrets.token_urlsafe(24)
            self._html(400, login_page(
                "Formulir sudah terlalu lama terbuka. Tekan Masuk sekali lagi.",
                pre_csrf=token, username=username),
                cookies=[self._set_cookie("lc_login_csrf", token, LOGIN_CSRF_TTL)])
            return
        row = conn().execute("SELECT id, username, pw FROM users WHERE username=?",
                             (username,)).fetchone()
        ok = bool(row) and verify_password(password, row["pw"])
        if not ok:
            note_login_fail(ip)
            time.sleep(0.35)
            print(f"login gagal user={username!r} ip={ip}", flush=True)
            self._html(401, login_page("Username atau password salah.",
                                       username=username))
            return
        note_login_ok(ip)
        token = secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode()).hexdigest()
        now = int(time.time())
        c = conn()
        c.execute("DELETE FROM sessions WHERE expires<?", (now,))
        c.execute("INSERT INTO sessions(token_hash,user_id,csrf,ip,created_at,expires) "
                  "VALUES(?,?,?,?,?,?)",
                  (th, row["id"], secrets.token_urlsafe(24), ip, now, now + SESSION_TTL))
        # batasi 5 sesi terakhir per user
        c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash NOT IN "
                  "(SELECT token_hash FROM sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 5)",
                  (row["id"], row["id"]))
        print(f"login sukses user={row['username']} ip={ip}", flush=True)
        self._redirect("/", cookies=[self._set_cookie(COOKIE_NAME, token, SESSION_TTL)])

    def _do_change_password(self, sess, form: dict):
        old = (form.get("old") or "")[:MAX_PW_LEN]
        new = (form.get("new") or "")[:MAX_PW_LEN]
        new2 = (form.get("new2") or "")[:MAX_PW_LEN]
        row = conn().execute("SELECT pw FROM users WHERE id=?", (sess["uid"],)).fetchone()
        if not row or not verify_password(old, row["pw"]):
            self._html(400, account_page(sess["username"], sess["csrf"],
                                         err="Password lama salah."))
            return
        if len(new) < 10:
            self._html(400, account_page(sess["username"], sess["csrf"],
                                         err="Password baru minimal 10 karakter."))
            return
        if new != new2:
            self._html(400, account_page(sess["username"], sess["csrf"],
                                         err="Konfirmasi tidak sama."))
            return
        conn().execute("UPDATE users SET pw=? WHERE id=?", (hash_password(new), sess["uid"]))
        conn().execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
                       (sess["uid"], sess["token_hash"]))
        print(f"password diganti user_id={sess['uid']}", flush=True)
        self._html(200, account_page(sess["username"], sess["csrf"],
                                     msg="Password tersimpan."))

    def log_message(self, fmt, *args):  # log akses ringkas, tanpa query string sensitif
        sys.stderr.write(f"{self.client_address[0]} {self.requestline.split('?')[0]} "
                         f"{args[1] if len(args) > 1 else ''}\n")


# --------------------------------------------------------------- retention --

def retention_loop():
    while True:
        try:
            cut = int(time.time()) - RETENTION_DAYS * 86400
            c = conn()
            n = c.execute("DELETE FROM events WHERE ts<?", (cut,)).rowcount
            c.execute("DELETE FROM devices WHERE last_seen<? AND id NOT IN "
                      "(SELECT DISTINCT dev_id FROM events)", (cut,))
            if n:
                print(f"retensi: {n} event lama dihapus", flush=True)
        except sqlite3.Error as exc:
            print(f"retensi error: {exc}", flush=True)
        time.sleep(6 * 3600)


def cli_reset_password():
    username = (os.environ.get("USERNAME_RESET") or os.environ.get("ADMIN_USER") or "admin").strip()
    newpw = os.environ.get("NEW_PASSWORD") or ""
    if len(newpw) < 10:
        print("NEW_PASSWORD minimal 10 karakter", file=sys.stderr)
        return 2
    init_db()
    c = conn()
    row = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if row:
        c.execute("UPDATE users SET pw=? WHERE id=?", (hash_password(newpw), row["id"]))
    else:
        c.execute("INSERT INTO users(username,pw,must_change,created_at) VALUES(?,?,0,?)",
                  (username, hash_password(newpw), int(time.time())))
    c.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username=?)",
              (username,))
    print(f"password '{username}' di-set ulang; semua sesi akun itu diputus")
    return 0


def cli_dedupe_noise():
    """Rapikan log spam method berisik (default: api) yang sudah tersimpan.

    Sisakan satu baris per jendela NOISY_DEDUPE_SECONDS per
    (perangkat, aksi, method, user, IP). Aksi 'fail' tidak pernah disentuh.
    """
    init_db()
    c = conn()
    window = NOISY_DEDUPE_SECONDS or 900
    if not NOISY_METHODS:
        print("NOISY_METHODS kosong — tidak ada yang dirapikan")
        return 0
    marks = ",".join("?" * len(NOISY_METHODS))
    rows = c.execute(
        "SELECT id, ts, dev_id, action, method, COALESCE(user,'') user,"
        " COALESCE(src,'') src FROM events"
        f" WHERE lower(method) IN ({marks}) AND action IN ('in','out')"
        " ORDER BY ts ASC, id ASC", list(NOISY_METHODS)).fetchall()
    keep: dict = {}
    drop: list = []
    for r in rows:
        key = (r["dev_id"], r["action"], r["method"], r["user"], r["src"])
        prev = keep.get(key)
        if prev is not None and r["ts"] - prev < window:
            drop.append(r["id"])
        else:
            keep[key] = r["ts"]
    for i in range(0, len(drop), 500):
        batch = drop[i:i + 500]
        c.execute("DELETE FROM events WHERE id IN (" + ",".join("?" * len(batch)) + ")",
                  batch)
    c.commit()
    print(f"dedupe: {len(rows)} baris diperiksa, {len(drop)} dihapus "
          f"(window {window}s, method {','.join(NOISY_METHODS)})")
    return 0


def serve():
    init_db()
    ensure_admin()
    SyslogServer().start()
    threading.Thread(target=retention_loop, daemon=True).start()
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((WEB_BIND, WEB_PORT), App)
    print(f"web http://{WEB_BIND}:{WEB_PORT} siap", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "reset-password":
        sys.exit(cli_reset_password())
    if len(sys.argv) > 1 and sys.argv[1] == "dedupe-noise":
        sys.exit(cli_dedupe_noise())
    serve()