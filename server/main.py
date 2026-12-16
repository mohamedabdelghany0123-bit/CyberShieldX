"""CyberShield X - backend"""
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import List, Optional, Union

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel


DB = os.getenv("DB_PATH", "cybershield.db")
API_KEY = os.getenv("API_KEY")
if not API_KEY:
    raise RuntimeError("Set the API_KEY environment variable first")

THRESHOLD = 5   # failed logins
WINDOW = 60     # seconds
FAILED = ("ssh_failed", "windows_failed")  # successful logins are only recorded

app = FastAPI(title="CyberShield X")


def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con


with closing(db()) as con, con:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY, ts REAL, source_ip TEXT,
        target_ip TEXT, event_type TEXT, username TEXT);
    CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY, ts REAL, last_seen REAL, source_ip TEXT,
        target_ip TEXT, attack_type TEXT, severity TEXT, status TEXT);
    """)
    have = [c["name"] for c in con.execute("PRAGMA table_info(alerts)")]
    if "first_seen" not in have:  # start of the attack, used to find its evidence
        con.execute("ALTER TABLE alerts ADD COLUMN first_seen REAL")
    # analyst notes and status changes, shown in the alert history
    con.execute("CREATE TABLE IF NOT EXISTS alert_log("
                "id INTEGER PRIMARY KEY, ts REAL, alert_id INTEGER, kind TEXT, text TEXT)")

class Event(BaseModel):
    source_ip: IPv4Address
    target_ip: IPv4Address
    event_type: str
    username: str = ""


def check_key(x_api_key: str = Header(default="")):
    if x_api_key != API_KEY:
        raise HTTPException(401, "Invalid API key")


def detect_brute_force(con, src, dst, now):
    count, first = con.execute(
        "SELECT COUNT(*), MIN(ts) FROM events WHERE source_ip=? AND target_ip=? "
        "AND event_type IN ('ssh_failed','windows_failed') AND ts>=?",
        (src, dst, now - WINDOW)).fetchone()
    if count < THRESHOLD:
        return False
    old = con.execute(
        "SELECT id FROM alerts WHERE source_ip=? AND target_ip=? "
        "AND attack_type='Brute Force' AND last_seen>=?",
        (src, dst, now - WINDOW)).fetchone()
    if old:  # same attack still running: do not create a duplicate
        con.execute("UPDATE alerts SET last_seen=? WHERE id=?", (now, old["id"]))
        return False
    con.execute(
        "INSERT INTO alerts(ts,first_seen,last_seen,source_ip,target_ip,attack_type,"
        "severity,status) VALUES(?,?,?,?,?,'Brute Force','High','open')",
        (now, first, now, src, dst))
    return True


@app.post("/events", dependencies=[Depends(check_key)])
def add_event(e: Event):
    now = time.time()
    src, dst = str(e.source_ip), str(e.target_ip)
    with closing(db()) as con, con:
        con.execute(
            "INSERT INTO events(ts,source_ip,target_ip,event_type,username) "
            "VALUES(?,?,?,?,?)", (now, src, dst, e.event_type, e.username))
        new_alert = e.event_type in FAILED and detect_brute_force(con, src, dst, now)
    return {"saved": True, "new_alert": new_alert}


def latest(table, limit=100):
    with closing(db()) as con:
        rows = con.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?",
                           (min(max(limit, 1), 1000),))
        return [dict(r) for r in rows]


@app.get("/events", dependencies=[Depends(check_key)])
def get_events(limit: int = 100):
    return latest("events", limit)


@app.get("/alerts", dependencies=[Depends(check_key)])
def get_alerts(limit: int = 100):
    return latest("alerts", limit)


@app.get("/stats", dependencies=[Depends(check_key)])
def stats():
    with closing(db()) as con:
        return {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("events", "alerts")}


from typing import Literal

Status = Literal["open", "investigating", "resolved", "false_positive"]


class StatusUpdate(BaseModel):
    status: Status


class BulkStatusUpdate(BaseModel):
    ids: List[int]
    status: Status


class Note(BaseModel):
    text: str


def log_alert(con, alert_id, kind, text):
    con.execute("INSERT INTO alert_log(ts,alert_id,kind,text) VALUES(?,?,?,?)",
                (time.time(), alert_id, kind, text))


def set_status(con, alert_id, status):
    """False if the alert does not exist. Only real changes go to the history."""
    old = con.execute("SELECT status FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if old is None:
        return False
    if old["status"] != status:
        con.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        log_alert(con, alert_id, "status", f"{old['status']} -> {status}")
    return True


@app.patch("/alerts/{alert_id}", dependencies=[Depends(check_key)])
def update_alert(alert_id: int, body: StatusUpdate):
    with closing(db()) as con, con:
        found = set_status(con, alert_id, body.status)
    if not found:
        raise HTTPException(404, "Alert not found")
    return {"id": alert_id, "status": body.status}


@app.post("/alerts/bulk", dependencies=[Depends(check_key)])
def update_alerts(body: BulkStatusUpdate):
    with closing(db()) as con, con:
        updated = sum(set_status(con, i, body.status) for i in body.ids[:1000])
    return {"updated": updated}


@app.post("/alerts/{alert_id}/notes", dependencies=[Depends(check_key)])
def add_note(alert_id: int, body: Note):
    text = body.text.strip()
    if not text or len(text) > 500:
        raise HTTPException(400, "A note needs 1 to 500 characters")
    with closing(db()) as con, con:
        if con.execute("SELECT 1 FROM alerts WHERE id=?", (alert_id,)).fetchone() is None:
            raise HTTPException(404, "Alert not found")
        log_alert(con, alert_id, "note", text)
    return {"saved": True}


from pathlib import Path

from fastapi.responses import FileResponse


@app.get("/dashboard")
def dashboard():
    return FileResponse(Path(__file__).with_name("dashboard.html"))


# ---------- Response: block / unblock ----------
# addresses that must never be blocked (host adapters and the lab targets)
PROTECTED = {"192.168.50.1", "192.168.72.1", "192.168.50.20", "192.168.50.30", "192.168.50.40"}

with closing(db()) as con, con:
    con.execute("""
    CREATE TABLE IF NOT EXISTS actions(
        id INTEGER PRIMARY KEY, ts REAL, alert_id INTEGER, source_ip TEXT,
        target_ip TEXT, action TEXT, status TEXT, done_ts REAL)""")


class ActionRequest(BaseModel):
    action: Literal["block", "unblock"]


class ActionResult(BaseModel):
    status: Literal["done", "failed"]


@app.post("/alerts/{alert_id}/actions", dependencies=[Depends(check_key)])
def request_action(alert_id: int, body: ActionRequest):
    with closing(db()) as con, con:
        alert = con.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if alert is None:
            raise HTTPException(404, "Alert not found")
        src, dst = alert["source_ip"], alert["target_ip"]
        if body.action == "block" and src in PROTECTED:
            raise HTTPException(400, "This IP is protected")
        if con.execute("SELECT 1 FROM actions WHERE source_ip=? AND target_ip=? "
                       "AND status='pending'", (src, dst)).fetchone():
            raise HTTPException(409, "An action is already pending")
        cur = con.execute(
            "INSERT INTO actions(ts,alert_id,source_ip,target_ip,action,status) "
            "VALUES(?,?,?,?,?,'pending')",
            (time.time(), alert_id, src, dst, body.action))
    return {"id": cur.lastrowid, "status": "pending"}


@app.get("/actions", dependencies=[Depends(check_key)])
def get_actions(limit: int = 100):
    return latest("actions", limit)


@app.get("/actions/pending", dependencies=[Depends(check_key)])
def pending_actions(target_ip: str):
    if target_ip in TARGETS:
        AGENT_SEEN[target_ip] = time.time()
    with closing(db()) as con:
        rows = con.execute("SELECT * FROM actions WHERE target_ip=? "
                           "AND status='pending' ORDER BY id", (target_ip,))
        return [dict(r) for r in rows]


@app.get("/actions/blocked", dependencies=[Depends(check_key)])
def blocked_actions(target_ip: str):
    """Sources that are blocked now on this target, so an agent can put back a rule
    that was lost (the firewall rules of Linux are gone after a reboot)."""
    with closing(db()) as con:
        return [p["source_ip"] for p in responses(con)
                if p["target_ip"] == target_ip and p["blocked"]]


@app.post("/actions/{action_id}/result", dependencies=[Depends(check_key)])
def action_result(action_id: int, body: ActionResult):
    with closing(db()) as con, con:
        cur = con.execute(
            "UPDATE actions SET status=?, done_ts=? WHERE id=? AND status='pending'",
            (body.status, time.time(), action_id))
    if cur.rowcount == 0:
        raise HTTPException(404, "No pending action with this id")
    return {"saved": True}


@app.get("/windows-agent")
def windows_agent():
    return FileResponse(Path(__file__).with_name("windows-agent.ps1"))


# ---------- Network traffic (Suricata flow records) ----------
AI_COLUMNS = (("duration", "REAL"), ("pkts_toserver", "INTEGER"),
              ("pkts_toclient", "INTEGER"), ("bytes_toserver", "INTEGER"),
              ("bytes_toclient", "INTEGER"), ("state", "TEXT"), ("reason", "TEXT"),
              ("tcp_flags_ts", "TEXT"), ("tcp_flags_tc", "TEXT"))
MAX_FLOWS = 20000 # older rows are deleted so the database does not keep growing

with closing(db()) as con, con:
    con.execute("""
    CREATE TABLE IF NOT EXISTS flows(
        id INTEGER PRIMARY KEY, ts TEXT, sensor_ip TEXT, src_ip TEXT, src_port INTEGER,
        dest_ip TEXT, dest_port INTEGER, proto TEXT, app_proto TEXT,
        pkts INTEGER, bytes INTEGER, alerted INTEGER, start_ts REAL)""")
    # databases created by an older version do not have the connection start time
    if "start_ts" not in [c["name"] for c in con.execute("PRAGMA table_info(flows)")]:
        con.execute("ALTER TABLE flows ADD COLUMN start_ts REAL")
    # flow details (stay empty in rows from older agents)
    have = [c["name"] for c in con.execute("PRAGMA table_info(flows)")]
    for name, kind in AI_COLUMNS:
        if name not in have:
            con.execute(f"ALTER TABLE flows ADD COLUMN {name} {kind}")
    con.execute("CREATE INDEX IF NOT EXISTS flows_pair ON flows(src_ip, dest_ip, start_ts)")


class Flow(BaseModel):
    ts: str
    start: str = ""   # when the connection started (older agents do not send it)
    sensor_ip: IPv4Address
    src_ip: Union[IPv4Address, IPv6Address]
    src_port: int = 0
    dest_ip: Union[IPv4Address, IPv6Address]
    dest_port: int = 0
    proto: str
    app_proto: str = ""
    pkts: int = 0
    bytes: int = 0
    alerted: bool = False
    end: str = ""
    pkts_toserver: Optional[int] = None
    pkts_toclient: Optional[int] = None
    bytes_toserver: Optional[int] = None
    bytes_toclient: Optional[int] = None
    state: Optional[str] = None
    reason: Optional[str] = None
    tcp_flags_ts: Optional[str] = None
    tcp_flags_tc: Optional[str] = None


# ---------- Port Scan detection (fixed rule on flow records) ----------
SCAN_PORTS = 15    # different destination ports ...
SCAN_WINDOW = 60   # ... on connections that started within this many seconds
TARGETS = ("192.168.50.20", "192.168.50.30", "192.168.50.40")


def start_time(value):
    """Suricata time such as 2026-11-29T13:20:01.123456+0200 -> seconds, or None."""
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return None


def flow_row(f):
    """Values of one flow in the order of the INSERT below."""
    begin, end = start_time(f.start), start_time(f.end)
    duration = max(end - begin, 0) if begin is not None and end is not None else None
    return (f.ts, str(f.sensor_ip), str(f.src_ip), f.src_port, str(f.dest_ip),
            f.dest_port, f.proto, f.app_proto, f.pkts, f.bytes, int(f.alerted), begin,
            duration, f.pkts_toserver, f.pkts_toclient, f.bytes_toserver,
            f.bytes_toclient, f.state, f.reason, f.tcp_flags_ts, f.tcp_flags_tc)


# Two sensors can see the same connection. It is stored once: the second copy
# (other sensor, same connection, start time within this many seconds because
# the two machines' clocks differ a little) is dropped. If one sensor is down,
# the other one's flows are the only copy and are kept.
SENSOR_CLOCK_GAP = 10


def seen_by_other_sensor(con, f):
    begin = start_time(f.start)
    if begin is None:
        return False
    return con.execute(
        "SELECT 1 FROM flows WHERE src_ip=? AND dest_ip=? AND start_ts BETWEEN ? AND ? "
        "AND src_port=? AND dest_port=? AND proto=? AND sensor_ip<>? LIMIT 1",
        (str(f.src_ip), str(f.dest_ip), begin - SENSOR_CLOCK_GAP, begin + SENSOR_CLOCK_GAP,
         f.src_port, f.dest_port, f.proto, str(f.sensor_ip))).fetchone() is not None


def pair_flows(con, src, dst, first, last, window):
    """TCP/UDP connections of one source -> target around this batch, by start time."""
    # Suricata writes flows late and in any order, so use connection start times
    return con.execute(
        "SELECT start_ts, proto, dest_port FROM flows WHERE src_ip=? AND dest_ip=? "
        "AND proto IN ('TCP','UDP') AND start_ts BETWEEN ? AND ? ORDER BY start_ts",
        (src, dst, first - window, last + window)).fetchall()


def flow_alert(con, src, dst, attack, severity, begin, end, now, gap):
    """Creates an alert, or extends the one of the same attack. True if new."""
    # last_seen of these alerts uses the sensor's clock (connection start times)
    old = con.execute(
        "SELECT id, last_seen FROM alerts WHERE source_ip=? AND target_ip=? "
        "AND attack_type=? AND last_seen BETWEEN ? AND ?",
        (src, dst, attack, begin - gap, end + 600)).fetchone()
    if old:  # same attack, more of its flows arrived
        con.execute("UPDATE alerts SET last_seen=?, first_seen=MIN(COALESCE(first_seen,?),?) "
                    "WHERE id=?", (max(end, old["last_seen"]), begin, begin, old["id"]))
        return False
    con.execute(
        "INSERT INTO alerts(ts,first_seen,last_seen,source_ip,target_ip,attack_type,"
        "severity,status) VALUES(?,?,?,?,?,?,?,'open')",
        (now, begin, end, src, dst, attack, severity))
    return True


def detect_port_scan(con, src, dst, first, last, now):
    rows = pair_flows(con, src, dst, first, last, SCAN_WINDOW)
    left, seen, hits = 0, {}, []
    for row in rows:
        port = (row["proto"], row["dest_port"])
        seen[port] = seen.get(port, 0) + 1
        while row["start_ts"] - rows[left]["start_ts"] > SCAN_WINDOW:
            old = (rows[left]["proto"], rows[left]["dest_port"])
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            left += 1
        if len(seen) >= SCAN_PORTS:
            hits += [rows[left]["start_ts"], row["start_ts"]]
    if not hits:
        return False
    return flow_alert(con, src, dst, "Port Scan", "Medium",
                      min(hits), max(hits), now, SCAN_WINDOW)


@app.post("/flows", dependencies=[Depends(check_key)])
def add_flows(items: List[Flow]):
    with closing(db()) as con, con:
        every = items
        items = [f for f in every if not seen_by_other_sensor(con, f)]
        con.executemany(
            "INSERT INTO flows(ts,sensor_ip,src_ip,src_port,dest_ip,dest_port,"
            "proto,app_proto,pkts,bytes,alerted,start_ts,duration,pkts_toserver,"
            "pkts_toclient,bytes_toserver,bytes_toclient,state,reason,"
            "tcp_flags_ts,tcp_flags_tc) VALUES(" + ",".join("?" * 21) + ")",
            [flow_row(f) for f in items])
        con.execute("DELETE FROM flows WHERE id <= (SELECT MAX(id) FROM flows) - ?",
                    (MAX_FLOWS,))
        # check each lab source -> target pair in this batch
        pairs = {}
        for f in items:
            src, dst, when = str(f.src_ip), str(f.dest_ip), start_time(f.start)
            if (when is not None and src.startswith("192.168.50.")
                    and src not in PROTECTED and dst in TARGETS):
                pairs.setdefault((src, dst), []).append(when)
        new_alerts = sum(detect_port_scan(con, src, dst, min(t), max(t), time.time())
                         for (src, dst), t in pairs.items())
    for f in every:
        SENSOR_SEEN[str(f.sensor_ip)] = time.time()
    return {"saved": len(items), "duplicates": len(every) - len(items),
            "new_alerts": new_alerts}


@app.get("/flows", dependencies=[Depends(check_key)])
def get_flows(search: str = "", hide_noise: bool = False):
    where, args = [], []
    if search.strip():
        where.append("(src_ip LIKE ? OR dest_ip LIKE ? OR proto LIKE ? OR app_proto LIKE ?"
                     " OR CAST(src_port AS TEXT)=? OR CAST(dest_port AS TEXT)=?)")
        term = search.strip()
        args += [f"%{term}%"] * 4 + [term] * 2
    if hide_noise:  # IPv4/IPv6 multicast and lab broadcast (display only, still stored)
        where.append("NOT (dest_ip LIKE 'ff%:%' OR dest_ip IN ('255.255.255.255','192.168.50.255')"
                     " OR (instr(dest_ip,'.')>0 AND CAST(dest_ip AS INTEGER) BETWEEN 224 AND 239))")
    sql = "SELECT * FROM flows" + (" WHERE " + " AND ".join(where) if where else "")
    with closing(db()) as con:
        return [dict(r) for r in con.execute(sql + " ORDER BY id DESC LIMIT 100", args)]


# ---------- SSH sessions (every agent reports the ones that are open) ----------
with closing(db()) as con, con:
    # ended is empty while open; end_exact = 0 if the agent was away when it closed
    con.execute("""
    CREATE TABLE IF NOT EXISTS sessions(
        id INTEGER PRIMARY KEY, target_ip TEXT, source_ip TEXT, source_port INTEGER,
        username TEXT, started REAL, last_seen REAL, ended REAL, end_exact INTEGER)""")
    if "close_requested" not in [r[1] for r in con.execute("PRAGMA table_info(sessions)")]:
        con.execute("ALTER TABLE sessions ADD COLUMN close_requested REAL")
CLOSE_WINDOW = 120  # the agent keeps trying for this long after you press Close


class Session(BaseModel):
    source_ip: IPv4Address
    source_port: int
    username: str = ""
    age: float = 0  # seconds since the login: does not depend on the machine's clock


class SessionReport(BaseModel):
    target_ip: IPv4Address
    sessions: List[Session]


@app.post("/sessions", dependencies=[Depends(check_key)])
def report_sessions(report: SessionReport):
    now, target = time.time(), str(report.target_ip)
    if target not in TARGETS:
        raise HTTPException(400, "Unknown target")
    with closing(db()) as con, con:
        still_open = set()
        for s in report.sessions[:200]:
            started = now - max(s.age, 0)
            rows = con.execute(
                "SELECT id, started, ended FROM sessions WHERE target_ip=? AND source_ip=? "
                "AND source_port=? AND username=? ORDER BY id DESC LIMIT 1",
                (target, str(s.source_ip), s.source_port, s.username)).fetchall()
            old = rows[0] if rows else None
            # the same login: still open, or closed by mistake and reported again
            if old and (old["ended"] is None or abs(old["started"] - started) < 15):
                con.execute("UPDATE sessions SET last_seen=?, ended=NULL, end_exact=NULL "
                            "WHERE id=?", (now, old["id"]))
                still_open.add(old["id"])
            else:
                still_open.add(con.execute(
                    "INSERT INTO sessions(target_ip,source_ip,source_port,username,started,"
                    "last_seen) VALUES(?,?,?,?,?,?)",
                    (target, str(s.source_ip), s.source_port, s.username, started,
                     now)).lastrowid)
        for row in con.execute("SELECT id, last_seen FROM sessions WHERE target_ip=? "
                               "AND ended IS NULL", (target,)).fetchall():
            if row["id"] not in still_open:
                exact = now - row["last_seen"] <= ONLINE_AFTER
                con.execute("UPDATE sessions SET ended=?, end_exact=? WHERE id=?",
                            (now if exact else row["last_seen"], int(exact), row["id"]))
        # sessions that you asked to close: the agent ends them
        wanted = [{"source_ip": r["source_ip"], "source_port": r["source_port"]}
                  for r in con.execute(
                      "SELECT source_ip, source_port FROM sessions WHERE target_ip=? AND "
                      "ended IS NULL AND close_requested>=?", (target, now - CLOSE_WINDOW))]
    return {"open": len(still_open), "close": wanted}


@app.post("/sessions/{session_id}/close", dependencies=[Depends(check_key)])
def close_session(session_id: int):
    now = time.time()
    with closing(db()) as con, con:
        row = con.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Session not found")
        if session_state(row, now) != "active":
            raise HTTPException(409, "This session is not open now")
        con.execute("UPDATE sessions SET close_requested=? WHERE id=?", (now, session_id))
    return {"id": session_id, "closing": True}


def session_state(row, now):
    if row["ended"] is not None:
        return "closed"
    # no news from the agent: do not claim that the session is still open
    return "active" if now - row["last_seen"] <= ONLINE_AFTER else "unknown"


@app.get("/sessions", dependencies=[Depends(check_key)])
def get_sessions(limit: int = 200):
    now = time.time()
    with closing(db()) as con:
        # open ones are always included, however old they are
        rows = con.execute("SELECT * FROM sessions WHERE ended IS NULL OR id IN "
                           "(SELECT id FROM sessions ORDER BY id DESC LIMIT ?) "
                           "ORDER BY id DESC", (min(max(limit, 1), 1000),)).fetchall()
        opened = con.execute("SELECT COUNT(*) FROM sessions WHERE started>=?",
                             (now - 86400,)).fetchone()[0]
    return {"now": now, "opened_24h": opened,
            "sessions": [dict(r, state=session_state(r, now),
                              closing=r["ended"] is None and bool(r["close_requested"])
                              and now - r["close_requested"] <= CLOSE_WINDOW)
                         for r in rows]}


# ---------- Dashboard data (read only, calculated from the database) ----------
HOSTS = {"192.168.50.20": ("Ubuntu target", "Linux", "SSH logins and sessions, network flows, firewall"),
         "192.168.50.30": ("Windows 10", "Windows", "SSH logins and sessions, Windows network / RDP logins, firewall"),
         "192.168.50.40": ("N+ VM", "Linux", "SSH logins and sessions, network flows (standby sensor), firewall")}
AGENT_SEEN, SENSOR_SEEN = {}, {}  # ip -> last contact, since this server started
ONLINE_AFTER = 20   # an agent polls every 3 s; silent longer than this = offline
RANGES = {1: 12, 24: 24, 168: 28}  # chart hours -> number of points
MITRE = {"Brute Force": ("T1110", "Credential Access"),
         "Port Scan": ("T1046", "Discovery")}


def responses(con):
    """Newest block/unblock for every attacker -> target, and whether it is blocked."""
    rows = con.execute("SELECT * FROM actions WHERE id IN "
                       "(SELECT MAX(id) FROM actions GROUP BY source_ip, target_ip)")
    found = []
    for r in rows.fetchall():
        item = dict(r)
        # a pending or failed action leaves the state before it
        done = con.execute(
            "SELECT action FROM actions WHERE source_ip=? AND target_ip=? "
            "AND status='done' ORDER BY id DESC LIMIT 1",
            (r["source_ip"], r["target_ip"])).fetchone()
        item["blocked"] = bool(done) and done["action"] == "block"
        found.append(item)
    return found


def counts(con, sql, args=()):
    return [[r[0], r[1]] for r in con.execute(sql, args)]


def agents(con, now):
    result = []
    for ip, (name, system, collects) in HOSTS.items():
        seen, sensor = AGENT_SEEN.get(ip), SENSOR_SEEN.get(ip)
        logins = con.execute(
            "SELECT COUNT(*), MAX(ts), SUM(ts>=?) FROM events WHERE target_ip=?",
            (now - 86400, ip)).fetchone()
        result.append({
            "ip": ip, "name": name, "os": system, "collects": collects,
            "online": seen is not None and now - seen <= ONLINE_AFTER,
            "last_seen": seen, "last_flows": sensor, "events_total": logins[0],
            "last_event": logins[1], "events_24h": logins[2] or 0,
            "alerts_total": con.execute(
                "SELECT COUNT(*) FROM alerts WHERE target_ip=?", (ip,)).fetchone()[0]})
    return result


@app.get("/overview", dependencies=[Depends(check_key)])
def overview(hours: int = 24):
    if hours not in RANGES:
        raise HTTPException(400, "hours must be 1, 24 or 168")
    now = time.time()
    points = RANGES[hours]
    size = hours * 3600 // points
    # fixed bucket borders, so the chart does not move on every refresh
    since = (int(now) // size + 1) * size - hours * 3600
    with closing(db()) as con:
        def one(sql, *args):
            return con.execute(sql, args).fetchone()[0]

        series = [{"t": since + i * size, "events": 0, "alerts": 0} for i in range(points)]
        for table in ("events", "alerts"):
            for row in con.execute(f"SELECT ts FROM {table} WHERE ts>=?", (since,)):
                series[min(int((row["ts"] - since) / size), points - 1)][table] += 1
        pairs = responses(con)
        return {
            "now": now,
            "totals": {
                "events": one("SELECT COUNT(*) FROM events"),
                "events_24h": one("SELECT COUNT(*) FROM events WHERE ts>=?", now - 86400),
                "alerts": one("SELECT COUNT(*) FROM alerts"),
                "alerts_24h": one("SELECT COUNT(*) FROM alerts WHERE ts>=?", now - 86400),
                "open": one("SELECT COUNT(*) FROM alerts WHERE status='open'"),
                "investigating": one(
                    "SELECT COUNT(*) FROM alerts WHERE status='investigating'"),
                "open_high": one("SELECT COUNT(*) FROM alerts "
                                 "WHERE status='open' AND severity='High'"),
                "flows": one("SELECT COUNT(*) FROM flows"),
                "blocked": sum(p["blocked"] for p in pairs),
                "ssh_active": one("SELECT COUNT(*) FROM sessions WHERE ended IS NULL "
                                  "AND last_seen>=?", now - ONLINE_AFTER)},
            "alert_groups": {  # over all alerts, for the counters of the alert page
                "severity": counts(con, "SELECT severity, COUNT(*) FROM alerts GROUP BY 1")},
            "series": series,
            "range": {  # everything below is inside the chosen chart range
                "severity": counts(con, "SELECT severity, COUNT(*) FROM alerts "
                                        "WHERE ts>=? GROUP BY 1 ORDER BY 1", (since,)),
                "types": counts(con, "SELECT attack_type, COUNT(*) FROM alerts "
                                     "WHERE ts>=? GROUP BY 1 ORDER BY 2 DESC", (since,)),
                "attackers": counts(con, "SELECT source_ip, COUNT(*) FROM alerts "
                                         "WHERE ts>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 5",
                                    (since,)),
                "targets": counts(con, "SELECT target_ip, COUNT(*) FROM alerts "
                                       "WHERE ts>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 5",
                                  (since,)),
                "event_types": counts(con, "SELECT event_type, COUNT(*) FROM events "
                                           "WHERE ts>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 5",
                                      (since,))},
            "responses": pairs,
            "agents": agents(con, now),
            "mitre": MITRE}


@app.get("/alerts/{alert_id}", dependencies=[Depends(check_key)])
def alert_details(alert_id: int):
    with closing(db()) as con:
        alert = con.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if alert is None:
            raise HTTPException(404, "Alert not found")
        pair = (alert["source_ip"], alert["target_ip"])
        # older alerts have no first_seen; the margin covers small clock differences
        begin = (alert["first_seen"] or alert["last_seen"] - 60) - 15
        end = alert["last_seen"] + 15
        where = "source_ip=? AND target_ip=? AND ts BETWEEN ? AND ?"
        events = [dict(r) for r in con.execute(
            f"SELECT * FROM events WHERE {where} ORDER BY id DESC LIMIT 20",
            (*pair, begin, end))]
        failed_count, success_count = (
            con.execute(f"SELECT COUNT(*) FROM events WHERE {where} AND event_type {test}",
                        (*pair, begin, end)).fetchone()[0]
            for test in ("IN ('ssh_failed','windows_failed')",
                         "IN ('ssh_success','windows_success')"))
        where = "src_ip=? AND dest_ip=? AND start_ts BETWEEN ? AND ?"
        flows = [dict(r) for r in con.execute(
            f"SELECT * FROM flows WHERE {where} ORDER BY start_ts DESC LIMIT 20",
            (*pair, begin, end))]
        flow_count, ports = con.execute(
            "SELECT COUNT(*), COUNT(DISTINCT proto || ':' || dest_port) "
            f"FROM flows WHERE {where}", (*pair, begin, end)).fetchone()
        history = [dict(r) for r in con.execute(
            "SELECT * FROM alert_log WHERE alert_id=? ORDER BY id", (alert_id,))]
        # block/unblock belongs to attacker -> target, whichever alert it came from
        actions = [dict(r) for r in con.execute(
            "SELECT * FROM actions WHERE source_ip=? AND target_ip=? "
            "ORDER BY id DESC LIMIT 20", pair)]
    return {"alert": dict(alert), "events": events, "failed_count": failed_count,
            "success_count": success_count,
            "flows": flows, "flow_count": flow_count, "flow_ports": ports,
            "history": history, "actions": actions,
            "protected": alert["source_ip"] in PROTECTED}


@app.get("/network", dependencies=[Depends(check_key)])
def network():
    """Summary of the stored flow records (the newest MAX_FLOWS)."""
    with closing(db()) as con:
        stored, size = con.execute(
            "SELECT COUNT(*), COALESCE(SUM(bytes),0) FROM flows").fetchone()
        return {"stored": stored, "limit": MAX_FLOWS, "bytes": size,
                "protocols": counts(con, "SELECT proto, COUNT(*) FROM flows "
                                         "GROUP BY 1 ORDER BY 2 DESC LIMIT 5"),
                "apps": counts(con, "SELECT app_proto, COUNT(*) FROM flows "
                                    "WHERE app_proto NOT IN ('', 'failed') "
                                    "GROUP BY 1 ORDER BY 2 DESC LIMIT 5"),
                "sources": counts(con, "SELECT src_ip, COUNT(*) FROM flows "
                                       "GROUP BY 1 ORDER BY 2 DESC LIMIT 5")}
