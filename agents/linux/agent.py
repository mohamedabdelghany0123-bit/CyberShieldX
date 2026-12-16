"""Runs on the Linux targets: sends SSH logins (failed and successful) to the backend."""
import ipaddress
import json
import os
import re
import signal
import subprocess
import threading
import time
import urllib.request

SERVER = "http://192.168.72.1:8000"
BACKEND = SERVER + "/events"
TARGET_IP = os.getenv("TARGET_IP", "192.168.50.20")
LAB = ipaddress.ip_network("192.168.50.0/24")
NEVER_BLOCK = {"192.168.50.1", TARGET_IP}
API_KEY = os.environ["API_KEY"]

# anchored at the start so a crafted username cannot fake the source IP
PATTERN = re.compile(
    r"^Failed password for (?:invalid user )?(.*) from (\d+\.\d+\.\d+\.\d+) port \d+ ssh2$")
ACCEPTED = re.compile(
    r"^Accepted \S+ for (.*) from (\d+\.\d+\.\d+\.\d+) port \d+ ssh2(?::.*)?$")


# ---------- open SSH sessions ----------
SESSION_LINE = re.compile(
    r"^Accepted \S+ for (.*) from (\d+\.\d+\.\d+\.\d+) port (\d+) ssh2(?::.*)?$")


class Sessions:
    """Who is logged in over SSH. The login line says who it is, and the list of
    open connections says whether it is still there (a logout line is not reliable)."""

    def __init__(self):
        self.known = {}  # (source ip, source port) -> [user, login time, not sent yet]
        self.lock = threading.Lock()

    def login(self, line, when, new=True):
        m = SESSION_LINE.match(line.strip())
        if not m:
            return
        key, entry = (m.group(2), int(m.group(3))), [m.group(1), when, new]
        with self.lock:
            if new:
                self.known[key] = entry
            else:  # history must not replace a login that was just seen
                self.known.setdefault(key, entry)

    def report(self, live, now):
        """Open sessions, plus new ones that may already be closed (a short session
        must appear once). Returns the list and the keys to confirm after sending."""
        found, sent = [], []
        with self.lock:
            for key, (user, when, new) in list(self.known.items()):
                if key in live or new:
                    found.append({"source_ip": key[0], "source_port": key[1],
                                  "username": user, "age": max(now - when, 0)})
                    sent.append((key, when))
                else:
                    del self.known[key]
        return found, sent

    def confirm(self, sent):
        with self.lock:
            for key, when in sent:
                if key in self.known and self.known[key][1] == when:
                    self.known[key][2] = False


def parse_connections(text):
    """Output of ss: the last column is the other side of each connection."""
    live = set()
    for line in text.splitlines():
        parts = line.split()
        if parts:
            ip, _, port = parts[-1].rpartition(":")
            ip = ip.strip("[]").replace("::ffff:", "")
            if port.isdigit():
                live.add((ip, int(port)))
    return live


def open_connections():
    done = subprocess.run(["ss", "-Htn", "state", "established", "( sport = :22 )"],
                          capture_output=True, text=True, timeout=5, check=True)
    return parse_connections(done.stdout)


def find_pids(text, ip, port):
    """Processes that hold one connection, from `ss -p` output (peer = ip:port)."""
    pids = set()
    for line in text.splitlines():
        if f"{ip}:{port}" in line.split() and "pid=" in line:
            pids.update(int(p) for p in re.findall(r"pid=(\d+)", line))
    return pids


def close_session(ip, port):
    """Ends one SSH connection by stopping the sshd processes that serve it."""
    # any lab address (including your own PC), but never the host itself
    if not (ipaddress.ip_address(ip) in LAB and str(ip) != TARGET_IP):
        return
    done = subprocess.run(["ss", "-Htnp", "state", "established", "( sport = :22 )"],
                          capture_output=True, text=True, timeout=5, check=True)
    for pid in find_pids(done.stdout, ip, port):
        try:
            with open(f"/proc/{pid}/comm") as f:
                name = f.read().strip()
            if name.startswith("sshd"):  # never anything else
                os.kill(pid, signal.SIGTERM)
        except OSError:
            continue
    print(f"Closed SSH session {ip}:{port}", flush=True)


def load_history(sessions):
    """Logins since boot, for sessions that were open before the agent started."""
    done = subprocess.run(["journalctl", "-u", "ssh", "-b", "-o", "json", "--no-pager"],
                          capture_output=True, text=True, timeout=30)
    for line in done.stdout.splitlines():
        try:
            entry = json.loads(line)
            sessions.login(entry["MESSAGE"], int(entry["__REALTIME_TIMESTAMP"]) / 1e6,
                           new=False)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue


def session_loop(sessions):
    last_error = ""
    while True:
        try:
            found, sent = sessions.report(open_connections(), time.time())
            reply = call(SERVER + "/sessions", {"target_ip": TARGET_IP, "sessions": found})
            sessions.confirm(sent)
            for item in reply.get("close", []):
                close_session(item["source_ip"], int(item["source_port"]))
            last_error = ""
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            if str(err) != last_error:  # not every 3 seconds
                last_error = str(err)
                print("Session report failed:", err, flush=True)
        time.sleep(3)


def parse(line):
    for pattern, kind in ((PATTERN, "ssh_failed"), (ACCEPTED, "ssh_success")):
        m = pattern.match(line.strip())
        if m:
            return {"source_ip": m.group(2), "target_ip": TARGET_IP,
                    "event_type": kind, "username": m.group(1)}
    return None


def send(event):
    req = urllib.request.Request(
        BACKEND, data=json.dumps(event).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=5) as res:
        print(event["source_ip"], res.read().decode(), flush=True)


def call(url, data=None):
    req = urllib.request.Request(
        url, data=None if data is None else json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=5) as res:
        return json.loads(res.read())


def firewall(action, ip):
    """Add or remove a DROP rule. Only lab addresses are accepted."""
    try:
        address = ipaddress.ip_address(ip)
        if address not in LAB or str(address) in NEVER_BLOCK:
            print("Refused to touch", ip, flush=True)
            return False

        def iptables(flag):
            return subprocess.run(
                ["iptables", flag, "INPUT", "-s", str(address), "-j", "DROP"],
                capture_output=True).returncode

        exists = iptables("-C") == 0
        if action == "block":
            return exists or iptables("-I") == 0
        if action == "unblock":
            return not exists or iptables("-D") == 0
        return False
    except (ValueError, OSError) as err:
        print("Firewall error:", err, flush=True)
        return False


def check_actions():
    for item in call(SERVER + "/actions/pending?target_ip=" + TARGET_IP):
        ok = firewall(item["action"], item["source_ip"])
        print(item["action"], item["source_ip"], "done" if ok else "FAILED", flush=True)
        call(f"{SERVER}/actions/{item['id']}/result",
             {"status": "done" if ok else "failed"})


def restore_blocks():
    """The dashboard says who is blocked; put back any rule that is missing
    (iptables rules disappear when the machine restarts)."""
    for ip in call(SERVER + "/actions/blocked?target_ip=" + TARGET_IP):
        before = firewall_has(ip)
        if before is False and firewall("block", ip):
            print("Restored the block of", ip, flush=True)


def firewall_has(ip):
    try:
        return subprocess.run(["iptables", "-C", "INPUT", "-s", str(ipaddress.ip_address(ip)),
                               "-j", "DROP"], capture_output=True).returncode == 0
    except (ValueError, OSError):
        return None


def action_loop():
    last_restore = 0
    while True:
        try:
            check_actions()
            if time.time() - last_restore >= 30:  # also right after the agent starts
                restore_blocks()
                last_restore = time.time()
        except (OSError, ValueError) as err:
            print("Action check failed:", err, flush=True)
        time.sleep(3)


EVE = "/var/log/suricata/eve.json"


def parse_flow(line):
    try:
        e = json.loads(line)
        if e.get("event_type") != "flow":
            return None
        f = e.get("flow", {})
        tcp = e.get("tcp", {})
        return {"ts": e["timestamp"], "start": f.get("start", e["timestamp"]),
                "sensor_ip": TARGET_IP,
                "src_ip": e["src_ip"], "src_port": e.get("src_port", 0),
                "dest_ip": e["dest_ip"], "dest_port": e.get("dest_port", 0),
                "proto": e["proto"], "app_proto": e.get("app_proto", ""),
                "pkts": f.get("pkts_toserver", 0) + f.get("pkts_toclient", 0),
                "bytes": f.get("bytes_toserver", 0) + f.get("bytes_toclient", 0),
                "alerted": f.get("alerted", False),
                # details used as input for the AI model
                "end": f.get("end", ""),
                "pkts_toserver": f.get("pkts_toserver", 0),
                "pkts_toclient": f.get("pkts_toclient", 0),
                "bytes_toserver": f.get("bytes_toserver", 0),
                "bytes_toclient": f.get("bytes_toclient", 0),
                "state": f.get("state", ""), "reason": f.get("reason", ""),
                "tcp_flags_ts": tcp.get("tcp_flags_ts", ""),
                "tcp_flags_tc": tcp.get("tcp_flags_tc", "")}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


class Tail:
    """Returns new complete lines of a file and survives log rotation."""
    def __init__(self, path):
        self.path, self.file, self.part, self.first = path, None, "", True

    def read(self, limit=200):
        lines = []
        try:
            info = os.stat(self.path)
            if self.file is None:
                self.file = open(self.path, errors="replace")
                if self.first:  # skip old records only when the agent starts
                    self.file.seek(0, os.SEEK_END)
            while len(lines) < limit:
                chunk = self.file.readline()
                if not chunk:
                    now = os.fstat(self.file.fileno())
                    if now.st_ino != info.st_ino or info.st_size < self.file.tell():
                        self.file.close()
                        self.file, self.part = None, ""
                    break
                self.part += chunk
                if self.part.endswith("\n"):
                    lines.append(self.part)
                    self.part = ""
        except FileNotFoundError:
            self.file = None  # no Suricata here, or the log is being rotated
        self.first = False
        return lines


def flow_loop():
    tail, batch = Tail(EVE), []
    while True:
        more = False
        try:
            if not batch:
                lines = tail.read()
                more = len(lines) == 200
                batch = [f for f in map(parse_flow, lines) if f]
            if batch:
                call(SERVER + "/flows", batch)
                print("Sent", len(batch), "flows", flush=True)
                batch = []
        except (OSError, ValueError) as err:
            more = False
            print("Flow send failed:", err, flush=True)
        if not more:
            time.sleep(3)


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run the agent with sudo (needed for the firewall)")
    threading.Thread(target=action_loop, daemon=True).start()
    threading.Thread(target=flow_loop, daemon=True).start()
    proc = subprocess.Popen(
        ["journalctl", "-u", "ssh", "-f", "-n", "0", "-o", "cat"],
        stdout=subprocess.PIPE, text=True)
    sessions = Sessions()
    try:
        load_history(sessions)
    except (OSError, subprocess.SubprocessError) as err:
        print("Could not read older logins:", err, flush=True)
    threading.Thread(target=session_loop, args=(sessions,), daemon=True).start()
    print("Agent is watching SSH logs...", flush=True)
    for line in proc.stdout:
        sessions.login(line, time.time())
        event = parse(line)
        if event:
            try:
                send(event)
            except OSError as err:
                print("Send failed:", err, flush=True)


if __name__ == "__main__":
    main()
