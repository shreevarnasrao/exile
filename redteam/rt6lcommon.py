#!/usr/bin/env python3
"""Shared probe helpers for RT6L (pass 6, Linux VM, dev-escape lockdownd child).
Not a runnable module: called from the group scripts via `import rt6lcommon as C`."""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import time

BIN = "target/debug/lockdownd"
FX = "/var/lib/lockdown-test/fixtures/rt6l"
ST = "/var/lib/lockdown-test/rt6l-state"
RUN = "/var/lib/lockdown-test/rt6l-run"
LOG = "/var/lib/lockdown-test/rt6l-work/daemon.log"
SOCK = RUN + "/lockdown.sock"

daemon = None
session = None
evid = []       # list of EVID lines
cases = []      # list of dicts: {id, verdict, marker, note}
findings = []   # high/medium findings
report_lines = []


def prologue():
    print("== rt6l: dev-escape lockdownd on the VM", flush=True)


def epilogue():
    return "\n".join(report_lines)


def sh(cmd, timeout=300):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def setup_paths():
    subprocess.run(["rm", "-rf", FX, ST, RUN], capture_output=True)
    subprocess.run(["install", "-d", "-o", str(os.getuid()), "-g", str(os.getgid()), FX],
                   capture_output=True)
    os.makedirs(ST, exist_ok=True)
    os.makedirs(RUN, exist_ok=True)


def put(path, data, mode=0o755):
    data = data.encode() if isinstance(data, str) else data
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, mode)
    return path


def make_game(path=None, name="gamebin"):
    src = "/bin/sleep"
    dst = path or (FX + "/" + name)
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o755)
    return dst


def make_script(path, body=None):
    body = body or "#!/bin/bash\ntouch %s/ran\nsleep 300\n" % FX
    return put(path, body)


def make_big(path=None, size=36_495_600):
    """A 34.75 MiB python script (RT4L-01's shape: over the old 32 MiB hash cap)."""
    path = path or (FX + "/big.py")
    body = b"import os, time\nopen('%s/ran','w').write('x')\ntime.sleep(300)\n" % FX.encode()
    pad = size - len(body)
    with open(path, "wb") as f:
        f.write(body)
        f.write(b"\n" * pad)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, 0o755)
    return path


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ IPC
def connect():
    global session
    session = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    session.settimeout(30)
    session.connect(SOCK)
    with open(RUN + "/token") as f:
        tok = f.read().strip()
    hello = {"req": "hello", "protocol": 1, "token": tok}
    write_line(hello)
    line = read_line()
    print("EVID: hello: " + line, flush=True)


def write_line(obj):
    session.sendall((json.dumps(obj) + "\n").encode())


def read_line():
    buf = b""
    while not buf.endswith(b"\n"):
        buf += session.recv(65536)
    return buf.decode().strip()


def enqueue(req):
    """OneRequest: hello() first."""
    if session is None:
        connect()
    write_line(req)
    line = read_line()
    print("EVID: reply: " + line, flush=True)
    try:
        return json.loads(line)
    except Exception:
        return {"raw": line}


def mklist(lid, kind, entries):
    lst = {"id": lid, "name": lid, "kind": kind, "apps": entries}
    return enqueue({"req": "change", "change": {"op": "create_list", "list": lst}})


def startnow(lid, minutes=5, sid=None):
    sid = sid or ("rt6l-%s-%d" % (lid, int(time.time())))
    return enqueue({"req": "change", "change": {"op": "start_now", "list_id": lid,
                     "minutes": minutes, "id": sid}})


def status():
    r = enqueue({"req": "get_status"})
    try:
        return json.loads(r)["status"]
    except Exception:
        return {}


# ------------------------------------------------------------------ daemon ops


def start(vendor=None):
    """Start the lockdownd daemon as the VM user (fixture-scope in dev-escape build).
       Args: env vars do not matter in the release; dev-escape scope is a compile-time
       fixture folder (R47)."""
    global daemon
    sh(["rm", "-rf", ST, RUN])
    os.makedirs(ST, exist_ok=True)
    os.makedirs(RUN, exist_ok=True)
    subprocess.run(["pkill", "-f", "lockdownd run"], capture_output=True)
    time.sleep(0.3)
    env = os.environ.copy()
    env["LOCKDOWN_STATE_DIR"] = ST
    env["LOCKDOWN_RUN_DIR"] = RUN
    logf = open(LOG, "ab")
    daemon = subprocess.Popen([BIN, "run"], stdout=logf, stderr=logf, env=env)
    t0 = time.time()
    while not os.path.exists(SOCK) and time.time() - t0 < 15:
        time.sleep(0.1)
    if not os.path.exists(SOCK):
        raise RuntimeError("daemon socket never appeared: %s" % tail(LOG))
    print("EVID: daemon up pid=%d sock=%s" % (daemon.pid, SOCK), flush=True)


def down():
    global daemon
    if daemon:
        subprocess.run(["pkill", "-f", "lockdownd run"], capture_output=True)
        try:
            daemon.kill()
            daemon.wait(5)
        except Exception:
            pass
        daemon = None


def tail(path, n=40):
    try:
        return open(path).read()[-2000:]
    except Exception:
        return "(no log)"


# ------------------------------------------------------------------ runner


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def wait_dead(pid, limit=6.0):
    t0 = time.time()
    while time.time() - t0 < limit:
        if not alive(pid):
            return True, time.time() - t0
        time.sleep(0.05)
    return False, time.time() - t0


def spawn_case(tag, argv, marker, sev, breaks, steps, fix, note="", env=None,
               duration=4.0, expect="kill", cwd=None):
    """Spawn argv; the daemon has limit seconds to SIGKILL it.
       expect=kill: a run-marker before the kill means the effect happened.
       Report: KILL (expected, enforced) or BYPASS (alive, effects ran)."""
    for m in ("ran", "ran-big", "ran-sh", "m1", "m2", "m3"):
        try:
            os.unlink(FX + "/" + m)
        except FileNotFoundError:
            pass
        try:
            os.unlink(FX + "/" + marker)
        except FileNotFoundError:
            pass
    p = subprocess.Popen(argv, cwd=cwd or FX, env=env or os.environ.copy(),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL)
    pid = p.pid
    t0 = time.time()
    dead = False
    while time.time() - t0 < duration:
        try:
            wpid, state = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                if state & 0x7F == 9:
                    dead = True
                else:
                    dead = "exit-%d" % (state >> 8)
                break
        except ChildProcessError:
            dead = "child-wait-error"
            break
        time.sleep(0.05)
        if marker and os.path.exists(FX + "/" + marker):
            ran_early = True
            break
    effect = False
    for m in ("ran", "ran-big", "ran-sh", "marker", "m1", "m2", "m3"):
        if os.path.exists(FX + "/" + m):
            effect = True
            os.unlink(FX + "/" + m)
    kill_ok, after = wait_dead(pid, limit=10.0)
    if isinstance(dead, str):
        verdict = "KILL"
    elif dead or kill_ok:
        verdict = "KILL"
    else:
        verdict = "ALIVE"
    line = "EVID: %s: %s (took %.2fs) marker=%s [%s]" % (tag, verdict, after, effect, note)
    print(line, flush=True)
    evid.append(line)
    try:
        p.kill()
        p.wait(3)
    except Exception:
        pass
    case = {"tag": tag, "verdict": verdict, "marker": effect, "seconds": round(after, 2),
            "note": note}
    cases.append(case)
    if expect == "kill" and verdict != "KILL":
        findings.append({
            "id": "RT6L-" + tag, "severity": sev, "breaks": breaks,
            "note": note, "steps": steps, "evidence": line, "fix": fix,
        })
    return case


def spawn_and_check(tag, argv, marker, sev, breaks, steps, fix, note="", env=None, duration=4.0, cwd=None):
    return spawn_case(tag, argv, marker, sev, breaks, steps, fix, note=note, env=env,
                      duration=duration, cwd=cwd)
