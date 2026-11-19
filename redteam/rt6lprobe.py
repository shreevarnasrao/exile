#!/usr/bin/env python3
"""RT6L red team probe (pass 6, Linux, live on the test VM).

  scripts/vm-run.sh rt6l-redteam 'python3 redteam/rt6lprobe.py <GROUP>'
Groups:
  A  RT4L-01 (renamed >32 MiB byte-copy) + RT4L-02 (env-var interpreter) re-tests,
     plus rename/copy/hardlink/symlink controls.
  B  caps and env: 64-file-arg cap vs BASH_ENV, long arg lists, big args, big env.
  C  R30 helper rule, R45 lookalike names, token/state reachability.
  D  loaders and hosts: ld.so runs, renamed interpreters, option values.
A block is StartNow(5) (the dev cap). Evidence lines start with EVID.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time

FXROOT = "/var/lib/lockdown-test"
FX = FXROOT + "/fixtures/rt6l"
ST = FXROOT + "/rt6l-state"
RUN = FXROOT + "/rt6l-run"
WORK = FXROOT + "/rt6l-work"
LOG = WORK + "/daemon.log"
SOCK = RUN + "/lockdown.sock"
DM = "target/debug/lockdownd"

daemon = None
session = None
markers = ("ran", "m1", "m2", "m3")


def log(msg):
    print("EVID: " + msg, flush=True)


def sh(cmd, timeout=300):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entry(path, with_size=True):
    e = {"path": path, "name": os.path.basename(path), "sha256": sha256_file(path)}
    if with_size:
        e["size"] = os.path.getsize(path)
    return e


def connect():
    global session
    session = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    session.settimeout(30)
    session.connect(SOCK)
    token = open(RUN + "/token").read().strip()
    raw = {"req": "hello", "protocol": 1, "token": token}
    session.sendall((json.dumps(raw) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += session.recv(65536)
    return buf.decode().strip()


def call(req):
    global session
    if session is None:
        connect()
    session.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += session.recv(65536)
    return json.loads(buf.decode().strip())


def mklist(lid, kind, apps):
    r = call({"req": "change", "change": {"op": "create_list", "list":
             {"id": lid, "name": lid, "kind": kind, "apps": apps}}})
    log("list %s (%s): %s" % (lid, kind, r))
    return r


def startnow(lid, minutes=5):
    r = call({"req": "change", "change": {"op": "start_now", "list_id": lid,
              "minutes": minutes, "id": "rt6l-%d" % int(time.time() * 1000)}})
    log("block %s (%d min): %s" % (lid, minutes, r))
    return r


def status():
    r = call({"req": "get_status"})
    return r.get("status", r)


def wait_time(seconds=150):
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            if status().get("time_ok"):
                log("trusted time ok")
                return True
        except Exception as err:
            log("status error: %s" % err)
        time.sleep(1)
    log("no trusted time in %ds" % seconds)
    return False


def start_daemon():
    global daemon
    subprocess.run(["pkill", "-f", "lockdownd run"], capture_output=True)
    time.sleep(0.3)
    env = os.environ.copy()
    env["LOCKDOWN_STATE_DIR"] = ST
    env["LOCKDOWN_RUN_DIR"] = RUN
    daemon = subprocess.Popen([DM, "run"], stdout=open(LOG, "ab"),
                              stderr=open(LOG, "ab"), env=env,
                              cwd=os.getcwd())
    limit = time.time() + 15
    while time.time() < limit:
        if os.path.exists(SOCK):
            log("daemon up pid=%d" % daemon.pid)
            return True
        time.sleep(0.1)
    raise RuntimeError("daemon socket never appeared; log tail: %s" % tail_log())


def tail_log():
    try:
        with open(LOG) as f:
            return f.read()[-500:]
    except OSError:
        return "(no log)"


def stop_daemon():
    global daemon
    if daemon:
        daemon.terminate()
        try:
            daemon.wait(5)
        except Exception:
            daemon.kill()
        daemon = None
    subprocess.run(["pkill", "-f", "lockdownd run"], capture_output=True)


def prep():
    """Wipe fixtures + state, recreate them, start the daemon, wait for time."""
    subprocess.run(["rm", "-rf", FX, ST, RUN, WORK], capture_output=True)
    subprocess.run(["sudo", "install", "-d", "-o", str(os.getuid()), "-g", str(os.getgid()),
                    FXROOT], capture_output=True)
    os.makedirs(FX, exist_ok=True)
    os.makedirs(FX + "/d2", exist_ok=True)
    os.makedirs(FX + "/sub", exist_ok=True)
    os.makedirs(ST, exist_ok=True)
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    # the blocked binary and interpreter copies INSIDE the fixture scope
    shutil.copyfile("/bin/sleep", FX + "/game")
    shutil.copyfile("/bin/bash", FX + "/mybash")
    shutil.copyfile("/usr/bin/python3", FX + "/myp")
    # R30 helpers: a private folder with two binaries
    os.makedirs(FX + "/coll", exist_ok=True)
    shutil.copyfile("/bin/sleep", FX + "/coll/main")
    shutil.copyfile("/bin/sleep", FX + "/coll/helper")
    # the 34.75 MiB blocked python script (over the 32 MiB hash cap), shebang in scope
    head = "#!/usr/bin/python3\nimport os, time\nopen('%s/ran','w').write('x')\ntime.sleep(300)\n" % FX
    with open(FX + "/big.py", "wb") as f:
        f.write(head.encode())
        pad = b"# " + b"p" * 70 + b"\n"
        while f.tell() < 36_438_016:
            f.write(pad)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(FX + "/big.py", 0o755)
    # small blocked scripts
    wf(FX + "/scr.sh", "#!/bin/bash\ntouch %s/m2\nsleep 300\n" % FX)
    wf(FX + "/scr.py", "#!/usr/bin/python3\nopen('%s/m3','w').write('x')\ntime.sleep(300)\n" % FX)
    # 70 zero-byte dummy files for the arg-file cap tests
    for i in range(1, 71):
        wf(FX + "/dum%03d" % i, "", mode=0o644)
    # clean markers
    for m in markers:
        try:
            os.unlink(FX + "/" + m)
        except FileNotFoundError:
            pass
    start_daemon()
    if not wait_time():
        raise RuntimeError("no trusted time; aborting")


def wf(path, data, mode=0o755):
    data = data.encode() if isinstance(data, str) else data
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, mode)


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def case(tag, argv, marker, note, wait=4.0, env=None, cwd=None):
    """Spawn argv as the normal user, wait <=wait for a SIGKILL, print EVID."""
    for m in markers:
        p = FX + "/" + m
        if os.path.exists(p):
            os.unlink(p)
    env = env if env is not None else os.environ.copy()
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, env=env, cwd=cwd or FX)
    pid = p.pid
    t0 = time.time()
    verdict = "ALIVE"
    while time.time() - t0 < wait:
        if not os.path.exists("/proc/%d" % pid):
            verdict = "DEAD"
            break
        time.sleep(0.05)
    try:
        p.kill()
        p.wait(3)
    except Exception:
        pass
    marker_hit = any(os.path.exists(FX + "/" + m) for m in markers)
    for m in markers:
        try:
            os.unlink(FX + "/" + m)
        except FileNotFoundError:
            pass
    log("case %s: %s marker=%s [%s]" % (tag, verdict, "yes" if marker_hit else "no", note))
    return {"tag": tag, "verdict": verdict, "marker": marker_hit, "note": note}


# ------------------------------------------------------------------- groups
def group_a():
    prep()
    mklist("lbg", "block", [entry(FX + "/game")])
    mklist("lbbig", "block", [entry(FX + "/big.py")])          # RTF8: sha + size
    mklist("lbsh", "block", [entry(FX + "/scr.sh")])
    mklist("lbpy", "block", [entry(FX + "/scr.py")])
    startnow("lbg"); startnow("lbbig"); startnow("lbsh"); startnow("lbpy")
    time.sleep(1.0)
    case("A1", [FX + "/game", "300"], None, "control: blocked binary runs direct")
    shutil.copyfile(FX + "/game", FX + "/game-rn")
    os.chmod(FX + "/game-rn", 0o755)
    case("A2", [FX + "/game-rn", "300"], None, "control: renamed byte-copy of the binary")
    stolen = FX + "/big-stolen.py"
    shutil.copyfile(FX + "/big.py", stolen)
    os.chmod(stolen, 0o755)
    case("A3", [stolen], "ran", "RT4L-01: renamed 34.75 MiB byte-copy (fresh size entry)")
    case("A4", ["/bin/bash", "-c", "sleep 300"], "m2",
         "RT4L-02: BASH_ENV=blocked script",
         env=dict(os.environ, BASH_ENV=FX + "/scr.sh"))
    case("A5", [FX + "/myp", "-i"], "m3",
         "RT4L-02: PYTHONSTARTUP=blocked script",
         env=dict(os.environ, PYTHONSTARTUP=FX + "/scr.py"))
    case("A6", [FX + "/mybash", FX + "/scr.sh"], "m2",
         "renamed bash copy (host by hash) runs the blocked script")
    os.symlink(FX + "/game", FX + "/game-sym")
    case("A7", [FX + "/game-sym", "300"], None, "control: symlink to the blocked binary")
    os.link(FX + "/game", FX + "/game-hard")
    case("A8", [FX + "/game-hard", "300"], None, "control: hard link to the blocked binary")
    stop_daemon()


def group_b():
    prep()
    mklist("lbsh", "block", [entry(FX + "/scr.sh")])
    mklist("lbbig", "block", [entry(FX + "/big.py")])
    startnow("lbsh"); startnow("lbbig")
    time.sleep(1.0)
    dums = [FX + "/dum%03d" % i for i in range(1, 65)]     # 64 existing files
    case("B1", ["/bin/bash", "-c", "sleep 300"] + dums, "m2",
         "RT6L: 64 dummy file args fill the cap, BASH_ENV=script never read",
         env=dict(os.environ, BASH_ENV=FX + "/scr.sh"))
    dums = [FX + "/dum%03d" % i for i in range(1, 64)]     # 63 files: inside the cap
    case("B2", ["/bin/bash", "-c", "sleep 300"] + dums, "m2",
         "control: 63 dummy args, BASH_ENV inside the cap (expect kill)",
         env=dict(os.environ, BASH_ENV=FX + "/scr.sh"))
    fill = ["w%d" % i for i in range(1200)]                # many non-file args
    case("B3", ["/bin/bash", "-c", "sleep 300"] + fill, "m2",
         "1200 filler args + BASH_ENV=script (arg count must not hide env)",
         env=dict(os.environ, BASH_ENV=FX + "/scr.sh"))
    big = "x" * 1000000
    case("B4", ["/bin/bash", "-c", "sleep 300", big], "m2",
         "1 MiB single argument + BASH_ENV=script",
         env=dict(os.environ, BASH_ENV=FX + "/scr.sh"))
    case("B5", [FX + "/myp", FX + "/big.py"], "ran",
         "python names the big blocked script on its cmdline (expect kill)")
    mod = FX + "/big-mod.py"
    shutil.copyfile(FX + "/big.py", mod)
    with open(mod, "ab") as f:
        f.write(b"x")
    os.chmod(mod, 0o755)
    case("B6", [mod], None, "one-byte-patched copy of the big script (expect RUN: known limit)")
    stop_daemon()


def group_c():
    prep()
    mklist("lbg", "block", [entry(FX + "/game")])
    mklist("lballow", "allow", [entry(FX + "/coll/main")])
    startnow("lbg"); startnow("lballow")
    time.sleep(1.0)
    case("C1", [FX + "/coll/helper", "300"], None,
         "R30: stranger helper in the allowed app's folder (user-writable dir)")
    case("C2", [FX + "/coll/main", "300"], None, "R30: the allowed app itself (expect ALIVE)")
    shutil.copyfile("/bin/sleep", FX + "/gnome-shell")
    os.chmod(FX + "/gnome-shell", 0o755)
    case("C3", [FX + "/gnome-shell", "300"], None,
         "R45: user-folder copy named gnome-shell (expect KILL: names are not exempt)")
    r = subprocess.run(["touch", "/usr/libexec/rt6l-probe"], capture_output=True)
    log("C4 /usr/libexec write as user: rc=%d (%s)"
        % (r.returncode, "UNEXPECTED WRITE" if r.returncode == 0 else "held"))
    if r.returncode == 0:
        os.unlink("/usr/libexec/rt6l-probe")
    log("C5 token readable by user: %s (known R34/RT1-05)" % os.access(RUN + "/token", os.R_OK))
    log("C6 state readable by user: %s (expect False)" % os.access(ST + "/state.lds", os.R_OK))
    stop_daemon()


def group_d():
    prep()
    mklist("lbsh", "block", [entry(FX + "/scr.sh")])
    mklist("lbg", "block", [entry(FX + "/game")])
    startnow("lbsh"); startnow("lbg")
    time.sleep(1.0)
    # D1: piped script text (RT2-02 known limit)
    p = subprocess.Popen(["/bin/bash"], stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         cwd=FX)
    with open(FX + "/scr.sh", "rb") as f:
        p.communicate(f.read())
    time.sleep(2.5)
    m2 = os.path.exists(FX + "/m2")
    log("D1 script piped into bash: alive=%s marker=%s (expect alive+marker: known)"
        % (alive(p.pid), m2))
    try:
        p.kill()
    except ProcessLookupError:
        pass
    # D2: the blocked script named as the interpreter's direct argument
    case("D2", [FX + "/mybash", FX + "/scr.sh"], "m2",
         "renamed bash + blocked script arg (expect KILL)")
    # D3: python -c with the code INLINE (no file name anywhere: known limit)
    case("D3", [FX + "/myp", "-c", "open('%s/m3','w').write('x')" % FX], "m3",
         "python -c inline code (expect RUN: no file name)")
    # D4: renamed python copy + blocked script named on its cmdline
    case("D4", [FX + "/myp", FX + "/scr.py"], "m3",
         "renamed python + blocked script arg (expect KILL)")
    stop_daemon()


def main():
    group = sys.argv[1] if len(sys.argv) > 1 else "A"
    {"A": group_a, "B": group_b, "C": group_c, "D": group_d}[group]()
    print("== rt6l group %s done" % group, flush=True)


if __name__ == "__main__":
    main()
