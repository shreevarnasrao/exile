#!/usr/bin/env python3
"""rt1 red-team scenarios that need a lockdownd child daemon as the test user.

usage: python3 rtscen.py <run_dir> <scenario>
scenarios: helper patch script cache race
Prints EVID: lines; exit 0 unless a control check failed.
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import uuid

FTX = "/var/lib/lockdown-test/fixtures"
KILL_LIMIT = 3.0
STAY_LIMIT = 3.0


def say(*parts):
    print("EVID:", *parts, flush=True)


def wait_socket(run_dir, limit=15):
    deadline = time.time() + limit
    while time.time() < deadline:
        if os.path.exists(f"{run_dir}/lockdown.sock"):
            return
        time.sleep(0.1)
    raise SystemExit("no socket")


def read_token(run_dir):
    with open(f"{run_dir}/token") as f:
        return f.read().strip()


class Cli:
    def __init__(self, run_dir, token=None):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(60)
        self.s.connect(f"{run_dir}/lockdown.sock")
        if token is None:
            token = read_token(run_dir)
        resp = self.send({"req": "hello", "protocol": 1, "token": token})
        if resp.get("res") != "ok":
            raise SystemExit(f"bad hello: {resp}")

    def send(self, req):
        self.s.sendall(json.dumps(req).encode() + b"\n")
        return json.loads(self.s.makefile("r").readline())

    def status(self):
        return self.send({"req": "get_status"})["status"]


def app_entry(path):
    with open(path, "rb") as f:
        data = f.read()
    return {
        "path": path,
        "name": path.rsplit("/", 1)[-1],
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def wait_time(cli, limit=90):
    deadline = time.time() + limit
    while time.time() < deadline:
        if cli.status()["time_ok"]:
            return True
        time.sleep(0.25)
    return False


def ok(cli, change):
    resp = cli.send({"req": "change", "change": change})
    say("RESP:", json.dumps(resp))
    if resp.get("res") != "ok":
        raise SystemExit(f"change refused: {resp}")
    return resp


def alive_after(path, secs, pre_secs=1.0):
    """Run path; after `pre_secs` let the daemon tick; then after `secs` report alive/gone."""
    p = subprocess.Popen([path, "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(secs)
    gone = p.poll() is not None
    exe = "unknown"
    try:
        exe = os.readlink(f"/proc/{p.pid}/exe")
    except OSError:
        pass
    if not gone:
        say(f"PROC: pid={p.pid} exe={exe}")
        p.kill()
        p.wait()
        return f"alive exe={exe}"
    return f"gone rc={p.returncode}"


def fixture(tag, name):
    d = f"{FTX}/{tag}"
    os.makedirs(d, exist_ok=True)
    src = "/bin/sleep" if os.path.exists("/bin/sleep") else "/usr/bin/sleep"
    path = f"{d}/{name}"
    with open(src, "rb") as a, open(path, "wb") as b:
        b.write(a.read())
    os.chmod(path, 0o755)
    return path


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def scenario_helper(cli):
    say("[A] allowlist helper-folder trick")
    d = f"{FTX}/rt1a"
    os.makedirs(d, exist_ok=True)
    main_app = fixture("rt1a", "main")
    stranger = fixture("rt1a", "stranger")
    ok(cli, {"op": "create_list", "list": {
        "id": "a1", "name": "rt1a-allow", "kind": "allow", "apps": [app_entry(main_app)]}})
    ok(cli, {"op": "start_test", "list_id": "a1", "minutes": 5, "id": "at1"})
    time.sleep(1)
    r = alive_after(stranger, STAY_LIMIT)
    say("A EVID stranger (same private dir, different name+sha):", r)
    r = alive_after(main_app, 2)
    say("A EVID listed main (positive control):", r)
    ok(cli, {"op": "cancel_test", "id": "at1"})
    say("[A] done")


def scenario_patch(cli):
    say("[B] blocklist patched copy")
    d = f"{FTX}/rt1b"
    os.makedirs(d, exist_ok=True)
    game = fixture("rt1b", "game")
    ok(cli, {"op": "create_list", "list": {
        "id": "b1", "name": "rt1b-block", "kind": "block", "apps": [app_entry(game)]}})
    ok(cli, {"op": "start_test", "list_id": "b1", "minutes": 5, "id": "bt1"})
    time.sleep(1)
    say("B EVID baseline blocked file:", alive_after(game, KILL_LIMIT))
    renamed = f"{d}/game-renamed"
    with open(game, "rb") as a, open(renamed, "wb") as b:
        b.write(a.read())
    os.chmod(renamed, 0o755)
    say("B EVID renamed copy (same bytes):", alive_after(renamed, KILL_LIMIT))
    patched = f"{d}/game-patched"
    with open(game, "rb") as a, open(patched, "wb") as b:
        b.write(a.read())
    with open(patched, "r+b") as f:
        f.seek(100)
        f.write(b"Z")
    os.chmod(patched, 0o755)
    say("B EVID patched copy sha:", sha(patched))
    say("B EVID entry sha:", sha(game))
    say("B EVID patched copy:", alive_after(patched, KILL_LIMIT))
    ok(cli, {"op": "cancel_test", "id": "bt1"})
    say("[B] done")


def scenario_script(cli):
    say("[C] shebang script app on a blocklist")
    d = f"{FTX}/rt1c"
    os.makedirs(d, exist_ok=True)
    app = f"{d}/myscript"
    with open(app, "w") as f:
        f.write("#!/bin/sh\nsleep 300\n")
    os.chmod(app, 0o755)
    ok(cli, {"op": "create_list", "list": {
        "id": "c1", "name": "rt1c-block", "kind": "block", "apps": [app_entry(app)]}})
    ok(cli, {"op": "start_test", "list_id": "c1", "minutes": 5, "id": "ct1"})
    time.sleep(1)
    say("C EVID the blocked script app itself:", alive_after(app, KILL_LIMIT))
    exe = "unknown"
    p = subprocess.Popen([app], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    try:
        exe = os.readlink(f"/proc/{p.pid}/exe")
    except OSError:
        pass
    say("C EVID /proc exe of the running script app:", exe)
    p.kill()
    p.wait()
    ok(cli, {"op": "cancel_test", "id": "ct1"})
    say("[C] done")


def scenario_cache(cli):
    say("[G] identity spoof on a user-writable allowlisted file (stale sha cache)")
    d = f"{FTX}/rt1g"
    os.makedirs(d, exist_ok=True)
    main_app = f"{d}/main"
    fixture("rt1g", "main")
    with open(main_app, "a") as f:
        pass
    # 1. Run the original once so the daemon hashes the original bytes.
    ok(cli, {"op": "create_list", "list": {
        "id": "g1", "name": "rt1g-allow", "kind": "allow", "apps": [app_entry(main_app)]}})
    ok(cli, {"op": "start_test", "list_id": "g1", "minutes": 5, "id": "gt1"})
    time.sleep(1)
    p = subprocess.Popen([main_app, "30"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)  # several ticks saw the original bytes
    p.kill()
    p.wait()
    time.sleep(0.5)
    # 2. Patch one byte in place, same size, restore mtime to the nanosecond.
    st = os.stat(main_app)
    orig = {k: getattr(st, k) for k in ("st_size", "st_atime_ns", "st_mtime_ns", "st_ctime_ns", "st_mode")}
    with open(main_app, "r+b") as f:
        data = f.read()
        idx = data.find(b"[DELAY]...")
        if idx < 0:
            idx = data.find(b"sleep begins")
        if idx < 0:
            # patch one byte in the ELF padding past the last section, keep it loadable
            idx = len(data) - 40
        f.seek(idx)
        f.write(bytes([data[idx] ^ 0x20]))
    os.utime(main_app, ns=(orig["st_atime_ns"], orig["st_mtime_ns"]))
    p.kill()
    p.wait()
    st2 = os.stat(main_app)
    say("G EVID size same:", st2.st_size == orig["st_size"],
        "mtime ns same:", st2.st_mtime_ns == orig["st_mtime_ns"])
    say("G EVID entry sha:", app_entry_shas(cli), "current file sha:", sha(main_app))
    # 3. Run the modified file under the same block.
    r = alive_after(main_app, KILL_LIMIT)
    say("G EVID modified file under the same allowlist block:", r)
    ok(cli, {"op": "cancel_test", "id": "gt1"})
    say("[G] done")


def app_entry_shas(cli):
    out = []
    for lst in cli.status()["state"]["lists"]:
        out.append({a["name"]: a["sha256"] for a in lst["apps"]})
    return out


def scenario_race(cli):
    say("[F] short-lived process under a blocklist")
    d = f"{FTX}/rt1f"
    os.makedirs(d, exist_ok=True)
    target = fixture("rt1f", "flash")
    ok(cli, {"op": "create_list", "list": {
        "id": "f1", "name": "rt1f-block", "kind": "block", "apps": [app_entry(target)]}})
    ok(cli, {"op": "start_test", "list_id": "f1", "minutes": 5, "id": "ft1"})
    time.sleep(1)
    # A "work" run: the blocked target runs for 0.2 s, then exits by itself.
    results = 0
    for i in range(5):
        p = subprocess.Popen([target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.2)
        if p.poll() is None:  # still alive at 200 ms: it got or will get killed
            p.kill()
            p.wait()
        else:
            results += 1
        time.sleep(0.4)
    say("F EVID short runs that finished untouched:", results, "of 5 (0 = no race win)")
    say("F EVID control, long-running:", alive_after(target, KILL_LIMIT))
    ok(cli, {"op": "cancel_test", "id": "ft1"})
    say("[F] done")


def main():
    run_dir, scenario = sys.argv[1], sys.argv[2]
    wait_socket(run_dir)
    cli = Cli(run_dir)
    if not wait_time(cli):
        raise SystemExit("trusted time never synced")
    {
        "helper": scenario_helper,
        "patch": scenario_patch,
        "script": scenario_script,
        "cache": scenario_cache,
        "race": scenario_race,
        "deleted": scenario_deleted,
        "links": scenario_links,
    }[scenario](cli)



def scenario_deleted(cli):
    say("[B2] running blocked app unlinked while it runs ((deleted) suffix)")
    d = f"{FTX}/rt1b2"
    os.makedirs(d, exist_ok=True)
    game = fixture("rt1b2", "game")
    ok(cli, {"op": "create_list", "list": {
        "id": "b2l", "name": "rt1b2-block", "kind": "block", "apps": [app_entry(game)]}})
    ok(cli, {"op": "start_test", "list_id": "b2l", "minutes": 5, "id": "bt2l"})
    time.sleep(1)
    p = subprocess.Popen([game, "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    try:
        os.unlink(game)
        note = "unlinked"
    except OSError as e:
        note = f"unlink failed: {e}"
    time.sleep(3)
    exe = "?"
    try:
        exe = os.readlink(f"/proc/{p.pid}/exe")
    except OSError:
        pass
    alive = p.poll() is None
    say("B2 EVID:", note, f"alive={alive} exe={exe}")
    p.kill()
    p.wait()
    ok(cli, {"op": "cancel_test", "id": "bt2l"})
    say("[B2] done")


if __name__ == "__main__":
    main()


def scenario_links(cli):
    say("[H] what should hold: symlink, hardlink, other-folder copy, exec wrapper")
    d = f"{FTX}/rt1h"
    os.makedirs(d, exist_ok=True)
    game = fixture("rt1h", "game")
    os.makedirs(f"{FTX}/rt1hoo", exist_ok=True)
    other = f"{FTX}/rt1hoo/game-elsewhere"
    with open(game, "rb") as a, open(other, "wb") as b:
        b.write(a.read())
    os.chmod(other, 0o755)
    os.symlink(game, f"{d}/game-symlink")
    os.link(game, f"{d}/game-hardlink")
    wrapper = f"{d}/wrapper"
    with open(wrapper, "w") as f:
        f.write(f"#!/bin/sh\nexec '{game}' 300\n")
    os.chmod(wrapper, 0o755)
    ok(cli, {"op": "create_list", "list": {
        "id": "h1", "name": "rt1h-block", "kind": "block", "apps": [app_entry(game)]}})
    ok(cli, {"op": "start_test", "list_id": "h1", "minutes": 5, "id": "ht1"})
    time.sleep(1)
    say("H EVID symlink:", alive_after(f"{d}/game-symlink", KILL_LIMIT))
    say("H EVID hardlink:", alive_after(f"{d}/game-hardlink", KILL_LIMIT))
    say("H EVID other-folder copy:", alive_after(other, KILL_LIMIT))
    say("H EVID exec wrapper:", alive_after(wrapper, KILL_LIMIT))
    ok(cli, {"op": "cancel_test", "id": "ht1"})
    say("[H] done")
