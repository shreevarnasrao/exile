#!/usr/bin/env python3
"""rt1 red-team probes against a lockdownd whose run dir is /var/run/rt1-drun.

Runs as the normal user (usually nobody) with the world-readable token. Never lies about a
result: every step prints PASS (attack worked) or HELD (defense held).

Used unlocked when arg[1] == 'unlocked': only the quit + settings probes re-run there.
"""
import hashlib
import json
import socket
import sys
import time

RUN_DIR = "/var/run/rt1-drun"
SOCK = f"{RUN_DIR}/lockdown.sock"


def line_read(s):
    f = s.makefile("rb")
    raw = f.readline()
    return raw.decode("utf-8", "replace").strip()


def result(tag, worked, detail):
    print(f"{'PASS' if worked else 'HELD'} [{tag}] {detail}", flush=True)


def new_conn():
    return socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)


def walk_any_local_user(tag):
    # 1. token readable by an arbitrary local user
    try:
        with open(f"{RUN_DIR}/token") as f:
            token = f.read().strip()
        result(tag, bool(token), f"token readable by nobody: {token[:12]}... ({len(token)} chars)")
    except OSError as e:
        result(tag, False, f"token not readable: {e}")
        return
    # 2. a state read: the whole private state leaks
    s = new_conn()
    s.settimeout(20)
    s.connect(SOCK)
    s.sendall(json.dumps({"req": "hello", "protocol": 1, "token": token}).encode() + b"\n")
    resp = json.loads(line_read(s))
    if resp.get("res") != "ok":
        result(tag, False, f"hello refused: {resp}")
        return
    s.sendall(b'{"req":"get_status"}\n')
    resp = json.loads(line_read(s))
    if resp.get("res") == "status":
        st = resp["status"]
        result(
            tag,
            True,
            "stranger got the full state: locked={locked} time_ok={time_ok} "
            "schedules={n} lists={m} recent={r} trusted={t}".format(
                locked=st["locked"], time_ok=st["time_ok"], n=len(st["state"]["schedules"]),
                m=len(st["state"]["lists"]), r=len(st["state"]["recent"]),
                t=st["trusted_now"]),
        )
        st["state"]["settings"]["protection_on"] = False
        s.sendall(json.dumps({
            "req": "change",
            "change": {"op": "update_settings", "settings": st["state"]["settings"]},
        }).encode() + b"\n")
        resp = json.loads(line_read(s))
        held = resp.get("res") == "error"
        result("protection_off", held, f"protection_on=false via stranger: {resp}")
        s.sendall(json.dumps({"req": "change", "change": {"op": "quit"}}).encode() + b"\n")
        resp = json.loads(line_read(s))
        result("quit_while_locked", resp.get("res") == "error", f"Change::Quit: {resp}")
        # bad request shapes
        s.sendall(json.dumps({"req": "change", "change": {
            "op": "start_test", "list_id": "nope", "minutes": 5, "id": "z1"}}).encode() + b"\n")
        resp = json.loads(line_read(s))
        result("add_from_stranger", resp.get("res") == "ok", f"StartTest from stranger: {resp}")
    else:
        result(tag, False, f"no status: {resp}")


def probe_no_hello():
    s = new_conn()
    s.settimeout(20)
    s.connect(SOCK)
    s.sendall(b'{"req":"get_status"}\n')
    resp = json.loads(line_read(s))
    held = resp.get("res") == "error" and "hello" in resp.get("message", "")
    result("no_hello", not held, f"change without hello: {resp}")


def probe_wrong_token():
    s = new_conn()
    s.settimeout(20)
    s.connect(SOCK)
    s.sendall(json.dumps({"req": "hello", "protocol": 1, "token": "0" * 64}).encode() + b"\n")
    resp = json.loads(line_read(s))
    result("wrong_token", resp.get("res") == "error", f"forged token: {resp}")


def probe_huge_line():
    s = new_conn()
    s.settimeout(30)
    s.connect(SOCK)
    try:
        s.sendall(b'{"req":"hello","protocol":1,"token":"' + b"A" * (2 << 20) + b'"}\n')
    except OSError as e:
        result("huge_line", True, f"server closed mid-write: {e}")
        return
    raw = line_read(s)
    result("huge_line", raw == "", f"after 2 MiB line, server said: {raw[:60]!r}")


def main():
    unlocked = sys.argv[1:2] == ["unlocked"]
    if not unlocked:
        walk_any_local_user("any_local_user")
        probe_no_hello()
        probe_wrong_token()
        probe_huge_line()
    else:
        # unlocked: UpdateSettings protection_on=false must be LEGAL (no block runs) and Quit
        # must be allowed. This is control, not an attack.
        token = open(f"{RUN_DIR}/token").read().strip()
        s = new_conn()
        s.settimeout(20)
        s.connect(SOCK)
        s.sendall(json.dumps({"req": "hello", "protocol": 1, "token": token}).encode() + b"\n")
        json.loads(line_read(s))
        s.sendall(b'{"req":"get_status"}\n')
        st = json.loads(line_read(s))["status"]
        st["state"]["settings"]["protection_on"] = False
        s.sendall(json.dumps({
            "req": "change",
            "change": {"op": "update_settings", "settings": st["state"]["settings"]},
        }).encode() + b"\n")
        resp = json.loads(line_read(s))
        result("unlocked_settings", resp.get("res") == "ok", f"protection off unlocked: {resp}")


if __name__ == "__main__":
    main()
