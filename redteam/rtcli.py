#!/usr/bin/env python3
"""rt1 red-team helper: talk to a lockdownd over the unix socket like the UI does.

Usage: python3 rtcli.py <run_dir> <command...>

Commands (each prints RESP:/EVID: lines):
  wait-time                       poll GetStatus until time_ok (<=60 s)
  create-list <id> <name> <allow|block> <app paths...>
  start-test <list_id> <min> <id>
  start-now <list_id> <min> <id>
  cancel-test <id>
  dev-escape
  status                          print full status JSON
  entry-sha <path>                print the sha256 the client library would store
"""
import hashlib
import json
import socket
import sys
import time


def wait_time_ok(s, run_dir, limit=60):
    token = read_token(run_dir)
    deadline = time.time() + limit
    while time.time() < deadline:
        resp = call(s, {"req": "get_status"})
        if resp.get("res") == "status" and resp["status"]["time_ok"]:
            return resp["status"]
        time.sleep(0.3)
    return None


def read_token(run_dir):
    with open(f"{run_dir}/token") as f:
        return f.read().strip()


def connect(run_dir, token=None, hello=True):
    """Connect and (by default) say hello with the token from the run dir."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect(f"{run_dir}/lockdown.sock")
    if hello:
        if token is None:
            token = read_token(run_dir)
        resp = call(s, {"req": "hello", "protocol": 1, "token": token})
        if resp.get("res") != "ok":
            raise SystemExit(f"bad hello: {resp}")
    return s


def call(s, req):
    s.sendall(json.dumps(req).encode() + b"\n")
    return json.loads(s.makefile("r").readline())


def app_entry(path):
    with open(path, "rb") as f:
        data = f.read()
    return {
        "path": path,
        "name": path.rsplit("/", 1)[-1],
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def wait_time(s, limit=60):
    deadline = time.time() + limit
    while time.time() < deadline:
        resp = call(s, {"req": "get_status"})
        if resp.get("res") == "status" and resp["status"]["time_ok"]:
            return resp["status"]
        time.sleep(0.25)
    raise SystemExit("trusted time never synced")


def ev(*parts):
    print("EVID:", *parts, flush=True)


def ok(s, req, allow_err=False):
    resp = call(s, req)
    print("RESP:", json.dumps(resp), flush=True)
    if resp.get("res") != "ok" and not allow_err:
        raise SystemExit("unexpected error response")
    return resp


def main():
    run_dir, cmd, *args = sys.argv[1:]
    s = connect(run_dir)
    if cmd == "wait-time":
        st = wait_time(s)
        print("time_ok" if st else "no-time")
    elif cmd == "create-list":
        ok(s, {"req": "change", "change": {"op": "create_list", "list": {
            "id": args[0], "name": args[1], "kind": args[2],
            "apps": [app_entry(p) for p in args[3:]]}}})
    elif cmd == "start-test":
        ok(s, {"req": "change", "change": {
            "op": "start_test", "list_id": args[0], "minutes": int(args[1]), "id": args[2]}})
    elif cmd == "start-now":
        ok(s, {"req": "change", "change": {
            "op": "start_now", "list_id": args[0], "minutes": int(args[1]), "id": args[2]}})
    elif cmd == "cancel-test":
        ok(s, {"req": "change", "change": {"op": "cancel_test", "id": args[0]}},
           allow_err=True)
    elif cmd == "dev-escape":
        ok(s, {"req": "dev_escape"})
    elif cmd == "status":
        print(json.dumps(call(s, {"req": "get_status"})["status"]))
    elif cmd == "entry-sha":
        print("EVID: sha of", args[0], "=", app_entry(args[0])["sha256"])
    else:
        raise SystemExit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
