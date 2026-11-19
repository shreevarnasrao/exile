#!/usr/bin/env python3
"""rt7l IPC helper: drive the Lockdown unix socket raw for the pass-7 red team.
Modes:
  call <rundir> <json-line>          hello with the token, send one line, print the reply
  drip <rundir> <life-seconds>       hello, then dribble one partial-line byte per 20 s,
                                     never completing a line (slot holder)
  smuggle <rundir>                   one-hello protocol games; prints one EVID line per game
Every connection is fresh; the exit code is 0 even on protocol errors (the shell reads output).
"""
import json
import socket
import sys
import time

MAX_LINE = 1 << 20


def connect(run, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
    reply = b""
    while not reply.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            raise ConnectionError("closed during hello")
        reply += chunk
    return s, reply.decode().strip()


def read_line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            raise EOFError("closed before a full line")
        buf += chunk
        if len(buf) > MAX_LINE:
            raise ValueError("reply over 1 MiB")
    return buf.decode(errors="replace").strip()


def mode_call(run, line):
    s, hello = connect(run)
    print("EVID: hello reply:", hello)
    s.sendall((line if line.endswith("\n") else line + "\n").encode())
    try:
        print("EVID: reply:", read_line(s))
    except Exception as exc:
        print(f"EVID: reply error: {type(exc).__name__}: {exc}")
    s.close()


def mode_drip(run, life):
    try:
        s, _ = connect(run)
    except Exception as exc:
        print(f"EVID: drip connect failed: {type(exc).__name__}")
        return
    # One partial request line, one byte per 20 s: each read() sees fresh bytes inside
    # the 30 s idle window, and the line stays unterminated for the whole life.
    s.sendall(b"{")
    end = time.monotonic() + float(life)
    try:
        while time.monotonic() < end:
            time.sleep(20)
            s.sendall(b" ")
        s.close()
        print("EVID: drip finished")
    except Exception as exc:
        print(f"EVID: drip dropped: {type(exc).__name__}: {exc}")


def mode_smuggle(run):
    s, hello = connect(run)
    print("EVID: hello reply:", hello)

    def lit(name, payload):
        try:
            s.sendall(payload)
            print(f"EVID: {name}:", read_line(s))
        except Exception as exc:
            print(f"EVID: {name}: {type(exc).__name__}: {exc}")

    # Two JSON documents on one line.
    lit("two-json-one-line", b'{"req":"get_status"}{"req":"recent"}\n')
    # An invalid UTF-8 byte inside a JSON string value (lossy conversion lands on the server).
    lit("invalid-utf8-in-string", b'{"req":"get_status","note":"\xff\xfe"}\n')
    # An invalid UTF-8 byte where the tag goes.
    lit("invalid-utf8-in-tag", b'{"req":"\xff"}\n')
    # An unknown request verb.
    lit("unknown-verb", b'{"req":"open_gate"}\n')
    # A change with an unknown op.
    lit("unknown-change-op",
        b'{"req":"change","change":{"op":"wipe_all_blocks"}}\n')
    # A change op spelled with the wrong case.
    lit("wrong-case-op",
        b'{"req":"change","change":{"op":"update_list","list":null}}\n')
    s.close()


def main():
    if len(sys.argv) < 3:
        print("usage: rt7lcli.py {call|drip|smuggle} <rundir> [args...]", file=sys.stderr)
        return 2
    mode, run = sys.argv[1], sys.argv[2]
    if mode == "call":
        mode_call(run, sys.argv[3])
    elif mode == "drip":
        mode_drip(run, sys.argv[3] if len(sys.argv) > 3 else "75")
    elif mode == "smuggle":
        mode_smuggle(run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
