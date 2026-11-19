#!/usr/bin/env python3
"""RT6L probe client: one JSON request per argument, printed replies.
Usage: rt6lcli.py <run-dir> <json> [json...]  — hello is sent first."""
import json
import socket
import sys


def main():
    run = sys.argv[1]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    for arg in sys.argv[2:]:
        s.sendall((json.dumps(json.loads(arg)) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            buf += s.recv(65536)
        print(buf.decode().strip())


if __name__ == "__main__":
    main()
