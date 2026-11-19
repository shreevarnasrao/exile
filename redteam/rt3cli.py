#!/usr/bin/env python3
"""RT3 one-shot UI-pipe client (throwaway probe tool, not product code).

Usage: rt3cli.py <run-dir> '<request json>'
Greets with the per-boot token from <run-dir>/token, then sends one request
and prints the response line.
"""
import json
import socket
import sys


def main():
    run, req_text = sys.argv[1], sys.argv[2]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
    s.connect(run + "/lockdown.sock")
    tok = open(run + "/token").read().strip()
    hello = json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n"
    s.sendall(hello.encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    s.sendall((req_text + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    print(buf.decode().strip())
    s.close()


if __name__ == "__main__":
    main()
