"""One-shot pipe client (RT2 probe): hello with the per-boot token, then send one Request.

Usage: rt2cli.py <run_dir> <request-json>
"""
import json
import socket
import sys

run = sys.argv[1]
req = json.loads(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(run + "/lockdown.sock")
token = open(run + "/token").read().strip()
s.sendall((json.dumps({"req": "hello", "protocol": 1, "token": token}) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
print("hello:", buf.decode().strip())
s.sendall((json.dumps(req) + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    buf += s.recv(65536)
print("change:", buf.decode().strip())
