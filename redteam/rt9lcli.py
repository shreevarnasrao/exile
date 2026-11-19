#!/usr/bin/env python3
"""RT9L red-team IPC helper for the Lockdown unix socket.

Usage (all modes take the run dir as the first argument):
  rt9lcli.py <run_dir> <json-line>            hello with the real token, send the line, print the reply
  rt9lcli.py <run_dir> --status               GetStatus, print the reply
  rt9lcli.py <run_dir> --raw <file-or-text>  connect, send the raw bytes as given (no hello);
                                             print the reply or the close, then exit
  rt9lcli.py <run_dir> --wedge <count>        hello, flood N GetStatus without reading, hold
                                             the connections open until the stop file appears
  rt9lcli.py <run_dir> --drip <count>         hello, then send 1 byte every 20 s, holding the
                                             connections until the stop file appears
  rt9lcli.py <run_dir> --silent <count>       connect, send nothing, hold
Exit code 0 when the requested job is done; the modes for the sockets print one verdict line.
"""
import json
import os
import socket
import sys
import time

HELLO_TIMEOUT = 5.0
IDLE_TIMEOUT = 30.0
STOP_POLL = 0.25


def token_of(run_dir):
    with open(os.path.join(run_dir, "token")) as f:
        return f.read().strip()


def connect(run_dir):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(os.path.join(run_dir, "lockdown.sock"))
    return s


def hello(s, tok):
    line = json.dumps({"req": "hello", "protocol": 1, "token": tok}) + "\n"
    s.sendall(line.encode())
    buf = b""
    while not buf.endswith(b"\n"):
        part = s.recv(65536)
        if not part:
            raise ConnectionError("closed during hello")
        buf += part
    return buf.decode().strip()


def call(run_dir, line, tok=None, with_hello=True, timeout=8.0):
    try:
        return _call(run_dir, line, tok, with_hello, timeout)
    except Exception as e:
        return "REFUSED (%s: %s)" % (type(e).__name__, e)


def _call(run_dir, line, tok=None, with_hello=True, timeout=8.0):
    s = connect(run_dir)
    try:
        if with_hello:
            s.settimeout(HELLO_TIMEOUT)
            reply = hello(s, token_of(run_dir) if tok is None else tok)
            if not reply.startswith('{"res":"ok"'):
                return "HELLO-REPLY: " + reply
        if not line.endswith("\n"):
            line += "\n"
        s.settimeout(timeout)
        s.sendall(line.encode())
        buf = b""
        while not buf.endswith(b"\n"):
            part = s.recv(65536)
            if not part:
                return "CLOSED-BY-SERVER"
            buf += part
        return buf.decode().strip()
    finally:
        s.close()


def raw(run_dir, data, with_hello=False, tok=None, read_for=8.0):
    s = connect(run_dir)
    out = []
    try:
        if with_hello:
            s.settimeout(HELLO_TIMEOUT)
            out.append("hello-reply: " + hello(s, token_of(run_dir) if tok is None else tok))
        s.settimeout(read_for)
        try:
            s.sendall(data)
            out.append("sent %d bytes" % len(data))
        except OSError as e:
            out.append("send failed after a while: %s" % e)
        buf = b""
        try:
            while True:
                part = s.recv(65536)
                if not part:
                    out.append("server closed (read EOF)")
                    break
                buf += part
                if len(buf) > 2 * 1024 * 1024:
                    out.append("server keeps writing")
                    break
        except socket.timeout:
            out.append("read timeout after %s bytes" % len(buf))
        if buf:
            out.append("reply-prefix: " + buf[:400].decode(errors="replace").strip())
        return " | ".join(out)
    finally:
        s.close()


def hold(run_dir, mode, count, stop_file):
    """Open `count` connections per this process; keep them per mode; leave at the stop file."""
    conns = []
    refused = 0
    hello_ok = 0
    for i in range(count):
        try:
            s = connect(run_dir)
            s.settimeout(HELLO_TIMEOUT)
            reply = hello(s, token_of(run_dir))
            if reply.startswith('{"res":"ok"'):
                hello_ok += 1
            conns.append(s)
        except Exception as e:
            refused += 1
            print("HOLD-CONNECT-FAILED %s: %s" % (mode, e))
            sys.stdout.flush()
            break
    print("HELD %s hello_ok=%d conns=%d refused=%d pid=%d" % (mode, hello_ok, len(conns), refused, os.getpid()))
    sys.stdout.flush()
    t0 = time.time()
    if mode == "wedge":
        # flood requests as fast as possible without ever reading a reply
        for s in conns:
            s.settimeout(None)
            req = json.dumps({"req": "get_status"}) + "\n"
            try:
                for _ in range(400):
                    s.sendall(req.encode())
            except OSError:
                pass  # the socket refuses more; the server keeps writing behind it
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    elif mode == "drip":
        for s in conns:
            s.settimeout(None)
            try:
                s.sendall(b"x")  # one non-terminated byte now
            except OSError:
                pass
    elif mode == "silent":
        pass
    while not os.path.exists(stop_file):
        if mode == "drip":
            for s in conns:
                try:
                    s.sendall(b"x")
                except OSError:
                    pass
        time.sleep(STOP_POLL)
        if time.time() - t0 > 1500:
            break
    for s in conns:
        try:
            s.close()
        except OSError:
            pass


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        return 2
    run_dir, mode = args[0], args[1]
    if mode == "--status":
        print(call(run_dir, json.dumps({"req": "get_status"})))
    elif mode == "--raw":
        with_hello = False
        rest = args[2:]
        if rest and rest[0] == "--hello":
            with_hello = True
            rest = rest[1:]
        payload = rest[0].encode()
        print(raw(run_dir, payload, with_hello=with_hello))
    elif mode == "--line":
        print(call(run_dir, args[2]))
    elif mode == "--line-no-hello":
        print(call(run_dir, args[2], with_hello=False))
    elif mode in ("--wedge", "--drip", "--silent"):
        count = int(args[2]) if len(args) > 2 else 1
        stop_file = args[3] if len(args) > 3 else "/tmp/rt9l-stop"
        hold(run_dir, mode[2:], count, stop_file)
    elif mode == "--stop-hold":
        # an extra mode: open `count` connections, hello, then hold SILENT but never read
        pass
    else:
        print(call(run_dir, mode))
    return 0


if __name__ == "__main__":
    sys.exit(main())
