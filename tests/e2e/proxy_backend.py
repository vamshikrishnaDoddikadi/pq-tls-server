#!/usr/bin/env python3
"""Backends for tests/e2e/proxy.sh (stdlib only, 127.0.0.1 only).

Usage: proxy_backend.py MODE PORT LOGFILE

  rfc     strict HTTP/1.1 server (exact header names: '_' is not '-'),
          Content-Length and chunked request bodies, keep-alive like Go or
          Node. Every request it parses is appended to LOGFILE as one JSON
          line {"method", "target", "headers": [[name, value], ...]}.
            CONNECT          -> 200 with a body, connection kept open as
                                plain HTTP (like a Go catch-all handler)
            /ws + Upgrade    -> 101, then echoes bytes
            /sleep?ms=N      -> 200 after N ms
            /close           -> closes without answering
            /hang            -> never answers
            /partial         -> head and part of the body, then hangs
            /big?n=N         -> 200 with an N-byte body
            /chunked         -> 200 with a chunked body and a trailer
            anything else    -> 200 "conn=<n> <method> <target>"
          HEAD responses carry no body.
  pyhttp  Python http.server (it tolerates leading whitespace before the
          request line); logs requests like rfc.
  count   reads until EOF, then appends {"bytes": N} to LOGFILE.
  echo    TCP echo; passes the client's half-close on after echoing.
  banner  sends "BANNER\\n", half-closes, reads until EOF, then appends
          {"bytes": N} to LOGFILE.
  source  sends 16 MiB, then closes.
"""
import http.server, itertools, json, socket, socketserver, sys, threading, time
from urllib.parse import parse_qs, urlparse

MODE, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
LOCK = threading.Lock()
COUNTER = itertools.count(1)


def log(rec):
    with LOCK, open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")


class Conn:
    def __init__(self, s):
        self.s, self.buf, self.cid = s, b"", next(COUNTER)

    def fill(self):
        d = self.s.recv(65536)
        if not d:
            raise EOFError
        self.buf += d

    def line(self):
        while b"\r\n" not in self.buf:
            if len(self.buf) > 65536:
                raise ValueError("line too long")
            self.fill()
        l, self.buf = self.buf.split(b"\r\n", 1)
        return l

    def take(self, n):
        while len(self.buf) < n:
            self.fill()
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def send(self, code, reason, body=b"", head=False):
        self.s.sendall(b"HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n" % (code, reason, len(body))
                       + (b"" if head else body))

    def serve(self):
        while True:
            l = self.line()
            while l == b"":
                l = self.line()
            parts = l.split(b" ")
            if len(parts) != 3:
                return self.send(400, b"Bad Request")
            method, target, _ = (p.decode("latin-1") for p in parts)
            headers = []
            while True:
                h = self.line()
                if h == b"":
                    break
                if b":" not in h:
                    return self.send(400, b"Bad Request")
                k, v = h.split(b":", 1)
                headers.append([k.decode("latin-1"), v.strip(b" \t").decode("latin-1")])
            low = [(k.lower(), v) for k, v in headers]
            te = [v for k, v in low if k == "transfer-encoding"]
            cl = [v for k, v in low if k == "content-length"]
            if te:
                if cl or [c.strip() for c in ",".join(te).split(",")][-1].lower() != "chunked":
                    return self.send(400, b"Bad Request")
                while True:
                    size = int(self.line().split(b";", 1)[0].strip() or b"x", 16)
                    if size == 0:
                        while self.line() != b"":
                            pass
                        break
                    self.take(size)
                    if self.take(2) != b"\r\n":
                        return self.send(400, b"Bad Request")
            elif cl:
                self.take(int(cl[0]))
            log({"method": method, "target": target, "headers": headers})
            u = urlparse(target)
            if method == "CONNECT":
                self.send(200, b"OK", b"hello\n")
            elif u.path == "/ws" and any(k == "upgrade" for k, _ in low):
                self.s.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                               b"Connection: Upgrade\r\n\r\n" + self.buf)
                while True:
                    d = self.s.recv(65536)
                    if not d:
                        return
                    self.s.sendall(d)
            elif u.path == "/sleep":
                time.sleep(int(parse_qs(u.query)["ms"][0]) / 1000)
                self.send(200, b"OK", b"slept")
            elif u.path == "/close":
                return
            elif u.path == "/hang":
                time.sleep(3600)
            elif u.path == "/partial":
                self.s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                time.sleep(3600)
            elif u.path == "/big":
                n = int(parse_qs(u.query)["n"][0])
                self.s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % n)
                while n > 0:
                    k = min(n, 65536)
                    self.s.sendall(b"b" * k)
                    n -= k
            elif u.path == "/chunked":
                self.s.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                               b"5;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n")
            else:
                self.send(200, b"OK", b"conn=%d %s %s\n" % (self.cid, method.encode(), target.encode()),
                          head=method == "HEAD")


class PyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        log({"method": self.command, "target": self.path, "headers": [[k, v] for k, v in self.headers.items()]})
        out = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _any

    def log_message(self, *a):
        pass


def handle(s):
    try:
        if MODE == "rfc":
            Conn(s).serve()
        elif MODE == "count":
            n = 0
            while True:
                d = s.recv(65536)
                if not d:
                    break
                n += len(d)
            log({"bytes": n})
        elif MODE == "echo":
            while True:
                d = s.recv(65536)
                if not d:
                    s.shutdown(socket.SHUT_WR)
                    break
                s.sendall(d)
            time.sleep(0.5)
        elif MODE == "banner":
            s.sendall(b"BANNER\n")
            s.shutdown(socket.SHUT_WR)
            n = 0
            while True:
                d = s.recv(65536)
                if not d:
                    break
                n += len(d)
            log({"bytes": n})
        elif MODE == "source":
            for _ in range(256):
                s.sendall(b"s" * 65536)
    except Exception:
        pass
    finally:
        s.close()


if MODE == "pyhttp":
    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    S(("127.0.0.1", PORT), PyHandler).serve_forever()

ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", PORT))
ls.listen(64)
while True:
    c, _ = ls.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
