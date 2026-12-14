#!/usr/bin/env python3
"""TLS test client for tests/e2e/proxy.sh (stdlib only).

  send PORT [--pause S] [--wait S] PIECE...
        one TLS record per PIECE (Python escapes: '\\r\\n', '\\x00'), then
        print everything received until the server closes or WAIT s pass
  fin PORT PIECE          send PIECE, half-close with a bare TCP FIN (no
                          close_notify), print the response
  tcpfin PORT N           send N bytes, bare FIN, print how many came back
  banner PORT N           read until the server's close_notify, then send N
                          bytes; print what was read and "sent=N"
  trickle PORT KIND GAP MAX
        KIND crlf: an empty line every GAP s; head: a request head one byte
        every GAP s; record: one TLS record one byte every GAP s; body: a
        request body one byte every GAP s; body1k: 1 KiB every GAP s.
        Prints "closed=<seconds> first=<first response line>" or "open"
  slowread PORT KIND N SECONDS
        with a small receive buffer, read 4 KiB every 0.1 s for SECONDS,
        then the rest as fast as possible; KIND http: of a GET /big?n=N
        body, tcp: of the stream until close. Prints "got=<bytes>"
  pipeline PORT SECONDS   pipeline small requests in 1000-byte writes every
                          30 ms (writes end inside heads); "sent=N answered=M"
  ws PORT                 Upgrade on /ws, then check the tunnel echoes bytes
  random PORT LOG N       N rounds of random pipelined requests (GET, CL and
                          chunked bodies full of request-like bytes, spoofed
                          headers) cut into random TLS records; the backend
                          log LOG must show exactly those requests, none
                          spoofed. Prints "mismatched=K"
"""
import codecs, json, random, select, socket, ssl, sys, time

CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def unescape(s):
    return codecs.escape_decode(s.encode("latin-1"))[0]


def connect(port, timeout=10):
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    return CTX.wrap_socket(raw, server_hostname="localhost")


def read_until_close(s, wait):
    out = b""
    s.settimeout(wait)
    deadline = time.time() + wait
    try:
        while time.time() < deadline:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except (socket.timeout, ssl.SSLError, OSError):
        pass
    return out


class Bio:
    """TLS over a raw socket via memory BIOs: the raw socket can then be
    half-closed with a bare FIN while TLS reads go on."""

    def __init__(self, port):
        self.raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = CTX.wrap_bio(self.inc, self.out, server_hostname="localhost")
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.raw.sendall(self.out.read())
                self.inc.write(self.raw.recv(65536))
        self.raw.sendall(self.out.read())

    def record(self, data):
        self.obj.write(data)
        return self.out.read()

    def send(self, data):
        self.raw.sendall(self.record(data))

    def read_all(self, wait=10):
        """Read until close_notify / EOF; returns (data, got_close_notify)."""
        data = bytearray()
        self.raw.settimeout(wait)
        while True:
            try:
                d = self.raw.recv(65536)
            except OSError:
                return bytes(data), False
            if not d:
                return bytes(data), False
            self.inc.write(d)
            while True:
                try:
                    x = self.obj.read(65536)
                except ssl.SSLWantReadError:
                    break
                except ssl.SSLZeroReturnError:
                    return bytes(data), True
                except ssl.SSLError:
                    return bytes(data), False
                if not x:                       # close_notify (CPython returns b"")
                    return bytes(data), True
                data += x


def cmd_send(port, args):
    pause, wait = 0.15, 1.5
    while args and args[0].startswith("--"):
        if args[0] == "--pause":
            pause = float(args[1])
        elif args[0] == "--wait":
            wait = float(args[1])
        args = args[2:]
    s = connect(port)
    for p in args:
        s.sendall(unescape(p))
        time.sleep(pause)
    sys.stdout.buffer.write(read_until_close(s, wait))


def cmd_fin(port, piece):
    b = Bio(port)
    b.send(unescape(piece))
    b.raw.shutdown(socket.SHUT_WR)
    sys.stdout.buffer.write(b.read_all()[0])


def cmd_tcpfin(port, n):
    b = Bio(port)
    b.send(b"x" * n)
    b.raw.shutdown(socket.SHUT_WR)
    print(len(b.read_all()[0]))


def cmd_banner(port, n):
    b = Bio(port)
    data, notified = b.read_all(wait=5)
    sent = 0
    try:
        for _ in range(n // 10000):
            b.send(b"y" * 10000)
            sent += 10000
            time.sleep(0.01)
        try:
            b.obj.unwrap()                      # our close_notify
        except ssl.SSLWantReadError:
            pass
        b.raw.sendall(b.out.read())
    except (OSError, ssl.SSLError):
        pass
    time.sleep(0.5)
    b.raw.close()
    print("read=%r close_notify=%s sent=%d" % (data, notified, sent))


def cmd_trickle(port, kind, gap, limit):
    t0 = time.time()
    if kind == "record":
        b = Bio(port)
        rec = b.record(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        raw = b.raw
        chunks = [rec[i:i + 1] for i in range(len(rec))]
    else:
        s = connect(port)
        raw = s
        post = [b"POST /up HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000\r\n\r\n"]
        chunks = [b"\r\n"] * 10000 if kind == "crlf" else \
            post + [b"x"] * 10000 if kind == "body" else \
            post + [b"x" * 1024] * 900 if kind == "body1k" else \
            [bytes([c]) for c in b"GET /slow HTTP/1.1\r\nHost: t\r\nX-Pad: " + b"a" * 5000]
    first = b""
    for c in chunks:
        if time.time() - t0 > limit:
            print("open")
            return
        try:
            raw.sendall(c)
            d, end = b"-", time.time() + gap
            while time.time() < end:
                raw.settimeout(max(end - time.time(), 0.01))
                d = raw.recv(65536)
                if not d:
                    break
                if kind != "record":            # raw TLS records (tickets) are not a reply
                    first += d
                    break
            if not d or first:
                break
        except socket.timeout:
            continue
        except (ssl.SSLError, OSError):
            break
    if kind != "record" and first:
        first += read_until_close(raw, 2)
    print("closed=%.1f first=%s" % (time.time() - t0, first.split(b"\r\n", 1)[0].decode("latin-1")))


def cmd_slowread(port, kind, n, seconds):
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    raw.settimeout(10)
    raw.connect(("127.0.0.1", port))
    s = CTX.wrap_socket(raw, server_hostname="localhost")
    got = 0
    if kind == "http":
        s.sendall(b"GET /big?n=%d HTTP/1.1\r\nHost: t\r\n\r\n" % n)
        head = b""
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                break
            head += d
        got = len(head.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in head else 0
    t0 = time.time()
    try:
        while got < n:
            d = s.recv(4096 if time.time() - t0 < seconds else 1 << 20)
            if not d:
                break
            got += len(d)
            if time.time() - t0 < seconds:
                time.sleep(0.1)
    except (OSError, ssl.SSLError):
        pass
    print("got=%d" % got)


def cmd_pipeline(port, seconds):
    # One thread and memory BIOs: an SSL object must not be used by two
    # threads at once.
    b = Bio(port)
    req = b"GET /p HTTP/1.1\r\nHost: t\r\nX-Pad: " + b"p" * 160 + b"\r\n\r\n"
    mark = b"HTTP/1.1 200"
    st = {"answered": 0, "tail": b"", "open": True}

    def pump(timeout):
        if not st["open"] or not select.select([b.raw], [], [], timeout)[0]:
            return
        d = b.raw.recv(65536)
        if not d:
            st["open"] = False
            return
        b.inc.write(d)
        while True:
            try:
                x = b.obj.read(65536)
            except ssl.SSLWantReadError:
                return
            except ssl.SSLError:
                x = b""
            if not x:
                st["open"] = False
                return
            data = st["tail"] + x
            st["answered"] += data.count(mark)
            st["tail"] = data[-(len(mark) - 1):]

    stream, sent, t0 = b"", 0, time.time()
    try:
        while time.time() - t0 < seconds and st["open"]:
            while len(stream) < 1000:
                stream += req
                sent += 1
            b.send(stream[:1000])
            stream = stream[1000:]
            tick = time.time() + 0.03
            while time.time() < tick:
                pump(max(tick - time.time(), 0))
        b.send(stream)
    except (OSError, ssl.SSLError) as e:
        print("send error %r after %.1fs" % (e, time.time() - t0))
    end = time.time() + 2
    while time.time() < end and st["open"] and st["answered"] < sent:
        pump(0.1)
    print("sent=%d answered=%d" % (sent, st["answered"]))


def cmd_ws(port):
    s = connect(port)
    s.sendall(b"GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(65536)
        if not d:
            break
        head += d
    rest = head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
    probe = b"GET / HTTP/1.1\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n"
    s.sendall(probe)
    s.settimeout(3)
    try:
        while len(rest) < len(probe):
            d = s.recv(65536)
            if not d:
                break
            rest += d
    except (socket.timeout, OSError):
        pass
    print("status=%s echo=%s" % (head.split(b" ")[1].decode() if b" " in head else "-",
                                 "ok" if rest == probe else repr(rest)))


def cmd_random(port, logfile, rounds):
    rnd = random.Random(1)
    evil = b"GET /evil HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\nX-PQ-KEM: spoofed\r\n\r\n"

    def request(i):
        path = "/r%d" % i
        spoof = rnd.choice(["", "X-Forwarded-For: 6.6.6.6\r\n", "X_Forwarded_For: 6.6.6.6\r\n",
                            "X-PQ-Group: spoofed\r\n", "Forwarded: for=6.6.6.6\r\n",
                            "Connection: X-Forwarded-For\r\n"])
        kind = rnd.choice(["get", "cl", "chunked"])
        head = ("%s %s HTTP/1.1\r\nHost: t\r\n%s" % ("GET" if kind == "get" else "POST", path, spoof)).encode()
        if kind == "get":
            return head + b"\r\n", path
        data = b"".join(rnd.choice([evil, b"0\r\n\r\n", b"\r\n", b"x" * rnd.randint(1, 50)])
                        for _ in range(rnd.randint(0, 4)))
        if kind == "cl":
            return head + b"Content-Length: %d\r\n\r\n" % len(data) + data, path
        out, pos = head + b"Transfer-Encoding: chunked\r\n\r\n", 0
        while pos < len(data):
            n = rnd.randint(1, len(data) - pos)
            out += b"%x%s\r\n" % (n, rnd.choice([b"", b";a=b"])) + data[pos:pos + n] + b"\r\n"
            pos += n
        return out + b"0\r\n" + rnd.choice([b"", b"X-Forwarded-For: 6.6.6.6\r\n"]) + b"\r\n", path

    def lines():
        try:
            return open(logfile).readlines()
        except FileNotFoundError:
            return []

    bad = 0
    for _ in range(rounds):
        reqs = [request(i) for i in range(rnd.randint(1, 8))]
        stream = b"".join(r for r, _ in reqs)
        cuts = sorted(rnd.sample(range(1, len(stream)), min(len(stream) - 1, rnd.randint(0, 6))))
        before = len(lines())
        s = connect(port)
        for a, b in zip([0] + cuts, cuts + [len(stream)]):
            s.sendall(stream[a:b])
            time.sleep(rnd.choice([0, 0, 0.02]))
        s.settimeout(1)
        got = b""
        try:
            while got.count(b"HTTP/1.1 ") < len(reqs):
                d = s.recv(65536)
                if not d:
                    break
                got += d
        except (socket.timeout, ssl.SSLError, OSError):
            pass
        s.close()
        time.sleep(0.05)
        seen = [json.loads(l) for l in lines()[before:]]
        spoofed = [r for r in seen if "6.6.6.6" in json.dumps(r["headers"]) or "spoofed" in json.dumps(r["headers"])]
        unrewritten = [r for r in seen if not any(k == "X-Forwarded-For" for k, _ in r["headers"])]
        if [r["target"] for r in seen] != [p for _, p in reqs] or spoofed or unrewritten or \
                got.count(b"HTTP/1.1 200") != len(reqs):
            bad += 1
            print("mismatch: want %s, backend saw %s" % ([p for _, p in reqs], [r["target"] for r in seen]),
                  file=sys.stderr)
    print("mismatched=%d" % bad)


def main():
    cmd, port, args = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
    if cmd == "send":
        cmd_send(port, args)
    elif cmd == "fin":
        cmd_fin(port, args[0])
    elif cmd == "tcpfin":
        cmd_tcpfin(port, int(args[0]))
    elif cmd == "banner":
        cmd_banner(port, int(args[0]))
    elif cmd == "trickle":
        cmd_trickle(port, args[0], float(args[1]), float(args[2]))
    elif cmd == "slowread":
        cmd_slowread(port, args[0], int(args[1]), float(args[2]))
    elif cmd == "pipeline":
        cmd_pipeline(port, float(args[0]))
    elif cmd == "ws":
        cmd_ws(port)
    elif cmd == "random":
        cmd_random(port, args[0], int(args[1]))


if __name__ == "__main__":
    main()
