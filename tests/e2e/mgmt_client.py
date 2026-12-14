#!/usr/bin/env python3
"""Raw-socket HTTP client and load patterns for tests/e2e/mgmt-server.sh.

Raw sockets, so the tests control header case, timing and the source
address (127.0.0.x). Subcommands print plain results for the shell checks.

  req PORT METHOD PATH [-H 'Name: v']... [-d BODY] [-s SRC] [-t SECS]
        -> "STATUS" line, then the lower-cased response headers, a blank
           line and the body ("000" if there was no answer); a -H 'Host: ...'
           replaces the default Host header
  rawreq PORT DATA          send DATA (\\r, \\n escapes) as is -> "STATUS BODYLEN SECS"
  gets PORT PATH N [TOKEN]  send N GET requests, each read until the server closes
  cycle PORT TOKEN PATH N   open and close N authenticated streams, 0.6 s apart
                            -> their statuses, comma-separated
  evict PORT                a slow 20 KB login upload (1 s) while other addresses
                            open ~1800 idle connections a second -> 3 statuses
  fill PORT N               N failed logins from N different addresses -> status counts
  split PORT HEADER-NAME    head with "<name>: N", body 0.3 s later -> status
  idle PORT N               /health latency while N idle connections are open
  trickle PORT SECS PER_BYTE  max latency of /health, /metrics and
                            /api/auth/status while one client trickles a head
  cutoff PORT               seconds until the server drops a client that
                            sends one byte a second
  logins PORT N             /health latency while N failed logins (different
                            source addresses) run
  fds PID                   number of open descriptors of PID
  options PORT PATH N       send N OPTIONS requests
  streams PORT TOKEN        stream pools: per-address limit, pool limit,
                            reserved admin slots
  totp SECRET               current TOTP code
  pbkdf2 PASSWORD           admin_pass_hash value
"""
import base64, hashlib, hmac, json, os, select, socket, struct, sys, threading, time

HOST = "127.0.0.1"


def raw(port, data, src=None, timeout=10.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if src:
        s.bind((src, 0))
    s.connect((HOST, port))
    return s


def request(port, method, path, headers=(), body=None, src=None, timeout=10.0):
    body = body.encode() if isinstance(body, str) else body
    lines = ["%s %s HTTP/1.1" % (method, path)]
    if not any(h.lower().startswith("host:") for h in headers):
        lines.append("Host: %s:%d" % (HOST, port))
    lines += list(headers)
    if body is not None:
        lines.append("Content-Length: %d" % len(body))
    data = ("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b"")
    try:
        s = raw(port, data, src, timeout)
    except OSError:
        return "000", {}, b""
    out = b""
    try:
        s.sendall(data)
    except OSError:
        pass                                # the server may answer early (413)
    end = time.time() + timeout             # total, so a stream cannot hold us
    try:
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass                                # timeout (streams) or reset: keep what came
    s.close()
    head, _, rest = out.partition(b"\r\n\r\n")
    hl = head.decode(errors="replace").split("\r\n")
    if not hl or len(hl[0].split()) < 2:
        return "000", {}, b""
    hdrs = {}
    for h in hl[1:]:
        k, _, v = h.partition(":")
        hdrs.setdefault(k.strip().lower(), v.strip())
    return hl[0].split()[1], hdrs, rest


def latency(port, path="/health", timeout=30.0, src=None):
    t0 = time.time()
    st, _, _ = request(port, "GET", path, timeout=timeout, src=src)
    return time.time() - t0 if st == "200" else None


def fmt(lat):
    return "timeout" if lat is None else "%.3f" % lat


def cmd_req(a):
    port, method, path = int(a[0]), a[1], a[2]
    hdrs, body, src, tmo = [], None, None, 10.0
    i = 3
    while i < len(a):
        if a[i] == "-H":
            hdrs.append(a[i + 1])
        elif a[i] == "-d":
            body = a[i + 1]
        elif a[i] == "-s":
            src = a[i + 1]
        elif a[i] == "-t":
            tmo = float(a[i + 1])
        i += 2
    st, h, b = request(port, method, path, hdrs, body, src, tmo)
    print(st)
    for k, v in h.items():
        print("%s: %s" % (k, v))
    print()
    sys.stdout.write(b.decode(errors="replace"))


def cmd_split(a):
    port, name = int(a[0]), a[1]
    body = b'{"username":"nobody","password":"wrong-password"}'
    s = raw(port, None, a[2] if len(a) > 2 else None)
    s.sendall(("POST /api/auth/login HTTP/1.1\r\nHost: %s:%d\r\n%s: %d\r\n\r\n"
               % (HOST, port, name, len(body))).encode())
    time.sleep(0.3)
    s.sendall(body)
    out = s.recv(4096)
    s.close()
    print(out.split(b" ")[1].decode() if out.startswith(b"HTTP/") else "000")


def cmd_idle(a):
    port, n = int(a[0]), int(a[1])
    socks = [raw(port, None) for _ in range(n)]
    time.sleep(0.2)
    print(fmt(latency(port)))
    for s in socks:
        s.close()


def cmd_trickle(a):
    port, secs, per = int(a[0]), float(a[1]), float(a[2])
    s = raw(port, None)
    stop = time.time() + secs
    msg = b"GET /health HTTP/1.1\r\nX-Pad: " + b"a" * 1000

    def trickle():
        for i in range(len(msg)):
            if time.time() >= stop:
                return
            try:
                s.send(msg[i:i + 1])
            except OSError:
                return
            time.sleep(per)

    threading.Thread(target=trickle, daemon=True).start()
    time.sleep(0.3)
    worst = 0.0
    while time.time() < stop - 0.5:
        for p in ("/health", "/metrics", "/api/auth/status"):
            lat = latency(port, p, timeout=secs)
            if lat is None:
                print("timeout")
                return
            worst = max(worst, lat)
        time.sleep(0.5)
    s.close()
    print("%.3f" % worst)


def cmd_cutoff(a):
    port = int(a[0])
    s = raw(port, None, timeout=60)
    t0 = time.time()
    try:
        for c in b"GET /health HTTP/1.1\r\nX-Pad: " + b"a" * 100:
            s.send(bytes([c]))
            r, _, _ = select.select([s], [], [], 1.0)
            if r or time.time() - t0 > 40:
                break                       # answered (408) or closed
    except OSError:
        pass
    print("%.1f" % (time.time() - t0))


def cmd_logins(a):
    port, n = int(a[0]), int(a[1])
    body = json.dumps({"username": "admin", "password": "not-the-password"})
    ths = [threading.Thread(target=request, args=(port, "POST", "/api/auth/login",
                                                  ["Content-Type: application/json"], body,
                                                  "127.0.0.%d" % (100 + i), 30))
           for i in range(n)]
    for t in ths:
        t.start()
    time.sleep(0.05)
    print(fmt(latency(port)))
    for t in ths:
        t.join()


def cmd_fds(a):
    print(len(os.listdir("/proc/%s/fd" % a[0])))


def cmd_options(a):
    port, path, n = int(a[0]), a[1], int(a[2])
    for _ in range(n):
        request(port, "OPTIONS", path, timeout=1.0)   # a leaked socket never closes


def open_stream(port, path, token=None, src=None):
    s = raw(port, None, src, timeout=5)
    h = "Authorization: Bearer %s\r\n" % token if token else ""
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\n%s\r\n" % (path, HOST, port, h)).encode())
    try:
        first = s.recv(200)
    except OSError:
        first = b""
    st = first.split(b" ")[1].decode() if first.startswith(b"HTTP/") else "000"
    return s, st


def cmd_streams(a):
    port, token = int(a[0]), a[1]
    held, res = [], {}
    sts = []
    for _ in range(5):                      # 4 per client address
        s, st = open_stream(port, "/api/stream", src="127.0.0.11")
        held.append(s)
        sts.append(st)
    res["same_addr"] = ",".join(sts)
    for _ in range(4):                      # fill the anonymous pool (8)
        s, _ = open_stream(port, "/api/stream", src="127.0.0.12")
        held.append(s)
    s, res["pool_full"] = open_stream(port, "/api/stream", src="127.0.0.20")
    held.append(s)
    s, res["admin_logs"] = open_stream(port, "/api/logs/stream", token=token)
    held.append(s)
    s, res["admin_metrics"] = open_stream(port, "/api/stream", token=token, src="127.0.0.20")
    held.append(s)
    for s in held:
        s.close()
    print(" ".join("%s=%s" % kv for kv in sorted(res.items())))


def read_all(s, timeout):
    out, end = b"", time.time() + timeout
    try:
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    return out


def cmd_rawreq(a):
    port = int(a[0])
    data = a[1].encode().decode("unicode_escape").encode("latin-1")
    s = raw(port, None, timeout=15)
    t0 = time.time()
    s.sendall(data)
    out = read_all(s, 15)
    s.close()
    head, _, body = out.partition(b"\r\n\r\n")
    st = head.split(b" ")[1].decode() if head.startswith(b"HTTP/") else "000"
    print("%s %d %.1f" % (st, len(body), time.time() - t0))


def cmd_gets(a):
    port, path, n = int(a[0]), a[1], int(a[2])
    hdrs = ["Authorization: Bearer %s" % a[3]] if len(a) > 3 else []
    for _ in range(n):
        request(port, "GET", path, hdrs, timeout=1.0)   # a leaked socket never closes


def cmd_cycle(a):
    port, token, path, n = int(a[0]), a[1], a[2], int(a[3])
    sts = []
    for _ in range(n):
        s, st = open_stream(port, path, token=token)
        s.close()
        sts.append(st)
        time.sleep(0.6)
    print(",".join(sts))


def cmd_evict(a):
    import resource
    port = int(a[0])
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, hard), hard))
    stop = []

    def attacker():
        socks, i = [], 0
        while not stop:
            for _ in range(10):
                try:
                    s = socket.socket()
                    s.setblocking(False)
                    s.bind(("127.0.9.%d" % (2 + i % 20), 0))
                    try:
                        s.connect((HOST, port))
                    except BlockingIOError:
                        pass
                    socks.append(s)
                except OSError:
                    pass
                i += 1
            if len(socks) > 4000:
                for x in socks[:2000]:
                    x.close()
                socks = socks[2000:]
            time.sleep(10.0 / 1800)
        for x in socks:
            x.close()

    def legit():
        body = json.dumps({"username": "admin", "password": "x" * 200, "pad": "p" * 20000})
        data = ("POST /api/auth/login HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: %d\r\n\r\n%s"
                % (HOST, port, len(body), body)).encode()
        try:
            s = raw(port, None, "127.0.0.77", timeout=15)
            step = len(data) // 20 + 1
            for k in range(0, len(data), step):
                s.sendall(data[k:k + step])
                time.sleep(0.05)
            out = read_all(s, 5)
            s.close()
        except OSError as e:
            return "ERR-%s" % e.errno
        return out.split(b" ")[1].decode() if out.startswith(b"HTTP/") else "000"

    th = threading.Thread(target=attacker, daemon=True)
    th.start()
    time.sleep(1)
    res = [legit() for _ in range(3)]
    stop.append(1)
    th.join()
    print(",".join(res))


def cmd_fill(a):
    from concurrent.futures import ThreadPoolExecutor
    port, n = int(a[0]), int(a[1])
    bad = '{"username":"admin","password":"wrong"}'

    def one(i):
        return request(port, "POST", "/api/auth/login", body=bad,
                       src="127.0.%d.%d" % (10 + i // 250, 1 + i % 250), timeout=60)[0]
    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(one, range(n)))
    print(" ".join("%s=%d" % (c, codes.count(c)) for c in sorted(set(codes))))


def cmd_totp(a):
    key = base64.b32decode(a[0])
    d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = d[-1] & 15
    print("%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7fffffff) % 1000000))


def cmd_pbkdf2(a):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", a[0].encode(), salt, 600000, 32)
    print("600000$%s$%s" % (salt.hex(), dk.hex()))


if __name__ == "__main__":
    globals()["cmd_" + sys.argv[1]](sys.argv[2:])
