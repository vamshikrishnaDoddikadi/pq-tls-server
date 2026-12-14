#!/usr/bin/env python3
"""Browser checks of the management dashboard (SPA), driven over the Chrome
DevTools Protocol with the Python standard library only.

Usage: frontend_ui.py setup CDP_PORT MGMT_URL SETUP_TOKEN
       frontend_ui.py 2fa   CDP_PORT MGMT_URL TOTP_SECRET
  CDP_PORT  a headless Chrome started with --remote-debugging-port
  setup:    MGMT_URL is a server that still needs its first-run setup; the
            run creates the admin through the wizard and checks every page
  2fa:      MGMT_URL has that admin and [mgmt] totp_secret set
Prints one "PASS|FAIL <check>" line per check (run by frontend.sh).
"""
import base64, hashlib, hmac, json, os, socket, struct, sys, time, urllib.request

PHASE, CDP_PORT, BASE, ARG = sys.argv[1:5]
ADMIN, PASSWORD = "admin", "Corr3ct-Horse-Battery!"
DEFAULT_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256"


# ---- minimal WebSocket + CDP client ---------------------------------------
class WS:
    def __init__(self, url):
        hostport, path = url[len("ws://"):].split("/", 1)
        host, port = hostport.split(":")
        self.s = socket.create_connection((host, int(port)), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET /%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n" % (path, hostport, key)).encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += self.s.recv(4096)
        head, self.buf = resp.split(b"\r\n\r\n", 1)
        assert b" 101 " in head.split(b"\r\n")[0], head

    def send(self, text):
        data = text.encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126); hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127); hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        msg = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(n)
            if b0 & 0x0F == 9:      # ping
                continue
            msg += payload
            if b0 & 0x80:
                return msg.decode("utf-8", "replace")


class Page:
    def __init__(self, port):
        for _ in range(100):
            try:
                tabs = json.load(urllib.request.urlopen("http://127.0.0.1:%s/json" % port, timeout=2))
                tabs = [t for t in tabs if t.get("type") == "page"]
                if tabs:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        self.ws = WS(tabs[0]["webSocketDebuggerUrl"])
        self._id = 0
        self.reset()
        for d in ("Runtime", "Network", "Page", "Log"):
            self.call(d + ".enable")

    def reset(self):
        self.errors, self.dialogs, self.urls = [], [], []

    def _handle(self, m):
        meth, p = m.get("method"), m.get("params", {})
        if meth == "Runtime.exceptionThrown":
            d = p["exceptionDetails"]
            self.errors.append("exception: %s" % (d.get("exception", {}).get("description") or d.get("text")))
        elif meth == "Runtime.consoleAPICalled" and p["type"] in ("error", "assert"):
            self.errors.append("console: " + " ".join(str(a.get("value", a.get("description", "")))
                                                     for a in p["args"]))
        elif meth == "Log.entryAdded" and p["entry"]["level"] == "error" \
                and p["entry"].get("source") != "network":
            # non-2xx API answers are logged by Chrome as network errors; the
            # checks look at those through the UI instead
            self.errors.append("log: %s %s" % (p["entry"].get("text"), p["entry"].get("url", "")))
        elif meth == "Network.requestWillBeSent":
            self.urls.append(p["request"]["url"])
        elif meth == "Page.javascriptDialogOpening":
            self.dialogs.append(p.get("message"))
            self._send("Page.handleJavaScriptDialog", {"accept": False})

    def _send(self, method, params=None):
        self._id += 1
        self.ws.send(json.dumps({"id": self._id, "method": method, "params": params or {}}))
        return self._id

    def call(self, method, params=None, timeout=30):
        mid = self._send(method, params)
        self.ws.s.settimeout(timeout)
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == mid:
                if "error" in m:
                    raise RuntimeError("%s: %s" % (method, m["error"]))
                return m.get("result", {})
            self._handle(m)

    def pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            self.ws.s.settimeout(max(0.05, end - time.time()))
            try:
                self._handle(json.loads(self.ws.recv()))
            except (socket.timeout, TimeoutError):
                break

    def js(self, expr):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                           "awaitPromise": True})
        if "exceptionDetails" in r:
            return {"__exception__": r["exceptionDetails"].get("text")}
        return r.get("result", {}).get("value")

    def wait(self, expr, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            v = self.js(expr)
            if v and not (isinstance(v, dict) and "__exception__" in v):
                return v
            self.pump(0.2)
        return None

    def goto(self, url):
        self.call("Page.navigate", {"url": url})
        self.pump(0.5)

    def reload(self):
        self.call("Page.reload", {"ignoreCache": True})
        self.pump(0.5)


# ---- helpers ---------------------------------------------------------------
FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else "  [%s]" % detail), flush=True)
    if not ok:
        FAILED += 1


def visible(el_id):
    return ("(function(){var e=document.getElementById(%s);"
            "return !!e && e.offsetParent !== null;})()" % json.dumps(el_id))


def setval(p, el_id, v):
    p.js("(function(){var e=document.getElementById(%s); e.value=%s;"
         "e.dispatchEvent(new Event('input'));})()" % (json.dumps(el_id), json.dumps(v)))


def toasts(p):
    return p.js("[].map.call(document.querySelectorAll('.toast'),"
                "function(t){return t.className.replace('toast ','')+': '+t.textContent})") or []


def clear_toasts(p):
    p.js("document.getElementById('toastContainer').innerHTML=''")


def route(p, name, ready):
    """Show page NAME (re-rendered even if it is the current one)."""
    p.js("location.hash === '#/%s' ? window.dispatchEvent(new HashChangeEvent('hashchange'))"
         " : (location.hash = '#/%s')" % (name, name))
    return p.wait("!!(%s)" % ready)


def totp(secret):
    key = base64.b32decode(secret)
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)


p = Page(CDP_PORT)

if PHASE == "2fa":
    p.js("localStorage.clear()")
    p.goto(BASE + "/")
    check("2FA: the login form asks for the code when the server requires it",
          p.wait(visible("loginTotp")))
    setval(p, "loginUser", ADMIN)
    setval(p, "loginPass", PASSWORD)
    p.js("LoginPage.submit()")
    err = p.wait("document.getElementById('loginError').textContent", 20)
    check("2FA: signing in without the code is refused with a message",
          err and not p.js(visible("appLayout")), "error=%r" % err)
    setval(p, "loginTotp", totp(ARG))
    p.js("LoginPage.submit()")
    check("2FA: password plus code opens the dashboard", p.wait(visible("appLayout"), 20),
          p.js("document.getElementById('loginError').textContent"))
    sys.exit(1 if FAILED else 0)

SETUP_TOKEN = ARG

# ---- first run: setup wizard ---------------------------------------------------
p.goto(BASE + "/")
check("setup wizard shown on first run", p.wait(visible("setupToken")))
check("wizard has 3 steps, none collects settings it would not send",
      p.js("document.querySelectorAll('.wizard-step').length") == 3)


def wizard(token):
    setval(p, "setupToken", token)
    p.js("SetupPage.next()")
    setval(p, "setupUser", ADMIN)
    setval(p, "setupPass", PASSWORD)
    setval(p, "setupPassConfirm", PASSWORD)
    p.js("SetupPage.next()")
    review = p.js("document.querySelector('.wizard-review') ? "
                  "document.querySelector('.wizard-review').innerText : ''")
    p.js("SetupPage.finish()")
    return review


review = wizard("0" * 32)
p.wait("!!document.querySelector('.toast-error')")
t = toasts(p)
check("wizard: a wrong setup token is refused with the server's message",
      any("toast-error" in x and "token" in x.lower() for x in t) and p.js(visible("setupToken")),
      "toasts=%r" % t)
check("wizard review lists only what is sent", review and "Backend" not in review
      and "Certificate" not in review, "review=%r" % review)
clear_toasts(p)
wizard(SETUP_TOKEN)
ok = p.wait(visible("appLayout"), 30)
t = toasts(p)
check("wizard creates the admin and opens the dashboard",
      ok and not any("toast-error" in x for x in t), "toasts=%r" % t)

# ---- dashboard ---------------------------------------------------------------------
p.reset()
p.goto(BASE + "/#/dashboard")
p.wait(visible("appLayout"))
check("dashboard: Chart.js is embedded and the charts are drawn",
      p.wait("typeof Chart === 'function' && !!DashboardPage.charts.conn"),
      "Chart=%r" % p.js("typeof Chart"))
first = p.wait("document.getElementById('uptime').textContent !== '0s' && "
               "document.getElementById('uptime').textContent")
later = p.wait("document.getElementById('uptime').textContent !== %s && "
               "document.getElementById('hsLog').children.length > 1" % json.dumps(first or ""), 8)
check("dashboard: live data arrives (uptime ticks, handshake log grows)", first and later,
      "uptime %r -> %r" % (first, later))
status = p.js("API.mgmtStatus()") or {}
stats = p.js("API.stats()") or {}
want_pq = ("UNAVAILABLE" if not stats.get("pq_available")
           else "REQUIRED" if stats.get("pq_required") else "AVAILABLE")
shown = p.wait("document.getElementById('pqStatus').textContent !== '—' && "
               "[document.getElementById('srvVersion').textContent,"
               " document.getElementById('pqStatus').textContent]") or ["", ""]
check("dashboard: version and PQ status come from the API",
      shown[0] == status.get("version") and shown[1] == want_pq,
      "shown=%r status.version=%r stats.pq_available=%r" % (shown, status.get("version"),
                                                            stats.get("pq_available")))
check("dashboard: no JS errors", not p.errors, p.errors)
n = p.js("new Promise(function(res) { var n = 0;"
         " var s = API.stream('/no-such-stream.js', function() {}, function() { n++; });"
         " setTimeout(function() { s.close(); var at = n;"
         "   setTimeout(function() { res([at, n]); }, 4000); }, 4500); })")
check("live streams reconnect after an error and stop when closed",
      isinstance(n, list) and n[0] >= 2 and n[1] == n[0], n)

p.reload()
ok = p.wait(visible("appLayout") + " && !!DashboardPage.charts.conn")
check("reload with a valid session stays on the dashboard",
      ok and not p.js(visible("loginOverlay")))

cookies = p.call("Network.getAllCookies")["cookies"]
check("the SPA stores no cookie (Bearer token only)", not cookies,
      [c["name"] for c in cookies])
external = [u for u in p.urls if not u.startswith(("http://127.0.0.1", "data:", "about:", "blob:"))]
check("no request leaves the server (no CDN, no web fonts)", not external, external[:5])

# ---- every page ------------------------------------------------------------------
pages = [("tls", "document.getElementById('algoActive')"),
         ("upstreams", "document.getElementById('upstreamTable')"),
         ("security", "document.getElementById('aclTable')"),
         ("settings", "document.getElementById('srvMaxConns')"),
         ("certificates", "document.getElementById('certStoreTable')"),
         ("logs", "document.getElementById('logViewer').children.length > 0"),
         ("dashboard", "!!DashboardPage.charts.conn")]
for name, ready in pages:
    p.reset()
    ok = route(p, name, ready)
    p.pump(0.5)
    check("page %s renders without JS errors" % name, ok and not p.errors,
          "ready=%r errors=%r" % (ok, p.errors))

# ---- errors are errors ---------------------------------------------------------------
route(p, "settings", "document.getElementById('srvMaxConns')")
clear_toasts(p)
setval(p, "srvMaxConns", "0")
p.js("SettingsPage.saveServer()")
p.wait("!!document.querySelector('.toast')")
t = toasts(p)
check("a rejected save is shown as an error with the server's reason",
      any("toast-error" in x and "max_connections" in x for x in t)
      and not any("toast-success" in x or "toast-warning" in x for x in t), "toasts=%r" % t)

# ---- escaping ---------------------------------------------------------------------------
check("escHtml escapes quotes too",
      p.js("escHtml('\"\\'<>&')") == "&quot;&#39;&lt;&gt;&amp;", p.js("escHtml('\"\\'<>&')"))
payload = '/tmp/pq-ui-test" autofocus onfocus="alert(1)'
p.js("API.putLogging({file: %s})" % json.dumps(payload))
p.reset()
route(p, "settings", "document.getElementById('srvLogFile')")
p.pump(0.5)
check("a config value cannot inject attributes",
      p.js("document.getElementById('srvLogFile').value") == payload and not p.dialogs
      and not p.js("!!document.querySelector('[onfocus]')"),
      "value=%r dialogs=%r" % (p.js("document.getElementById('srvLogFile').value"), p.dialogs))
p.js("API.putLogging({file: ''})")

p.reset()
route(p, "certificates", "CertificatesPage._store && CertificatesPage._store.length")
idx = p.js("CertificatesPage._store.map(function(c){return c.filename})"
           ".findIndex(function(n){return n.indexOf('<img') === 0})")
if isinstance(idx, int) and idx >= 0:
    p.js("CertificatesPage.applyCert(%d)" % idx)
    p.pump(0.5)
    ok = (p.js(visible("modalContent")) and not p.js("!!document.querySelector('#modalContent img')")
          and "<img" in (p.js("document.getElementById('modalContent').textContent") or ""))
    p.js("Modal.hide()")
    check("a certificate file name is shown as text in the Apply dialog",
          ok and not p.dialogs, "dialogs=%r" % p.dialogs)
else:
    check("a certificate file name is shown as text in the Apply dialog", False,
          "test file not listed: %r" % p.js("CertificatesPage._store"))

# ---- ACL: IPv6 -------------------------------------------------------------------------------
route(p, "security", "document.getElementById('aclNewEntry')")
clear_toasts(p)
for e in ("2001:db8::/32", "::1", "not-an-ip", "10.0.0.0/33", "2001:db8::/129"):
    setval(p, "aclNewEntry", e)
    p.js("SecurityPage.addAclEntry()")
entries = p.js("SecurityPage.aclEntries")
check("ACL: IPv6 entries accepted, invalid ones refused",
      entries == ["2001:db8::/32", "::1"] and len(toasts(p)) == 3, "entries=%r" % entries)

# ---- Logs filters ----------------------------------------------------------------------------
route(p, "logs", "document.getElementById('logViewer').children.length > 0")
n_debug = ("[].filter.call(document.getElementById('logViewer').children,"
           "function(e){return e.textContent.indexOf('[DEBUG]')>=0}).length")
n_all = "document.getElementById('logViewer').children.length"
before = p.wait(n_debug, 5)
p.js("document.getElementById('logDebug').checked=false; LogsPage.toggleFilter('DEBUG')")
hidden = p.js(n_debug)
p.js("document.getElementById('logDebug').checked=true; LogsPage.toggleFilter('DEBUG')")
back = p.js(n_debug)
setval(p, "logSearch", "zzz-no-such-line")
p.js("LogsPage.updateSearch()")
searched = p.js(n_all)
setval(p, "logSearch", "")
p.js("LogsPage.updateSearch()")
check("Logs: level filter and search apply to lines already shown",
      before and hidden == 0 and back >= before and searched == 0 and p.js(n_all) > 0,
      "debug %r -> %r -> %r, search -> %r" % (before, hidden, back, searched))

# ---- TLS groups ------------------------------------------------------------------------------
check("TLS: group lists with '/' tuples round-trip",
      p.js("TlsPage._groupsString(TlsPage._parseGroups(%s))" % json.dumps(DEFAULT_GROUPS))
      == DEFAULT_GROUPS and
      p.js("TlsPage._groupsString(['/', 'A', '/', '/', 'B', '/'])") == "A/B")
r = p.js("API.putTls({groups: %s}).then(function(){return 'ok'}, function(e){return e.message})"
         % json.dumps(DEFAULT_GROUPS))
route(p, "tls", "document.querySelectorAll('#algoActive .algo-card').length")
cards = p.js("[].map.call(document.querySelectorAll('#algoActive .algo-card'),"
             "function(c){return c.innerText.replace(/\\s+/g,' ').trim()})") or []
avail = p.js("[].map.call(document.querySelectorAll('#algoAvailable .algo-card'),"
             "function(c){return c.dataset.group})") or []
check("TLS: server applied the default tuple list", r == "ok", r)
check("TLS: default groups and the tuple break are labelled correctly",
      len(cards) == 5 and "ML-KEM-768" in cards[0] and "Hybrid" in cards[0]
      and "P-256 + ML-KEM-768" in cards[1] and "Unknown" not in cards[1]
      and "tuple break" in cards[2] and "Classical" in cards[3] and "L1" not in cards[3]
      and "Classical" in cards[4], cards)
check("TLS: preview shows the configured list",
      p.js("document.getElementById('algoPreview').textContent") == DEFAULT_GROUPS,
      p.js("document.getElementById('algoPreview').textContent"))
p.js("TlsPage.removeAt(1)")
avail = p.js("[].map.call(document.querySelectorAll('#algoAvailable .algo-card'),"
             "function(c){return c.dataset.group})") or []
p.js("document.querySelector('#algoAvailable [data-group=\"SecP256r1MLKEM768\"] .add').click()")
check("TLS: a removed default PQ group can be added back",
      "SecP256r1MLKEM768" in avail and
      p.js("document.getElementById('algoPreview').textContent") ==
      "X25519MLKEM768/X25519:P-256:SecP256r1MLKEM768", avail)
p.js("TlsPage.restoreDefault()")
check("TLS: Restore Default", p.js("document.getElementById('algoPreview').textContent") == DEFAULT_GROUPS)
check("TLS/Upstreams: live-applied sections carry no 'Requires Restart' badge",
      "Requires Restart" not in (p.js("document.getElementById('tlsContent').innerText") or "x")
      and route(p, "upstreams", "document.getElementById('upstreamTable')")
      and "Requires Restart" not in p.js("document.getElementById('upstreamsContent').innerText"))

# ---- login / logout --------------------------------------------------------------------------
p.js("document.getElementById('logoutBtn').click()")
p.wait(visible("loginUser"))
setval(p, "loginUser", ADMIN)
setval(p, "loginPass", "wrong-password")
p.js("LoginPage.submit()")
err = p.wait("document.getElementById('loginError').textContent", 20)
check("login: a wrong password shows an error and keeps the form",
      err and p.js("document.getElementById('loginUser').value") == ADMIN
      and not p.js(visible("appLayout")), "error=%r" % err)
setval(p, "loginPass", PASSWORD)
p.js("LoginPage.submit()")
check("login: the right password opens the dashboard", p.wait(visible("appLayout"), 20))

sys.exit(1 if FAILED else 0)
