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
import base64, hashlib, hmac, json, os, socket, struct, sys, time, urllib.parse, urllib.request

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
        self.stubs = []         # (method, path, status, body): answered by the test
        self.req_urls, self.cookie_sent = {}, []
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
            self.req_urls[p["requestId"]] = p["request"]["url"]
        elif meth == "Network.requestWillBeSentExtraInfo":
            if any(k.lower() == "cookie" for k in p.get("headers", {})):
                self.cookie_sent.append(p["requestId"])
        elif meth == "Fetch.requestPaused":
            r = p["request"]
            path = urllib.parse.urlparse(r["url"]).path
            for m_, sp, st, body in self.stubs:
                if r["method"] == m_ and path == sp:
                    self._send("Fetch.fulfillRequest", {
                        "requestId": p["requestId"], "responseCode": st,
                        "responseHeaders": [{"name": "Content-Type", "value": "application/json"}],
                        "body": base64.b64encode(json.dumps(body).encode()).decode()})
                    break
            else:
                self._send("Fetch.continueRequest", {"requestId": p["requestId"]})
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

    def stub(self, method, path, status, body):
        """Answer METHOD PATH with STATUS and the JSON BODY until unstub()."""
        self.stubs.append((method, path, status, body))
        self.call("Fetch.enable", {"patterns": [{"urlPattern": "*/api/*"}]})

    def unstub(self):
        self.stubs = []
        self.call("Fetch.disable")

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
    p.js("sessionStorage.clear()")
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

external = [u for u in p.urls if not u.startswith(("http://127.0.0.1", "data:", "about:", "blob:"))]
check("no request leaves the server (no CDN, no web fonts)", not external, external[:5])
check("no request for /favicon.ico (the page names an inline icon)",
      not [u for u in p.urls if u.endswith("/favicon.ico")])
check("the session token is kept in sessionStorage, not localStorage",
      p.js("!localStorage.getItem('mgmt_token') && !!sessionStorage.getItem('mgmt_token')"))
# A cookie for this origin must not travel with API requests (fetch with
# credentials 'omit'; only the Authorization header authenticates).
p.js("document.cookie = 'mgmt_token=planted; path=/'")
p.cookie_sent = []
p.js("Promise.all([API.getConfig(), API.stats()]).then(function() { return 1; })")
p.pump(0.5)
sent = [p.req_urls.get(r, "?") for r in p.cookie_sent]
check("API requests carry no cookie, even when the origin has one",
      not [u for u in sent if "/api/" in u], sent)
p.js("document.cookie = 'mgmt_token=; path=/; max-age=0'")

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

# what mgmt-api answers when the file cannot be written (500) and when there
# is no config file to write (200, saved: false, warning)
route(p, "settings", "document.getElementById('srvMaxConns')")
NOT_SAVED = ("Applied to the running server, but not saved: Permission denied. "
             "The change will be lost at the next restart.")
p.stub("PUT", "/api/config/server", 500,
       {"error": NOT_SAVED, "applied": True, "saved": False, "config_file": "/x.conf"})
clear_toasts(p)
p.js("SettingsPage.saveServer()")
p.wait("!!document.querySelector('.toast')")
t = toasts(p)
p.unstub()
check("a save that could not be written (500, saved: false) is shown as an error",
      any("toast-error" in x and "not saved" in x for x in t)
      and not any("toast-success" in x for x in t), "toasts=%r" % t)
WARN = "Not saved: the server was started without --config. Start it with --config FILE to keep changes."
p.stub("PUT", "/api/config/server", 200,
       {"status": "applied", "restart_required": False, "saved": False, "warning": WARN})
clear_toasts(p)
p.js("SettingsPage.saveServer()")
p.wait("!!document.querySelector('.toast')")
t = toasts(p)
p.unstub()
check("an applied but unsaved change (200, saved: false) shows the server's warning",
      any("toast-warning" in x and "--config FILE" in x for x in t)
      and not any("toast-success" in x for x in t), "toasts=%r" % t)

tok = p.js("API.getToken()")
p.stub("POST", "/api/auth/setup", 200,
       {"status": "ok", "token": tok, "saved": False,
        "warning": "The admin account is kept in memory only; start the server with --config FILE to keep it."})
clear_toasts(p)
p.js("SetupPage.data = {username: 'admin', password: 'x', setupToken: '0'}; SetupPage.finish()")
p.wait("!!document.querySelector('.toast-warning')")
t = toasts(p)
p.unstub()
check("setup without a config file shows the server's warning",
      any("toast-warning" in x and "in memory only" in x for x in t), "toasts=%r" % t)
p.wait(visible("appLayout"))

cfg = p.js("API.getConfig()") or {}
cfg["config_writable"], cfg["config_file"] = False, "/etc/pq-tls-server/pq-tls-server.conf"
p.stub("GET", "/api/config", 200, cfg)
p.js("PQ.init()")
shown = p.wait(visible("configBanner"))
text = p.js("document.getElementById('configBannerText').textContent") or ""
p.unstub()
p.js("PQ.init()")
check("the dashboard warns before any change when the config file is not writable",
      shown and "cannot be saved to /etc/pq-tls-server/pq-tls-server.conf" in text
      and p.wait("!(%s)" % visible("configBanner")), text)

# ---- the CSS the scripts rely on ------------------------------------------------------
route(p, "logs", "document.getElementById('logViewer')")
cols = p.js("(function(){ LogsPage.appendLine('x', 'ERROR'); LogsPage.appendLine('y', 'INFO');"
            " var v = document.getElementById('logViewer').children, n = v.length;"
            " return [getComputedStyle(v[n-2]).color, getComputedStyle(v[n-1]).color]; })()") or ["", ""]
check("Logs: ERROR lines have their own colour", cols[0] and cols[0] != cols[1], cols)
route(p, "settings", "document.querySelector('.toggle-slider')")
tw = p.js("[getComputedStyle(document.querySelector('.toggle-slider')).width,"
          " getComputedStyle(document.querySelector('.toggle input')).opacity]")
check("toggles are drawn as switches", tw and tw[0] not in ("0px", "auto") and tw[1] == "0", tw)
route(p, "dashboard", "document.querySelector('.upstream-dot')")
bg = p.js("getComputedStyle(document.querySelector('.upstream-dot')).backgroundColor")
check("dashboard: the upstream health dot has a colour", bg and bg != "rgba(0, 0, 0, 0)", bg)

# ---- no inline script: handlers are bound by the page itself -----------------------------
p.reset()
route(p, "logs", "document.getElementById('logPauseBtn')")
p.js("document.getElementById('logPauseBtn').click()")
paused = p.js("LogsPage.paused && document.getElementById('logPauseBtn').textContent")
p.js("document.getElementById('logPauseBtn').click()")
p.js("document.getElementById('logAutoScroll').click()")
auto = p.js("LogsPage.autoScroll")
p.js("document.getElementById('logAutoScroll').click()")
route(p, "tls", "document.querySelectorAll('#algoActive .algo-card').length")
n0 = p.js("TlsPage._active.length")
p.js("[].filter.call(document.querySelectorAll('#tlsContent button'),"
     " function(b) { return b.textContent === 'Add Tuple Break'; })[0].click()")
n1 = p.js("TlsPage._active.length")
p.js("document.querySelector('#algoActive .algo-card:last-child .algo-card-action').click()")
n2 = p.js("TlsPage._active.length")
check("buttons, checkboxes and card actions work through the page's own listeners",
      paused == "Resume" and auto is False and n1 == n0 + 1 and n2 == n0 and not p.errors,
      "paused=%r auto=%r active %r -> %r -> %r errors=%r" % (paused, auto, n0, n1, n2, p.errors))
blocked = p.js("new Promise(function(res) { var d = document.createElement('div');"
               " d.innerHTML = '<button id=inl onclick=\"window.__inl=1\">x</button>';"
               " document.body.appendChild(d); document.getElementById('inl').click();"
               " setTimeout(function() { d.remove(); res(window.__inl === undefined); }, 200); })")
check("the CSP blocks inline event handlers", blocked is True, blocked)
p.reset()

# ---- certificates: what this server can generate, Apply needs a key ------------------------
route(p, "certificates", "CertificatesPage._store && CertificatesPage._store.length")
kt = p.js("API.listCerts().then(function(d) { return d.key_types; })") or []
p.js("CertificatesPage.showGenerate()")
opts = p.js("[].map.call(document.querySelectorAll('#genKeyType option'), function(o) { return o.value; })") or []
p.js("Modal.hide()")
check("Generate offers the server's key types, ECDSA first", opts and opts[0] == "ecdsa"
      and sorted(opts) == sorted(kt), "options=%r key_types=%r" % (opts, kt))
dis = p.js("(function() { var i = CertificatesPage._store.findIndex(function(c) {"
           " return c.has_key === false; }); if (i < 0) return 'no key-less entry';"
           " var b = document.querySelector('#certStoreTable button[data-arg=\"' + i + '\"]');"
           " return b && b.textContent === 'Apply' && b.disabled ? b.title : 'enabled'; })()")
check("Apply is disabled for a certificate without its private key",
      isinstance(dis, str) and "private key" in dis, dis)
if "mldsa65" in kt:
    clear_toasts(p)
    p.js("CertificatesPage.showGenerate()")
    setval(p, "genCn", "pq-ui.local")
    p.js("document.getElementById('genKeyType').value = 'mldsa65';"
         " document.querySelector('#modalContent [data-on-click=\"CertificatesPage.doGenerate\"]').click()")
    p.wait("!!document.querySelector('.toast')", 30)
    got = p.wait("CertificatesPage._store && CertificatesPage._store.filter(function(c) {"
                 " return /ML-DSA/i.test(c.key_type || ''); }).length", 10)
    check("an ML-DSA-65 certificate can be generated from the dashboard", got,
          "toasts=%r" % toasts(p))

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

p.reset()
evil = '"><img id=pwnHost src=x>'
route(p, "upstreams", "document.getElementById('upstreamTable')")
p.js("UpstreamsPage.backends.push({host: %s, port: 80, weight: 1, use_tls: false, healthy: true});"
     " UpstreamsPage.renderTable(); UpstreamsPage.editBackend(UpstreamsPage.backends.length - 1)"
     % json.dumps(evil))
p.pump(0.3)
ok = (p.js("document.getElementById('beHost').value") == evil
      and not p.js("!!document.getElementById('pwnHost')"))
p.js("Modal.hide(); UpstreamsPage.backends.pop(); UpstreamsPage.renderTable()")
check("an upstream host is shown as text in the table and the Edit dialog", ok and not p.dialogs)
route(p, "tls", "document.getElementById('algoActive')")
p.js("TlsPage._active = [%s, 'X25519']; TlsPage._updateAlgoUI()" % json.dumps(evil.replace("Host", "Group")))
ok = (not p.js("!!document.getElementById('pwnGroup')")
      and evil.replace("Host", "Group") in (p.js("document.getElementById('algoActive').textContent") or ""))
check("a TLS group name is shown as text in the group list", ok and not p.dialogs)
p.js("SetupPage.data = {username: %s}; SetupPage.step = 3; SetupPage.renderStep()"
     % json.dumps(evil.replace("Host", "User")))
ok = (not p.js("!!document.getElementById('pwnUser')")
      and evil.replace("Host", "User") in (p.js("document.querySelector('.wizard-review').textContent") or ""))
p.js("SetupPage.data = {}; document.getElementById('setupContainer').innerHTML = ''")
check("the setup review shows the username as text", ok and not p.dialogs)

# ---- ACL: IPv6 -------------------------------------------------------------------------------
route(p, "security", "document.getElementById('aclNewEntry')")
clear_toasts(p)
for e in ("2001:db8::/32", "::1", "::ffff:192.0.2.1", "not-an-ip", "10.0.0.0/33",
          "2001:db8::/129", "2001:db8:::1", "1::2::3"):
    setval(p, "aclNewEntry", e)
    p.js("SecurityPage.addAclEntry()")
entries = p.js("SecurityPage.aclEntries")
check("ACL: IPv6 entries accepted, invalid ones refused",
      entries == ["2001:db8::/32", "::1", "::ffff:192.0.2.1"] and len(toasts(p)) == 5,
      "entries=%r" % entries)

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
