#!/usr/bin/env python3
"""Concurrent management API changes (the API runs on several worker threads).

Usage: mgmt_race.py saves MGMT_PORT TOKEN CONFIG_FILE
       mgmt_race.py undo  MGMT_PORT TOKEN
       mgmt_race.py tls   MGMT_PORT TOKEN CONFIG_FILE SERVER_PID

saves: four threads change four sections at the same time, 15 times each.
  Every answer must be 200, and afterwards the running configuration and the
  file must both hold each thread's last change (the ACL exactly one
  request's list), with no temporary file left.
undo:  the file cannot be saved; a restart-only change (workers) and a live
  change (rate limit) run at the same time. The restart-only change must be
  undone every time, the live change must stay.
tls:   SIGHUPs (which re-read [tls] from the file) arrive for 10 seconds
  while [tls] groups are changed; after every answer the live groups, the
  file and the change must agree.
Prints "ok NAME" or "bad NAME: detail" lines.
"""
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.request

mode, port, token = sys.argv[1], int(sys.argv[2]), sys.argv[3]


def api(method, path, body=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def report(name, good, detail=""):
    print(("ok %s" % name) if good else ("bad %s: %s" % (name, detail)))


def file_values(conf, section, key):
    vals, sec = [], ""
    for line in open(conf):
        t = line.split(" #")[0].strip()
        m = re.match(r"\[(.*)\]$", t)
        if m:
            sec = m.group(1).strip()
        elif "=" in t and sec == section:
            k, v = t.split("=", 1)
            if k.strip() == key:
                vals.append(v.strip())
    return vals


def run(threads):
    ts = [threading.Thread(target=t) for t in threads]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


if mode == "saves":
    conf = sys.argv[4]
    rounds, bad, last = 15, [], {}

    def acl_list(i):
        return ["10.%d.%d.0/24" % (i, k) for k in range(200)]

    def worker(name, path, body_of):
        def go():
            for i in range(rounds):
                body = body_of(i)
                code, j = api("PUT", path, body)
                if code != 200:
                    bad.append("%s %d %s" % (name, code, j.get("error", "")))
                last[name] = body
        return go

    run([worker("server", "/api/config/server", lambda i: {"max_connections": 1000 + i}),
         worker("rate", "/api/config/rate_limit", lambda i: {"per_ip": 100 + i, "burst": 300 + i}),
         worker("acl", "/api/config/acl", lambda i: {"mode": "blocklist", "entries": acl_list(i)}),
         worker("log", "/api/config/logging", lambda i: {"access_log": i % 2 == 0})])
    report("every concurrent change answered 200 (%d)" % (4 * rounds), not bad,
           "; ".join(bad[:4]) + (" (%d failed)" % len(bad)))
    code, live = api("GET", "/api/config")
    want_max = str(last["server"]["max_connections"])
    want_rate = str(last["rate"]["per_ip"])
    want_acl = last["acl"]["entries"]
    want_log = "true" if last["log"]["access_log"] else "false"
    got = (str(live["server"]["max_connections"]), str(live["rate_limit"]["per_ip"]),
           live["acl"]["entries"], "true" if live["logging"]["access_log"] else "false")
    report("running configuration holds each thread's last change",
           got == (want_max, want_rate, want_acl, want_log), str(got)[:300])
    fgot = (file_values(conf, "server", "max_connections"), file_values(conf, "rate_limit", "per_ip"),
            file_values(conf, "acl", "entry"), file_values(conf, "logging", "access_log"))
    report("file holds each thread's last change, the ACL exactly one request's list",
           fgot == ([want_max], [want_rate], want_acl, [want_log]), str(fgot)[:300])
    d = os.path.dirname(os.path.abspath(conf))
    left = [f for f in os.listdir(d) if ".tmp." in f]
    report("no temporary file left next to the configuration", not left, str(left))

elif mode == "undo":
    rounds, bad = 20, []
    code, start = api("GET", "/api/config")
    workers0 = start["server"]["workers"]
    for i in range(rounds):
        res = {}
        run([lambda: res.__setitem__("server", api("PUT", "/api/config/server", {"workers": 7})),
             lambda: res.__setitem__("rate", api("PUT", "/api/config/rate_limit", {"per_ip": 101 + i}))])
        code, live = api("GET", "/api/config")
        if (res["server"][0] != 500 or res["rate"][0] != 500 or
                res["rate"][1].get("applied") is not True or
                live["server"]["workers"] != workers0 or live["rate_limit"]["per_ip"] != 101 + i):
            bad.append("round %d: server %d rate %d -> live workers %s per_ip %s" %
                       (i, res["server"][0], res["rate"][0], live["server"]["workers"],
                        live["rate_limit"]["per_ip"]))
    report("concurrent unsaved changes: restart-only undone, live one kept (%d rounds)" % rounds,
           not bad, "; ".join(bad[:3]))

elif mode == "tls":
    conf, pid = sys.argv[4], int(sys.argv[5])
    stop, bad = threading.Event(), []

    def hup():
        while not stop.is_set():
            os.kill(pid, signal.SIGHUP)
            time.sleep(0.01)

    h = threading.Thread(target=hup)
    h.start()
    n, end = 0, time.time() + 10           # a reload every 0.5 s: about 20 of them
    try:
        choices = ["X25519:P-256", "P-256:X25519"]
        while time.time() < end:
            want = choices[n % 2]
            n += 1
            code, j = api("PUT", "/api/config/tls", {"groups": want})
            code2, live = api("GET", "/api/config")
            f = file_values(conf, "tls", "groups")
            if code != 200 or live["tls"]["groups"] != want or f != [want]:
                bad.append("%d %s -> live %s file %s" % (code, want, live["tls"]["groups"], f))
    finally:
        stop.set()
        h.join()
    report("[tls] changes during SIGHUP reloads: live = file = the change (%d changes)" % n,
           not bad, "; ".join(bad[:3]) + (" (%d bad)" % len(bad)))
