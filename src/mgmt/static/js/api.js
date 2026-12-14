/**
 * API client — fetch wrappers for all management endpoints
 */
var API = (function() {
    /* sessionStorage: the token ends with the tab, not with a logout that
     * never happens, and other tabs do not share it. */
    var token = sessionStorage.getItem('mgmt_token') || '';

    function headers(extra) {
        var h = { 'Content-Type': 'application/json' };
        if (token) h['Authorization'] = 'Bearer ' + token;
        if (extra) Object.assign(h, extra);
        return h;
    }

    /* Resolves with the parsed JSON body of a 2xx response. Anything else
     * rejects with an Error whose message is the server's "error" text (and
     * .status / .data set), so callers can never mistake a refused or
     * rolled-back change for success. A 401 on an authenticated route means
     * the session is gone: back to the login screen. A 401 from login or
     * setup is just a wrong answer and is left to the form to show. */
    function sessionExpired() {
        token = '';
        sessionStorage.removeItem('mgmt_token');
        PQ.showLogin();
    }

    function request(method, path, body) {
        var opts = { method: method, headers: headers(), credentials: 'omit' };
        if (body) opts.body = JSON.stringify(body);
        return fetch(path, opts).then(function(r) {
            return r.json().catch(function() { return {}; }).then(function(data) {
                if (r.ok) return data;
                var err = new Error((data && data.error) || ('HTTP ' + r.status));
                err.status = r.status;
                err.data = data;
                if (r.status === 401 && path.indexOf('/api/auth/') !== 0) {
                    sessionExpired();
                    err.message = 'Session expired, please sign in again';
                }
                throw err;
            });
        });
    }

    return {
        setToken: function(t) {
            token = t;
            sessionStorage.setItem('mgmt_token', t);
        },

        clearToken: function() {
            token = '';
            sessionStorage.removeItem('mgmt_token');
        },

        /* Toast for a save the server accepted (2xx). When the change could
         * not be written to the configuration file (no --config, file not
         * writable) the answer has "saved": false and a "warning" that says
         * how to keep it: that is shown instead of a success. */
        notifySaved: function(r, done) {
            r = r || {};
            if (r.restart_required) PQ.showRestartBanner();
            if (r.saved === false || r.warning) {
                Toast.warning(r.warning || 'Applied to the running server, but not saved: ' +
                              'the change is lost at the next restart.');
            } else if (r.restart_required) {
                Toast.warning('Saved. Restart required to apply.');
            } else {
                Toast.success(done);
            }
        },

        getToken: function() { return token; },

        /* Auth */
        login: function(user, pass, totpCode) {
            var body = { username: user, password: pass };
            if (totpCode) body.totp_code = totpCode;
            return request('POST', '/api/auth/login', body);
        },
        logout: function() {
            return request('POST', '/api/auth/logout');
        },
        authStatus: function() {
            return request('GET', '/api/auth/status');
        },
        setup: function(user, pass, setupToken) {
            return request('POST', '/api/auth/setup',
                           { username: user, password: pass, setup_token: setupToken });
        },

        /* Monitoring (no auth) */
        stats: function() {
            return request('GET', '/api/stats');
        },

        /* Read a Server-Sent Events stream with fetch(), so the session
         * token travels in the Authorization header: EventSource could only
         * send it in the URL or in a cookie. onEvent gets each parsed
         * "data:" JSON object, onEnd the reason the stream stopped; like
         * EventSource it reconnects (after 3 s) until close() is called.
         * Returns { close: fn }. */
        stream: function(path, onEvent, onEnd) {
            var ctrl = null, timer = null, closed = false;

            function read(resp) {
                if (!resp.ok || !resp.body) {
                    var e = new Error('HTTP ' + resp.status);
                    e.status = resp.status;
                    throw e;
                }
                var reader = resp.body.getReader();
                var decoder = new TextDecoder();
                var buf = '';
                function pump() {
                    return reader.read().then(function(chunk) {
                        if (chunk.done) throw new Error('stream closed');
                        buf += decoder.decode(chunk.value, { stream: true });
                        var events = buf.split('\n\n');
                        buf = events.pop();
                        events.forEach(function(ev) {
                            if (ev.indexOf('data: ') !== 0) return;
                            var d;
                            try { d = JSON.parse(ev.substring(6)); } catch (ex) { return; }
                            onEvent(d);
                        });
                        return pump();
                    });
                }
                return pump();
            }

            function connect() {
                ctrl = new AbortController();
                fetch(path, { headers: headers(), credentials: 'omit', signal: ctrl.signal })
                .then(read).catch(function(err) {
                    if (closed || (err && err.name === 'AbortError')) return;
                    if (onEnd) onEnd(err);
                    if (err && err.status === 401) { sessionExpired(); return; }
                    timer = setTimeout(connect, 3000);
                });
            }

            connect();
            return { close: function() {
                closed = true;
                clearTimeout(timer);
                ctrl.abort();
            } };
        },

        /* Config */
        getConfig: function() {
            return request('GET', '/api/config');
        },
        putListen: function(data) {
            return request('PUT', '/api/config/listen', data);
        },
        putTls: function(data) {
            return request('PUT', '/api/config/tls', data);
        },
        reloadTls: function() {
            return request('POST', '/api/config/tls/reload');
        },
        putUpstreams: function(data) {
            return request('PUT', '/api/config/upstreams', data);
        },
        putServer: function(data) {
            return request('PUT', '/api/config/server', data);
        },
        putLogging: function(data) {
            return request('PUT', '/api/config/logging', data);
        },
        putRateLimit: function(data) {
            return request('PUT', '/api/config/rate_limit', data);
        },
        putAcl: function(data) {
            return request('PUT', '/api/config/acl', data);
        },

        /* Certificates */
        listCerts: function() {
            return request('GET', '/api/certs');
        },
        uploadCert: function(data) {
            return request('POST', '/api/certs/upload', data);
        },
        generateCert: function(data) {
            return request('POST', '/api/certs/generate', data);
        },
        applyCert: function(name) {
            return request('POST', '/api/certs/' + encodeURIComponent(name) + '/apply');
        },
        certDetails: function(name) {
            return request('GET', '/api/certs/' + encodeURIComponent(name) + '/details');
        },

        /* Management */
        mgmtStatus: function() {
            return request('GET', '/api/mgmt/status');
        },
        restart: function() {
            return request('POST', '/api/mgmt/restart', { confirm: true });
        },

        /* Logs */
        logsRecent: function(lines) {
            return request('GET', '/api/logs/recent?lines=' + (lines || 100));
        },

        /* Algorithms */
        getAlgorithms: function() {
            return request('GET', '/api/algorithms');
        }
    };
})();
