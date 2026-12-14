/**
 * PQ-TLS Management — SPA Router & App Controller
 */
/* Escape text for HTML element content AND quoted attribute values. */
window.escHtml = function(s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
};

/* Event handlers are named in the markup, not written into it:
 * data-on-click="Page.method" (also data-on-change, -input, -dragstart,
 * -dragend, -dragover, -drop). The method is called with data-arg (a
 * string) if the element has one, else with the event, and the element.
 * No inline script, so the CSP can forbid it (script-src 'self'). */
['click', 'change', 'input', 'dragstart', 'dragend', 'dragover', 'drop'].forEach(function(type) {
    document.addEventListener(type, function(e) {
        var el = e.target && e.target.closest ? e.target.closest('[data-on-' + type + ']') : null;
        if (!el || el.disabled) return;
        var name = el.getAttribute('data-on-' + type).split('.');
        var obj = name.length === 2 ? window[name[0]] : null;
        var fn = obj && obj[name[1]];
        if (typeof fn !== 'function') return;
        fn.call(obj, el.hasAttribute('data-arg') ? el.getAttribute('data-arg') : e, el);
    });
});

var PQ = (function() {
    var currentPage = null;
    var pages = {
        dashboard: DashboardPage,
        tls: TlsPage,
        upstreams: UpstreamsPage,
        security: SecurityPage,
        settings: SettingsPage,
        certificates: CertificatesPage,
        logs: LogsPage
    };

    function getRoute() {
        var hash = window.location.hash || '#/dashboard';
        return hash.replace('#/', '').split('?')[0];
    }

    function navigate(route) {
        /* Destroy previous page */
        if (currentPage && currentPage.destroy) {
            currentPage.destroy();
        }

        var page = pages[route];
        if (!page) {
            route = 'dashboard';
            page = pages[route];
        }

        /* Update nav */
        document.querySelectorAll('.nav-link').forEach(function(el) {
            el.classList.toggle('active', el.getAttribute('data-page') === route);
        });

        /* Render page */
        var content = document.getElementById('pageContent');
        content.innerHTML = page.render();

        currentPage = page;

        /* Init after render */
        if (page.init) {
            page.init();
        }
    }

    function showApp() {
        document.getElementById('loginOverlay').style.display = 'none';
        document.getElementById('setupOverlay').style.display = 'none';
        document.getElementById('appLayout').style.display = 'flex';
        navigate(getRoute());
        checkRestartPending();
    }

    function checkRestartPending() {
        API.getConfig().then(function(cfg) {
            if (cfg.restart_pending) {
                document.getElementById('restartBanner').style.display = 'flex';
            }
            /* Warn before a change is made, not after it fails to save */
            var b = document.getElementById('configBanner');
            if (cfg.config_writable === false) {
                document.getElementById('configBannerText').textContent =
                    'Changes made here cannot be saved' +
                    (cfg.config_file ? ' to ' + cfg.config_file : '') +
                    ': they apply to the running server and are lost at the next restart. ' +
                    'Make the file writable by the server, or start it with --config FILE ' +
                    '(a writable file).';
                b.style.display = 'flex';
            } else {
                b.style.display = 'none';
            }
        }).catch(function() {});
    }

    /* Hash-based routing */
    window.addEventListener('hashchange', function() {
        if (document.getElementById('appLayout').style.display !== 'none') {
            navigate(getRoute());
        }
    });

    /* Logout handler */
    document.getElementById('logoutBtn').addEventListener('click', function(e) {
        e.preventDefault();
        API.logout().then(function() {
            API.clearToken();
            if (currentPage && currentPage.destroy) currentPage.destroy();
            LoginPage.show();
            Toast.info('Logged out');
        }).catch(function() {
            API.clearToken();
            if (currentPage && currentPage.destroy) currentPage.destroy();
            LoginPage.show();
        });
    });

    return {
        init: function() {
            showApp();
        },

        showLogin: function() {
            if (currentPage && currentPage.destroy) currentPage.destroy();
            currentPage = null;
            LoginPage.show();
        },

        showRestartBanner: function() {
            document.getElementById('restartBanner').style.display = 'flex';
        },

        hideBanner: function(id) {
            document.getElementById(id).style.display = 'none';
        },

        restartServer: function() {
            Modal.confirm('Restart Server',
                'This will restart the PQ-TLS server. Active connections will be drained. Continue?',
                function() {
                    API.restart().then(function() {
                        Toast.info('Server is restarting...');
                        document.getElementById('restartBanner').style.display = 'none';
                        /* Wait and try to reconnect */
                        setTimeout(function() {
                            window.location.reload();
                        }, 3000);
                    }).catch(function(e) {
                        Toast.error('Restart request failed: ' + e.message);
                    });
                }
            );
        }
    };
})();

/* Boot. The second .then() argument only handles a failed status request:
 * an error while a page initialises must not bounce a valid session back to
 * the login screen. */
API.authStatus().then(function(data) {
    if (data.authenticated) {
        PQ.init();
    } else if (data.needs_setup) {
        SetupPage.show();
    } else {
        API.clearToken();
        LoginPage.show(data);
    }
}, function() {
    LoginPage.show();
});
