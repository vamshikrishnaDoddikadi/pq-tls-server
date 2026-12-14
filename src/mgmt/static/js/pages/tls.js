/**
 * TLS / SSL configuration page — Crypto Agility Panel
 */
var TlsPage = {
    _active: [],    /* ordered group names; '/' marks a preference-tuple break */
    _meta: {},      /* canonical name -> { name, label, nist_level, family, offer } */
    _dragIdx: -1,

    /* The server's default list (OpenSSL >= 3.5 syntax): the PQ hybrids form
     * the first preference tuple, so a PQ-capable client gets PQ even when
     * its first key share is classical. */
    DEFAULT_GROUPS: 'X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256',

    /* TLS group names that OpenSSL (>= 3.5 natively, or oqs-provider)
     * accepts. Level = ML-KEM security category (classical groups have
     * none); the last column marks the groups listed under "Available". */
    CATALOG: [
        ['X25519MLKEM768',     'X25519 + ML-KEM-768',     3, 'Hybrid', 1],
        ['SecP256r1MLKEM768',  'P-256 + ML-KEM-768',      3, 'Hybrid', 1],
        ['SecP384r1MLKEM1024', 'P-384 + ML-KEM-1024',     5, 'Hybrid', 1],
        ['MLKEM512',           'ML-KEM-512',              1, 'PQ', 0],
        ['MLKEM768',           'ML-KEM-768',              3, 'PQ', 1],
        ['MLKEM1024',          'ML-KEM-1024',             5, 'PQ', 1],
        ['x25519_mlkem512',    'X25519 + ML-KEM-512 (oqs-provider)', 1, 'Hybrid', 0],
        ['p256_mlkem512',      'P-256 + ML-KEM-512 (oqs-provider)',  1, 'Hybrid', 0],
        ['p384_mlkem768',      'P-384 + ML-KEM-768 (oqs-provider)',  3, 'Hybrid', 0],
        ['x448_mlkem768',      'X448 + ML-KEM-768 (oqs-provider)',   3, 'Hybrid', 0],
        ['p521_mlkem1024',     'P-521 + ML-KEM-1024 (oqs-provider)', 5, 'Hybrid', 0],
        ['X25519',             'X25519',                  0, 'Classical', 1],
        ['P-256',              'P-256 (secp256r1)',       0, 'Classical', 1],
        ['P-384',              'P-384 (secp384r1)',       0, 'Classical', 1],
        ['P-521',              'P-521 (secp521r1)',       0, 'Classical', 0],
        ['X448',               'X448',                    0, 'Classical', 0]
    ],
    ALIASES: { secp256r1: 'P-256', prime256v1: 'P-256', secp384r1: 'P-384',
               secp521r1: 'P-521', x25519: 'X25519', x448: 'X448' },

    render: function() {
        return '<h2 class="page-title">TLS / SSL</h2>' +
            '<div id="tlsContent"><div class="loading">Loading...</div></div>';
    },

    init: function() {
        /* /api/algorithms only adds names; the page works without it */
        var algos = API.getAlgorithms().catch(function() { return null; });
        Promise.all([API.getConfig(), algos]).then(function(results) {
            TlsPage._buildMeta(results[1]);
            TlsPage.renderContent(results[0]);
        }).catch(function(e) { Toast.error('Failed to load TLS config: ' + e.message); });
    },

    /* Canonical spelling of a group token (without the OpenSSL '*', '?'
     * and '-' prefixes), so 'x25519' and 'X25519' are the same group. */
    _canon: function(g) {
        g = String(g).replace(/^[*?\-]+/, '');
        var lower = g.toLowerCase();
        if (TlsPage.ALIASES[lower]) return TlsPage.ALIASES[lower];
        for (var k in TlsPage._meta) {
            if (k.toLowerCase() === lower) return k;
        }
        return g;
    },

    /* Family and level for a name the catalog does not know */
    _guess: function(name) {
        var pq = /mlkem|kyber|frodo|bike|hqc/i.test(name);
        var classical = /x25519|x448|p256|p384|p521|secp|bp\d|brainpool/i.test(name);
        var m = /(512|768|1024)/.exec(name);
        return {
            name: name, label: name,
            nist_level: pq && m ? { 512: 1, 768: 3, 1024: 5 }[m[1]] : 0,
            family: pq ? (classical ? 'Hybrid' : 'PQ') : (classical ? 'Classical' : 'Unknown'),
            offer: false
        };
    },

    _buildMeta: function(algos) {
        TlsPage._meta = {};
        TlsPage.CATALOG.forEach(function(c) {
            TlsPage._meta[c[0]] = { name: c[0], label: c[1], nist_level: c[2],
                                    family: c[3], offer: !!c[4] };
        });
        /* plus any TLS group the server's registry names */
        ((algos && algos.hybrid_kems) || []).forEach(function(h) {
            if (!h.tls_group || TlsPage._meta[TlsPage._canon(h.tls_group)]) return;
            var m = TlsPage._guess(h.tls_group);
            m.label = h.label || h.tls_group;
            TlsPage._meta[h.tls_group] = m;
        });
    },

    _metaFor: function(token) {
        return TlsPage._meta[TlsPage._canon(token)] || TlsPage._guess(token);
    },

    /* "A:B/C:D" -> ['A', 'B', '/', 'C', 'D'] */
    _parseGroups: function(str) {
        var out = [];
        String(str || '').split('/').forEach(function(tuple) {
            var names = tuple.split(':').map(function(x) { return x.trim(); }).filter(Boolean);
            if (!names.length) return;
            if (out.length) out.push('/');
            out = out.concat(names);
        });
        return out;
    },

    /* inverse of _parseGroups; drops empty tuples */
    _groupsString: function(list) {
        return TlsPage._parseGroups(list.join(':').replace(/:?\/:?/g, '/'))
                      .join(':').replace(/:\/:/g, '/');
    },

    renderContent: function(cfg) {
        var tls = cfg.tls || {};

        /* Parse current groups into active list */
        TlsPage._active = TlsPage._parseGroups(tls.groups);

        var html = '';

        /* ---- Certificate card ---- */
        html += '<div class="card mb-4">' +
            '<div class="card-header"><h3>Current Certificate ' +
            '<span class="badge badge-green">Applied Live</span></h3>' +
            '<div class="btn-group">' +
            '<button class="btn btn-sm" onclick="TlsPage.reloadCerts()">Reload Certs</button>' +
            '</div></div>' +
            '<div class="form-group"><label>Certificate File</label>' +
            '<input type="text" id="tlsCert" value="' + escHtml(tls.cert || '') + '"></div>' +
            '<div class="form-group"><label>Private Key File</label>' +
            '<input type="text" id="tlsKey" value="' + escHtml(tls.key || '') + '"></div>' +
            '<div class="form-group"><label>CA File (client auth)</label>' +
            '<input type="text" id="tlsCa" value="' + escHtml(tls.ca || '') + '"></div>' +
            '<div class="form-group inline-flex">' +
            '<label>Require Client Auth</label>' +
            '<label class="toggle"><input type="checkbox" id="tlsClientAuth"' +
            (tls.client_auth ? ' checked' : '') + '>' +
            '<span class="toggle-slider"></span></label></div>' +
            '</div>';

        /* ---- Crypto Agility Panel ---- */
        html += '<div class="card mb-4">' +
            '<h3>Key Exchange Groups <span class="badge badge-green">Applied Live</span></h3>' +
            '<p class="text-muted">Order is preference. A tuple break (/) starts a new ' +
            'preference tuple: the server picks from the first tuple the client supports, ' +
            'even if it has to ask the client for another key share.</p>' +
            '<div class="algo-list-header">Active Groups ' +
            '<span class="text-secondary">— drag to reorder</span></div>' +
            '<div class="algo-list" id="algoActive"' +
            ' ondragover="TlsPage._onDragOver(event)"' +
            ' ondrop="TlsPage._onDrop(event)"></div>' +
            '<div class="algo-list-header mt-4">Available</div>' +
            '<div class="algo-list" id="algoAvailable"></div>' +
            '<div class="algo-preview-wrap">' +
            '<label>Preview</label>' +
            '<div class="algo-preview" id="algoPreview"></div>' +
            '</div>' +
            '<div class="btn-group mt-4">' +
            '<button class="btn btn-primary" onclick="TlsPage.saveGroups()">Save Groups</button>' +
            '<button class="btn" onclick="TlsPage.addBreak()">Add Tuple Break</button>' +
            '<button class="btn" onclick="TlsPage.restoreDefault()">Restore Default</button>' +
            '</div></div>';

        /* ---- Protocol Settings ---- */
        html += '<div class="card mb-4">' +
            '<h3>Protocol Settings <span class="badge badge-green">Applied Live</span></h3>' +
            '<div class="form-group"><label>Minimum TLS Version</label>' +
            '<select id="tlsMinVer">' +
            '<option value="1.3"' + (tls.min_version === '1.3' ? ' selected' : '') + '>TLS 1.3</option>' +
            '<option value="1.2"' + (tls.min_version === '1.2' ? ' selected' : '') + '>TLS 1.2</option>' +
            '</select></div>' +
            '<div class="form-group"><label>Session Cache Size</label>' +
            '<input type="number" id="tlsSessionCache" value="' + escHtml(tls.session_cache_size || 0) + '">' +
            '</div>' +
            '<div class="btn-group">' +
            '<button class="btn btn-primary" onclick="TlsPage.save()">Save Changes</button>' +
            '</div></div>';

        document.getElementById('tlsContent').innerHTML = html;

        TlsPage._updateAlgoUI();
    },

    /* ---- Badge helpers ---- */

    _levelBadge: function(level) {
        if (!level) return '';
        var cls = level >= 5 ? 'l5' : level >= 3 ? 'l3' : 'l1';
        return '<span class="algo-badge algo-badge-' + cls + '">L' + level + '</span>';
    },

    _familyBadge: function(family) {
        var cls = family === 'Hybrid' ? 'hybrid' :
                  family === 'Classical' ? 'classical' : 'pq';
        return '<span class="algo-badge algo-badge-' + cls + '">' + escHtml(family) + '</span>';
    },

    /* ---- Card rendering ----
     * Handlers find their entry through data attributes (escaped), never
     * through a name spliced into JavaScript source. */

    _renderActiveCard: function(group, idx) {
        var open = '<div class="algo-card%CLS%" draggable="true" data-idx="' + idx + '"' +
            ' ondragstart="TlsPage._onDragStart(event)"' +
            ' ondragend="TlsPage._onDragEnd(event)">' +
            '<span class="drag-handle">⠿</span>';
        var remove = '<span class="algo-card-action" ' +
            'onclick="TlsPage.removeAt(+this.parentNode.dataset.idx)" title="Remove">×</span>';
        if (group === '/') {
            return open.replace('%CLS%', ' algo-break') +
                '<span class="algo-card-name text-muted">── tuple break (/) ──</span>' +
                remove + '</div>';
        }
        var m = TlsPage._metaFor(group);
        var label = m.label + (group !== m.name ? ' [' + group + ']' : '');
        return open.replace('%CLS%', '') +
            '<span class="algo-priority-num">' + (idx + 1) + '</span>' +
            '<span class="algo-card-name" title="' + escHtml(group) + '">' + escHtml(label) + '</span>' +
            '<span class="algo-card-badges">' +
            TlsPage._levelBadge(m.nist_level) +
            TlsPage._familyBadge(m.family) +
            '</span>' + remove + '</div>';
    },

    _renderAvailableCard: function(group) {
        var m = TlsPage._meta[group];
        return '<div class="algo-card disabled" data-group="' + escHtml(group) + '">' +
            '<span class="algo-card-action add" ' +
            'onclick="TlsPage.addAlgo(this.parentNode.dataset.group)" title="Add">+</span>' +
            '<span class="algo-card-name" title="' + escHtml(group) + '">' + escHtml(m.label) + '</span>' +
            '<span class="algo-card-badges">' +
            TlsPage._levelBadge(m.nist_level) +
            TlsPage._familyBadge(m.family) +
            '</span>' +
            '</div>';
    },

    _updateAlgoUI: function() {
        /* Active cards */
        var activeHtml = '';
        TlsPage._active.forEach(function(g, i) {
            activeHtml += TlsPage._renderActiveCard(g, i);
        });
        if (!activeHtml) {
            activeHtml = '<div class="text-muted" style="padding:16px;font-size:0.8em;' +
                'text-align:center">No active groups — click + to add from available</div>';
        }
        var el = document.getElementById('algoActive');
        if (el) el.innerHTML = activeHtml;

        /* Available cards (offered groups not currently active) */
        var activeSet = {};
        TlsPage._active.forEach(function(g) { activeSet[TlsPage._canon(g)] = true; });
        var availHtml = '';
        Object.keys(TlsPage._meta).forEach(function(g) {
            if (TlsPage._meta[g].offer && !activeSet[g]) availHtml += TlsPage._renderAvailableCard(g);
        });
        if (!availHtml) {
            availHtml = '<div class="text-muted" style="padding:16px;font-size:0.8em;' +
                'text-align:center">All algorithms are active</div>';
        }
        el = document.getElementById('algoAvailable');
        if (el) el.innerHTML = availHtml;

        /* Preview string */
        el = document.getElementById('algoPreview');
        if (el) el.textContent = TlsPage._groupsString(TlsPage._active) || '(none)';
    },

    /* ---- Add / Remove ---- */

    addAlgo: function(group) {
        if (TlsPage._active.indexOf(group) < 0) {
            TlsPage._active.push(group);
            TlsPage._updateAlgoUI();
        }
    },

    removeAt: function(idx) {
        if (idx >= 0 && idx < TlsPage._active.length) {
            TlsPage._active.splice(idx, 1);
            TlsPage._updateAlgoUI();
        }
    },

    addBreak: function() {
        TlsPage._active.push('/');
        TlsPage._updateAlgoUI();
    },

    restoreDefault: function() {
        TlsPage._active = TlsPage._parseGroups(TlsPage.DEFAULT_GROUPS);
        TlsPage._updateAlgoUI();
    },

    /* ---- Drag & Drop (HTML5) ---- */

    _onDragStart: function(e) {
        var card = e.target.closest('.algo-card');
        if (!card) return;
        TlsPage._dragIdx = parseInt(card.dataset.idx, 10);
        card.classList.add('dragging');
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', card.dataset.idx);
    },

    _onDragOver: function(e) {
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        /* Highlight drop target */
        document.querySelectorAll('.algo-card.drag-over').forEach(function(c) {
            c.classList.remove('drag-over');
        });
        var card = e.target.closest('.algo-card');
        if (card && card.dataset.idx !== undefined) {
            card.classList.add('drag-over');
        }
    },

    /* The dragged entry takes the position of the card it is dropped on. */
    _onDrop: function(e) {
        e.preventDefault();
        document.querySelectorAll('.algo-card.drag-over').forEach(function(c) {
            c.classList.remove('drag-over');
        });
        if (TlsPage._dragIdx < 0) return;

        var card = e.target.closest('.algo-card');
        var dropIdx = card && card.dataset.idx !== undefined
            ? parseInt(card.dataset.idx, 10)
            : TlsPage._active.length - 1;
        var dragIdx = TlsPage._dragIdx;

        if (dragIdx !== dropIdx) {
            var item = TlsPage._active.splice(dragIdx, 1)[0];
            TlsPage._active.splice(dropIdx, 0, item);
        }
        TlsPage._dragIdx = -1;
        TlsPage._updateAlgoUI();
    },

    _onDragEnd: function(e) {
        TlsPage._dragIdx = -1;
        document.querySelectorAll('.algo-card.dragging').forEach(function(c) {
            c.classList.remove('dragging');
        });
    },

    /* ---- Save ---- */

    saveGroups: function() {
        var groups = TlsPage._groupsString(TlsPage._active);
        if (!groups) { Toast.error('Select at least one group'); return; }
        API.putTls({ groups: groups }).then(function(r) {
            if (r.restart_required) {
                Toast.warning('Groups saved. Restart required to apply.');
                PQ.showRestartBanner();
            } else {
                Toast.success('Key exchange groups applied');
            }
        }).catch(function(e) { Toast.error('Failed to save groups: ' + e.message); });
    },

    save: function() {
        API.putTls({
            cert: Form.getValue('tlsCert'),
            key: Form.getValue('tlsKey'),
            ca: Form.getValue('tlsCa'),
            client_auth: Form.getValue('tlsClientAuth'),
            min_version: Form.getValue('tlsMinVer'),
            session_cache_size: Form.getInt('tlsSessionCache')
        }).then(function(r) {
            if (r.restart_required) {
                Toast.warning('Saved. Restart required to apply changes.');
                PQ.showRestartBanner();
            } else {
                Toast.success('TLS settings applied');
            }
        }).catch(function(e) { Toast.error('Failed to save TLS settings: ' + e.message); });
    },

    reloadCerts: function() {
        API.reloadTls().then(function(r) {
            if (r.status === 'ok') Toast.success('Certificates reloaded');
            else Toast.error('Reload failed');
        }).catch(function(e) { Toast.error('Reload failed: ' + e.message); });
    },

    destroy: function() {}
};
