/**
 * Real-time log viewer page
 */
var LogsPage = {
    evtSrc: null,
    autoScroll: true,
    paused: false,
    filterLevel: { DEBUG: true, INFO: true, WARN: true, ERROR: true },
    searchText: '',
    entries: [],        /* every received line, so filters can be re-applied */
    MAX_ENTRIES: 1000,

    render: function() {
        return '<h2 class="page-title">Logs</h2>' +
        '<div class="card mb-4">' +
        '<div class="card-header" style="flex-wrap:wrap;gap:8px">' +
        '<div class="inline-flex" style="gap:12px">' +
        '<label style="font-size:0.85em"><input type="checkbox" id="logDebug" checked data-on-change="LogsPage.toggleFilter" data-arg="DEBUG"> DEBUG</label>' +
        '<label style="font-size:0.85em"><input type="checkbox" id="logInfo" checked data-on-change="LogsPage.toggleFilter" data-arg="INFO"> INFO</label>' +
        '<label style="font-size:0.85em"><input type="checkbox" id="logWarn" checked data-on-change="LogsPage.toggleFilter" data-arg="WARN"> WARN</label>' +
        '<label style="font-size:0.85em"><input type="checkbox" id="logError" checked data-on-change="LogsPage.toggleFilter" data-arg="ERROR"> ERROR</label>' +
        '</div>' +
        '<div class="inline-flex" style="gap:8px">' +
        '<input type="text" id="logSearch" placeholder="Filter..." style="width:180px" data-on-input="LogsPage.updateSearch">' +
        '<button class="btn btn-sm" id="logPauseBtn" data-on-click="LogsPage.togglePause">Pause</button>' +
        '<label style="font-size:0.85em"><input type="checkbox" id="logAutoScroll" checked data-on-change="LogsPage.setAutoScroll"> Auto-scroll</label>' +
        '<button class="btn btn-sm" data-on-click="LogsPage.downloadLogs">Download</button>' +
        '</div></div>' +
        '<div id="logViewer" style="background:var(--bg-primary);border:1px solid hsl(var(--border));' +
        'border-radius:6px;height:500px;overflow-y:auto;padding:12px;font-family:var(--font-mono);' +
        'font-size:0.8em;line-height:1.6;white-space:pre-wrap;word-break:break-all"></div>' +
        '</div>';
    },

    init: function() {
        var self = this;
        self.entries = [];
        self.filterLevel = { DEBUG: true, INFO: true, WARN: true, ERROR: true };
        self.searchText = '';
        self.paused = false;

        /* Load recent logs first */
        API.logsRecent(200).then(function(logs) {
            if (Array.isArray(logs)) {
                logs.forEach(function(entry) {
                    self.appendEntry(entry);
                });
            }
        }).catch(function() {});

        /* Live stream (fetch-based SSE, token in the Authorization header) */
        self.evtSrc = API.stream('/api/logs/stream', function(entry) {
            if (!self.paused) self.appendEntry(entry);
        }, function() {
            self.appendLine('--- Log stream disconnected ---', 'ERROR');
        });
    },

    appendEntry: function(entry) {
        if (!entry || !entry.level) return;
        this.entries.push(entry);
        if (this.entries.length > this.MAX_ENTRIES) this.entries.shift();
        if (this.matches(entry)) this.showEntry(entry);
    },

    matches: function(entry) {
        if (this.filterLevel[entry.level] === false) return false;
        var msg = entry.msg || '';
        return !this.searchText || msg.toLowerCase().indexOf(this.searchText) !== -1;
    },

    showEntry: function(entry) {
        this.appendLine('[' + (entry.ts || '') + '] [' + entry.level + '] ' + (entry.msg || ''),
                        entry.level);
    },

    /* Re-apply the level filters and the search to every kept line. */
    rerender: function() {
        var viewer = document.getElementById('logViewer');
        if (!viewer) return;
        viewer.textContent = '';
        var self = this;
        this.entries.forEach(function(e) { if (self.matches(e)) self.showEntry(e); });
    },

    appendLine: function(text, level) {
        var viewer = document.getElementById('logViewer');
        if (!viewer) return;

        var line = document.createElement('div');
        line.textContent = text;

        switch (level) {
        case 'ERROR': line.style.color = 'var(--accent-red)'; break;
        case 'WARN':  line.style.color = 'var(--accent-orange)'; break;
        case 'DEBUG': line.style.color = 'var(--text-muted)'; break;
        default:      line.style.color = 'var(--text-secondary)'; break;
        }

        viewer.appendChild(line);

        /* Limit lines */
        while (viewer.children.length > 1000) {
            viewer.removeChild(viewer.firstChild);
        }

        if (this.autoScroll) {
            viewer.scrollTop = viewer.scrollHeight;
        }
    },

    toggleFilter: function(level) {
        this.filterLevel[level] = document.getElementById('log' + level.charAt(0) + level.slice(1).toLowerCase()).checked;
        this.rerender();
    },

    updateSearch: function() {
        this.searchText = (Form.getValue('logSearch') || '').toLowerCase();
        this.rerender();
    },

    setAutoScroll: function(e, el) {
        this.autoScroll = el.checked;
    },

    togglePause: function() {
        this.paused = !this.paused;
        var btn = document.getElementById('logPauseBtn');
        if (btn) btn.textContent = this.paused ? 'Resume' : 'Pause';
    },

    downloadLogs: function() {
        var viewer = document.getElementById('logViewer');
        if (!viewer) return;
        var text = viewer.innerText;
        var blob = new Blob([text], { type: 'text/plain' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'pq-tls-server-logs.txt';
        a.click();
        URL.revokeObjectURL(url);
    },

    destroy: function() {
        if (this.evtSrc) { this.evtSrc.close(); this.evtSrc = null; }
    }
};
