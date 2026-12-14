/**
 * Sortable table helper
 */
var Table = {
    render: function(containerId, columns, rows, actions) {
        var html = '<div class="table-wrap"><table><thead><tr>';
        columns.forEach(function(col) {
            html += '<th>' + col.label + '</th>';
        });
        if (actions) html += '<th>Actions</th>';
        html += '</tr></thead><tbody>';

        if (rows.length === 0) {
            html += '<tr><td colspan="' + (columns.length + (actions ? 1 : 0)) +
                    '" style="text-align:center;color:var(--text-muted);padding:24px">' +
                    'No entries</td></tr>';
        }

        rows.forEach(function(row, idx) {
            html += '<tr>';
            columns.forEach(function(col) {
                var val = row[col.key];
                /* Raw values are escaped; render() returns trusted markup
                 * and must escape any data it interpolates itself. */
                val = col.render ? col.render(val, row, idx) : escHtml(val);
                html += '<td>' + (val != null ? val : '') + '</td>';
            });
            if (actions) {
                html += '<td class="btn-group">';
                actions.forEach(function(act) {
                    /* act.disabled(row): a string (the reason, shown as a
                     * tooltip) disables the button */
                    var off = act.disabled ? act.disabled(row) : '';
                    html += '<button class="btn btn-sm" data-on-click="' + act.handler +
                            '" data-arg="' + idx + '"' +
                            (off ? ' disabled title="' + escHtml(off) + '"' : '') + '>' +
                            act.label + '</button>';
                });
                html += '</td>';
            }
            html += '</tr>';
        });

        html += '</tbody></table></div>';
        document.getElementById(containerId).innerHTML = html;
    }
};
