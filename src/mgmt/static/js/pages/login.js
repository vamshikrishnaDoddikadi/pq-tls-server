/**
 * Login page
 */
var LoginPage = {
    render: function() {
        return '<div class="login-card">' +
            '<h2>PQ-TLS Server</h2>' +
            '<p class="subtitle">Management Dashboard</p>' +
            '<div class="login-error" id="loginError"></div>' +
            '<div class="form-group">' +
            '<label>Username</label>' +
            '<input type="text" id="loginUser" placeholder="admin" autocomplete="username">' +
            '</div>' +
            '<div class="form-group">' +
            '<label>Password</label>' +
            '<input type="password" id="loginPass" placeholder="Password" autocomplete="current-password">' +
            '</div>' +
            '<div class="form-group" id="loginTotpGroup" style="display:none">' +
            '<label>Authentication code (2FA)</label>' +
            '<input type="text" id="loginTotp" placeholder="6-digit code" inputmode="numeric" ' +
            'autocomplete="one-time-code" maxlength="6">' +
            '</div>' +
            '<button class="btn btn-primary" style="width:100%;justify-content:center;margin-top:8px" data-on-click="LoginPage.submit">Sign In</button>' +
            '</div>';
    },

    /* status: the /api/auth/status answer, if the caller already has it */
    show: function(status) {
        document.getElementById('loginContainer').innerHTML = this.render();
        document.getElementById('loginOverlay').style.display = 'flex';
        document.getElementById('appLayout').style.display = 'none';

        /* Enter key submits */
        ['loginUser', 'loginPass', 'loginTotp'].forEach(function(id) {
            document.getElementById(id).addEventListener('keydown', function(e) {
                if (e.key === 'Enter') LoginPage.submit();
            });
        });

        if (status) {
            if (status.totp_required) LoginPage.showTotp();
        } else {
            API.authStatus().then(function(s) {
                if (s.totp_required) LoginPage.showTotp();
            }, function() {});
        }
    },

    showTotp: function() {
        var g = document.getElementById('loginTotpGroup');
        if (g) g.style.display = '';
    },

    hide: function() {
        document.getElementById('loginOverlay').style.display = 'none';
        document.getElementById('appLayout').style.display = 'flex';
    },

    submit: function() {
        var user = Form.getValue('loginUser');
        var pass = Form.getValue('loginPass');
        var code = (Form.getValue('loginTotp') || '').replace(/\s+/g, '');
        var errEl = document.getElementById('loginError');
        function fail(msg) {
            errEl.textContent = msg;
            errEl.style.display = 'block';
        }

        if (!user || !pass) {
            fail('Please enter username and password');
            return;
        }

        API.login(user, pass, code).then(function(data) {
            if (!data.token) { fail('Login failed'); return; }
            API.setToken(data.token);
            LoginPage.hide();
            PQ.init();
            Toast.success('Logged in successfully');
        }, function(e) {
            /* The server asks for a code when 2FA is on: offer the field. */
            if (/2FA|TOTP/i.test(e.message)) LoginPage.showTotp();
            Form.setValue('loginTotp', '');
            fail(e.status ? e.message : 'Connection error');
        });
    }
};
