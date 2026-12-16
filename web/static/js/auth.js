/* ScamVex AI — account pages (login / register). No inline scripts. */
(function () {
    'use strict';

    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';

    async function postJSON(url, body) {
        const res = await fetch(url, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrfToken },
            body: JSON.stringify(body),
        });
        let data = {};
        try { data = await res.json(); } catch (_) { /* non-JSON error page */ }
        if (res.status === 429 && !data.error) {
            data.error = 'Too many attempts. Please wait a moment and try again.';
        }
        return { ok: res.ok, status: res.status, data };
    }

    function showMsg(text, ok = false) {
        const box = document.getElementById('authMsg');
        if (!box) return;
        box.textContent = text;            // textContent: never interpret as HTML
        box.className = 'auth-msg' + (ok ? ' ok' : '');
        box.hidden = false;
    }

    function busy(form, on) {
        const btn = form.querySelector('button[type="submit"]');
        if (btn) btn.disabled = on;
    }

    // ── Login ────────────────────────────────────────
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
        const resendBtn = document.getElementById('resendBtn');
        const altLogin = document.getElementById('altLogin');
        if (altLogin && /use_(org|regular)_login/.test(window.location.search)) altLogin.hidden = false;

        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            busy(loginForm, true);
            if (resendBtn) resendBtn.hidden = true;
            const email = loginForm.elements.email.value.trim();
            const { ok, data } = await postJSON('/api/auth/login', {
                email, password: loginForm.elements.password.value, next: loginForm.dataset.next,
                context: loginForm.dataset.context || 'individual',
            });
            busy(loginForm, false);
            if (ok) {
                window.location.assign(data.next || '/');   // server already validated it
                return;
            }
            loginForm.elements.password.value = '';
            showMsg(data.error || 'Sign-in failed. Please try again.');
            if (data.code === 'email_unverified' && resendBtn) resendBtn.hidden = false;
            const alt = document.getElementById('altLogin');
            if (alt) {
                alt.hidden = !['use_org_login', 'use_regular_login'].includes(data.code);
                if (alt.tagName === 'BUTTON') {
                    alt.textContent = data.code === 'use_org_login' ? 'Switch to organization sign-in' : 'Switch to regular sign-in';
                }
            }
        });

        if (resendBtn) resendBtn.addEventListener('click', async () => {
            resendBtn.disabled = true;
            const { data } = await postJSON('/api/auth/resend-verification', {
                email: loginForm.elements.email.value.trim(),
            });
            showMsg(data.message || data.error || 'Request sent.', true);
            resendBtn.hidden = true;
            resendBtn.disabled = false;
        });
    }

    // ── Register ─────────────────────────────────────
    const registerForm = document.getElementById('registerForm');
    if (registerForm) {
        registerForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const password = registerForm.elements.password.value;
            if (password.length < 12) {
                showMsg('Password must be at least 12 characters.');
                return;
            }
            busy(registerForm, true);
            const { ok, data } = await postJSON('/api/auth/register', {
                email: registerForm.elements.email.value.trim(), password,
            });
            busy(registerForm, false);
            if (ok) {
                document.getElementById('registerPanel').hidden = true;
                document.getElementById('registerDone').hidden = false;
                return;
            }
            showMsg(data.error || 'Registration failed. Please try again.');
        });
    }

    // ── Organization registration ────────────────────
    const orgRegisterForm = document.getElementById('orgRegisterForm');
    if (orgRegisterForm) {
        const signedIn = orgRegisterForm.dataset.signedIn === '1';
        const emailInput = orgRegisterForm.elements.email;
        const preview = document.getElementById('domainPreview');
        if (emailInput && preview) {
            emailInput.addEventListener('input', () => {
                const at = emailInput.value.lastIndexOf('@');
                const domain = at > 0 ? emailInput.value.slice(at + 1).trim().toLowerCase() : '';
                preview.textContent = domain ? `Members will use @${domain} addresses.` : '';
                preview.hidden = !domain;
            });
        }
        orgRegisterForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const body = { name: orgRegisterForm.elements.name.value.trim() };
            if (!signedIn) {
                body.email = emailInput.value.trim();
                body.password = orgRegisterForm.elements.password.value;
                if (body.password.length < 12) { showMsg('Password must be at least 12 characters.'); return; }
            }
            busy(orgRegisterForm, true);
            const { ok, data } = await postJSON('/api/org/register', body);
            busy(orgRegisterForm, false);
            if (!ok) { showMsg(data.error || 'Registration failed. Please try again.'); return; }
            if (!data.needs_email_verification) { window.location.assign('/org'); return; }
            document.getElementById('doneEmail').textContent = data.email;
            document.getElementById('orgRegisterPanel').hidden = true;
            document.getElementById('orgRegisterDone').hidden = false;
        });
    }

    // ── Member activation ────────────────────────────
    const activateForm = document.getElementById('activateForm');
    if (activateForm) {
        activateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const password = activateForm.elements.password.value;
            if (password.length < 12) { showMsg('Password must be at least 12 characters.'); return; }
            busy(activateForm, true);
            const { ok, data } = await postJSON('/api/org/activate', { token: activateForm.dataset.token, password });
            busy(activateForm, false);
            if (ok) { window.location.assign(data.next || '/'); return; }
            showMsg(data.error || 'Activation failed. Please try again.');
        });
    }

    const activationRequestForm = document.getElementById('activationRequestForm');
    if (activationRequestForm) {
        activationRequestForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            busy(activationRequestForm, true);
            const { data } = await postJSON('/api/org/activation-request', { email: activationRequestForm.elements.email.value.trim() });
            busy(activationRequestForm, false);
            showMsg(data.message || data.error || 'Request sent.', !data.error);
        });
    }

    // ── Logout (header button on the main page) ─────
    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
        logoutBtn.addEventListener('click', async () => {
            logoutBtn.disabled = true;
            await postJSON('/api/auth/logout', {});
            window.location.assign('/');
        });
    }
})();
