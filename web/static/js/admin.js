/* ScamVex AI — admin console.
 * All server data is rendered with textContent / DOM nodes, never as HTML. */
(function () {
    'use strict';

    const CSRF = document.querySelector('meta[name="csrf-token"]')?.content || '';
    const PLAN_LABEL = { free: 'FREE', paid: 'PRO', org: 'ORG', admin: 'ADMIN', anonymous: 'GUEST' };
    const STATUS_LABEL = { active: 'ACTIVE', pending: 'PENDING', disabled: 'BLOCKED' };
    const FEATURE_LABEL = {
        scans_per_day: 'Scans per day',
        scans_per_seat_per_day: 'Scans per seat per day',
        history_days: 'History retention (days)',
        batch_max_urls: 'Batch scan size (URLs)',
        api_access: 'API access',
        shared_history: 'Shared org history',
        audit_log_access: 'Org audit log',
    };

    // ── Helpers ──────────────────────────────────────
    function el(tag, props = {}, ...children) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === 'class') node.className = v;
            else if (k === 'text') node.textContent = v;
            else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
            else if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v === true ? '' : v);
        }
        for (const c of children.flat()) {
            if (c !== null && c !== undefined && c !== false) {
                node.append(c instanceof Node ? c : document.createTextNode(String(c)));
            }
        }
        return node;
    }

    async function api(method, url, body) {
        const opts = { method, credentials: 'same-origin', headers: { 'X-CSRFToken': CSRF } };
        if (body !== undefined) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const res = await fetch(url, opts);
        if (res.status === 401) { window.location.assign('/login?next=/admin'); throw new Error('auth'); }
        let data = {};
        try { data = await res.json(); } catch (_) { /* empty */ }
        if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
        return data;
    }

    function fmtDate(iso) {
        if (!iso) return '—';
        return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    }

    function planBadge(code) {
        return el('span', { class: `adm-badge plan-${code}`, text: PLAN_LABEL[code] || code.toUpperCase() });
    }

    function statusBadge(status) {
        return el('span', { class: `adm-badge status-${status}`, text: STATUS_LABEL[status] || status.toUpperCase() });
    }

    let toastTimer;
    function toast(message, isError = false) {
        const t = document.getElementById('toast');
        t.textContent = message;
        t.className = 'adm-toast' + (isError ? ' error' : '');
        t.hidden = false;
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => { t.hidden = true; }, 4000);
    }

    function setMsg(id, text) {
        const box = document.getElementById(id);
        box.textContent = text;
        box.hidden = !text;
    }

    document.querySelectorAll('dialog [data-close]').forEach((btn) =>
        btn.addEventListener('click', () => btn.closest('dialog').close()));

    // ── Tabs ─────────────────────────────────────────
    const loaders = {
        overview: loadStats, users: loadUsers, plans: loadPlans, orgs: loadOrgs,
        passwords: loadPasswordRequests, activity: loadActivity,
    };
    document.querySelectorAll('.adm-tab').forEach((tab) => tab.addEventListener('click', () => {
        document.querySelectorAll('.adm-tab').forEach((t) => t.classList.toggle('active', t === tab));
        document.querySelectorAll('.adm-panel').forEach((p) => { p.hidden = p.id !== `tab-${tab.dataset.tab}`; });
        loaders[tab.dataset.tab]().catch((e) => toast(e.message, true));
    }));

    async function loadPasswordRequests() {
        const data = await api('GET', '/api/admin/password-reset-requests');
        const rows = document.getElementById('passwordRequestRows');
        rows.replaceChildren(...data.requests.map((request) => {
            const button = el('button', { class: 'acct-btn primary', type: 'button', text: 'CHANGE PASSWORD' });
            button.addEventListener('click', () => {
                document.getElementById('passwordResetPublicId').value = request.public_id;
                document.getElementById('passwordResetEmail').textContent = request.email;
                document.getElementById('passwordResetMsg').hidden = true;
                document.getElementById('passwordResetDialog').showModal();
            });
            return el('tr', {},
                el('td', { text: request.email }),
                el('td', { text: fmtDate(request.requested_at) }),
                el('td', {}, button));
        }));
        if (!data.requests.length) rows.append(el('tr', {}, el('td', { colspan: '3', text: 'No pending password requests.' })));
    }

    document.getElementById('passwordResetForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const publicId = document.getElementById('passwordResetPublicId').value;
        const password = document.getElementById('passwordResetValue').value;
        const msg = document.getElementById('passwordResetMsg');
        try {
            await api('POST', `/api/admin/password-reset-requests/${encodeURIComponent(publicId)}/resolve`, { password });
            document.getElementById('passwordResetDialog').close();
            document.getElementById('passwordResetValue').value = '';
            toast('Password changed successfully.');
            loadPasswordRequests();
        } catch (err) {
            msg.textContent = err.message;
            msg.hidden = false;
        }
    });

    // ── Overview ─────────────────────────────────────
    async function loadStats() {
        const s = await api('GET', '/api/admin/stats');
        const cards = [
            ['TOTAL USERS', s.users_total],
            ['FREE', s.by_plan.free], ['PRO', s.by_plan.paid], ['ORG MEMBERS', s.by_plan.org],
            ['ORGANIZATIONS', s.orgs], ['PENDING', s.by_status.pending || 0],
            ['BLOCKED', s.blocked], ['SCANS TODAY', s.scans_today],
        ];
        document.getElementById('statCards').replaceChildren(...cards.map(([label, value]) =>
            el('div', { class: 'adm-card' },
                el('span', { class: 'adm-card-val', text: value }),
                el('span', { class: 'adm-card-lbl', text: label }))));
    }

    // ── Users ────────────────────────────────────────
    const userState = { page: 1, total: 0, pageSize: 25 };
    let searchTimer;

    async function loadUsers() {
        const params = new URLSearchParams({
            q: document.getElementById('userSearch').value,
            plan: document.getElementById('planFilter').value,
            status: document.getElementById('statusFilter').value,
            page: userState.page,
        });
        const data = await api('GET', `/api/admin/users?${params}`);
        Object.assign(userState, { total: data.total, pageSize: data.page_size });
        const rows = data.users.map((u) => el('tr', {},
            el('td', { class: 'adm-mono', text: u.email }),
            el('td', {}, planBadge(u.plan)),
            el('td', {}, statusBadge(u.status)),
            el('td', { text: u.org || '—' }),
            el('td', { text: fmtDate(u.created_at) }),
            el('td', { text: fmtDate(u.last_login_at) }),
            el('td', { class: 'adm-row-actions' },
                el('button', { class: 'acct-btn', type: 'button', text: 'MANAGE', onclick: () => openUser(u.id) }),
                u.role === 'admin' ? null : blockButton(u)),
        ));
        document.getElementById('userRows').replaceChildren(
            ...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 7, class: 'adm-empty', text: 'No users match these filters.' }))]));
        const pages = Math.max(1, Math.ceil(userState.total / userState.pageSize));
        document.getElementById('pageInfo').textContent = `Page ${userState.page} of ${pages} · ${userState.total} users`;
        document.getElementById('prevPage').disabled = userState.page <= 1;
        document.getElementById('nextPage').disabled = userState.page >= pages;
    }

    const reloadUsersFromFirstPage = () => { userState.page = 1; loadUsers().catch((e) => toast(e.message, true)); };
    document.getElementById('userSearch').addEventListener('input', () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(reloadUsersFromFirstPage, 300);
    });
    document.getElementById('planFilter').addEventListener('change', reloadUsersFromFirstPage);
    document.getElementById('statusFilter').addEventListener('change', reloadUsersFromFirstPage);
    document.getElementById('prevPage').addEventListener('click', () => { userState.page--; loadUsers().catch((e) => toast(e.message, true)); });
    document.getElementById('nextPage').addEventListener('click', () => { userState.page++; loadUsers().catch((e) => toast(e.message, true)); });

    // ── User detail dialog ───────────────────────────
    const userDialog = document.getElementById('userDialog');

    async function openUser(id) {
        try {
            const u = await api('GET', `/api/admin/users/${encodeURIComponent(id)}`);
            renderUser(u);
            if (!userDialog.open) userDialog.showModal();
        } catch (e) { toast(e.message, true); }
    }

    function kv(label, value) {
        return el('div', { class: 'adm-kv' }, el('span', { class: 'adm-kv-k', text: label }),
            value instanceof Node ? value : el('span', { class: 'adm-kv-v', text: value }));
    }

    function renderUser(u) {
        document.getElementById('udEmail').textContent = u.email;
        const quota = u.quota.limit === -1 ? `${u.quota.used} / unlimited` : `${u.quota.used} / ${u.quota.limit}`;
        const managedByCli = u.role === 'admin';

        const info = el('div', { class: 'adm-grid2' },
            kv('Plan', planBadge(u.plan.code)), kv('Status', statusBadge(u.status)),
            kv('Role', u.role), kv('Email verified', u.email_verified ? 'Yes' : 'No'),
            kv('Signs in with', u.sign_in_methods.length
                ? u.sign_in_methods.map((m) => m === 'google' ? 'Google' : 'Password').join(' + ') : '—'),
            kv('Scans today', quota),
            kv('Organization', u.org ? `${u.org.name} (${u.org.role})` : '—'),
            kv('Active sessions', u.active_sessions),
            kv('Created', fmtDate(u.created_at)), kv('Last login', fmtDate(u.last_login_at)),
            u.locked_until ? kv('Locked until', fmtDate(u.locked_until)) : null,
        );
        const blockedNote = u.blocked ? el('div', { class: 'adm-blocked' },
            el('strong', { text: 'BLOCKED' }),
            ` ${u.blocked.at ? fmtDate(u.blocked.at) : ''}${u.blocked.by ? ` by ${u.blocked.by}` : ''}`,
            el('div', { class: 'adm-blocked-reason', text: u.blocked.reason ? `Reason: ${u.blocked.reason}` : 'No reason given.' })) : null;

        const subRows = u.subscriptions.map((s) => el('tr', {},
            el('td', {}, planBadge(s.plan)),
            el('td', { text: s.owner === 'organization' ? `Org · ${s.seats} seats` : 'Personal' }),
            el('td', {}, el('span', { class: `adm-badge ${s.live ? 'status-active' : 'status-disabled'}`, text: s.live ? 'LIVE' : s.status.toUpperCase() })),
            el('td', { text: fmtDate(s.starts) }),
            el('td', { text: s.ends ? fmtDate(s.ends) : 'No end date' }),
            el('td', { text: s.managed_by }),
            el('td', {}, s.live && s.managed_by === 'admin' && !managedByCli
                ? el('button', { class: 'acct-btn adm-danger-outline', type: 'button', text: 'REVOKE', onclick: () => revokeSub(s.id, u.id) })
                : null),
        ));
        const subs = el('div', { class: 'adm-section' },
            el('h3', { class: 'adm-h3', text: 'SUBSCRIPTIONS' }),
            subRows.length
                ? el('div', { class: 'adm-table-wrap' }, el('table', { class: 'adm-table adm-table--compact' },
                    el('thead', {}, el('tr', {}, ...['PLAN', 'TYPE', 'STATE', 'START', 'END', 'MANAGED BY', ''].map((h) => el('th', { text: h })))),
                    el('tbody', {}, subRows)))
                : el('p', { class: 'adm-note', text: 'No subscriptions. This user is on the Free plan.' }));

        const sections = [blockedNote, info, subs].filter(Boolean);
        if (managedByCli) {
            sections.push(el('p', { class: 'adm-note', text: 'Admin accounts are managed from the command line: python -m auth.create_admin' }));
        } else {
            if (u.status === 'active') sections.push(grantForm(u));
            sections.push(accountActions(u));
        }
        document.getElementById('udBody').replaceChildren(...sections);
    }

    function grantForm(u) {
        const plan = el('select', { class: 'auth-input' },
            el('option', { value: 'paid', text: 'Pro (personal)' }),
            el('option', { value: 'org', text: 'Organization' }));
        const days = el('input', { class: 'auth-input', type: 'number', min: 1, max: 3650, placeholder: 'No end date' });
        const seats = el('input', { class: 'auth-input', type: 'number', min: 1, max: 10000, value: 5 });
        const orgName = el('input', { class: 'auth-input', type: 'text', maxlength: 120, placeholder: 'e.g. Acme Security' });
        const orgFields = el('div', { class: 'adm-grid2', hidden: true },
            el('label', { class: 'adm-field' }, el('span', { class: 'auth-label', text: 'SEATS' }), seats),
            u.org ? el('p', { class: 'adm-note', text: `Applies to their organization: ${u.org.name}` })
                  : el('label', { class: 'adm-field' }, el('span', { class: 'auth-label', text: 'NEW ORGANIZATION NAME' }), orgName));
        plan.addEventListener('change', () => { orgFields.hidden = plan.value !== 'org'; });
        const msg = el('div', { class: 'auth-msg', hidden: true });

        const submit = el('button', { class: 'auth-btn', type: 'submit', text: 'GRANT SUBSCRIPTION' });
        const form = el('form', { class: 'adm-section', novalidate: true },
            el('h3', { class: 'adm-h3', text: 'GRANT SUBSCRIPTION' }),
            el('p', { class: 'adm-note', text: 'Replaces any current admin-granted subscription for this user or their organization.' }),
            el('div', { class: 'adm-grid2' },
                el('label', { class: 'adm-field' }, el('span', { class: 'auth-label', text: 'PLAN' }), plan),
                el('label', { class: 'adm-field' }, el('span', { class: 'auth-label', text: 'DURATION (DAYS)' }), days)),
            orgFields, msg, submit);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            submit.disabled = true;
            msg.hidden = true;
            try {
                await api('POST', `/api/admin/users/${encodeURIComponent(u.id)}/subscription`, {
                    plan: plan.value, days: days.value || null,
                    seats: plan.value === 'org' ? seats.value : null,
                    org_name: plan.value === 'org' ? orgName.value : null,
                });
                toast('Subscription granted.');
                await openUser(u.id);
                loadUsers().catch(() => {});
            } catch (err) {
                msg.textContent = err.message;
                msg.hidden = false;
            } finally { submit.disabled = false; }
        });
        return form;
    }

    function accountActions(u) {
        return el('div', { class: 'adm-section adm-actions' },
            el('h3', { class: 'adm-h3', text: 'ACCOUNT' }),
            blockButton(u, 'detail'),
            el('button', { class: 'acct-btn adm-danger-btn', type: 'button', text: 'DELETE USER', onclick: () => openDelete(u) }),
        );
    }

    // ── Block / unblock ──────────────────────────────
    const blockDialog = document.getElementById('blockDialog');
    let blockTarget = null;

    function blockButton(u, where = 'row') {
        const blocked = u.status === 'disabled';
        const label = blocked ? 'UNBLOCK' : 'BLOCK';
        return el('button', {
            class: `acct-btn ${blocked ? 'primary' : 'adm-danger-outline'}`, type: 'button',
            text: where === 'detail' ? `${label} USER` : label,
            onclick: () => (blocked ? unblock(u) : openBlock(u)),
        });
    }

    function openBlock(u) {
        blockTarget = u;
        document.getElementById('blockEmail').textContent = u.email;
        document.getElementById('blockReason').value = '';
        setMsg('blockMsg', '');
        blockDialog.showModal();
    }

    async function refreshAfterStatusChange(u) {
        if (userDialog.open) await openUser(u.id);
        loadUsers().catch(() => {});
    }

    document.getElementById('blockForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await api('POST', `/api/admin/users/${encodeURIComponent(blockTarget.id)}/status`, {
                status: 'disabled', reason: document.getElementById('blockReason').value.trim() || null,
            });
            blockDialog.close();
            toast(`${blockTarget.email} blocked.`);
            await refreshAfterStatusChange(blockTarget);
        } catch (err) { setMsg('blockMsg', err.message); }
    });

    async function unblock(u) {
        if (!confirm(`Unblock ${u.email}? They will be able to sign in again.`)) return;
        try {
            await api('POST', `/api/admin/users/${encodeURIComponent(u.id)}/status`, { status: 'active' });
            toast(`${u.email} unblocked.`);
            await refreshAfterStatusChange(u);
        } catch (e) { toast(e.message, true); }
    }

    async function revokeSub(subId, userId) {
        if (!confirm('Revoke this subscription now? The user falls back to their next plan immediately.')) return;
        try {
            await api('POST', `/api/admin/subscriptions/${subId}/revoke`, {});
            toast('Subscription revoked.');
            await openUser(userId);
            loadUsers().catch(() => {});
        } catch (e) { toast(e.message, true); }
    }

    // ── Delete ───────────────────────────────────────
    const deleteDialog = document.getElementById('deleteDialog');
    let deleteTarget = null;

    function openDelete(u) {
        deleteTarget = u;
        document.getElementById('deleteEmail').textContent = u.email;
        document.getElementById('deleteConfirm').value = '';
        setMsg('deleteMsg', '');
        deleteDialog.showModal();
    }

    document.getElementById('deleteForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await api('DELETE', `/api/admin/users/${encodeURIComponent(deleteTarget.id)}`, {
                confirm_email: document.getElementById('deleteConfirm').value,
            });
            deleteDialog.close();
            userDialog.close();
            toast('User deleted.');
            loadUsers().catch(() => {});
        } catch (err) { setMsg('deleteMsg', err.message); }
    });

    // ── Add user ─────────────────────────────────────
    const addDialog = document.getElementById('addUserDialog');
    document.getElementById('addUserBtn').addEventListener('click', () => {
        document.getElementById('addUserForm').hidden = false;
        document.getElementById('addUserDone').hidden = true;
        document.getElementById('newUserEmail').value = '';
        setMsg('addUserMsg', '');
        addDialog.showModal();
    });

    document.getElementById('addUserForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const res = await api('POST', '/api/admin/users', { email: document.getElementById('newUserEmail').value.trim() });
            document.getElementById('tempPassword').textContent = res.temporary_password;
            document.getElementById('addUserForm').hidden = true;
            document.getElementById('addUserDone').hidden = false;
            loadUsers().catch(() => {});
        } catch (err) { setMsg('addUserMsg', err.message); }
    });

    addDialog.addEventListener('close', () => { document.getElementById('tempPassword').textContent = ''; });

    document.getElementById('copyTempPassword').addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(document.getElementById('tempPassword').textContent);
            toast('Copied.');
        } catch (_) { toast('Copy failed. Select the password and copy it manually.', true); }
    });

    // ── Plans ────────────────────────────────────────
    async function loadPlans() {
        const { plans } = await api('GET', '/api/admin/plans');
        document.getElementById('planCards').replaceChildren(...plans.map(planCard));
    }

    function planCard(plan) {
        const inputs = {};
        const rows = plan.features.map((f) => {
            let input;
            if (f.kind === 'flag') {
                input = el('select', { class: 'auth-input' },
                    el('option', { value: '1', text: 'Enabled' }), el('option', { value: '0', text: 'Disabled' }));
                input.value = String(f.value);
            } else {
                input = el('input', { class: 'auth-input', type: 'number', min: -1, step: 1, value: f.value });
            }
            inputs[f.key] = { input, original: f.value };
            return el('label', { class: 'adm-field' },
                el('span', { class: 'auth-label', text: (FEATURE_LABEL[f.key] || f.key).toUpperCase() }), input);
        });
        const save = el('button', { class: 'auth-btn', type: 'submit', text: 'SAVE CHANGES' });
        const form = el('form', { class: 'adm-plan-card', novalidate: true },
            el('div', { class: 'adm-plan-head' }, planBadge(plan.code),
                el('span', { class: 'adm-plan-name', text: plan.name }),
                el('span', { class: 'adm-note', text: plan.scope === 'org' ? 'per organization' : 'per user' })),
            ...rows, save);

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const changes = {};
            const summary = [];
            for (const [key, { input, original }] of Object.entries(inputs)) {
                const value = Number(input.value);
                if (input.value === '' || !Number.isInteger(value)) {
                    toast(`${FEATURE_LABEL[key] || key}: enter a whole number.`, true);
                    return;
                }
                if (value !== original) {
                    changes[key] = value;
                    summary.push(`${FEATURE_LABEL[key] || key}: ${original} → ${value === -1 ? 'unlimited' : value}`);
                }
            }
            if (!summary.length) { toast('No changes to save.'); return; }
            if (!confirm(`Update the ${plan.name} plan for all its users?\n\n${summary.join('\n')}`)) return;
            save.disabled = true;
            try {
                await api('PATCH', `/api/admin/plans/${encodeURIComponent(plan.code)}`, { features: changes });
                toast(`${plan.name} plan updated.`);
                await loadPlans();
            } catch (err) { toast(err.message, true); } finally { save.disabled = false; }
        });
        return form;
    }

    // ── Organizations ────────────────────────────────
    const ORG_STATUS = { pending: 'PENDING', active: 'ACTIVE', suspended: 'SUSPENDED', rejected: 'REJECTED' };
    const ORG_STATUS_CLASS = { pending: 'status-pending', active: 'status-active', suspended: 'status-disabled', rejected: 'status-disabled' };
    const approveDialog = document.getElementById('approveDialog');
    let approveTarget = null;

    async function orgAction(o, action, question) {
        if (question && !confirm(question)) return;
        try {
            const r = await api('POST', `/api/admin/orgs/${encodeURIComponent(o.id)}/${action}`, {});
            toast(r.joined ? `Done. ${r.joined} employee(s) joined.` : 'Done.');
            loadOrgs().catch(() => {});
        } catch (e) { toast(e.message, true); }
    }

    function orgActions(o) {
        const btn = (text, cls, onclick) => el('button', { class: `acct-btn ${cls}`, type: 'button', text, onclick });
        const out = [];
        if (o.domain && !o.domain.verified) {
            out.push(btn('MARK DOMAIN VERIFIED', '', () => orgAction(o, 'verify-domain',
                `Mark ${o.domain.domain} as verified without a DNS check?\n\nOnly do this if you have confirmed the organization owns the domain.`)));
        }
        if (o.status === 'pending' || o.status === 'rejected') {
            out.push(btn('APPROVE', 'primary', () => {
                approveTarget = o;
                document.getElementById('approveName').textContent = o.name;
                document.getElementById('approveDays').value = '';
                setMsg('approveMsg', '');
                approveDialog.showModal();
            }));
        }
        if (o.status === 'pending') out.push(btn('REJECT', 'adm-danger-outline', () => orgAction(o, 'reject', `Reject ${o.name}?`)));
        if (o.status === 'active') out.push(btn('SUSPEND', 'adm-danger-outline', () => orgAction(o, 'suspend', `Suspend ${o.name}? Its members drop to the Free plan until reactivated.`)));
        if (o.status === 'suspended') out.push(btn('REACTIVATE', 'primary', () => orgAction(o, 'reactivate')));
        return out;
    }

    document.getElementById('approveForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const r = await api('POST', `/api/admin/orgs/${encodeURIComponent(approveTarget.id)}/approve`, {
                seats: document.getElementById('approveSeats').value, days: document.getElementById('approveDays').value || null,
            });
            approveDialog.close();
            toast(`${approveTarget.name} approved.${r.joined ? ` ${r.joined} employee(s) joined.` : ''}`);
            loadOrgs().catch(() => {});
        } catch (err) { setMsg('approveMsg', err.message); }
    });

    async function loadOrgs() {
        const { orgs } = await api('GET', '/api/admin/orgs');
        const rows = orgs.map((o) => el('tr', {},
            el('td', { text: o.name }),
            el('td', {}, el('span', { class: `adm-badge ${ORG_STATUS_CLASS[o.status]}`, text: ORG_STATUS[o.status] })),
            el('td', {}, o.domain
                ? [el('span', { class: 'adm-mono', text: `${o.domain.domain} ` }),
                   el('span', { class: `adm-badge ${o.domain.verified ? 'status-active' : 'status-pending'}`,
                                text: o.domain.verified ? (o.domain.verified_by === 'admin' ? 'VERIFIED (ADMIN)' : 'VERIFIED') : 'UNVERIFIED' })]
                : el('span', { class: 'adm-note', text: 'none (admin-created)' })),
            el('td', { class: 'adm-mono', text: o.owner || '—' }),
            el('td', { text: o.subscription ? `${o.members} / ${o.subscription.seats}` : o.members }),
            el('td', {}, o.subscription
                ? el('span', { class: 'adm-badge status-active', text: o.subscription.ends ? `UNTIL ${fmtDate(o.subscription.ends).toUpperCase()}` : 'NO END DATE' })
                : el('span', { class: 'adm-badge status-disabled', text: 'NONE' })),
            el('td', { text: fmtDate(o.created_at) }),
            el('td', { class: 'adm-row-actions' }, orgActions(o))));
        document.getElementById('orgRows').replaceChildren(
            ...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 8, class: 'adm-empty', text: 'No organizations yet.' }))]));
    }

    // ── Activity ─────────────────────────────────────
    async function loadActivity() {
        const { events } = await api('GET', '/api/admin/activity');
        const rows = events.map((ev) => el('tr', {},
            el('td', { text: fmtDate(ev.at) }),
            el('td', { class: 'adm-mono', text: ev.action }),
            el('td', { class: 'adm-mono', text: ev.actor || '—' }),
            el('td', { class: 'adm-mono', text: ev.target || '—' }),
            el('td', { class: 'adm-mono adm-details', text: ev.details ? JSON.stringify(ev.details) : '' })));
        document.getElementById('activityRows').replaceChildren(...rows);
    }

    loadStats().catch((e) => toast(e.message, true));
})();
