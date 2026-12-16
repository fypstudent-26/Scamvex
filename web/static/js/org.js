/* ScamVex AI — organization dashboard.
 * All server data is rendered with textContent / DOM nodes, never as HTML. */
(function () {
    'use strict';

    const CSRF = document.querySelector('meta[name="csrf-token"]')?.content || '';
    const root = document.getElementById('orgRoot');

    function el(tag, props = {}, ...children) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === 'class') node.className = v;
            else if (k === 'text') node.textContent = v;
            else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
            else if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v === true ? '' : v);
        }
        for (const c of children.flat()) {
            if (c !== null && c !== undefined && c !== false) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
        }
        return node;
    }

    async function api(method, url, body) {
        const opts = { method, credentials: 'same-origin', headers: { 'X-CSRFToken': CSRF } };
        if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
        const res = await fetch(url, opts);
        if (res.status === 401) { window.location.assign('/login?next=/org'); throw new Error('auth'); }
        let data = {};
        try { data = await res.json(); } catch (_) { /* empty */ }
        if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
        return data;
    }

    const fmt = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
    let toastTimer;
    function toast(msg, isError = false) {
        const t = document.getElementById('toast');
        t.textContent = msg; t.className = 'adm-toast' + (isError ? ' error' : ''); t.hidden = false;
        clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
    }
    const STATUS = { pending: 'AWAITING APPROVAL', active: 'ACTIVE', suspended: 'SUSPENDED', rejected: 'REJECTED' };
    const statusClass = { pending: 'status-pending', active: 'status-active', suspended: 'status-disabled', rejected: 'status-disabled' };

    async function load() {
        try { render(await api('GET', '/api/org')); } catch (e) { if (e.message !== 'auth') toast(e.message, true); }
    }

    // ── No organization yet ──────────────────────────
    function renderNoOrg(d) {
        if (d.can_register) {
            return el('section', { class: 'org-card' },
                el('p', { class: 'auth-kicker', text: 'FOR UNIVERSITIES & COMPANIES' }),
                el('h1', { class: 'org-title', text: 'REGISTER YOUR ORGANIZATION' }),
                el('p', { class: 'auth-text', text: `Representing the organization behind @${d.email_domain}? Register it, then add your members by email.` }),
                el('a', { class: 'auth-btn', href: '/org/register', text: 'REGISTER ORGANIZATION' }));
        }
        return el('section', { class: 'org-card' }, el('h1', { class: 'org-title', text: 'ORGANIZATION' }),
            el('p', { class: 'auth-text', text: 'Your account is not part of an organization.' }));
    }

    // ── Organization ─────────────────────────────────
    function steps(d) {
        const dom = d.domain;
        const s = d.org.status;
        const step = (n, title, state, desc) => el('div', { class: `org-step ${state}` },
            el('div', { class: 'org-step-n', text: `STEP ${n}` }), el('div', { class: 'org-step-t', text: title }),
            desc ? el('p', { class: 'adm-note', text: desc }) : null);
        return el('div', { class: 'org-steps' },
            step(1, 'REGISTERED', 'done', fmt(d.org.created_at)),
            dom ? step(2, dom.verified ? 'DOMAIN VERIFIED' : 'VERIFY DOMAIN', dom.verified ? 'done' : 'current', dom.domain) : null,
            step(dom ? 3 : 2, STATUS[s], s === 'active' ? 'done' : (s === 'pending' ? 'current' : 'bad'),
                s === 'pending' ? 'ScamVex reviews new organizations and assigns your plan.' : null));
    }

    function dnsBox(d) {
        const txt = d.domain.txt;
        const copy = (value) => el('button', { class: 'acct-btn', type: 'button', text: 'COPY', onclick: async () => {
            try { await navigator.clipboard.writeText(value); toast('Copied.'); } catch (_) { toast('Copy failed; select and copy manually.', true); }
        } });
        const result = el('div', { class: 'auth-msg', hidden: true });
        const check = el('button', { class: 'acct-btn primary', type: 'button', text: 'CHECK NOW', onclick: async () => {
            check.disabled = true;
            try {
                const r = await api('POST', '/api/org/domain/check', {});
                if (r.verified) { toast(r.message); await load(); return; }
                result.textContent = r.message; result.hidden = false;
            } catch (e) { result.textContent = e.message; result.hidden = false; }
            finally { check.disabled = false; }
        } });
        return el('section', { class: 'org-card' },
            el('h3', { class: 'adm-h3', text: 'VERIFY YOUR DOMAIN' }),
            el('p', { class: 'auth-text', text: `Add this TXT record in the DNS settings of ${d.domain.domain} (at your domain registrar or DNS provider), then click Check now. DNS changes can take a few minutes to an hour to appear.` }),
            el('div', { class: 'org-dns' },
                el('span', { class: 'adm-kv-k', text: 'Type' }), el('code', { text: 'TXT' }), el('span'),
                el('span', { class: 'adm-kv-k', text: 'Name / Host' }), el('code', { text: txt.host }), copy(txt.host),
                el('span', { class: 'adm-kv-k', text: 'Value' }), el('code', { text: txt.value }), copy(txt.value)),
            el('p', { class: 'adm-note', text: 'Some DNS providers add the domain automatically; if so, enter only "_scamvex" as the name.' }),
            result, check);
    }

    function planCard(d) {
        if (!d.plan) {
            return el('section', { class: 'org-card' }, el('h3', { class: 'adm-h3', text: 'PLAN' }),
                el('p', { class: 'auth-text', text: d.org.status === 'active' ? 'No active plan. Contact ScamVex support.' : 'Your plan is assigned when ScamVex approves the organization.' }));
        }
        const pct = Math.min(100, Math.round((d.plan.used / d.plan.seats) * 100));
        return el('section', { class: 'org-card' }, el('h3', { class: 'adm-h3', text: 'PLAN' }),
            el('div', { class: 'adm-grid2' },
                el('div', { class: 'adm-kv' }, el('span', { class: 'adm-kv-k', text: 'Seats used' }), el('span', { class: 'adm-kv-v', text: `${d.plan.used} / ${d.plan.seats}` })),
                el('div', { class: 'adm-kv' }, el('span', { class: 'adm-kv-k', text: 'Valid until' }), el('span', { class: 'adm-kv-v', text: d.plan.ends ? fmt(d.plan.ends) : 'No end date' }))),
            el('div', { class: 'org-seats' }, el('div', { style: `width:${pct}%` })),
            d.plan.used >= d.plan.seats ? el('p', { class: 'adm-note', text: 'All seats are in use: new employees cannot join until a seat frees up.' }) : null);
    }

    function addMembersCard(d) {
        if (!d.can_add_members) {
            return el('section', { class: 'org-card' }, el('h3', { class: 'adm-h3', text: 'ADD MEMBERS' }),
                el('p', { class: 'auth-text', text: 'You can add members once your domain is verified and ScamVex approves your organization.' }));
        }
        const domain = d.domain ? d.domain.domain : 'your domain';
        const box = el('textarea', { class: 'auth-input adm-textarea', rows: 5,
            placeholder: `ali@${domain}\nsara@${domain}\n…one per line, or separated by commas` });
        const file = el('input', { type: 'file', accept: '.csv,.txt,text/csv,text/plain', hidden: true });
        const results = el('div', {});
        const addBtn = el('button', { class: 'auth-btn', type: 'button', text: 'ADD MEMBERS' });

        file.addEventListener('change', async () => {
            const f = file.files[0];
            if (!f) return;
            if (f.size > 1024 * 1024) { toast('File is larger than 1 MB.', true); return; }
            const found = (await f.text()).match(/[^\s,;"'<>]+@[^\s,;"'<>]+\.[a-z]{2,}/gi) || [];
            box.value = [...new Set(found.map((x) => x.toLowerCase()))].join('\n');
            toast(`${found.length ? new Set(found).size : 0} email address(es) found in ${f.name}.`);
            file.value = '';
        });

        addBtn.addEventListener('click', async () => {
            const emails = box.value.split(/[\s,;]+/).filter(Boolean);
            if (!emails.length) { toast('Enter at least one email address.', true); return; }
            addBtn.disabled = true;
            try {
                const r = await api('POST', '/api/org/members', { emails });
                const skipped = r.results.filter((x) => x.result === 'skipped');
                toast(`${r.added} member(s) added${skipped.length ? `, ${skipped.length} skipped` : ''}.`, skipped.length > 0 && r.added === 0);
                box.value = skipped.map((x) => x.email).join('\n');
                await load();
                const panel = document.getElementById('addResults');
                if (panel && skipped.length) {
                    panel.replaceChildren(el('div', { class: 'auth-msg' },
                        el('strong', { text: 'Not added:' }),
                        el('ul', {}, skipped.map((x) => el('li', { text: `${x.email}: ${x.reason}` })))));
                }
            } catch (e) { toast(e.message, true); }
            finally { addBtn.disabled = false; }
        });

        results.id = 'addResults';
        return el('section', { class: 'org-card' },
            el('h3', { class: 'adm-h3', text: 'ADD MEMBERS' }),
            el('p', { class: 'auth-text', text: `Only @${domain} addresses can be added. Each person gets an activation email, then signs in at Organization sign-in.` }),
            box,
            el('div', { class: 'org-flex', style: 'margin-top:10px' },
                el('button', { class: 'acct-btn', type: 'button', text: 'UPLOAD CSV', onclick: () => file.click() }),
                el('span', { class: 'adm-note', text: 'Any CSV or text file: email addresses are picked out automatically.' })),
            file, results, addBtn);
    }

    function membersCard(d) {
        const owner = d.my_role === 'owner';
        const rows = d.members.map((m) => {
            const isOwner = m.role === 'owner';
            let roleCell = el('span', { class: 'adm-badge', text: m.role.toUpperCase() });
            if (owner && !isOwner && m.status === 'active') {
                roleCell = el('select', { class: 'auth-input adm-select' }, el('option', { value: 'member', text: 'Member' }), el('option', { value: 'admin', text: 'Admin' }));
                roleCell.value = m.role;
                roleCell.addEventListener('change', async () => {
                    try { await api('POST', `/api/org/members/${encodeURIComponent(m.id)}/role`, { role: roleCell.value }); toast(`${m.email} is now ${roleCell.value}.`); await load(); }
                    catch (e) { toast(e.message, true); await load(); }
                });
            }
            const canRemove = !isOwner && (owner || m.role === 'member');
            const actions = [];
            if (m.status === 'invited') {
                actions.push(el('button', { class: 'acct-btn', type: 'button', text: 'RESEND', onclick: async () => {
                    try { await api('POST', `/api/org/members/${encodeURIComponent(m.id)}/resend`, {}); toast(`New activation link sent to ${m.email}.`); }
                    catch (e) { toast(e.message, true); }
                } }));
            }
            if (canRemove) {
                actions.push(el('button', { class: 'acct-btn adm-danger-outline', type: 'button', text: 'REMOVE', onclick: async () => {
                    if (!confirm(`Remove ${m.email}? They are signed out and can no longer sign in.`)) return;
                    try { await api('POST', `/api/org/members/${encodeURIComponent(m.id)}/remove`, {}); toast(`${m.email} removed.`); await load(); }
                    catch (e) { toast(e.message, true); }
                } }));
            }
            return el('tr', {},
                el('td', { class: 'adm-mono', text: m.email }), el('td', {}, roleCell),
                el('td', {}, el('span', { class: `adm-badge ${m.status === 'active' ? 'status-active' : 'status-pending'}`, text: m.status.toUpperCase() })),
                el('td', { text: fmt(m.added_at) }), el('td', { text: fmt(m.last_login_at) }),
                el('td', { class: 'adm-row-actions' }, actions));
        });
        return el('section', { class: 'org-card' },
            el('h3', { class: 'adm-h3', text: `MEMBERS (${d.members.length})` }),
            el('div', { class: 'adm-table-wrap' }, el('table', { class: 'adm-table' },
                el('thead', {}, el('tr', {}, ...['EMAIL', 'ROLE', 'STATUS', 'ADDED', 'LAST LOGIN', ''].map((h) => el('th', { text: h })))),
                el('tbody', {}, rows))));
    }

    function activityCard(d) {
        if (!d.activity.length) return null;
        return el('section', { class: 'org-card' }, el('h3', { class: 'adm-h3', text: 'RECENT ACTIVITY' }),
            el('div', { class: 'adm-table-wrap' }, el('table', { class: 'adm-table adm-table--compact' },
                el('tbody', {}, d.activity.map((a) => el('tr', {},
                    el('td', { text: fmt(a.at) }), el('td', { class: 'adm-mono', text: a.action.replace(/^(admin\.)?org\./, '') }),
                    el('td', { class: 'adm-mono', text: a.actor || 'ScamVex' }),
                    el('td', { class: 'adm-mono adm-details', text: a.details ? JSON.stringify(a.details) : '' })))))));
    }

    function render(d) {
        if (!d.org) { root.replaceChildren(renderNoOrg(d)); return; }
        const header = el('section', { class: 'org-card' },
            el('div', { class: 'org-flex' },
                el('h1', { class: 'org-title', text: d.org.name }),
                el('span', { class: `adm-badge ${statusClass[d.org.status]}`, text: STATUS[d.org.status] }),
                el('span', { class: 'adm-badge', text: `YOU: ${d.my_role.toUpperCase()}` })),
            d.can_manage ? steps(d) : null,
            d.org.status === 'suspended' ? el('p', { class: 'auth-msg', text: 'This organization is suspended. Members are on the Free plan until ScamVex reactivates it.' }) : null);
        const sections = [header];
        if (!d.can_manage) {
            sections.push(el('section', { class: 'org-card' }, el('p', { class: 'auth-text', text: d.org.status === 'active'
                ? 'Your account is covered by your organization\'s ScamVex plan. Contact your organization admin with questions.'
                : 'Your organization is not active yet.' })));
            root.replaceChildren(...sections);
            return;
        }
        if (d.domain && !d.domain.verified) sections.push(dnsBox(d));
        sections.push(planCard(d), addMembersCard(d), membersCard(d));
        const act = activityCard(d); if (act) sections.push(act);
        if (d.my_role === 'owner' && ['pending', 'rejected'].includes(d.org.status)) {
            sections.push(el('section', { class: 'org-card' }, el('div', { class: 'org-flex' },
                el('span', { class: 'adm-note', text: 'Registered by mistake?' }),
                el('button', { class: 'acct-btn adm-danger-outline', type: 'button', text: 'CANCEL REGISTRATION', onclick: async () => {
                    if (!confirm('Cancel this organization registration? This cannot be undone.')) return;
                    try { await api('POST', '/api/org/cancel', {}); toast('Registration cancelled.'); await load(); } catch (e) { toast(e.message, true); }
                } }))));
        }
        root.replaceChildren(...sections);
    }

    load();
})();
