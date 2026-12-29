/* ═══════════════════════════════════════════════
   ScamVex AI — main.js
   Particle network · Gauge · Loading steps
   + Phishing Report Modal
   ═══════════════════════════════════════════════ */

// ── Particle Network Canvas ───────────────────────────────
(function initNetwork() {
    const canvas = document.getElementById('networkCanvas');
    const ctx    = canvas.getContext('2d');
    let W, H, nodes = [];
    const TEAL   = '#00FFD1';
    const COUNT  = 55;
    const MAXDST = 160;

    function resize() {
        W = canvas.width  = window.innerWidth;
        H = canvas.height = window.innerHeight;
    }
    function makeNode() {
        return {
            x:  Math.random() * W,
            y:  Math.random() * H,
            vx: (Math.random() - .5) * .4,
            vy: (Math.random() - .5) * .4,
            r:  Math.random() * 1.5 + .5,
        };
    }
    function draw() {
        ctx.clearRect(0, 0, W, H);
        nodes.forEach(n => {
            n.x += n.vx; n.y += n.vy;
            if (n.x < 0 || n.x > W) n.vx *= -1;
            if (n.y < 0 || n.y > H) n.vy *= -1;
        });
        for (let i = 0; i < nodes.length; i++) {
            for (let j = i + 1; j < nodes.length; j++) {
                const a = nodes[i], b = nodes[j];
                const dx = a.x - b.x, dy = a.y - b.y;
                const d  = Math.sqrt(dx*dx + dy*dy);
                if (d < MAXDST) {
                    ctx.beginPath();
                    ctx.moveTo(a.x, a.y);
                    ctx.lineTo(b.x, b.y);
                    ctx.strokeStyle = `rgba(0,255,209,${.18 * (1 - d/MAXDST)})`;
                    ctx.lineWidth   = .6;
                    ctx.stroke();
                }
            }
        }
        nodes.forEach(n => {
            ctx.beginPath();
            ctx.arc(n.x, n.y, n.r, 0, Math.PI*2);
            ctx.fillStyle   = TEAL;
            ctx.globalAlpha = .5;
            ctx.fill();
            ctx.globalAlpha = 1;
        });
        requestAnimationFrame(draw);
    }
    resize();
    nodes = Array.from({length: COUNT}, makeNode);
    draw();
    window.addEventListener('resize', resize);
})();

// ── Scan counter ──────────────────────────────────────────
let scanCount = 0;
function incScanCount() {
    scanCount++;
    const el = document.getElementById('scanCount');
    if (!el) return;
    let current = parseInt(el.textContent) || 0;
    const step = () => {
        if (current < scanCount) { current++; el.textContent = current; requestAnimationFrame(step); }
    };
    requestAnimationFrame(step);
}

// ── Loading steps ─────────────────────────────────────────
let stepTimer = null;
const STEPS   = ['step1','step2','step3','step4'];

function startLoadingSteps() {
    STEPS.forEach(id => document.getElementById(id).classList.remove('active','done'));
    document.getElementById(STEPS[0]).classList.add('active');
    let i = 0;
    stepTimer = setInterval(() => {
        if (i < STEPS.length - 1) {
            document.getElementById(STEPS[i]).classList.remove('active');
            document.getElementById(STEPS[i]).classList.add('done');
            i++;
            document.getElementById(STEPS[i]).classList.add('active');
        }
    }, 1500);
}

function stopLoadingSteps() {
    if (stepTimer) { clearInterval(stepTimer); stepTimer = null; }
    STEPS.forEach(id => {
        document.getElementById(id).classList.remove('active');
        document.getElementById(id).classList.add('done');
    });
}

// ── Gauge animator ────────────────────────────────────────
function animateGauge(pct, level) {
    const fill   = document.getElementById('gaugeFill');
    const needle = document.getElementById('gaugeNeedle');
    const pctEl  = document.getElementById('gaugePct');
    const pill   = document.getElementById('threatPill');

    document.body.classList.remove('level-low','level-medium','level-high','level-critical');
    document.body.classList.add('level-' + level);

    fill.style.strokeDashoffset = 251 - (pct / 100) * 251;
    needle.style.transform      = `rotate(${-135 + (pct / 100) * 270}deg)`;

    let current     = 0;
    const target    = Math.round(pct);
    const startTime = performance.now();
    function countUp(now) {
        const progress = Math.min((now - startTime) / 1400, 1);
        const ease     = 1 - Math.pow(1 - progress, 3);
        current        = Math.round(ease * target);
        pctEl.textContent = current;
        if (progress < 1) requestAnimationFrame(countUp);
    }
    requestAnimationFrame(countUp);

    const labels = { low:'LOW RISK', medium:'MEDIUM RISK', high:'HIGH RISK', critical:'CRITICAL RISK' };
    pill.textContent = labels[level] || level.toUpperCase() + ' RISK';
    pill.className   = 'threat-pill ' + level;
}

// ── DOM helpers ───────────────────────────────────────────

// XSS-safe list item — uses textContent, never innerHTML
function addListItem(listEl, text, isBad) {
    const li   = document.createElement('li');
    const icon = document.createElement('i');
    icon.className = isBad ? 'fa-solid fa-circle-xmark ico-bad' : 'fa-solid fa-circle-check ico-ok';
    const span = document.createElement('span');
    span.textContent = text;
    li.classList.add(isBad ? 'bad-item' : 'ok-item');
    li.appendChild(icon);
    li.appendChild(span);
    listEl.appendChild(li);
}

// XSS-safe intel card — uses textContent throughout
function createIntelCard(name, isFlagged) {
    const card     = document.createElement('div');
    card.className = 'ic ' + (isFlagged ? 'flagged' : 'clean');
    const nameEl   = document.createElement('div');
    nameEl.className   = 'ic-name';
    nameEl.textContent = name.toUpperCase();
    const status   = document.createElement('div');
    status.className   = 'ic-status ' + (isFlagged ? 'bad' : 'ok');
    const ico      = document.createElement('i');
    ico.className      = isFlagged ? 'fa-solid fa-triangle-exclamation' : 'fa-solid fa-circle-check';
    const lbl      = document.createElement('span');
    lbl.textContent    = isFlagged ? 'FLAGGED' : 'CLEAN';
    status.appendChild(ico);
    status.appendChild(lbl);
    card.appendChild(nameEl);
    card.appendChild(status);
    return card;
}

// ── Reset UI ──────────────────────────────────────────────
function resetUI() {
    ['resultBox','criticalWarning','whitelistBanner','loadingBox']
        .forEach(id => { const el = document.getElementById(id); if (el) el.classList.add('hidden'); });

    document.getElementById('sslList').innerHTML          = '';
    document.getElementById('featurePanel').classList.add('hidden');
    document.getElementById('featureGroups').replaceChildren();
    document.getElementById('featureSummary').replaceChildren();
    document.getElementById('codeList').innerHTML         = '';
    document.getElementById('threatDatabases').innerHTML  = '';
    document.getElementById('flaggingSources').textContent = '';
    document.getElementById('gaugePct').textContent       = '0';
    document.getElementById('analyzedUrl').textContent    = '';

    const fill   = document.getElementById('gaugeFill');
    const needle = document.getElementById('gaugeNeedle');
    if (fill)   fill.style.strokeDashoffset = '251';
    if (needle) needle.style.transform      = 'rotate(-135deg)';

    const pill = document.getElementById('threatPill');
    pill.textContent = 'SCANNING';
    pill.className   = 'threat-pill';

    document.body.classList.remove('level-low','level-medium','level-high','level-critical');
}

// ── Glitch effect ─────────────────────────────────────────
function glitchTitle() {
    const lines = document.querySelectorAll('.h1-line');
    lines.forEach(el => {
        el.style.textShadow = `${Math.random()*6-3}px 0 rgba(255,45,85,.7),${Math.random()*-6+3}px 0 rgba(0,255,209,.7)`;
        setTimeout(() => { el.style.textShadow = ''; }, 100);
    });
}
setInterval(glitchTitle, 4000);

// ── Typing placeholder ────────────────────────────────────
(function typingPlaceholder() {
    const input   = document.getElementById('urlInput');
    const phrases = [
        'https://suspicious-login.paypal-secure.xyz',
        'https://google.com',
        '192.168.1.1',
        'https://facebook-verify-account.net',
        'https://github.com',
    ];
    let pi = 0, ci = 0, deleting = false;
    function type() {
        const phrase = phrases[pi];
        if (!deleting) {
            input.placeholder = phrase.slice(0, ci++);
            if (ci > phrase.length) { deleting = true; setTimeout(type, 1800); return; }
        } else {
            input.placeholder = phrase.slice(0, ci--);
            if (ci < 0) { deleting = false; pi = (pi+1) % phrases.length; ci = 0; }
        }
        setTimeout(type, deleting ? 30 : 60);
    }
    setTimeout(type, 1200);
})();

// ══════════════════════════════════════════════════════════
// PHISHING REPORT MODAL
// ══════════════════════════════════════════════════════════

/**
 * copyToClipboard()
 * Attempts Clipboard API first (requires HTTPS or localhost).
 * Falls back to legacy execCommand('copy') for HTTP environments.
 * Returns Promise<boolean> — true if copy succeeded.
 */
async function copyToClipboard(text) {
    // Primary: modern Clipboard API
    if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch (err) {
            console.warn('Clipboard API failed, trying fallback:', err);
        }
    }
    // Fallback: temporary textarea + execCommand
    try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.cssText = 'position:fixed;left:-9999px;top:-9999px;opacity:0;';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        return ok;
    } catch (err) {
        console.error('Clipboard fallback failed:', err);
        return false;
    }
}

/**
 * showModalToast()
 * Displays a brief success/info notification inside the modal.
 * Auto-dismisses after 5 seconds.
 */
function showModalToast(message) {
    const toast    = document.getElementById('modalToast');
    const toastMsg = document.getElementById('modalToastMsg');
    if (!toast || !toastMsg) return;
    toastMsg.textContent = message;
    toast.classList.remove('hidden');
    clearTimeout(toast._dismissTimer);
    toast._dismissTimer = setTimeout(() => toast.classList.add('hidden'), 5000);
}

/**
 * openReportModal()
 * Populates the modal with the detected URL and shows it.
 * Prevents background scroll while open.
 */
function openReportModal(detectedUrl) {
    const modal = document.getElementById('reportModal');
    const urlEl = document.getElementById('modalUrl');
    const toast = document.getElementById('modalToast');
    if (!modal || !urlEl) return;

    // textContent — XSS-safe, never innerHTML
    urlEl.textContent = detectedUrl;

    // Reset toast from any previous open
    if (toast) toast.classList.add('hidden');

    modal.classList.remove('hidden');
    document.body.style.overflow = 'hidden';
}

/**
 * closeReportModal()
 * Hides the modal and restores background scroll.
 */
function closeReportModal() {
    const modal = document.getElementById('reportModal');
    if (!modal) return;
    modal.classList.add('hidden');
    document.body.style.overflow = '';
}

/**
 * shouldShowReportModal()
 * Returns true when the scan result warrants a report prompt.
 *
 * Trigger conditions:
 *   1. threat_level === 'CRITICAL'   (confirmed by API layer)
 *   2. risk_score   >= 80%           (high-confidence ML classification)
 *
 * Never triggers for whitelisted domains.
 */
function shouldShowReportModal(data) {
    if (data.whitelisted) return false;
    const level = (data.threat_level || '').toUpperCase();
    const pct   = parseFloat(data.risk_score) || 0;
    return level === 'CRITICAL' || pct >= 80;
}

// ── Modal: Report to Google Safe Browsing ─────────────────
document.getElementById('reportGoogleBtn').addEventListener('click', async function () {
    const url            = document.getElementById('modalUrl').textContent;
    const googleReportUrl = 'https://safebrowsing.google.com/safebrowsing/report_phish/';
    const copied         = await copyToClipboard(url);
    showModalToast(
        copied
            ? 'URL copied to clipboard. Paste it into Google\'s reporting form.'
            : 'Could not copy automatically. Please copy the URL above manually.'
    );
    setTimeout(() => window.open(googleReportUrl, '_blank', 'noopener,noreferrer'), 600);
});

// ── Modal: Report to VirusTotal ───────────────────────────
document.getElementById('reportVtBtn').addEventListener('click', async function () {
    const url       = document.getElementById('modalUrl').textContent;
    const vtUrl     = 'https://www.virustotal.com/gui/home/url';
    const copied    = await copyToClipboard(url);
    showModalToast(
        copied
            ? 'URL copied to clipboard. Paste it into VirusTotal\'s URL field.'
            : 'Could not copy automatically. Please copy the URL above manually.'
    );
    setTimeout(() => window.open(vtUrl, '_blank', 'noopener,noreferrer'), 600);
});

// ── Modal: Cancel button ──────────────────────────────────
document.getElementById('modalCancelBtn').addEventListener('click', closeReportModal);

// ── Modal: Backdrop click closes modal ───────────────────
document.getElementById('modalBackdrop').addEventListener('click', closeReportModal);

// ── Modal: Escape key closes modal ───────────────────────
document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
        const modal = document.getElementById('reportModal');
        if (modal && !modal.classList.contains('hidden')) closeReportModal();
    }
});

// ══════════════════════════════════════════════════════════
// MAIN FORM HANDLER
// ══════════════════════════════════════════════════════════
document.getElementById('analyzeForm').addEventListener('submit', async function(e) {
    e.preventDefault();

    const urlInput = document.getElementById('urlInput').value.trim();
    if (!urlInput) {
        const input = document.getElementById('urlInput');
        input.style.borderColor = 'var(--red)';
        input.style.boxShadow   = '0 0 0 2px rgba(255,45,85,0.2)';
        setTimeout(() => { input.style.borderColor = ''; input.style.boxShadow = ''; }, 800);
        return;
    }

    // Signed out: open the sign-in window; the URL is scanned right after sign-in.
    if (document.getElementById('loginDialog')) {
        openLoginDialog(urlInput);
        return;
    }

    resetUI();
    window.scrollTo({ top: document.getElementById('heroSection').offsetHeight + 80, behavior: 'smooth' });

    document.getElementById('loadingBox').classList.remove('hidden');
    document.getElementById('scanBtn').disabled      = true;
    document.getElementById('scanBtn').style.opacity = '.6';
    startLoadingSteps();

    try {
        const response = await fetch('/api/analyze', {
            method:  'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken':  document.querySelector('meta[name="csrf-token"]')?.content || ''
            },
            credentials: 'same-origin',
            body:    JSON.stringify({ url: urlInput })
        });

        if (response.status === 401) {          // session ended while the page was open
            window.location.assign('/login?next=/');
            return;
        }

        const data = await response.json();
        if (data.quota) renderQuota(data.quota);

        stopLoadingSteps();
        await new Promise(r => setTimeout(r, 300));

        document.getElementById('loadingBox').classList.add('hidden');
        document.getElementById('resultBox').classList.remove('hidden');
        document.getElementById('scanBtn').disabled      = false;
        document.getElementById('scanBtn').style.opacity = '1';
        incScanCount();

        // ── Error state ──────────────────────────────────
        if (!response.ok) {
            animateGauge(0, 'medium');
            document.getElementById('threatPill').textContent  = data.error || 'Unreachable';
            document.getElementById('threatPill').className    = 'threat-pill medium';
            document.getElementById('analyzedUrl').textContent = urlInput;
            return;
        }

        const f     = data.features;
        const level = (data.threat_level || 'LOW').toLowerCase();
        const pct   = parseFloat(data.risk_score) || 0;

        // Gauge + needle + pill
        animateGauge(pct, level);
        renderFeatureBreakdown(data.feature_breakdown);
        document.getElementById('analyzedUrl').textContent = data.url_analyzed || '';

        // Whitelist banner
        if (data.whitelisted) {
            document.getElementById('whitelistBanner').classList.remove('hidden');
        }

        // Critical banner
        const flagged = [];
        if (f.is_google_flagged          === 1) flagged.push('Google Safe Browsing');
        if (f.is_phishtank_flagged       === 1) flagged.push('PhishTank');
        if (f.urlscan_malicious_votes    === 1) flagged.push('URLScan.io');
        if (f.virustotal_malicious_votes === 1) flagged.push('VirusTotal');
        if (flagged.length) {
            document.getElementById('criticalWarning').classList.remove('hidden');
            document.getElementById('flaggingSources').textContent = flagged.join(', ');
        }

        // Domain & SSL list
        const sslList = document.getElementById('sslList');
        addListItem(sslList, f.is_https ? 'Secure HTTPS connection' : 'No HTTPS — unencrypted traffic', !f.is_https);
        addListItem(sslList, f.has_ssl  ? `SSL certificate: ${f.ssl_issuer || 'Present'}` : 'No valid SSL certificate', !f.has_ssl);
        if (f.domain_age_days === -1) {
            addListItem(sslList, 'Domain age: hidden / unverifiable', true);
        } else {
            addListItem(sslList, `Domain age: ${f.domain_age_days} days old`, f.domain_age_days < 180);
        }
        addListItem(sslList, `URL length: ${f.url_length} characters`, f.url_length > 75);

        // Code analysis list
        const codeList = document.getElementById('codeList');
        addListItem(codeList, f.has_password_field     ? 'Password input field detected'          : 'No credential harvesting fields',  !!f.has_password_field);
        addListItem(codeList, f.has_hidden_iframe       ? 'Hidden iFrame detected (drive-by risk)' : 'No hidden iFrames found',           !!f.has_hidden_iframe);
        addListItem(codeList, f.has_obfuscated_js       ? 'Obfuscated JavaScript detected'         : 'JavaScript appears clean',          !!f.has_obfuscated_js);
        addListItem(codeList, f.suspicious_form_action  ? 'Suspicious form action target'           : 'Form actions look legitimate',      !!f.suspicious_form_action);
        addListItem(codeList, f.has_suspicious_download ? 'Malicious download link detected'        : 'No suspicious file downloads',      !!f.has_suspicious_download);

        // Threat intel cards
        const intel = document.getElementById('threatDatabases');
        intel.appendChild(createIntelCard('Google Safe Browsing', f.is_google_flagged          === 1));
        intel.appendChild(createIntelCard('PhishTank',            f.is_phishtank_flagged       === 1));
        intel.appendChild(createIntelCard('URLScan.io',           f.urlscan_malicious_votes    === 1));
        intel.appendChild(createIntelCard('VirusTotal',           f.virustotal_malicious_votes === 1));

        // Scroll to results
        setTimeout(() => {
            document.getElementById('resultBox').scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 200);

        // ── Phishing Report Modal ─────────────────────────
        // Fires 1.8s after results render — gives user time to read the scan.
        // Only triggers on CRITICAL level or risk_score >= 80%.
        if (shouldShowReportModal(data)) {
            setTimeout(() => openReportModal(data.url_analyzed || urlInput), 1800);
        }

    } catch (err) {
        stopLoadingSteps();
        document.getElementById('loadingBox').classList.add('hidden');
        document.getElementById('scanBtn').disabled      = false;
        document.getElementById('scanBtn').style.opacity = '1';
        document.getElementById('resultBox').classList.remove('hidden');
        animateGauge(0, 'medium');
        document.getElementById('threatPill').textContent = 'Backend unreachable — is Flask running?';
        document.getElementById('threatPill').className   = 'threat-pill medium';
    }
});

// ── Scan button hover glow ────────────────────────────────
document.getElementById('scanBtn').addEventListener('mouseenter', function() {
    this.style.boxShadow = '0 0 20px rgba(0,255,209,0.35), 0 0 40px rgba(0,255,209,0.1)';
});
document.getElementById('scanBtn').addEventListener('mouseleave', function() {
    this.style.boxShadow = '';
});

// ── 17-feature breakdown (admins & organization members) ─
function renderFeatureBreakdown(report) {
    const panel = document.getElementById('featurePanel');
    if (!report || !panel) return;
    const make = (tag, cls, text) => {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;      // textContent only: never HTML
        return node;
    };
    document.getElementById('featureTotal').textContent = report.total;
    const labels = { risk: 'RISK', warn: 'CAUTION', ok: 'OK', na: 'N/A' };
    document.getElementById('featureSummary').replaceChildren(
        ...['risk', 'warn', 'ok', 'na'].filter((s) => report.counts[s] > 0)
            .map((s) => make('span', `fx-chip ${s}`, `${report.counts[s]} ${labels[s]}`)));
    document.getElementById('featureGroups').replaceChildren(...report.groups.map((group, gi) => {
        const box = make('div', 'fx-group');
        box.style.animationDelay = `${0.08 * gi}s`;
        box.append(make('div', 'fx-group-title', group.title.toUpperCase()));
        for (const item of group.items) {
            const row = make('div', `fx-row ${item.status}`);
            const label = make('div', 'fx-label', item.label);
            label.append(make('span', 'fx-key', item.key));
            row.append(make('span', 'fx-dot'), label, make('div', 'fx-value', item.display), make('div', 'fx-note', item.note));
            box.append(row);
        }
        return box;
    }));
    panel.classList.remove('hidden');
}

// ── Account & quota ───────────────────────────────────
function renderQuota(quota) {
    const el = document.getElementById('quotaLeft');
    if (!el || !quota) return;
    el.textContent = quota.limit === -1 ? '∞' : String(Math.max(quota.limit - quota.used, 0));
}

async function loadAccount() {
    try {
        const res  = await fetch('/api/auth/me', { credentials: 'same-origin' });
        const data = await res.json();
        if (data.user) renderQuota(data.user.quota);
        const plan = document.getElementById('acctPlan');
        if (plan && data.user) plan.textContent = data.user.plan.name.toUpperCase();
    } catch (e) {
        console.warn('Could not load account info', e);
    }
}

document.addEventListener('DOMContentLoaded', loadAccount);

// ── Sign-in window (signed-out visitors) ──────────────
function setLoginMode(org) {
    const form = document.getElementById('loginForm');
    form.dataset.context = org ? 'org' : 'individual';
    document.getElementById('loginDialogTitle').textContent = org ? 'ORGANIZATION SIGN IN' : 'SIGN IN';
    document.getElementById('loginEmailLabel').textContent  = org ? 'ORGANIZATION EMAIL' : 'EMAIL';
    document.getElementById('email').placeholder            = org ? 'name@youruniversity.edu.pk' : '';
    document.getElementById('modeSwitchText').textContent   = org ? 'Not with an organization?' : 'Organization member?';
    document.getElementById('modeSwitch').textContent       = org ? 'Use regular sign-in' : 'Use organization sign-in';
    document.getElementById('modalSignupLine').hidden       = org;
    document.getElementById('authMsg').hidden = true;
    document.getElementById('altLogin').hidden = true;
    updateGoogleLink();
}

function updateGoogleLink() {
    const google = document.getElementById('modalGoogle');
    if (!google) return;
    const form = document.getElementById('loginForm');
    const params = new URLSearchParams({ next: form.dataset.next || '/' });
    if (form.dataset.context === 'org') params.set('ctx', 'org');
    google.href = '/auth/google?' + params.toString();
}

function openLoginDialog(url) {
    const dialog = document.getElementById('loginDialog');
    const form   = document.getElementById('loginForm');
    // After sign-in (password or Google) the scanner reopens and scans this URL.
    form.dataset.next = url ? '/?' + new URLSearchParams({ scan: url }).toString() : '/';
    updateGoogleLink();
    if (!dialog.open) dialog.showModal();
    document.getElementById('email').focus();
}

(function initLoginDialog() {
    const dialog = document.getElementById('loginDialog');
    if (!dialog) return;
    document.getElementById('loginDialogClose').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', (e) => { if (e.target === dialog) dialog.close(); });   // backdrop
    document.getElementById('modeSwitch').addEventListener('click', () =>
        setLoginMode(document.getElementById('loginForm').dataset.context !== 'org'));
    // "Use organization sign-in" / "Use regular sign-in" hint after a wrong-page error
    document.getElementById('altLogin').addEventListener('click', () =>
        setLoginMode(document.getElementById('loginForm').dataset.context !== 'org'));
    // Header SIGN IN button opens the same window instead of leaving the page
    document.querySelectorAll('.acct a[href="/login"]').forEach((a) => a.addEventListener('click', (e) => {
        e.preventDefault();
        openLoginDialog(document.getElementById('urlInput').value.trim());
    }));
})();

// ── Subscription plans ─────────────────────────────
(function initSubscriptions() {
    const dialog = document.getElementById('subscriptionDialog');
    const openButton = document.getElementById('subscriptionOpen');
    if (!dialog || !openButton) return;
    openButton.addEventListener('click', () => dialog.showModal());
    document.getElementById('subscriptionClose')?.addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', (event) => {
        if (event.target === dialog) dialog.close();
    });
    document.querySelectorAll('.subscription-select').forEach((button) => {
        button.addEventListener('click', () => {
            const payment = document.getElementById('subscriptionPayment');
            payment.hidden = false;
            const email = document.querySelector('.acct-email')?.textContent?.trim() || '';
            const plan = button.dataset.plan || 'Subscription';
            const link = document.getElementById('whatsappLink');
            link.href = `https://wa.me/923425336502?text=${encodeURIComponent(`Subscription screenshot for ${plan}. My account email: ${email}`)}`;
            payment.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        });
    });
})();

// ── Resume a scan after signing in (/?scan=<url>) ─────
(function resumeScan() {
    const params = new URLSearchParams(window.location.search);
    const pending = params.get('scan');
    if (!pending) return;
    history.replaceState(null, '', window.location.pathname);   // clean the address bar
    const input = document.getElementById('urlInput');
    input.value = pending.slice(0, 2048);
    if (document.getElementById('loginDialog')) return;          // still signed out: just prefill
    const form = document.getElementById('analyzeForm');
    if (form.requestSubmit) form.requestSubmit();
    else form.dispatchEvent(new Event('submit', { cancelable: true }));
})();
