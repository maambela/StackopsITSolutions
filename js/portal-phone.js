/* Phone workspace. Reads the existing dashboard state; full dashboards load on demand. */
(() => {
    'use strict';
    const phone = window.matchMedia('(max-width: 700px)');
    const domains = [
        { key: 'identity', id: 2, title: 'Identity Protection', icon: 'fa-users', description: 'User management & access control', open: 'openSunbirdIdentityDashboard', actions: [['Review users', 'fa-users', '.sunbird-id-table-section'], ['Review roles', 'fa-layer-group', 'evidence:privilegedUsers'], ['View evidence', 'fa-file-alt', 'evidence:mfaMissingUsers'], ['Posture', 'fa-chart-line', '#sunbird-id-insights']] },
        { key: 'devices', id: 3, title: 'Device Protection', icon: 'fa-laptop', description: 'Device management & compliance', open: 'openSunbirdDevicesDashboard', actions: [['Inventory', 'fa-laptop', '.sunbird-id-table-section'], ['Compliance', 'fa-shield-alt', '#sunbird-devices-insights'], ['Evidence', 'fa-file-alt', '#sunbird-devices-metrics']] },
        { key: 'email', id: 5, title: 'Email Security', icon: 'fa-envelope', description: 'Email threats & incident response', open: 'openSunbirdEmailSecurityDashboard', actions: [['Threats', 'fa-envelope', '.sunbird-id-table-section'], ['Insights', 'fa-shield-alt', '#sunbird-email-insights'], ['Evidence', 'fa-file-alt', '#sunbird-email-metrics']] },
        { key: 'network', id: 10, title: 'Network Security', icon: 'fa-wifi', description: 'Protected apps & network access', open: 'openSunbirdNetworkSecurityDashboard', actions: [['Access', 'fa-lock', 'network:Access'], ['Gateway', 'fa-network-wired', 'network:Gateway / DLP'], ['Evidence', 'fa-file-alt', 'network:Logs']] },
        { key: 'credentials', id: 9, title: 'Credential Security', icon: 'fa-key', description: 'Password & credential management', open: 'openSunbirdCredentialSecurityDashboard', actions: [['Activity', 'fa-key', '.credential-kpi-grid'], ['Sync status', 'fa-sync', '.credential-health'], ['Evidence', 'fa-file-alt', '.credential-analytics-section .network-dashboard-table-wrap']] },
        { key: 'compliance', title: 'Compliance', icon: 'fa-clipboard-check', description: 'Control validation & evidence', panel: 'support-card', actions: [['Controls & evidence', 'fa-clipboard-check', 'panel']] },
        { key: 'governance', title: 'Governance', icon: 'fa-landmark', description: 'Reviews, policies & accountability', panel: 'governance-card', actions: [['Reviews & evidence', 'fa-landmark', 'panel']] },
        { key: 'applications', id: 8, title: 'Enterprise Apps', icon: 'fa-cubes', description: 'Application access & risk', open: 'openSunbirdApplicationsDashboard', actions: [['Inventory', 'fa-cubes', '.sunbird-id-table-section'], ['Access', 'fa-users', '#sunbird-applications-insights']] },
        { key: 'backup', id: 7, title: 'Backup & Recovery', icon: 'fa-database', description: 'Storage & data protection', open: 'openSunbirdBackupDashboard', actions: [['Storage', 'fa-database', '#sunbird-backup-metrics'], ['Recovery', 'fa-history', '.sunbird-id-table-section']] }
    ];
    let view = 'home';
    let activeDomain = null;
    let activePanelId = null;
    let activePanelTitle = '';
    let activePanelIcon = 'fa-layer-group';
    let filter = 'all';
    let selectedFinding = null;
    let alertState = { items: [], loading: true, error: false, limited: false };
    let root;
    let scheduled = false;
    let returnFocus;
    let fullTarget = null;
    let fullReturn = 'domain';
    const phoneDisclosureStates = new Set();
    const phoneDisclosureByContainer = new WeakMap();
    let phoneDisclosureId = 0;
    const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
    // Small inline icons keep navigation usable before the legacy icon font downloads.
    const iconPaths = {
        'fa-bell': '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/>',
        'fa-home': '<path d="m3 11 9-8 9 8M5 10v11h5v-7h4v7h5V10"/>',
        'fa-users': '<circle cx="9" cy="7" r="3"/><path d="M2 21v-4a7 7 0 0 1 14 0v4M17 4a3 3 0 0 1 0 6m2 4a5 5 0 0 1 3 5v2"/>',
        'fa-user-check': '<circle cx="8" cy="7" r="3"/><path d="M1 21v-4a7 7 0 0 1 14 0v4m1-12 2 2 5-5"/>',
        'fa-laptop': '<path d="M4 4h16v13H4zM1 21h22l-3-4H4z"/>',
        'fa-envelope': '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 5 10 9L22 5"/>',
        'fa-wifi': '<path d="M2 8a16 16 0 0 1 20 0M5 12a11 11 0 0 1 14 0m-11 4a6 6 0 0 1 8 0"/><circle cx="12" cy="20" r="1"/>',
        'fa-key': '<circle cx="16" cy="7" r="5"/><path d="m12 11-9 9v2h4v-3h3v-3l4-4"/>',
        'fa-arrow-left': '<path d="m10 5-7 7 7 7M3 12h18"/>',
        'fa-arrow-right': '<path d="m14 5 7 7-7 7M3 12h18"/>',
        'fa-chevron-right': '<path d="m9 5 7 7-7 7"/>',
        'fa-database': '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 4 18 4 18 0V5M3 12c0 4 18 4 18 0"/>',
        'fa-cubes': '<rect x="2" y="2" width="8" height="8" rx="1"/><rect x="14" y="2" width="8" height="8" rx="1"/><rect x="2" y="14" width="8" height="8" rx="1"/><rect x="14" y="14" width="8" height="8" rx="1"/>',
        'fa-chart-line': '<path d="M3 3v18h18M6 15l5-5 4 3 6-8"/>',
        'fa-power-off': '<path d="M12 2v10M6 5a9 9 0 1 0 12 0"/>',
        'fa-landmark': '<path d="m2 8 10-6 10 6H2m1 14h18M5 11v8m7-8v8m7-8v8"/>',
        'fa-file-alt': '<path d="M4 2h10l6 6v14H4zM14 2v7h6M8 13h8m-8 4h8"/>',
        'fa-exclamation-triangle': '<path d="m12 2 11 20H1L12 2m0 7v5m0 3v1"/>',
        'fa-layer-group': '<path d="m2 7 10-5 10 5-10 5L2 7m0 5 10 5 10-5M2 17l10 5 10-5"/>',
        'fa-clipboard-check': '<rect x="5" y="4" width="14" height="18" rx="2"/><path d="M9 2h6v5H9zM8 14l3 3 5-6"/>',
        'fa-lock': '<rect x="5" y="10" width="14" height="12" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 5v3"/>'
    };
    const icon = name => `<i class="phone-glyph" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${iconPaths[name] || '<path d="m12 2 9 4v6c0 5-9 10-9 10S3 17 3 12V6l9-4z"/>'}</svg></i>`;
    const project = domain => typeof mockProjects !== 'undefined' ? mockProjects.find(item => Number(item.id) === domain.id) : null;
    const cleanMetric = value => {
        const text = String(value ?? '').replace(/^\s*:\s*/, '').replace(/<[^>]*>/g, '').trim();
        return !text || /^(?:\.{3}|…|loading.*|verifying.*)$/i.test(text) ? 'Pending' : text;
    };
    const metrics = domain => (project(domain)?.cardMetrics || []).map(item => ({ ...item, value: cleanMetric(item.value) }));
    const value = (id, pattern) => metrics({ id }).find(item => pattern.test(item.label))?.value || 'Unavailable';
    const severity = finding => {
        const raw = String(finding.severity || '').toLowerCase();
        return raw === 'warning' ? 'medium' : ['critical', 'high', 'medium', 'low'].includes(raw) ? raw : 'unknown';
    };
    const counts = () => alertState.items.reduce((result, item) => {
        const key = severity(item);
        result.all++;
        if (key === 'critical' || key === 'high') result.high++;
        else if (key === 'medium') result.medium++;
        else if (key === 'low') result.low++;
        else result.unknown++;
        return result;
    }, { all: 0, high: 0, medium: 0, low: 0, unknown: 0 });
    const stat = (label, amount, glyph) => `<div class="phone-stat">${icon(glyph || 'fa-shield-alt')}<strong${/unavailable|pending/i.test(String(amount)) ? ' class="phone-stat-unavailable"' : ''}>${esc(amount)}</strong><span>${esc(label)}</span></div>`;
    function stateFor(domain) {
        const card = project(domain);
        const available = metrics(domain).some(item => /\d/.test(item.value) && !/unavailable|pending/i.test(item.value));
        if (!card) return { label: 'Review', tone: 'neutral' };
        if (!available) return { label: /loading/i.test(card.status) ? 'Loading' : 'Pending', tone: 'pending' };
        // An enabled integration is not evidence that its security posture is healthy.
        return { label: /inactive|error|unavailable/i.test(card.status) ? 'Review' : 'Available', tone: 'neutral' };
    }
    function title(text, glyph, back = true) {
        return `<div class="phone-page-heading">${back ? '<button type="button" class="phone-icon-button" data-phone-action="back" aria-label="Back to overview">' + icon('fa-arrow-left') + '</button>' : ''}${icon(glyph)}<h1 tabindex="-1">${esc(text)}</h1>${text === 'Overview' ? '<img class="phone-overview-sunbird-logo" src="Images/Sunbird.png" alt="Sunbird">' : ''}</div>`;
    }
    function securitySnapshot() {
        const cached = typeof cachedSunbirdSecurityData !== 'undefined' ? cachedSunbirdSecurityData : null;
        const payload = cached?.payload || cached;
        const model = cached && typeof normalizeSunbirdSecurityData === 'function' ? normalizeSunbirdSecurityData(cached) : null;
        const display = model && typeof getSecurityDashboardMetrics === 'function' ? getSecurityDashboardMetrics(model) : {};
        const match = String(display.securityScore ?? '').match(/^(\d+(?:\.\d+)?)%$/);
        const score = !alertState.loading && !alertState.error && match && Number(match[1]) <= 100 ? Number(match[1]) : null;
        const updated = payload?.fetchedAt || payload?.assessmentMeta?.assessedAt;
        const timestamp = updated ? new Date(updated) : null;
        const age = timestamp && Number.isFinite(timestamp.getTime()) ? `${timestamp.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}, ${timestamp.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}` : 'Update time unavailable';
        return {
            score,
            age,
            limited: alertState.limited || model?.coreCoverageComplete !== true,
            demo: /mock|demo/i.test(String(payload?.source || '') + ' ' + String(payload?.tenant || '')),
            stale: alertState.stale,
            refreshing: alertState.refreshing
        };
    }
    function domainRows(list) {
        return `<div class="phone-domain-list">${list.map(domain => {
            const state = stateFor(domain);
            const first = metrics(domain)[0];
            const summary = first && !/pending|unavailable/i.test(first.value) ? `${first.value} ${first.label.toLowerCase()}` : domain.description;
            return `<button type="button" class="phone-domain-row" data-phone-domain="${domain.key}">${icon(domain.icon)}<span class="phone-domain-label"><strong>${domain.title}</strong><small>${esc(summary)}</small></span><span class="phone-status ${state.tone}">${state.label}</span>${icon('fa-chevron-right')}</button>`;
        }).join('')}</div>`;
    }
    function renderHome() {
        const totals = counts();
        const snapshot = securitySnapshot();
        const ready = !alertState.loading && !alertState.error;
        const scoreText = snapshot.score === null ? '—' : Math.round(snapshot.score);
        const findingTotal = ready ? totals.all : '—';
        const groups = [['high', 'High / critical', totals.high], ['medium', 'Medium', totals.medium], ['low', 'Low', totals.low], ['unknown', 'Unrated', totals.unknown]];
        const scoreState = alertState.loading ? alertState.progress || 'Loading evidence' : alertState.error ? 'Refresh unavailable' : snapshot.score === null ? 'Not fully assessed' : 'Evidence-based score';
        return `${title('Tenant overview', 'fa-home', false)}
            <div class="phone-overview-caption"><span>Your security at a glance</span><span class="phone-snapshot-chip">${snapshot.demo ? 'Demo data' : snapshot.refreshing ? 'Refreshing…' : snapshot.stale ? 'Saved snapshot' : 'Latest snapshot'}</span></div>
            <section class="phone-health-card" aria-labelledby="phone-health-title">
                <div class="phone-section-topline"><h2 id="phone-health-title">Security health</h2><button type="button" class="phone-text-action" data-phone-action="security-dashboard">Inspect ${icon('fa-arrow-right')}</button></div>
                <div class="phone-health-body">
                    <button type="button" class="phone-health-gauge" data-phone-action="security-dashboard" aria-label="Security score ${snapshot.score === null ? 'unavailable' : scoreText + ' out of 100'}. Open security assessment.">
                        <svg viewBox="0 0 180 160" aria-hidden="true"><path class="phone-gauge-track" d="M36 133 A70 70 0 1 1 144 133" pathLength="100"/><path class="phone-gauge-value" d="M36 133 A70 70 0 1 1 144 133" pathLength="100" stroke-dasharray="${snapshot.score ?? 0} 100"/></svg>
                        <span class="phone-gauge-copy">${icon('fa-shield-alt')}<strong>${scoreText}<small>${snapshot.score === null ? '' : '/100'}</small></strong><span>${scoreState}</span></span>
                    </button>
                    <div class="phone-health-summary">
                        <button type="button" data-phone-severity="high"><span><i class="phone-dot high"></i>Needs priority</span><strong>${ready ? totals.high : '—'}</strong><small>High / critical findings</small></button>
                        <button type="button" data-phone-action="alerts"><span><i class="phone-dot neutral"></i>Findings returned</span><strong>${findingTotal}</strong><small>${snapshot.limited ? 'Partial coverage' : 'Current assessment'}</small></button>
                    </div>
                </div>
                <p class="phone-health-context">${snapshot.stale ? 'Refresh failed; showing the last saved security snapshot.' : snapshot.refreshing ? 'Showing saved data while security evidence refreshes.' : snapshot.score === null ? 'A score appears only when core security coverage is complete.' : 'Assessment score, not a percentage of protected users or devices.'}${snapshot.limited ? ' Some evidence is missing.' : ''}</p>
                <div class="phone-severity-chart" aria-label="Current findings by severity">
                    <div class="phone-section-topline"><h3>Finding severity</h3><span>${ready ? totals.all + ' returned' : alertState.loading ? 'Loading…' : 'Unavailable'}</span></div>
                    ${ready && totals.all ? `<div class="phone-severity-track">${groups.filter(([, , amount]) => amount > 0).map(([key, label, amount]) => `<button type="button" class="${key}" style="flex-grow:${amount}" data-phone-severity="${key}" aria-label="${label}: ${amount} findings"></button>`).join('')}</div>` : `<div class="phone-chart-empty">${ready ? 'No findings returned' : alertState.loading ? alertState.progress || 'Collecting security evidence…' : 'Findings could not be updated'}</div>`}
                    <div class="phone-chart-legend">${groups.map(([key, label, amount]) => `<button type="button" data-phone-severity="${key}"><i class="phone-dot ${key}"></i><span>${label}</span><b>${ready ? amount : '—'}</b></button>`).join('')}</div>
                </div>
                <p class="phone-snapshot-time">${snapshot.demo ? 'Demo · ' : ''}${esc(snapshot.age)} · Current snapshot, not a trend</p>
                ${alertState.error || snapshot.stale ? '<button type="button" class="phone-text-action" data-phone-action="retry">Retry security refresh</button>' : ''}
            </section>
            <div class="phone-inventory-grid" aria-label="Tenant inventory">${[
                ['identity', 'Users', value(2, /total users/i), 'fa-users'],
                ['devices', 'Devices', value(3, /total devices/i), 'fa-laptop'],
                ['applications', 'Apps', value(8, /total apps/i), 'fa-cubes'],
                ['backup', 'Storage', typeof getMobileTotalStorageValue === 'function' ? getMobileTotalStorageValue() : 'Unavailable', 'fa-database']
            ].map(([key, label, amount, glyph]) => `<button type="button" data-phone-domain="${key}" class="phone-inventory-item">${icon(glyph)}<strong>${esc(amount)}</strong><span>${label}</span></button>`).join('')}</div>
            <div class="phone-section-topline phone-modules-heading"><h2>Priority modules</h2><button type="button" class="phone-text-action" data-phone-action="modules">All modules ${icon('fa-arrow-right')}</button></div>
            ${domainRows(domains.slice(0, 3))}`;
    }
    function renderModules() {
        return `${title('Security modules', 'fa-layer-group', false)}<p class="phone-note">Review each protection layer. Available means data is present, not that every control is healthy.</p>${domainRows(domains)}`;
    }
    function renderEvidence() {
        const sources = domains.filter(domain => domain.actions.some(([, , target]) => /evidence|metrics|Logs|analytics|panel/.test(target)));
        return `${title('Evidence desk', 'fa-file-alt', false)}<p class="phone-note">Go straight to the source records behind your security posture.</p><div class="phone-domain-list">${sources.map(domain => {
            const action = domain.actions.findIndex(([, , target]) => /evidence|metrics|Logs|analytics|panel/.test(target));
            return `<button type="button" class="phone-domain-row" data-phone-evidence-domain="${domain.key}" data-phone-evidence-action="${action}">${icon(domain.icon)}<span class="phone-domain-label"><strong>${domain.title}</strong><small>${esc(domain.actions[action][0])}</small></span>${icon('fa-chevron-right')}</button>`;
        }).join('')}</div>`;
    }
    function updateDock() {
        const dock = document.getElementById('phone-workspace-dock');
        if (!dock) return;
        const selected = document.body.hasAttribute('data-phone-panel') ? null : view === 'domain' ? 'modules' : view;
        dock.querySelectorAll('button').forEach(button => {
            if (button.dataset.phoneAction === selected) button.setAttribute('aria-current', 'page');
            else button.removeAttribute('aria-current');
        });
    }
    function renderDomain() {
        const domain = activeDomain;
        const all = metrics(domain);
        const shown = domain.key === 'identity' ? [all[0], all[1], all.find(item => /security score/i.test(item.label))].filter(Boolean) : all.slice(0, 3);
        return `${title(domain.title, domain.icon)}<p class="phone-subtitle">${domain.description}</p>
            ${shown.length ? `<div class="phone-domain-stats">${shown.map(item => stat(item.label, item.value, item.icon?.replace('fas ', '') || domain.icon)).join('')}</div>` : '<p class="phone-note">Open the controls below to review the latest available evidence.</p>'}
            <h2 class="phone-section-heading">Quick actions</h2><div class="phone-quick-actions">${domain.actions.map(([label, glyph], index) => `<button type="button" data-phone-quick="${index}">${icon(glyph)}<span>${label}</span></button>`).join('')}</div>
            <h2 class="phone-section-heading">Current status</h2><div class="phone-status-list">${all.length ? all.slice(0, 4).map(item => `<div>${icon(/unavailable|pending/i.test(item.value) ? 'fa-circle-info' : 'fa-circle-dot')}<span>${esc(item.label)}</span><strong>${esc(item.value)}</strong></div>`).join('') : `<div>${icon('fa-file-shield')}<span>${domain.description}</span></div>`}</div>
            <p class="phone-note">Values reflect the latest available data. Pending metrics have not been verified.</p>
            <button type="button" class="phone-full-link" data-phone-action="full"><span>${icon('fa-chart-line')} Open full ${domain.panel ? 'controls' : 'dashboard'}</span>${icon('fa-arrow-right')}</button>`;
    }
    function renderPanel() {
        if (!activePanelId) return renderModules();
        document.body.dataset.phonePanel = activePanelId;
        if (activeDomain?.panel === activePanelId) {
            const guidance = activeDomain.key === 'compliance'
                ? 'Review the controls and select View Evidence to inspect a control.'
                : 'Review governance records and select View Evidence for details.';
            return `${title(activeDomain.title, activeDomain.icon)}<p class="phone-note">${guidance}</p>`;
        }
        return title(activePanelTitle, activePanelIcon);
    }
    function renderAlerts() {
        const totals = counts();
        const filtered = alertState.items.filter(item => filter === 'all' || (filter === 'high' ? /^(high|critical)$/.test(severity(item)) : severity(item) === filter));
        const noCount = alertState.loading || (alertState.error && !alertState.items.length);
        return `${title('Security Alerts', 'fa-shield-alt')}
            <div class="phone-alert-filters" role="group" aria-label="Filter alerts by severity">${[['all', 'All'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['unknown', 'Unrated']].map(([key, label]) => `<button type="button" data-phone-filter="${key}" aria-pressed="${key === filter}">${label} (${noCount ? '—' : totals[key]})</button>`).join('')}</div>
            <div class="phone-alert-totals">${stat('Total findings', noCount ? '—' : totals.all, 'fa-shield-alt')}${stat('High / Critical', noCount ? '—' : totals.high, 'fa-exclamation-triangle')}</div>
            ${alertState.stale ? '<p class="phone-note">Showing the last saved findings; refresh could not complete.</p>' : alertState.refreshing ? '<p class="phone-note">Showing saved findings while refreshing.</p>' : ''}
            ${alertState.limited ? '<p class="phone-note">Coverage is incomplete. These findings do not represent a full security assessment.</p>' : ''}
            <div class="phone-alert-list">${alertState.loading ? '<p class="phone-note" role="status">Loading security findings…</p>' : alertState.error ? '<p class="phone-note" role="status">Alerts could not be updated. <button type="button" data-phone-action="retry">Try again</button></p>' : !filtered.length ? `<p class="phone-note">${filter === 'all' ? 'No evidence-backed findings returned.' : 'No findings match this severity.'}</p>` : filtered.map(item => `<button type="button" class="phone-alert-card" data-phone-finding="${esc(item.id)}">${icon('fa-shield-alt')}<span><strong>${esc(item.title || item.message || 'Security finding')}</strong><small>${esc(item.source || item.category || 'Security activity')}</small><span class="phone-finding-status ${esc(severity(item))}">${esc(String(item.status || 'needs investigation').replace(/_/g, ' '))}</span></span><span class="phone-alert-age">${esc(typeof formatPortalMobileAlertTime === 'function' ? formatPortalMobileAlertTime(item.timestamp || item.createdAt) : '')}${icon('fa-chevron-right')}</span></button>`).join('')}</div>`;
    }
    function renderFinding() {
        const finding = alertState.items.find(item => String(item.id) === selectedFinding);
        if (!finding) return `${title('Finding unavailable', 'fa-shield-alt')}<p class="phone-note">This finding is no longer in the current results.</p>`;
        const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
        return `${title('Alert details', 'fa-shield-alt')}<article class="phone-finding-detail"><span class="phone-finding-status ${esc(severity(finding))}">${esc(severity(finding))}</span><h2>${esc(finding.title || finding.message)}</h2><p>${esc(finding.description || finding.observation || 'Review the source records and investigate this finding.')}</p>${finding.recommendedAction ? `<h3>Recommended action</h3><p>${esc(finding.recommendedAction)}</p>` : ''}</article>
            <div class="phone-evidence-tabs"><strong>${icon('fa-file-alt')} Raw evidence</strong><button type="button" disabled>AI evidence <small>Coming later</small></button></div>
            <div class="phone-evidence-records">${evidence.length ? evidence.map((record, index) => `<details${index === 0 ? ' open' : ''}><summary>Source record ${index + 1}${record.sourceType ? ' · ' + esc(record.sourceType) : ''}</summary><pre tabindex="0">${esc(JSON.stringify(record, null, 2))}</pre></details>`).join('') : '<p class="phone-note">No raw evidence was included with this finding.</p>'}</div>
            <button type="button" class="phone-full-link" data-phone-action="full-evidence">Open full investigation ${icon('fa-arrow-right')}</button>`;
    }
    function render(focus = false) {
        if (!root || !phone.matches) return;
        const focused = root.contains(document.activeElement) ? document.activeElement : null;
        const focusKey = focused && ['data-phone-severity', 'data-phone-domain', 'data-phone-evidence-domain', 'data-phone-filter', 'data-phone-action', 'data-phone-finding', 'data-phone-quick'].find(key => focused.hasAttribute(key));
        const focusValue = focusKey ? focused.getAttribute(focusKey) : null;
        const railScroll = root.querySelector('.phone-stat-rail')?.scrollLeft || 0;
        root.innerHTML = view === 'domain' ? renderDomain() : view === 'panel' ? renderPanel() : view === 'alerts' ? renderAlerts() : view === 'finding' ? renderFinding() : view === 'modules' ? renderModules() : view === 'evidence' ? renderEvidence() : renderHome();
        const rail = root.querySelector('.phone-stat-rail');
        if (rail) rail.scrollLeft = railScroll;
        document.getElementById('phone-alert-bell')?.setAttribute('aria-label', `Security alerts${alertState.loading ? ', loading' : alertState.error ? ', unavailable' : ', ' + counts().all + ' findings'}`);
        document.getElementById('phone-alert-bell')?.classList.toggle('has-findings', !alertState.error && counts().all > 0);
        updateDock();
        if (focus) { root.querySelector('h1')?.focus({ preventScroll: true }); window.scrollTo(0, 0); }
        else if (focusKey) root.querySelector(`[${focusKey}="${CSS.escape(focusValue)}"]`)?.focus({ preventScroll: true });
    }
    function refresh() {
        if (scheduled || !phone.matches) return;
        scheduled = true;
        requestAnimationFrame(() => { scheduled = false; render(); });
    }
    function navigate(next, domain) {
        const returnView = ['home', 'modules', 'evidence', 'domain'].includes(view) ? view : 'home';
        closeMobileMenu();
        const dashboard = document.getElementById('dashboard-view');
        clearPhoneDashboardDisclosures(dashboard);
        document.body.removeAttribute('data-phone-panel');
        activePanelId = null;
        activePanelTitle = '';
        activePanelIcon = 'fa-layer-group';
        document.body.classList.remove('phone-full-dashboard');
        fullTarget = null;
        document.getElementById('dashboard-view').style.display = 'none';
        const projects = document.getElementById('projects-view');
        projects.style.display = 'block';
        projects.classList.remove('portal-mobile-tab-control', 'portal-mobile-tab-profile', 'portal-mobile-tab-dashboard', 'portal-mobile-tab-alerts');
        projects.classList.add('portal-mobile-tab-home');
        if (typeof stopMicrosoftDashboardAutoRefresh === 'function') stopMicrosoftDashboardAutoRefresh();
        if (domain) activeDomain = domain;
        const panelId = next === 'domain' ? domain?.panel : next === 'panel' ? domain?.panelId : null;
        if (panelId) {
            if (next === 'panel') activeDomain = null;
            activePanelId = panelId;
            activePanelTitle = domain?.title || 'Workspace';
            activePanelIcon = domain?.icon || 'fa-layer-group';
            view = 'panel';
            fullReturn = returnView;
            document.body.dataset.phonePanel = panelId;
            render(true);
            return;
        }
        view = next;
        render(true);
    }
    function renderPhoneDisclosure(state) {
        state.items.forEach((item, index) => {
            if (!item.classList.contains('phone-dashboard-disclosure-item')) item.classList.add('phone-dashboard-disclosure-item');
            item.hidden = !state.expanded && index >= state.limit;
        });
        state.button.setAttribute('aria-expanded', String(state.expanded));
        state.button.setAttribute('aria-controls', state.container.id);
        const label = state.expanded ? 'Show less' : `Show more ${state.label} (${state.items.length - state.limit})`;
        if (state.button.textContent !== label) state.button.textContent = label;
    }
    function clearPhoneDisclosure(state) {
        state.items.forEach(item => {
            if (!item.classList.contains('phone-dashboard-disclosure-item')) return;
            item.hidden = false;
            item.classList.remove('phone-dashboard-disclosure-item');
        });
        state.button.remove();
        phoneDisclosureStates.delete(state);
        phoneDisclosureByContainer.delete(state.container);
    }
    function syncPhoneDisclosure(dashboard, container, anchor, items, limit, label) {
        if (!container.getClientRects().length) return;
        let state = phoneDisclosureByContainer.get(container);
        const visibleItems = items.filter(item => !item.hidden || item.classList.contains('phone-dashboard-disclosure-item'));
        if (state) {
            state.items.filter(item => !visibleItems.includes(item)).forEach(item => {
                if (!item.classList.contains('phone-dashboard-disclosure-item')) return;
                item.hidden = false;
                item.classList.remove('phone-dashboard-disclosure-item');
            });
        }
        if (visibleItems.length <= limit) {
            if (state) clearPhoneDisclosure(state);
            return;
        }
        if (!state) {
            if (!container.id) container.id = `phone-dashboard-disclosure-${++phoneDisclosureId}`;
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'phone-dashboard-disclosure';
            button.addEventListener('click', () => {
                state.expanded = !state.expanded;
                renderPhoneDisclosure(state);
                requestAnimationFrame(() => enhancePhoneDashboard(state.dashboard));
            });
            state = { dashboard, container, anchor, items: visibleItems, limit, label, button, expanded: false };
            phoneDisclosureByContainer.set(container, state);
            phoneDisclosureStates.add(state);
        }
        state.anchor = anchor;
        state.items = visibleItems;
        state.limit = limit;
        state.label = label;
        if (state.button.parentElement !== anchor.parentElement || state.button.previousElementSibling !== anchor) anchor.after(state.button);
        renderPhoneDisclosure(state);
    }
    function clearPhoneDashboardDisclosures(dashboard) {
        if (!dashboard) return;
        [...phoneDisclosureStates].filter(state => state.dashboard === dashboard).forEach(clearPhoneDisclosure);
    }
    function enhancePhoneDashboard(dashboard) {
        if (!phone.matches || !document.body.classList.contains('phone-full-dashboard')) return;
        [...phoneDisclosureStates]
            .filter(state => state.dashboard === dashboard && state.container.matches('.sunbird-id-insights'))
            .forEach(clearPhoneDisclosure);
        [...phoneDisclosureStates]
            .filter(state => state.dashboard === dashboard && (!dashboard.contains(state.container) || !state.container.getClientRects().length))
            .forEach(clearPhoneDisclosure);
        [
            ['.sunbird-id-metrics', 4, 'metrics'],
            ['.sunbird-id-charts', 1, 'charts'],
            ['.sunbird-id-signins', 2, 'panels'],
            ['.network-dashboard-kpis', 4, 'metrics'],
            ['.network-dashboard-panels', 2, 'panels'],
            ['.network-health-ring-grid', 2, 'health indicators'],
            ['.network-metric-bars', 4, 'metric records'],
            ['.credential-kpi-grid', 4, 'metrics'],
            ['.credential-chart-grid', 2, 'charts'],
            ['.credential-summary-grid', 1, 'summaries'],
            ['.credential-health-grid', 3, 'health checks']
        ].forEach(([selector, limit, label]) => {
            dashboard.querySelectorAll(selector).forEach(container => syncPhoneDisclosure(dashboard, container, container, [...container.children], limit, label));
        });
        dashboard.querySelectorAll('[class*="table-wrap"], .identity-users-table-container').forEach(wrapper => {
            const body = wrapper.querySelector('tbody');
            if (!body) return;
            const rows = [...body.querySelectorAll('tr')].filter(row => !row.classList.contains('sunbird-empty-row') && !row.querySelector('.sunbird-empty-row'));
            syncPhoneDisclosure(dashboard, body, wrapper, rows, 5, 'records');
        });
        if (dashboard.dataset.phoneDisclosureBound) return;
        dashboard.dataset.phoneDisclosureBound = 'true';
        const expandTablesForFilters = event => {
            const target = event.target;
            if (target.closest?.('.phone-dashboard-disclosure')) return;
            const filterControl = event.type !== 'click' ||
                target.closest?.('.sunbird-id-table-toolbar, .network-dashboard-tabs, [data-network-tab], .credential-analytics-toolbar');
            if (!filterControl) return;
            phoneDisclosureStates.forEach(state => {
                if (state.container.matches('tbody') && dashboard.contains(state.anchor) && !state.expanded) {
                    state.expanded = true;
                    renderPhoneDisclosure(state);
                }
            });
        };
        dashboard.addEventListener('input', expandTablesForFilters);
        dashboard.addEventListener('change', expandTablesForFilters);
        dashboard.addEventListener('click', expandTablesForFilters);
        const refreshNetworkDisclosures = event => {
            if (!event.target.closest?.('[data-network-tab], [data-network-tab-select]')) return;
            requestAnimationFrame(() => enhancePhoneDashboard(dashboard));
        };
        dashboard.addEventListener('click', refreshNetworkDisclosures);
        dashboard.addEventListener('change', refreshNetworkDisclosures);
    }
    function applyFullTarget() {
        if (!phone.matches || !fullTarget) return;
        const dashboard = document.getElementById('dashboard-view');
        if (!dashboard || dashboard.style.display === 'none') return;
        let toolbar = document.getElementById('phone-full-toolbar');
        const hasDashboardNavigation = dashboard.querySelector('.sunbird-id-header .sunbird-id-back-btn');
        if (hasDashboardNavigation) {
            toolbar?.remove();
            toolbar = null;
        } else if (!toolbar) {
            toolbar = document.createElement('div');
            toolbar.id = 'phone-full-toolbar';
            toolbar.innerHTML = `<button type="button" data-phone-action="domain-back">${icon('fa-arrow-left')} ${esc(activeDomain?.title || 'Overview')}</button><span>Full dashboard</span>`;
            dashboard.prepend(toolbar);
        }
        enhancePhoneDashboard(dashboard);
        if (fullTarget === 'full') return;
        const networkLabel = fullTarget.startsWith('network:') ? fullTarget.slice(8) : null;
        const target = networkLabel
            ? [...dashboard.querySelectorAll('[data-network-tab]')].find(button => button.textContent.trim() === networkLabel)
            : dashboard.querySelector(fullTarget);
        if (target) {
            if (target.matches('button')) target.click();
            target.scrollIntoView({ block: 'start', behavior: 'auto' });
            target.setAttribute('tabindex', '-1');
            target.focus({ preventScroll: true });
            fullTarget = 'full';
        }
    }
    function syncPhoneFullDashboardMode() {
        if (!phone.matches) {
            const dashboard = document.getElementById('dashboard-view');
            clearPhoneDashboardDisclosures(dashboard);
            document.body.classList.remove('phone-full-dashboard');
            return;
        }
        if (!fullTarget) return;
        document.body.classList.add('phone-full-dashboard');
        applyFullTarget();
    }
    function openFull(target = 'full') {
        if (!activeDomain) return;
        if (activeDomain.panel) {
            navigate('domain', activeDomain);
            // Retain the original live card and all its evidence handlers.
            return;
        }
        fullReturn = 'domain';
        document.body.classList.add('phone-full-dashboard');
        fullTarget = target.startsWith('evidence:') ? 'full' : target;
        const opener = window[activeDomain.open];
        if (typeof opener !== 'function') return;
        opener();
        applyFullTarget();
        if (target.startsWith('evidence:')) {
            window.openSunbirdIdentityEvidence?.(target.slice(9));
        }
    }
    function menuButton(label, glyph, attrs) {
        return `<button type="button" class="phone-menu-item" ${attrs}>${icon(glyph)}<span>${label}</span>${icon('fa-chevron-right')}</button>`;
    }
    function initialize() {
        const container = document.querySelector('#projects-view > .container');
        if (!container) return;
        const cached = typeof cachedSunbirdSecurityData !== 'undefined' ? cachedSunbirdSecurityData : null;
        if (cached && typeof getPortalMobileAlertItems === 'function') {
            const payload = cached?.payload && typeof cached.payload === 'object' ? cached.payload : cached;
            const coverage = payload?.scenarioCoverage && typeof payload.scenarioCoverage === 'object' ? Object.values(payload.scenarioCoverage) : [];
            alertState = {
                items: getPortalMobileAlertItems(cached),
                loading: false,
                error: false,
                limited: typeof isSunbirdUser === 'function' && isSunbirdUser() && coverage.some(item => /partial|unavailable|not_assessed/i.test(String(item?.status || ''))),
                refreshing: true
            };
        }
        root = document.createElement('section');
        root.id = 'phone-workspace';
        root.setAttribute('aria-label', 'Mobile security workspace');
        container.prepend(root);
        const dock = document.createElement('nav');
        dock.id = 'phone-workspace-dock';
        dock.setAttribute('aria-label', 'Security workspace');
        dock.innerHTML = [['home', 'Overview', 'fa-home'], ['modules', 'Modules', 'fa-layer-group'], ['evidence', 'Evidence', 'fa-file-alt']].map(([action, label, glyph]) => `<button type="button" data-phone-action="${action}">${icon(glyph)}<span>${label}</span></button>`).join('');
        document.getElementById('dashboard-section').append(dock);
        document.body.classList.add('phone-workspace-ready');
        const header = document.querySelector('#dashboard-section .site-header');
        const bell = document.createElement('button');
        bell.id = 'phone-alert-bell'; bell.type = 'button'; bell.className = 'phone-icon-button';
        bell.setAttribute('aria-label', 'Security alerts'); bell.innerHTML = icon('fa-bell');
        header.append(bell);
        bell.addEventListener('click', () => navigate('alerts'));
        const originalMenu = document.querySelector('#mobile-nav .mobile-nav-content');
        const menu = document.createElement('div');
        menu.className = 'phone-control-menu';
        menu.innerHTML = '<div class="mobile-nav-title">Workspace</div>' + menuButton('Reports', 'fa-file-alt', 'data-phone-menu="reports"') + menuButton('Operations', 'fa-cogs', 'data-phone-menu="operations"') + menuButton('Billing', 'fa-credit-card', 'data-phone-menu="billing"');
        const logout = document.createElement('button');
        logout.type = 'button'; logout.className = 'phone-menu-item';
        logout.innerHTML = icon('fa-power-off') + '<span>Sign out</span>';
        logout.addEventListener('click', handleLogout);
        menu.append(logout);
        originalMenu.append(menu);
        const toggle = document.getElementById('mobile-menu-toggle');
        const nav = document.getElementById('mobile-nav');
        nav.setAttribute('aria-label', 'Workspace menu');
        toggle.setAttribute('aria-controls', 'mobile-nav');
        const syncMenu = () => {
            const opened = nav.classList.contains('active');
            toggle.setAttribute('aria-expanded', String(opened));
            nav.inert = !opened;
            if (opened) { returnFocus = document.activeElement; document.getElementById('mobile-nav-close')?.focus(); }
            else if (nav.contains(document.activeElement)) (returnFocus || toggle).focus();
        };
        new MutationObserver(syncMenu).observe(nav, { attributes: true, attributeFilter: ['class'] });
        syncMenu();
        document.addEventListener('click', event => {
            if (!phone.matches) return;
            const button = event.target.closest?.('.mobile-control-panel-link');
            if (!button) return;
            const domain = domains.find(item => item.panel === button.dataset.controlPanelTarget);
            if (!domain) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            navigate('domain', domain);
        }, true);
        document.addEventListener('keydown', event => {
            if (!phone.matches || !nav.classList.contains('active')) return;
            if (event.key === 'Escape') { closeMobileMenu(); toggle.focus(); }
            if (event.key === 'Tab') {
                const focusable = [...nav.querySelectorAll('button,a[href]')].filter(element => !element.disabled && element.getClientRects().length);
                const first = focusable[0], last = focusable[focusable.length - 1];
                if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
                else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
            }
        });
        document.addEventListener('click', event => {
            if (!phone.matches) return;
            const button = event.target.closest('button');
            if (!button) return;
            if (button.dataset.phoneDomain) navigate('domain', domains.find(item => item.key === button.dataset.phoneDomain));
            if (button.dataset.phoneSeverity) { filter = button.dataset.phoneSeverity; navigate('alerts'); }
            if (button.dataset.phoneEvidenceDomain) {
                activeDomain = domains.find(domain => domain.key === button.dataset.phoneEvidenceDomain);
                openFull(activeDomain.actions[Number(button.dataset.phoneEvidenceAction)][2]);
                fullReturn = 'evidence';
            }
            if (button.dataset.phoneFilter) { filter = button.dataset.phoneFilter; render(); root.querySelector(`[data-phone-filter="${filter}"]`)?.focus(); }
            if (button.dataset.phoneFinding) { selectedFinding = button.dataset.phoneFinding; view = 'finding'; render(true); }
            if (button.dataset.phoneQuick !== undefined) openFull(activeDomain.actions[Number(button.dataset.phoneQuick)][2]);
            if (button.dataset.phoneMenu) {
                navigate('panel', {
                    panelId: 'billing-card',
                    title: button.querySelector('span')?.textContent.trim() || button.textContent.trim(),
                    icon: 'fa-layer-group'
                });
                window.switchBillingMenu?.(button.dataset.phoneMenu);
            }
            switch (button.dataset.phoneAction) {
                case 'home': navigate('home'); break;
                case 'modules': navigate('modules'); break;
                case 'evidence': navigate('evidence'); break;
                case 'security-dashboard':
                    activeDomain = { title: 'Security health', open: 'openSunbirdSecurityDashboard' };
                    openFull();
                    fullReturn = 'home';
                    break;
                case 'alerts': navigate('alerts'); break;
                case 'back':
                    navigate(view === 'panel'
                        ? fullReturn
                        : view === 'finding' ? 'alerts' : view === 'domain' ? 'modules' : 'home');
                    break;
                case 'domain-back': navigate(fullReturn); break;
                case 'full': openFull(); break;
                case 'full-evidence':
                    activeDomain = { title: 'Security Alerts' };
                    fullReturn = 'alerts';
                    fullTarget = 'full';
                    document.body.classList.add('phone-full-dashboard');
                    window.openSunbirdSecurityDashboard?.();
                    window.openSunbirdSecurityFindingDetail?.(selectedFinding);
                    applyFullTarget();
                    break;
                case 'retry': refreshPortalMobileDashboard(); break;
            }
        });
        document.addEventListener('click', event => {
            const backButton = event.target.closest?.('#dashboard-view .sunbird-id-header .sunbird-id-back-btn');
            if (!backButton) return;
            const dashboard = document.getElementById('dashboard-view');
            clearPhoneDashboardDisclosures(dashboard);
            fullTarget = null;
            document.body.classList.remove('phone-full-dashboard');
        }, true);
        new MutationObserver(() => { if (fullTarget && phone.matches) applyFullTarget(); }).observe(document.getElementById('dashboard-view'), { childList: true, subtree: true });
        phone.addEventListener('change', () => {
            closeMobileMenu();
            if (fullTarget) syncPhoneFullDashboardMode();
            else if (!phone.matches) {
                const dashboard = document.getElementById('dashboard-view');
                clearPhoneDashboardDisclosures(dashboard);
                document.body.removeAttribute('data-phone-panel');
                document.body.classList.remove('phone-full-dashboard');
            }
            else refresh();
        });
        window.addEventListener('resize', syncPhoneFullDashboardMode);
        render();
    }
    window.StackMobile = {
        refresh,
        setAlerts(items, options = {}) {
            const payload = typeof cachedSunbirdSecurityData !== 'undefined' ? (cachedSunbirdSecurityData?.payload || cachedSunbirdSecurityData) : null;
            const rawFindings = Array.isArray(payload?.findings) ? payload.findings : [];
            alertState = { ...options, loading: false, items: items.map((item, index) => ({ ...rawFindings.find(raw => String(raw.id) === String(item.id)), ...item, id: item.id ?? `finding-${index}` })) };
            refresh();
        },
        setLoading() { alertState.loading = true; alertState.error = false; alertState.progress = 'Connecting to security sources'; refresh(); },
        setProgress(progress) {
            if (!alertState.loading || !progress || alertState.progress === progress) return;
            alertState.progress = progress;
            refresh();
        },
        navigate
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize);
    else initialize();
})();
