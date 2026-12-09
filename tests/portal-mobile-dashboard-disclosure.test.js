const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(require.resolve('../js/portal-phone.js'), 'utf8');
const styles = fs.readFileSync(require.resolve('../css/portal-phone.css'), 'utf8');
const portal = fs.readFileSync(require.resolve('../ClientPortal.html'), 'utf8');
const appScript = fs.readFileSync(require.resolve('../js/clientportal.js'), 'utf8');

test('disclosure toggles hidden cards and exposes its state to assistive technology', () => {
    const start = script.indexOf('    function renderPhoneDisclosure(state) {');
    const end = script.indexOf('    function clearPhoneDisclosure(state) {', start);
    assert.ok(start >= 0 && end > start, 'could not locate the disclosure renderer');
    const renderPhoneDisclosure = vm.runInNewContext(`(${script.slice(start, end).trim()})`);
    const items = Array.from({ length: 7 }, () => {
        const classes = new Set();
        return {
            hidden: false,
            classList: {
                contains: name => classes.has(name),
                add: name => classes.add(name)
            }
        };
    });
    const attributes = {};
    const state = {
        items,
        limit: 3,
        label: 'metrics',
        expanded: false,
        container: { id: 'phone-metrics' },
        button: {
            textContent: '',
            setAttribute: (name, value) => { attributes[name] = value; }
        }
    };

    renderPhoneDisclosure(state);
    assert.deepEqual(items.map(item => item.hidden), [false, false, false, true, true, true, true]);
    assert.equal(state.button.textContent, 'Show more metrics (4)');
    assert.equal(attributes['aria-expanded'], 'false');
    assert.equal(attributes['aria-controls'], 'phone-metrics');

    state.expanded = true;
    renderPhoneDisclosure(state);
    assert.ok(items.every(item => !item.hidden));
    assert.equal(state.button.textContent, 'Show less');
    assert.equal(attributes['aria-expanded'], 'true');
});

test('phone full dashboards progressively disclose secondary cards and long tables accessibly', () => {
    for (const selector of [
        '.sunbird-id-metrics',
        '.sunbird-id-charts',
        '.sunbird-id-signins',
        '.network-dashboard-kpis',
        '.network-dashboard-panels',
        '.network-health-ring-grid',
        '.network-metric-bars',
        '.credential-kpi-grid',
        '.credential-chart-grid',
        '.credential-summary-grid',
        '.credential-health-grid'
    ]) {
        assert.ok(script.includes(`['${selector}'`), `missing disclosure for ${selector}`);
    }

    assert.doesNotMatch(script, /\['\.sunbird-id-insights',/);
    assert.match(script, /state\.container\.matches\('\.sunbird-id-insights'\)/);
    assert.match(script, /querySelectorAll\('\[class\*="table-wrap"\], \.identity-users-table-container'\)/);
    assert.match(script, /querySelectorAll\('tr'\).*?5, 'records'/s);
    assert.match(script, /\['\.sunbird-id-metrics', 4, 'metrics'\]/);
    assert.match(script, /dashboard\.querySelector\('\.sunbird-id-header \.sunbird-id-back-btn'\)/);
    assert.match(script, /window\.addEventListener\('resize', syncPhoneFullDashboardMode\)/);
    assert.match(script, /if \(!container\.getClientRects\(\)\.length\) return/);
    assert.match(script, /requestAnimationFrame\(\(\) => enhancePhoneDashboard\(dashboard\)\)/);
    assert.match(script, /\[data-network-tab\], \[data-network-tab-select\]/);
    assert.match(script, /event\.target\.closest\?\.\('#dashboard-view \.sunbird-id-header \.sunbird-id-back-btn'\)/);
    assert.match(script, /fullTarget = null;\s*document\.body\.classList\.remove\('phone-full-dashboard'\)/);
    assert.match(script, /setAttribute\('aria-expanded', String\(state\.expanded\)\)/);
    assert.match(script, /setAttribute\('aria-controls', state\.container\.id\)/);
    assert.match(script, /Show more \$\{state\.label\} \(\$\{state\.items\.length - state\.limit\}\)/);
    assert.match(script, /state\.expanded \? 'Show less'/);
    assert.match(script, /const dashboard = document\.getElementById\('dashboard-view'\);\s*clearPhoneDashboardDisclosures\(dashboard\);/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.phone-dashboard-disclosure-item\[hidden\]/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \{[^}]*padding: 8px 10px calc\(112px \+ env\(safe-area-inset-bottom\)\)/s);
    assert.match(styles, /prefers-reduced-motion: reduce/);
    assert.match(styles, /prefers-reduced-transparency: reduce/);
    assert.match(portal, /css\/portal-phone\.css\?v=20261209-full-dashboard-compact-v14/);
    assert.match(portal, /js\/portal-phone\.js\?v=20261209-full-dashboard-compact-v14/);
});

test('phone full dashboards use compact insight cards, evidence actions, and inline filters', () => {
    const insightGrid = styles.match(/body\.phone-full-dashboard #dashboard-view \.sunbird-id-insights\s*\{([^}]*)\}/s)?.[1];
    assert.ok(insightGrid, 'missing phone insight grid styles');
    assert.match(insightGrid, /display:\s*grid !important;/);
    assert.match(insightGrid, /grid-template-columns:\s*repeat\(2, minmax\(0, 1fr\)\) !important;/);
    assert.match(insightGrid, /width:\s*100%;/);
    assert.match(insightGrid, /overflow:\s*visible;/);
    assert.doesNotMatch(insightGrid, /overflow-x:\s*auto|scroll-snap|width:\s*calc/);
    const insightCard = styles.match(/body\.phone-full-dashboard #dashboard-view \.sunbird-id-insight\s*\{([^}]*)\}/s)?.[1];
    assert.ok(insightCard, 'missing phone insight card styles');
    assert.match(insightCard, /width:\s*100%;/);
    assert.match(insightCard, /min-width:\s*0;/);
    assert.match(insightCard, /min-height:\s*54px !important;/);
    assert.match(insightCard, /aspect-ratio:\s*auto;/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-insight\.locked\s*\{[^}]*backdrop-filter:\s*none !important;/s);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-insight\.locked > \.sunbird-id-insight-evidence\s*\{[^}]*position:\s*fixed !important;[^}]*max-height:\s*min\(56svh, 390px\);/s);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-insight:focus-visible\s*\{[^}]*outline:/s);
    assert.match(appScript, /class="sunbird-id-insight tone-\$\{item\.tone\}" role="button" tabindex="0" data-evidence-key=/);
    assert.match(appScript, /onclick="toggleSunbirdInsightEvidenceLock\('\$\{item\.evidence\}'\)" onkeydown="handleSunbirdInsightEvidenceKey/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-insight > strong\s*\{[^}]*text-align:\s*right;/s);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-evidence-btn\s*\{[^}]*height:\s*30px !important;[^}]*padding:\s*4px 8px !important;[^}]*font-size:\s*0\.62rem !important;/s);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-table-toolbar\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(4, minmax\(0, 1fr\)\);/s);
    assert.match(styles, /sunbird-id-table-toolbar > input\[type="search"\]\s*\{[^}]*grid-column:\s*1 \/ -1;/s);
    assert.match(styles, /#sunbird-id-search,[\s\S]*?#sunbird-backup-search\s*\{[^}]*grid-column:\s*1 \/ 4;/s);
    assert.match(styles, /#sunbird-id-clear,[\s\S]*?#sunbird-backup-clear\s*\{[^}]*grid-column:\s*4;[^}]*grid-row:\s*1;[^}]*height:\s*34px !important;/);
    assert.match(styles, /sunbird-id-table-toolbar select,[\s\S]*?min-width:\s*0;[^}]*min-height:\s*34px;/s);
    assert.match(styles, /sunbird-email-view-controls\s*\{[^}]*grid-template-columns:\s*repeat\(4, minmax\(0, 1fr\)\);/s);
    assert.match(styles, /sunbird-id-table td,[\s\S]*?padding:\s*6px 7px;[\s\S]*?font-size:\s*0\.67rem;/);

    const insightsStart = appScript.indexOf('function renderSunbirdIdentityInsights(model) {');
    const insightsEnd = appScript.indexOf('\nfunction renderSunbirdInsightEvidencePreview(', insightsStart);
    assert.ok(insightsStart >= 0 && insightsEnd > insightsStart, 'could not locate the seven identity insights');
    assert.equal((appScript.slice(insightsStart, insightsEnd).match(/\{ title:/g) || []).length, 7);
    assert.doesNotMatch(styles, /body\.phone-workspace-ready #projects-view\s*\{[^}]*overflow:\s*hidden/i);
});

test('identity phone table keeps all 13 columns and exposes them through horizontal swipe', () => {
    for (const obsolete of [
        'setPhoneIdentityColumnMode',
        'clearPhoneIdentityColumns',
        'enhancePhoneIdentityColumns',
        'phone-identity-columns-toggle',
        'phone-identity-compact-table',
        'phone-identity-all-columns'
    ]) {
        assert.ok(!script.includes(obsolete), `obsolete identity column toggle logic remains: ${obsolete}`);
        assert.ok(!styles.includes(obsolete), `obsolete identity column styling remains: ${obsolete}`);
    }

    const shellStart = appScript.indexOf('function renderSunbirdIdentityShell() {');
    const shellEnd = appScript.indexOf('\nfunction readSunbirdIdentitySnapshot()', shellStart);
    assert.ok(shellStart >= 0 && shellEnd > shellStart, 'could not locate the Identity table shell');
    const headers = [...appScript.slice(shellStart, shellEnd).matchAll(/<th>(.*?)<\/th>/g)].map(([, label]) => label);
    assert.deepEqual(headers, [
        'Name', 'Email', 'Job Title', 'Roles', 'Type', 'MFA', 'Auth Methods',
        'Risk', 'Status', 'Last Sign-In', 'Location', 'Device', 'Phone'
    ]);

    const rowsStart = appScript.indexOf('function renderSunbirdIdentityTable(');
    const rowsEnd = appScript.indexOf('\nfunction applySunbirdIdentityTableFilter(', rowsStart);
    assert.ok(rowsStart >= 0 && rowsEnd > rowsStart, 'could not locate the Identity row renderer');
    assert.equal([...appScript.slice(rowsStart, rowsEnd).matchAll(/<td data-label=/g)].length, 13);

    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-table-wrap,[\s\S]*?overflow-x:\s*auto !important;/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.sunbird-id-table,[\s\S]*?width:\s*max-content;[^}]*min-width:\s*680px;/);
    assert.match(appScript, /cue\.className = 'touch-table-swipe-cue'/);
    assert.match(appScript, /cue\.textContent = 'Swipe \\u2194'/);
});

test('mobile Compliance and Governance cards keep semantic tables and compact evidence actions', () => {
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel\] #projects-view > \.container,[\s\S]*?body\.phone-workspace-ready\[data-phone-panel\] #projects-view \.dashboard-card-vertical-container\s*\{[^}]*box-sizing:\s*border-box !important;[^}]*width:\s*100% !important;[^}]*max-width:\s*100% !important;[^}]*min-width:\s*0 !important;/s);
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel="support-card"\] #projects-view #support-card,\s*body\.phone-workspace-ready\[data-phone-panel="governance-card"\] #projects-view #governance-card\s*\{[^}]*box-sizing:\s*border-box !important;[^}]*width:\s*100% !important;[^}]*max-width:\s*100% !important;[^}]*min-width:\s*0 !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card,\s*body\.phone-workspace-ready #projects-view #governance-card\s*\{[^}]*transform:\s*none !important;[^}]*transition:\s*none !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card,\s*body\.phone-workspace-ready #projects-view #governance-card\s*\{[^}]*box-sizing:\s*border-box !important;[^}]*width:\s*100% !important;[^}]*max-width:\s*100% !important;[^}]*min-width:\s*0 !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-content,\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-content\s*\{[^}]*box-sizing:\s*border-box !important;[^}]*width:\s*100% !important;[^}]*max-width:\s*100% !important;[^}]*min-width:\s*0 !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table-wrap,\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table-wrap\s*\{[^}]*overflow-x:\s*auto !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table,\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table\s*\{[^}]*width:\s*760px !important;[^}]*min-width:\s*760px !important;[^}]*table-layout:\s*fixed !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table thead,\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table thead\s*\{[^}]*display:\s*table-header-group !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table tr,\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table tr\s*\{[^}]*display:\s*table-row !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table th,[\s\S]*?body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table td\s*\{[^}]*display:\s*table-cell !important;[^}]*white-space:\s*normal !important;[^}]*overflow-wrap:\s*anywhere !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table td:nth-child\(3\),\s*body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-activity-cell\s*\{[^}]*overflow-wrap:\s*anywhere !important;/s);
    assert.match(styles, /body\.phone-workspace-ready #projects-view #support-card \.sunbird-governance-table \.sunbird-risk-view-btn,[\s\S]*?body\.phone-workspace-ready #projects-view #governance-card \.sunbird-governance-table \.sunbird-risk-view-btn\s*\{[^}]*width:\s*auto !important;[^}]*min-width:\s*0 !important;[^}]*height:\s*32px !important;[^}]*min-height:\s*32px !important;[^}]*font-size:\s*0\.62rem !important;/s);

    assert.ok((appScript.match(/class="sunbird-incidents-table sunbird-governance-table"/g) || []).length >= 2);
    assert.match(appScript, /class="sunbird-risk-view-btn" onclick="window\.openSunbirdComplianceEvidence/);
    assert.match(appScript, /class="sunbird-risk-view-btn sunbird-governance-evidence-btn" onclick="window\.openSunbirdGovernanceEvidence/);
    assert.match(appScript, /cue\.textContent = 'Swipe \\u2194'/);
});

test('mobile Compliance and Governance open their full-width tables directly', () => {
    assert.match(script, /const panelId = next === 'domain' \? domain\?\.panel : next === 'panel' \? domain\?\.panelId : null;[\s\S]*?if \(panelId\) \{[\s\S]*?activePanelId = panelId;[\s\S]*?view = 'panel';[\s\S]*?document\.body\.dataset\.phonePanel = panelId;/);
    assert.match(script, /const button = event\.target\.closest\?\.\('\.mobile-control-panel-link'\);[\s\S]*?event\.stopImmediatePropagation\(\);[\s\S]*?navigate\('domain', domain\);[\s\S]*?\}, true\);/);
    assert.match(script, /navigate\(view === 'panel'\s*\? fullReturn/);
    assert.match(script, /view === 'panel' \? renderPanel\(\)/);
    assert.match(script, /activeDomain\?\.panel === activePanelId/);
    assert.match(script, /navigate\('panel', \{[\s\S]*?panelId: 'billing-card'[\s\S]*?\}\);[\s\S]*?window\.switchBillingMenu\?\./);
    const phoneMenuHandler = script.match(/if \(button\.dataset\.phoneMenu\) \{([\s\S]*?)\n            \}/)?.[1];
    assert.ok(phoneMenuHandler, 'missing mobile hamburger menu handler');
    assert.doesNotMatch(phoneMenuHandler, /navigate\('home'\)/);
    assert.match(script, /Review the controls and select View Evidence to inspect a control\./);
    assert.match(script, /Review governance records and select View Evidence for details\./);
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel="support-card"\] #projects-view #support-card,\s*body\.phone-workspace-ready\[data-phone-panel="governance-card"\] #projects-view #governance-card\s*\{[^}]*padding:\s*0 !important;[^}]*border:\s*0 !important;[^}]*background:\s*transparent !important;[^}]*box-shadow:\s*none !important;/s);
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel="support-card"\] #projects-view #support-card > \.secondary-card-header,\s*body\.phone-workspace-ready\[data-phone-panel="governance-card"\] #projects-view #governance-card > \.governance-card-header\s*\{[^}]*display:\s*none !important;/s);
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel="support-card"\] #projects-view #support-card \.sunbird-governance-table,\s*body\.phone-workspace-ready\[data-phone-panel="governance-card"\] #projects-view #governance-card \.sunbird-governance-table\s*\{[^}]*width:\s*100% !important;[^}]*min-width:\s*100% !important;[^}]*table-layout:\s*fixed !important;/s);
    assert.match(styles, /body\.phone-workspace-ready\[data-phone-panel="support-card"\] #projects-view #support-card \.sunbird-governance-table td,\s*body\.phone-workspace-ready\[data-phone-panel="governance-card"\] #projects-view #governance-card \.sunbird-governance-table td\s*\{[^}]*border-bottom:\s*1px solid rgba\(255, 255, 255, 0\.16\) !important;/s);
});

test('mobile navigation separates Security Center from Assurance destinations', () => {
    assert.match(script, /const securityDomains = domains\.filter\(domain => !domain\.panel\);/);
    assert.match(script, /title\('Security Center', 'fa-layer-group', false\).*?domainRows\(securityDomains\)/s);
    assert.match(script, /function renderAssurance\(\)[\s\S]*?domains\.filter\(domain => domain\.panel\)[\s\S]*?data-phone-assurance="\$\{domain\.key\}"[\s\S]*?\$\{domain\.title\}/);
    assert.match(script, /\['home', 'Overview', 'fa-home'\], \['modules', 'Security Center', 'fa-layer-group'\], \['assurance', 'Assurance', 'fa-certificate'\]/);
    assert.match(script, /if \(button\.dataset\.phoneAssurance\)[\s\S]*?navigate\('panel', \{ panelId: domain\.panel, title: domain\.title, icon: domain\.icon \}\)/);
    assert.match(script, /const returnView = \['home', 'modules', 'assurance', 'domain'\]/);
    assert.match(script, /case 'assurance': navigate\('assurance'\); break;/);
    assert.doesNotMatch(script, /function renderEvidence\(/);
});
