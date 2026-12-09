const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(require.resolve('../js/portal-phone.js'), 'utf8');
const styles = fs.readFileSync(require.resolve('../css/portal-phone.css'), 'utf8');
const portal = fs.readFileSync(require.resolve('../ClientPortal.html'), 'utf8');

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
        '.sunbird-id-insights',
        '.sunbird-id-charts',
        '.sunbird-id-signins',
        '.network-dashboard-panels',
        '.credential-kpi-grid',
        '.credential-chart-grid',
        '.credential-summary-grid',
        '.credential-health-grid'
    ]) {
        assert.ok(script.includes(`['${selector}'`), `missing disclosure for ${selector}`);
    }

    assert.match(script, /querySelectorAll\('\[class\*="table-wrap"\], \.identity-users-table-container'\)/);
    assert.match(script, /querySelectorAll\('tr'\).*?5, 'records'/s);
    assert.match(script, /\['\.sunbird-id-metrics', 4, 'metrics'\]/);
    assert.match(script, /dashboard\.querySelector\('\.sunbird-id-header \.sunbird-id-back-btn'\)/);
    assert.match(script, /window\.addEventListener\('resize', syncPhoneFullDashboardMode\)/);
    assert.match(script, /event\.target\.closest\?\.\('#dashboard-view \.sunbird-id-header \.sunbird-id-back-btn'\)/);
    assert.match(script, /fullTarget = null;\s*document\.body\.classList\.remove\('phone-full-dashboard'\)/);
    assert.match(script, /setAttribute\('aria-expanded', String\(state\.expanded\)\)/);
    assert.match(script, /setAttribute\('aria-controls', state\.container\.id\)/);
    assert.match(script, /Show more \$\{state\.label\} \(\$\{state\.items\.length - state\.limit\}\)/);
    assert.match(script, /state\.expanded \? 'Show less'/);
    assert.match(script, /clearPhoneDashboardDisclosures\(document\.getElementById\('dashboard-view'\)\)/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \.phone-dashboard-disclosure-item\[hidden\]/);
    assert.match(styles, /body\.phone-full-dashboard #dashboard-view \{[^}]*padding: 8px 10px calc\(92px \+ env\(safe-area-inset-bottom\)\)/s);
    assert.match(styles, /prefers-reduced-motion: reduce/);
    assert.match(styles, /prefers-reduced-transparency: reduce/);
    assert.match(portal, /css\/portal-phone\.css\?v=20261209-full-dashboard-compact-v3/);
    assert.match(portal, /js\/portal-phone\.js\?v=20261209-full-dashboard-compact-v3/);
});
