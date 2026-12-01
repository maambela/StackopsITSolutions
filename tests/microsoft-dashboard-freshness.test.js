const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const client = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');

function section(source, start, end) {
    const first = source.indexOf(start);
    const last = source.indexOf(end, first + start.length);
    assert.ok(first >= 0 && last > first, start);
    return source.slice(first, last);
}

test('dashboard cache writes keep the newest complete company snapshot and its original fetch timestamp', async () => {
    const write = vm.runInNewContext(
        section(server, 'async function writeMicrosoftDashboardCache', 'async function writeBackupRecoveryPayloadCache') +
        '\nwriteMicrosoftDashboardCache;', {
            ...require('../services/intelligence/sql-payload-diagnostics'),
            console: { warn() {} },
            withCollectionPublication: (database, _company, publish) => publish(database)
        }
    );
    const rows = new Map();
    const connection = {
        async query(sql, [companyId, payload, collectedAt]) {
            assert.match(sql, /ON DUPLICATE KEY UPDATE Payload = IF\(LastUpdated IS NULL OR VALUES\(LastUpdated\) > LastUpdated, VALUES\(Payload\), Payload\)/);
            assert.match(sql, /, LastUpdated = IF\(/);
            if (!rows.has(companyId) || rows.get(companyId).collectedAt < collectedAt) {
                rows.set(companyId, { payload: JSON.parse(payload), collectedAt });
            }
        }
    };
    const save = (companyId, count, start, complete) => write(connection, 'EmailSecurityPayloadCache', 'CompanyID, Payload',
        [companyId, JSON.stringify({ count, fetchedAt: '2026-11-23T12:30:00Z' })], new Date(start), complete);
    await save(10, 8, '2026-11-23T12:20:00Z', true);
    await save(10, 3, '2026-11-23T12:10:00Z', true);
    await save(10, 0, '2026-11-23T12:40:00Z', false);
    await save(11, 22, '2026-11-23T12:30:00Z', true);
    assert.equal(rows.get(10).payload.count, 8);
    assert.equal(rows.get(10).collectedAt.toISOString(), '2026-11-23T12:20:00.000Z');
    assert.equal(rows.get(10).payload.fetchedAt, '2026-11-23T12:30:00Z');
    assert.equal(rows.get(11).payload.count, 22);
    await save(10, 0, '2026-11-23T12:50:00Z', true);
    assert.equal(rows.get(10).payload.count, 0);
});

test('dashboard freshness describes an available, outdated, updating, or unavailable collection', () => {
    const update = vm.runInNewContext(
        section(client, 'function microsoftDashboardUpdateText', 'function setMicrosoftDashboardUpdate') +
        '\nmicrosoftDashboardUpdateText;', { SUNBIRD_CARD_CACHE_TTL_MS: 300000 }
    );
    assert.match(update({ fetchedAt: new Date().toISOString() }), /^Last updated /);
    assert.match(update({ fetchedAt: new Date(Date.now() - 360000).toISOString() }), /^Outdated · Last updated /);
    assert.equal(update({ refreshing: true }), 'Updating…');
    assert.equal(update(null), 'Temporarily unavailable');
    assert.equal(update({ collectionStartedAt: new Date().toISOString() }), 'Temporarily unavailable');
    assert.match(update({ fetchedAt: new Date().toISOString(), findingLoadState: 'error' }), /^Refresh incomplete · Last updated /);
});

test('dashboard freshness follows each collector cadence rather than the browser polling interval', () => {
    const getLimit = vm.runInNewContext(section(client, 'function microsoftDashboardFreshnessLimit', 'function updateMicrosoftDashboardCardTimestamp') +
        '\nmicrosoftDashboardFreshnessLimit;', { microsoftDashboardCollectionIntervals: { identity: 45 * 60000 } });
    assert.equal(getLimit('identity'), 45 * 60000);
    assert.equal(getLimit('devices'), 30 * 60000);
    assert.equal(getLimit('email'), 60 * 60000);
    assert.equal(getLimit('security'), 60 * 60000);
    assert.equal(getLimit('applications'), 60 * 60000);
    assert.equal(getLimit('backup'), 6 * 60 * 60000);
    const configured = vm.runInNewContext(section(client, 'function microsoftDashboardFreshnessLimit', 'function updateMicrosoftDashboardCardTimestamp') +
        '\nmicrosoftDashboardFreshnessLimit;', { microsoftDashboardCollectionIntervals: { security: 75 * 60000 } });
    assert.equal(configured('security'), 75 * 60000);
});

test('Microsoft project card footer shows only the last updated timestamp when data is available', () => {
    const footer = vm.runInNewContext([
        section(client, 'function microsoftDashboardUpdateText', 'function setMicrosoftDashboardUpdate'),
        section(client, 'function microsoftProjectCardFooter', 'function retainVerifiedEmailDashboard'),
        'microsoftProjectCardFooter;'
    ].join('\n'));
    assert.match(footer({ dashboardFetchedAt: '2026-11-23T21:56:00Z' }, '42 active mailboxes'), /^Last updated /);
    assert.equal(footer({ lastUpdate: 'Outdated · Last updated 23 Nov, 23:37' }, 'Users: 132'), 'Last updated 23 Nov, 23:37');
    assert.equal(footer({}, 'Temporarily unavailable'), 'Temporarily unavailable');
});

test('a Security refresh retains verified source counts and never treats a failed source as zero', () => {
    const { metrics, canReplace } = vm.runInNewContext([
        section(client, 'function getSecurityDashboardMetrics', 'function emailCardMetrics'),
        section(client, 'function microsoftDashboardSourceTime', 'function writeMicrosoftDashboardCache'),
        '({ metrics: getSecurityDashboardMetrics, canReplace: canReplaceSecurityDashboard });'
    ].join('\n'));
    const verified = {
        fetchedAt: '2026-11-23T12:20:00Z',
        dashboardCoverage: { alerts: true, incidents: true },
        summary: { activeIncidents: 0, totalAlerts: 0 }
    };
    const partial = { ...verified, fetchedAt: '2026-11-23T12:30:00Z', dashboardCoverage: { alerts: false, incidents: true } };
    assert.equal(metrics(verified).totalAlerts, 0);
    assert.equal(metrics(partial).activeIncidents, 0);
    assert.equal(metrics(partial).totalAlerts, 'Temporarily unavailable');
    assert.equal(metrics({ findingLoadState: 'loading' }).totalAlerts, 'Updating…');
    assert.equal(canReplace(partial, verified), false);
    assert.equal(canReplace({ ...verified, fetchedAt: '2026-11-23T12:00:00Z' }, verified), false);
    assert.equal(canReplace({ ...verified, fetchedAt: '2026-11-23T12:30:00Z' }, verified), true);
});

test('Microsoft 365 accepts a header-only report and rejects an unexpected successful response body', () => {
    const parse = vm.runInNewContext(
        section(server, 'function parseGraphCSVLine', "app.get('/api/backup-recovery',") +
        '\nparseGraphReportCSV;', { console: { log() {}, error() {} } }
    );
    const columns = ['Site URL', 'Storage Used (Byte)'];
    assert.equal(parse(columns.join(','), 'SharePoint', columns).length, 0);
    const rows = parse('\uFEFFSite URL,Storage Used (Byte)\r\n"https://example.test/site,a",1048576\r\n', 'SharePoint', columns);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]['Site URL'], 'https://example.test/site,a');
    assert.equal(rows[0]['Storage Used (Byte)'], '1048576');
    for (const otherBody of ['{"value":[]}', '<html>Sign in</html>']) {
        assert.throws(() => parse(otherBody, 'SharePoint', columns), { code: 'GRAPH_REPORT_SCHEMA_INVALID', message: /unexpected header/ });
    }
});

test('Intune card accepts a verified zero from dashboard details and rejects an older metrics response', () => {
    const project = {};
    const update = vm.runInNewContext([
        section(client, 'function updateDevicesProjectCard', 'async function fetchEmailCardData'),
        section(client, 'function microsoftDashboardSourceTime', 'function writeMicrosoftDashboardCache'),
        'updateDevicesProjectCard;'
    ].join('\n'), {
        latestDevicesCardData: null,
        updateMicrosoftDashboardCardTimestamp(project, data) { project.lastUpdate = data.fetchedAt; },
        saveProjectCardToCache() {},
        displayCurrentProject() {}
    });
    update(project, { fetchedAt: '2026-11-23T12:20:00Z', summary: { totalDevices: 0, nonCompliantDevices: 0 } });
    update(project, { fetchedAt: '2026-11-23T12:10:00Z', metrics: { TotalDevices: 34 } });
    assert.equal(project.cardMetrics[0].value, ': 0');
    assert.equal(project.cardMetrics[1].value, ': 0');
    assert.equal(project.cardMetrics[2].value, ': Temporarily unavailable');
    assert.equal(project.lastUpdate, '2026-11-23T12:20:00Z');
});

test('Device Protection loads saved rows ahead of newer metrics and shares overlapping refreshes', async () => {
    const calls = [];
    let finish;
    let displayed;
    const load = vm.runInNewContext([
        section(client, 'let sunbirdDevicesRequest;', 'function buildSunbirdDevicesModel'),
        section(client, 'function microsoftDashboardSourceTime', 'function writeMicrosoftDashboardCache'),
        'loadSunbirdDevicesDashboardData;'
    ].join('\n'), {
        localStorage: { getItem: () => 'token' },
        microsoftDashboardRefreshScopeKey: () => 'tenant-session',
        sunbirdDevicesDashboardData: { metrics: { TotalDevices: 1, LastUpdated: '2026-11-23T12:30:00Z' } },
        normalizeSunbirdDevicesData: data => data,
        saveSunbirdDevicesSnapshot: data => { displayed = data; },
        renderSunbirdDevicesDashboard() {},
        updateDevicesProjectCard() {},
        mockProjects: [],
        fetch: url => { calls.push(url); return new Promise(resolve => { finish = resolve; }); }
    });
    const first = load();
    assert.equal(load(), first);
    assert.deepEqual(calls, ['/api/microsoft-devices']);
    finish({ ok: true, json: async () => ({ success: true, fetchedAt: '2026-11-23T12:20:00Z', devices: [{ id: '1', deviceName: 'Managed laptop' }] }) });
    await first;
    assert.deepEqual(calls, ['/api/microsoft-devices']);
    assert.equal(displayed.deviceInventoryComplete, true);
    assert.equal(displayed.devices[0].deviceName, 'Managed laptop');
});

test('opening Device Evidence in the table clears filters unrelated to that evidence', () => {
    const fields = new Map(['search', 'risk-filter', 'compliance-filter', 'encryption-filter', 'sort'].map(key => [
        'sunbird-devices-' + key, { value: 'old' }
    ]));
    const open = vm.runInNewContext(section(client, 'function applySunbirdDeviceTableFilter', 'function openSunbirdDeviceEvidence') +
        '\n(filter) => { applySunbirdDeviceTableFilter(filter); return { ...sunbirdDevicesTableState }; };', {
        sunbirdDevicesTableState: { search: 'obsolete', compliance: 'compliant' },
        document: { getElementById: id => fields.get(id), querySelector: () => null },
        renderSunbirdDevicesTable() {}
    });
    const state = open({ risk: 'high' });
    assert.equal(state.search, '');
    assert.equal(state.risk, 'high');
    assert.equal(state.compliance, 'all');
    assert.equal(fields.get('sunbird-devices-search').value, '');
    assert.equal(fields.get('sunbird-devices-risk-filter').value, 'high');
});
