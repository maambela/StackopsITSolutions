'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { buildBackupDashboardPayload } = require('../services/intelligence/backup-dashboard-processor');
const { buildApplicationsDashboardPayload } = require('../services/intelligence/applications-dashboard-processor');
const { sameMicrosoftTenant } = require('../services/intelligence/microsoft-source-availability');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const clientPortal = fs.readFileSync(require.resolve('../js/clientportal.js'), 'utf8');

function extract(start, end) {
    const from = server.indexOf(start);
    const to = server.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from, `Expected source section ${start}`);
    return server.slice(from, to);
}

function extractFrontend(start, end) {
    const from = clientPortal.indexOf(start);
    const to = clientPortal.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from, `Expected frontend source section ${start}`);
    return clientPortal.slice(from, to);
}

function createBackupFetcher({ unavailableReport = null } = {}) {
    return vm.runInNewContext(
        `${extract('async function fetchBackupRecoveryPayloadFromApi(', '\nasync function runOwnedDashboardCollection')}\nfetchBackupRecoveryPayloadFromApi;`,
        {
            Date,
            console: { warn() {} },
            async getMicrosoftGraphToken() { return 'fixture-token'; },
            getCollectionTenant() { return null; },
            async fetchGraphReportCSV(_url, _token, label) {
                if (label === unavailableReport) {
                    const error = new Error('Report unavailable');
                    error.code = 'GRAPH_HTTP_503';
                    error.status = 503;
                    throw error;
                }
                return label;
            },
            parseGraphReportCSV(csv) {
                const row = {
                    'Storage Used (Byte)': String(2 * 1024 ** 3),
                    'Last Activity Date': '2026-01-01',
                    'Report Refresh Date': '2026-01-02'
                };
                if (csv === 'OneDrive') return [{ ...row, 'Owner Principal Name': 'user@example.test' }];
                if (csv === 'SharePoint') return [{ ...row, 'Site URL': 'https://example.test/site' }];
                return [{ ...row, 'User Principal Name': 'user@example.test' }];
            },
            parseGraphReportNumber(value) { return Number(value) || 0; }
        }
    );
}

test('partial Backup report collection publishes tenant-scoped data and preserves unknown metrics', async () => {
    const fetchPayload = createBackupFetcher({ unavailableReport: 'Exchange' });
    const payload = await fetchPayload(null, {
        collectorContext: { companyId: 1, sourceTenantId: 'tenant-A' }
    });

    assert.equal(payload.success, true);
    assert.equal(payload.sourceTenantId, 'tenant-A');
    assert.equal(payload.sourceAudit.sourceTenantId, 'tenant-A');
    assert.equal(payload.sourceAudit.complete, false);
    assert.equal(payload.sourceAudit.reports.exchange.available, false);
    assert.equal(payload.sourceAudit.reports.oneDrive.available, true);
    assert.equal(payload.summary.servicesCovered, 2);
    assert.equal(payload.summary.totalStorageGB, null);
    assert.equal(payload.summary.exchangeStorageGB, null);
    assert.equal(payload.summary.activeUsersCount, null);
    assert.equal(payload.storage.byService.exchange, null);
    assert.equal(payload.storage.sourceAvailability.exchange, false);

    const dashboardPayload = buildBackupDashboardPayload({ payload });
    assert.equal(dashboardPayload.sourceTenantId, 'tenant-A');
    assert.equal(dashboardPayload.sourceAudit.complete, false);
    assert.equal(dashboardPayload.summary.totalStorageGB, null);
    assert.equal(sameMicrosoftTenant(dashboardPayload.sourceTenantId, 'TENANT-a'), true);

    const normalizeBackup = vm.runInNewContext(
        `${extractFrontend('function normalizeSunbirdBackupData(', '\nfunction buildSunbirdBackupModel(')}\nnormalizeSunbirdBackupData;`
    );
    const normalized = normalizeBackup(dashboardPayload);
    assert.equal(normalized.summary.totalStorageGB, null);
    assert.equal(normalized.summary.exchangeStorageGB, null);
    assert.equal(normalized.summary.activeUsersCount, null);
    assert.equal(normalized.activityCoverageComplete, false);
});

test('Backup collection fails explicitly when every report is unavailable', async () => {
    const noReportsFetcher = vm.runInNewContext(
        `${extract('async function fetchBackupRecoveryPayloadFromApi(', '\nasync function runOwnedDashboardCollection')}\nfetchBackupRecoveryPayloadFromApi;`,
        {
            console: { warn() {} },
            async getMicrosoftGraphToken() { return 'fixture-token'; },
            async fetchGraphReportCSV() { throw Object.assign(new Error('Unavailable'), { code: 'GRAPH_HTTP_503', status: 503 }); },
            parseGraphReportCSV() { return []; },
            parseGraphReportNumber(value) { return Number(value) || 0; }
        }
    );
    await assert.rejects(noReportsFetcher(), { code: 'BACKUP_REPORTS_UNAVAILABLE', statusCode: 503 });
});

test('Applications dashboard payload retains the resolved tenant after assignments are included', () => {
    const payload = buildApplicationsDashboardPayload({
        payload: {
            success: true,
            sourceTenantId: 'tenant-A',
            applications: [{ id: 'app-1', displayName: 'Assigned app', userCount: 2 }],
            summary: { totalApplications: 1 }
        }
    });
    assert.equal(payload.sourceTenantId, 'tenant-A');
    assert.equal(payload.applications[0].userCount, 2);
});

test('cache-only Backup validation requires complete report availability and rejects unusable legacy shapes', () => {
    const isComplete = vm.runInNewContext(
        `${extract('function isBackupRecoveryPayloadComplete(', "\napp.get('/api/db/backup-recovery'")}\nisBackupRecoveryPayloadComplete;`
    );
    assert.equal(isComplete({
        success: true,
        summary: { servicesCovered: 1 },
        sourceAudit: { complete: false, reports: { oneDrive: { available: true }, sharePoint: { available: false }, exchange: { available: false } } },
        storage: { sites: [], users: [], inactiveUsers: [] }
    }), false);
    assert.equal(isComplete({
        success: true,
        summary: { servicesCovered: 3 },
        sourceAudit: {
            complete: true,
            reports: { oneDrive: { available: true }, sharePoint: { available: true }, exchange: { available: true } }
        },
        storage: { sites: [], users: [], inactiveUsers: [] }
    }), true);
    assert.equal(isComplete({ success: true, summary: {}, storage: { sites: [], users: [] } }), false);
    assert.equal(isComplete({
        success: true,
        summary: {},
        sourceAudit: { reports: { oneDrive: { available: false }, exchange: { available: false } } },
        storage: { sites: [], users: [], inactiveUsers: [] }
    }), false);
});

test('a Device dashboard collection miss publishes evidence before later cache-only reads', async () => {
    let handler;
    let savedSnapshot = null;
    let collectionCount = 0;
    let metricCacheValues = null;
    vm.runInNewContext(
        `${extract("app.get('/api/db/device-metrics'", "\napp.get('/api/db/email-metrics'")}`,
        {
            app: { get(_path, _auth, callback) { handler = callback; } },
            authenticateToken() {},
            console: { warn() {} },
            Date,
            async getAccessContextByUser() { return { companyId: 1 }; },
            async assertSharedGraphTenantForCompany() { return 'tenant-A'; },
            async readSavedDeviceDashboard() { return savedSnapshot; },
            async performDeviceEvidenceCollection(companyId, trigger) {
                assert.equal(companyId, 1);
                assert.equal(trigger, 'dashboard_cache_miss');
                collectionCount += 1;
                savedSnapshot = { success: true, source: 'db', sourceTenantId: 'tenant-A', metrics: { totalDevices: 36 } };
                return { dashboardMetrics: {
                    totalDevices: 36, nonCompliantDevices: 4, notEncryptedDevices: 3, staleDevices: 2
                } };
            },
            async writeMicrosoftDashboardCache(_pool, _table, _columns, values) { metricCacheValues = values; },
            async runOwnedDashboardCacheMiss(_res, _companyId, _source, _tenantId, collect) { return collect(); },
            pool: {}
        }
    );
    assert.equal(typeof handler, 'function');

    const response = {
        statusCode: 200,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return body; }
    };
    const cacheOnlyResponse = { ...response, statusCode: 200 };
    await handler({ user: {}, query: { cacheOnly: '1' } }, cacheOnlyResponse);
    assert.equal(cacheOnlyResponse.statusCode, 503);
    assert.equal(collectionCount, 0);

    await handler({ user: {}, query: {} }, response);
    assert.equal(response.body.metrics.totalDevices, 36);
    assert.deepEqual(Array.from(metricCacheValues), [1, 36, 4, 3, 2]);
    assert.equal(collectionCount, 1);

    const laterResponse = { ...response, statusCode: 200 };
    await handler({ user: {}, query: { cacheOnly: '1' } }, laterResponse);
    assert.equal(laterResponse.body.sourceTenantId, 'tenant-A');
    assert.equal(collectionCount, 1);
});
