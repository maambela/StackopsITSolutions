const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { hasEmailDashboardState, mergeVerifiedEmailSources, readEmailReportRefreshDate } = require('../services/intelligence/email-dashboard-processor');
const { sameMicrosoftTenant } = require('../services/intelligence/microsoft-source-availability');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
function section(start, end) {
    const from = server.indexOf(start);
    const to = server.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from);
    return server.slice(from, to);
}

test('cache worker limits domain fan-out and persists healthy domains after another fails', async () => {
    const starts = [];
    const writes = new Map();
    const failures = [];
    const events = [];
    let failIdentity;
    let finishDevices;
    const email = {
        success: true,
        summary: { activeThreats: 1, highSeverityAlerts: 2, affectedUsersCount: 3, activeIncidents: 4 },
        sourceAudit: { attemptId: 'email-fixture', sourceTenantId: 'tenant-fixture', alertsComplete: true, incidentsComplete: true, mailActivityOk: true }
    };
    const refresh = vm.runInNewContext([
        section('async function mapWithConcurrency', 'async function getMicrosoftGraphCredentials'),
        section('async function writeMicrosoftDashboardCache', 'async function writeBackupRecoveryPayloadCache'),
        section('function hasCompleteEmailThreatCoverage', 'async function fetchEmailActivityReport'),
        section('async function runOwnedDashboardCollection', 'async function upsertDashboardMetricCaches'),
        section('async function upsertDashboardMetricCaches', 'let dashboardMetricRefreshRunning'),
        'upsertDashboardMetricCaches;'
    ].join('\n'), {
        ...require('../services/intelligence/sql-payload-diagnostics'),
        crypto, readEmailReportRefreshDate, logRuntimeOperation: (event, details) => events.push({ event, ...details }),
        process: { env: { EMAIL_SECURITY_HUNTING_ENABLED: 'true' } },
        async refreshEmailDetectionSnapshot(companyId, signal, trigger) {
            assert.equal(companyId, 7);
            assert.equal(signal, null);
            assert.equal(trigger, 'dashboard_cache_worker');
            starts.push('email-hunting');
        },
        pool: {
            async query(sql, parameters) {
                if (sql.includes('FOR SHARE')) return [[{ TenantID: 'tenant-fixture' }]];
                if (sql.includes('SELECT Payload, LastUpdated FROM BackupRecoveryPayloadCache')) {
                    return [[{
                        Payload: JSON.stringify({
                            success: true,
                            sourceTenantId: 'tenant-fixture',
                            summary: {},
                            storage: { sites: [] }
                        }),
                        LastUpdated: new Date()
                    }]];
                }
                if (sql.includes('SELECT')) return [[{ CompanyID: 7 }]];
                if (sql.startsWith('UPDATE EmailSecurityPayloadCache')) {
                    writes.set('EmailSecurityPayloadCache', JSON.parse(parameters[0]));
                    return;
                }
                writes.set(sql.match(/INSERT INTO (\w+)/)[1], Array.from(parameters));
            }
        },
        hasEmailDashboardState,
        sameMicrosoftTenant,
        isBackupRecoveryPayloadComplete(payload) {
            return Boolean(payload?.success && payload.summary && payload.storage
                && Array.isArray(payload.storage.sites)
                && Array.isArray(payload.storage.users)
                && Array.isArray(payload.storage.inactiveUsers));
        },
        mergeVerifiedEmailSources,
        parseReportJson: (value, fallback) => value ? JSON.parse(value) : fallback,
        console: { warn() {}, error: (...args) => failures.push(args.join(' ')) },
        async assertSharedGraphTenantForCompany(companyId) { assert.equal(companyId, 7); return 'tenant-fixture'; },
        getCollectionTenant(companyId) { assert.equal(companyId, 7); return 'tenant-fixture'; },
        async getMicrosoftGraphCredentials() { return { tenantId: 'tenant-fixture' }; },
        runWithCollectionOwnership: async (_pool, _scope, collect) => collect(),
        withCollectionPublication: async (database, _company, publish) => publish(database),
        STACKCTRL_COLLECTOR_TIMEOUT_MS: 180000,
        identityMetricsRefreshAttempts: new Map(),
        getMicrosoftGraphToken: async () => 'fixture',
        fetchMicrosoftUsers() {
            starts.push('identity');
            return new Promise((resolve, reject) => { failIdentity = reject; });
        },
        fetchMicrosoftRoleAssignments: async () => [],
        async fetchIdentityMetricsFromApi(_token, inventory) { await inventory.users; },
        async fetchIdentityDetailsFromApi(_token, inventory) { await inventory.users; },
        async performDeviceEvidenceCollection(companyId, trigger) {
            assert.equal(companyId, 7);
            assert.equal(trigger, 'dashboard_cache_worker');
            starts.push('devices');
            return new Promise(resolve => { finishDevices = () => resolve({ dashboardMetrics: {
                totalDevices: 12, nonCompliantDevices: 2, notEncryptedDevices: 3, staleDevices: 4
            } }); });
        },
        fetchApplicationMetricsFromApi: async () => ({}),
        async fetchApplicationsPayloadFromApi(_token, options) {
            assert.equal(options.sourceTenantId, 'tenant-fixture');
            return {
                success: true,
                sourceTenantId: 'tenant-fixture',
                applications: [{ id: 'assigned-app', userCount: 1 }],
                summary: { totalApplications: 1 }
            };
        },
        fetchEmailSecurityPayloadFromApi: async () => { starts.push('email'); return email; },
        fetchSecurityEventsPayloadFromApi: async () => ({}),
        async fetchBackupRecoveryPayloadFromApi(_token, options) {
            assert.equal(options.collectorContext.sourceTenantId, 'tenant-fixture');
            starts.push('backup');
            return {
                success: true,
                sourceTenantId: 'tenant-fixture',
                summary: { servicesCovered: 3 },
                storage: { sites: [], users: [], inactiveUsers: [] }
            };
        },
        SECURITY_ALERT_STORAGE_ENABLED: true
    });
    const pending = refresh();
    await new Promise(setImmediate);
    assert.deepEqual([...starts].sort(), ['devices', 'identity']);
    failIdentity(new Error('Graph deadline'));
    finishDevices({ totalDevices: 12 });
    await pending;
    assert.match(failures[0], /identity for company 7.*Graph deadline/);
    assert.equal(writes.has('IdentityMetricsCache'), false);
    assert.equal(writes.get('DeviceMetricsCache')[1], 12);
    assert.equal(starts.filter(source => source === 'email').length, 1);
    assert.equal(starts.filter(source => source === 'email-hunting').length, 1);
    assert.equal(starts.filter(source => source === 'backup').length, 1);
    assert.equal(JSON.parse(writes.get('BackupRecoveryPayloadCache')[1]).sourceTenantId, 'tenant-fixture');
    assert.equal(JSON.parse(writes.get('ApplicationPayloadCache')[1]).applications[0].id, 'assigned-app');
    assert.ok(starts.indexOf('email-hunting') < starts.indexOf('email'));
    assert.deepEqual(writes.get('EmailMetricsCache').slice(0, 5), [7, 1, 2, 3, 4]);
    const savedEmail = writes.get('EmailSecurityPayloadCache');
    assert.deepEqual(savedEmail.summary, email.summary);
    assert.ok(savedEmail.sourceAudit.sourceTimestamps.alerts);
    const publication = events.find(event => event.event === 'email_cache_publication');
    assert.equal(publication.outcome, 'saved');
    assert.equal(publication.cacheVersion, 'email-fixture');
    assert.equal(publication.sourceAttemptIds.alerts, 'email-fixture');
    assert.equal(publication.sourceTimestamps.alerts, savedEmail.sourceAudit.sourceTimestamps.alerts);
});

test('application assignment collection leaves Graph capacity for other sources', async () => {
    let activeAssignments = 0;
    let maxActiveAssignments = 0;
    const appCollection = vm.runInNewContext([
        section('async function mapWithConcurrency', 'async function getMicrosoftGraphCredentials'),
        section('async function fetchApplicationsPayloadFromApiUncached', 'async function fetchApplicationsPayloadFromApi('),
        'fetchApplicationsPayloadFromApiUncached;'
    ].join('\n'), {
        sameMicrosoftTenant: (left, right) => String(left).toLowerCase() === String(right).toLowerCase(),
        fetchMicrosoftServicePrincipals: async () => Array.from({ length: 8 }, (_, index) => ({
            id: `app-${index}`, displayName: `App ${index}`, appOwnerOrganizationId: 'tenant-fixture'
        })),
        fetchMicrosoftUsers: async () => [],
        fetchMicrosoftGroups: async () => [],
        async fetchAppRoleAssignments() {
            activeAssignments += 1;
            maxActiveAssignments = Math.max(maxActiveAssignments, activeAssignments);
            await new Promise(resolve => setTimeout(resolve, 1));
            activeAssignments -= 1;
            return [];
        },
        getMicrosoftGraphToken: async () => 'fixture'
    });
    await appCollection('fixture', { sourceTenantId: 'tenant-fixture' });
    assert.equal(maxActiveAssignments, 2);
});

test('scheduled Graph company filtering skips unmapped companies and joins concurrent eligibility lookups', async () => {
    const events = [];
    let queries = 0;
    const graphTenantChecks = vm.runInNewContext(
        section('async function getSharedGraphTenantId', 'async function getSecurityAlertsGraphTokenForCompany') +
        '\n({ filterCompaniesWithSharedGraphTenant, isCompanyMappedToSharedGraphTenant });',
        {
            async getMicrosoftGraphCredentials() { return { tenantId: 'tenant-fixture' }; },
            logRuntimeOperation: (event, details) => events.push({ event, ...details }),
            pool: {
                async query(sql, parameters) {
                    queries += 1;
                    assert.match(sql, /cm\.IsActive = 1/);
                    assert.match(sql, /LOWER\(TRIM\(mt\.TenantID\)\)/);
                    if (sql.includes('IN (?)')) {
                        assert.equal(JSON.stringify(parameters), JSON.stringify([[1, 25], 'tenant-fixture']));
                        return [[{ CompanyID: 1 }]];
                    }
                    return [[{ authorized: 1 }]];
                }
            }
        }
    );
    const candidates = [{ CompanyID: 1 }, { CompanyID: 25 }];
    const eligible = await graphTenantChecks.filterCompaniesWithSharedGraphTenant(candidates, 'identity', 'scheduled');
    assert.deepEqual(eligible, [candidates[0]]);
    const eligibility = await Promise.all(Array.from({ length: 5 }, () =>
        graphTenantChecks.isCompanyMappedToSharedGraphTenant(1)));
    assert.deepEqual(eligibility, [true, true, true, true, true]);
    assert.equal(queries, 2);
    assert.deepEqual(events, [{
        event: 'graph_collection_skipped_unmapped_company',
        companyId: 25,
        sourceKey: 'identity',
        collectionTrigger: 'scheduled'
    }]);
});

test('retired threat feed reports unavailable without an HTTP status or Graph request', async () => {
    const { collect, audit } = vm.runInNewContext([
        section('async function fetchSecurityThreatIndicatorRows', 'async function fetchSecuritySignInRows'),
        section('function securityCollectionSourceAudit', 'function buildSecurityScenarioAuditSummary'),
        '({ collect: fetchSecurityThreatIndicatorRows, audit: securityCollectionSourceAudit });'
    ].join('\n'), { microsoftSourceReason: require('../services/intelligence/microsoft-source-availability').microsoftSourceReason });
    const result = await collect();
    assert.equal(result.errorCode, 'GRAPH_ENDPOINT_UNSUPPORTED');
    assert.equal(result.attempts, 0);
    assert.equal(result.threats.length, 0);
    const report = audit('/v1.0/security/tiIndicators', result);
    assert.equal(report.httpStatus, null);
    assert.equal(report.unavailable, true);
    assert.equal(report.reason, 'unsupported');
    assert.doesNotMatch(section('const rawEvidencePoller = createRawEvidencePoller', 'securityEvidenceService = createSecurityEvidenceStore'), /fetchSecurityThreatIndicatorRows/);
});

test('deducts queue time even when the abort timer has not fired', async () => {
    let now = 0;
    const events = [];
    const attempt = vm.runInNewContext(section('async function fetchMicrosoftGraphJsonAttempt', 'function isRetryableGraphError') +
        '\nfetchMicrosoftGraphJsonAttempt;', {
        process, AbortController, setTimeout, clearTimeout,
        performance: { now: () => now },
        MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        graphCoordinator: { async run(signal, next) { now = 15001; return next(15001); } },
        fetch() { assert.fail('request dispatched past its deadline'); },
        logRuntimeOperation: (event, fields) => events.push({ event, ...fields })
    });
    await assert.rejects(attempt('https://graph.microsoft.com/v1.0/users', 'fixture', 'Users'), { code: 'GRAPH_QUEUE_TIMEOUT' });
    assert.equal(events.length, 1);
    assert.equal(events[0].event, 'graph_request_failed');
    assert.equal(events[0].errorCode, 'GRAPH_QUEUE_TIMEOUT');
});

test('classifies a late fetch failure as a request timeout when the abort callback was delayed', async () => {
    let now = 0;
    const attempt = vm.runInNewContext(section('async function fetchMicrosoftGraphJsonAttempt', 'function isRetryableGraphError') +
        '\nfetchMicrosoftGraphJsonAttempt;', {
        process, AbortController, setTimeout, clearTimeout,
        performance: { now: () => now },
        MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        graphCoordinator: { async run(_signal, next) { return next(0); } },
        async fetch() {
            now = 15001;
            throw new TypeError('terminated after deadline');
        },
        logRuntimeOperation() {}
    });
    await assert.rejects(attempt('https://graph.microsoft.com/v1.0/users', 'fixture', 'Users'), {
        code: 'GRAPH_REQUEST_TIMEOUT'
    });
});

test('method timeout and queue expiry terminate, but Graph 429 still honors Retry-After', async () => {
    for (const code of ['GRAPH_REQUEST_TIMEOUT', 'GRAPH_QUEUE_TIMEOUT', 'GRAPH_HTTP_429']) {
        let attempts = 0;
        const waits = [];
        const read = vm.runInNewContext(section('function isRetryableGraphError', 'function beginSunbirdOperation') +
            '\nfetchMicrosoftGraphJson;', {
            crypto, microsoftGraphJsonCache: new Map(), microsoftGraphJsonPromises: new Map(),
            graphCoordinator: require('../services/intelligence/microsoft-graph-coordinator').createGraphCoordinator(),
            logRuntimeOperation() {},
            sleep: async ms => waits.push(ms),
            fetchMicrosoftGraphJsonAttempt: async () => {
                if (++attempts > 1) return { payload: { value: [] }, responseBytes: 12 };
                const error = new Error(code === 'GRAPH_HTTP_429' ? 'Graph failed (429)' : 'Graph timed out');
                error.code = code;
                error.retryAfterMs = 2500;
                throw error;
            }
        });
        const options = { shared: false, retries: 2, retryTimeouts: false };
        const pending = read('https://graph.microsoft.com/v1.0/users/id/authentication/methods', 'fixture', 'Methods', options);
        if (code === 'GRAPH_HTTP_429') {
            await pending;
            assert.equal(attempts, 2);
            assert.deepEqual(waits, [2500]);
        } else {
            await assert.rejects(pending, { code });
            assert.equal(attempts, 1);
            assert.deepEqual(waits, []);
        }
    }
});
