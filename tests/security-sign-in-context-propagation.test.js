const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { createRawEvidenceJournal } = require('../services/intelligence/raw-evidence-journal');
const { createSecuritySignInCollector } = require('../services/intelligence/microsoft-security-sign-in-planner');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const signInFunction = section('async function fetchSecuritySignInRows', '\nfunction normalizeSecuritySeverity');
const rawPollerBlock = section('const rawEvidencePoller = createRawEvidencePoller({', '\nsecurityEvidenceService = createSecurityEvidenceStore');

function section(start, end) {
    const from = server.indexOf(start);
    const to = server.indexOf(end, from + start.length);
    assert.notEqual(from, -1, `Missing source section: ${start}`);
    assert.notEqual(to, -1, `Missing source section end: ${end}`);
    return server.slice(from, to);
}

function fakePool() {
    const records = new Map();
    const states = new Map();
    return {
        records,
        async query(sql, values = []) {
            if (sql.includes('SELECT StateJson')) {
                return [[...states.entries()]
                    .filter(([key]) => key.startsWith(values[0] + ':'))
                    .map(([, StateJson]) => ({ StateJson }))];
            }
            if (sql.includes('SELECT RecordKey')) return [[]];
            if (sql.includes('COUNT(*)')) return [[{ provider: 'Microsoft Graph', recordsStored: records.size }]];
            return [[]];
        },
        async getConnection() {
            const pendingRecords = [];
            const pendingStates = [];
            return {
                async beginTransaction() {},
                async rollback() {},
                release() {},
                async query(sql, values) {
                    if (sql.includes('INSERT INTO StackCTRLRawSecurityRecords')) {
                        for (let index = 0; index < values.length; index += 10) {
                            pendingRecords.push([values[index] + ':' + values[index + 1], values[index + 9]]);
                        }
                    }
                    if (sql.includes('INSERT INTO StackCTRLRawSecuritySync')) {
                        pendingStates.push([values[0] + ':' + values[1], values[2]]);
                    }
                },
                async commit() {
                    pendingRecords.forEach(([key, value]) => records.set(key, value));
                    pendingStates.forEach(([key, value]) => states.set(key, value));
                }
            };
        }
    };
}

function completeResult(id = 'signin-1') {
    return {
        records: [{ id, createdDateTime: '2026-12-02T00:00:00Z' }],
        warnings: [],
        status: 'complete',
        ok: true,
        collectedAt: '2026-12-02T00:01:00Z',
        pages: 1,
        attempts: 1,
        requestsDispatched: 1,
        bytesRead: 120,
        error: null
    };
}

function loadRawPollerConfig({ journal, collector, resolveTenant, onToken = () => {} }) {
    let config;
    const context = {
        process: { env: {} },
        console: { warn() {}, error() {}, log() {} },
        createRawEvidencePoller: value => {
            config = value;
            return { config: value };
        },
        isCompanyMappedToSharedGraphTenant: async () => true,
        pool: { async query() { return [[]]; } },
        securityEvidenceRange: () => ({
            since: '2026-12-01T00:00:00Z',
            until: '2026-12-02T00:00:00Z'
        }),
        assertSharedGraphTenantForCompany: resolveTenant,
        rawEvidenceJournal: journal,
        getMicrosoftGraphCredentials: async () => ({ clientId: 'app-a', tenantId: 'credential-tenant' }),
        getMicrosoftGraphToken: async () => {
            onToken();
            return 'graph-token-a';
        },
        fetchSecurityAlertRows: async () => ({}),
        fetchSecurityIncidentRows: async () => ({}),
        fetchSecurityDirectoryAuditRows: async () => ({}),
        fetchMicrosoftIdentityRiskEvidence: async () => ({}),
        getCompanyScopedCloudflareSecuritySummary: async () => ({}),
        securitySignInCollector: collector
    };
    vm.runInNewContext(`${signInFunction}\n${rawPollerBlock}\nrawEvidencePoller;`, context);
    return config;
}

function loadSecurityDashboardSource({ journal, collector, credentials, token }) {
    const start = server.indexOf('async function buildSecurityEventsPayloadFromApi(options = {})');
    const end = server.indexOf('\n    function resolvedSource(index, fallback)', start);
    assert.notEqual(start, -1);
    assert.notEqual(end, -1);
    const prefix = server.slice(start, end);
    const source = `${signInFunction}\n${prefix}\n    return sourceSettled;\n}`;
    const context = {
        process: { env: {} },
        console: { log() {}, warn() {}, error() {} },
        securityEvidenceRange: () => ({
            since: '2026-12-01T00:00:00Z',
            until: '2026-12-02T00:00:00Z'
        }),
        readSecurityGraphScope: async () => ({ sourceTenantId: 'tenant-a' }),
        rawEvidenceJournal: journal,
        getCompanyScopedCloudflareSecuritySummary: async () => ({}),
        getMicrosoftGraphCredentials: async () => credentials,
        getMicrosoftGraphToken: async () => token,
        fetchSecurityAlertRows: async () => ({}),
        fetchSecurityIncidentRows: async () => ({}),
        fetchSecurityThreatIndicatorRows: async () => ({}),
        fetchSecurityDirectoryAuditRows: async () => ({}),
        fetchMicrosoftIdentityRiskEvidence: async () => ({}),
        runSecurityGraphSource: async (accessToken, _failure, collect, empty) =>
            accessToken ? collect(accessToken) : empty,
        securitySignInCollector: collector
    };
    return vm.runInNewContext(`${source}\n(async () => buildSecurityEventsPayloadFromApi({ companyId: 7 }))()`, context);
}

test('raw poller forwards verified scope and persists sign-ins in that tenant journal', async () => {
    const pool = fakePool();
    const journal = createRawEvidenceJournal({ pool, persistenceEnabled: true });
    let requested;
    const config = loadRawPollerConfig({
        journal,
        resolveTenant: async companyId => {
            assert.equal(companyId, 7);
            return 'tenant-a';
        },
        collector: {
            collect: async options => {
                requested = options;
                return completeResult();
            }
        }
    });

    await config.sources.signIns(7);
    await journal.flush(7);

    assert.equal(requested.companyId, 7);
    assert.equal(requested.tenantId, 'tenant-a');
    assert.equal(requested.applicationId, 'app-a');
    assert.equal(requested.token, 'graph-token-a');
    assert.equal(pool.records.size, 1);
    const saved = JSON.parse([...pool.records.values()][0]);
    assert.equal(saved.companyId, 7);
    assert.equal(saved.sourceTenantId, 'tenant-a');
    assert.equal(saved.endpoint, '/v1.0/auditLogs/signIns');
});

test('Security dashboard forwards company, validated tenant and matching client ID', async () => {
    const pool = fakePool();
    const journal = createRawEvidenceJournal({ pool, persistenceEnabled: true });
    let requested;
    const results = await loadSecurityDashboardSource({
        journal,
        credentials: { clientId: 'app-a', tenantId: 'credential-tenant' },
        token: 'graph-token-a',
        collector: {
            collect: async options => {
                requested = options;
                return completeResult('security-signin');
            }
        }
    });

    await journal.flush(7);

    assert.equal(results[3].status, 'fulfilled');
    assert.equal(requested.companyId, 7);
    assert.equal(requested.tenantId, 'tenant-a');
    assert.equal(requested.applicationId, 'app-a');
    assert.equal(requested.token, 'graph-token-a');
    assert.equal(pool.records.size, 1);
    const saved = JSON.parse([...pool.records.values()][0]);
    assert.equal(saved.companyId, 7);
    assert.equal(saved.sourceTenantId, 'tenant-a');
});

test('missing planner scope and rejected tenant mapping stop before request or publication', async () => {
    let dispatched = 0;
    let published = 0;
    const fetchSecuritySignInRows = vm.runInNewContext(
        `${signInFunction}\nfetchSecuritySignInRows;`,
        {
            process: { env: {} },
            microsoftGraphCredentialsCache: { clientId: 'app-a' },
            securitySignInCollector: createSecuritySignInCollector(),
            console: { log() {} },
            fetch: async () => {
                dispatched++;
                throw new Error('Unexpected Graph dispatch');
            }
        }
    );

    await assert.rejects(fetchSecuritySignInRows('graph-token-a', {
        collection: { publish() { published++; } }
    }), /Verified company, tenant, application and token context are required/);

    const pool = fakePool();
    const journal = createRawEvidenceJournal({ pool, persistenceEnabled: true });
    const config = loadRawPollerConfig({
        journal,
        resolveTenant: async () => {
            throw new Error('Company tenant mapping mismatch');
        },
        collector: {
            collect: async () => {
                dispatched++;
                return completeResult();
            }
        }
    });
    await assert.rejects(config.sources.signIns(7), /Company tenant mapping mismatch/);
    await journal.flush(7);

    assert.equal(dispatched, 0);
    assert.equal(published, 0);
    assert.equal(pool.records.size, 0);
});

test('raw sign-in collection recovers on a later call after tenant validation succeeds', async () => {
    const pool = fakePool();
    const journal = createRawEvidenceJournal({ pool, persistenceEnabled: true });
    let validations = 0;
    let collections = 0;
    const config = loadRawPollerConfig({
        journal,
        resolveTenant: async () => {
            validations++;
            if (validations === 1) throw new Error('Temporary tenant mapping failure');
            return 'tenant-a';
        },
        collector: {
            collect: async () => {
                collections++;
                return completeResult('recovered-signin');
            }
        }
    });

    await assert.rejects(config.sources.signIns(7), /Temporary tenant mapping failure/);
    assert.equal(collections, 0);
    await config.sources.signIns(7);
    await journal.flush(7);

    assert.equal(collections, 1);
    assert.equal(pool.records.size, 1);
    assert.equal(JSON.parse([...pool.records.values()][0]).sourceTenantId, 'tenant-a');
});

test('Identity sign-in fetch remains on its independent company-scoped Graph path', async () => {
    const identityFetch = section(
        'async function fetchMicrosoftSignIns',
        '\n// Fetch authentication methods for a specific user'
    );
    let requestOptions;
    const fetchMicrosoftSignIns = vm.runInNewContext(
        `${identityFetch}\nfetchMicrosoftSignIns;`,
        {
            fetchMicrosoftGraphJson: async (_url, _token, _label, options) => {
                requestOptions = options;
                return { value: [], collectionStatus: 'complete', collectionWarnings: [] };
            },
            console: { error() {} }
        }
    );

    await fetchMicrosoftSignIns('graph-token-a', 1, { withStatus: true, companyId: 7 });

    assert.equal(requestOptions.companyId, 7);
    assert.equal(requestOptions.paginate, true);
});
