const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { resolveAuthorizedTenantId, recordMatchesTenant } = require('../services/intelligence/tenant-scope');
const { loadClientCapabilities } = require('../services/intelligence/capabilities');
const { SOURCE_ADAPTERS } = require('../services/intelligence/source-adapters');
const { createStackCTRLIntelligenceService } = require('../services/stackctrl-intelligence');

function activeMapping(companyId, tenantId) {
    return { CompanyID: companyId, IsActive: 1, TenantID: tenantId };
}

function recentSnapshot(id, tenantId, overrides = {}) {
    return {
        ID: id,
        CompanyID: 1,
        TenantKey: 'sunbird',
        IsComplete: 1,
        CollectionStatus: 'complete',
        EvidenceRecordCount: 1,
        CollectedAt: new Date().toISOString(),
        SourceFetchedAt: new Date().toISOString(),
        SourceAuditJson: { tenantId },
        DashboardMetricsJson: { totalUsers: 1 },
        ...overrides
    };
}

test('configured tenant resolution supports one or many active mappings and rejects null, missing, and remapped tenants', () => {
    assert.equal(resolveAuthorizedTenantId(1, 'Tenant-A', [activeMapping(1, ' tenant-a ')]), 'Tenant-A');
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-b', [
        activeMapping(1, 'tenant-a'),
        activeMapping(1, 'TENANT-B')
    ]), 'tenant-b');
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-b', [
        activeMapping(1, null),
        activeMapping(1, '   ')
    ]), null);
    assert.equal(resolveAuthorizedTenantId(1, null, [activeMapping(1, 'tenant-a')]), null);
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-a', [activeMapping(2, 'tenant-a')]), null);
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-a', [
        { ...activeMapping(1, 'tenant-a'), IsActive: 0 }
    ]), null);

    const remappedMappings = [activeMapping(1, 'tenant-b')];
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-a', remappedMappings), null);
    assert.equal(resolveAuthorizedTenantId(1, 'tenant-b', remappedMappings), 'tenant-b');
});

test('server authorization matches the configured tenant across multiple active mappings', async () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8').replace(/\r\n/g, '\n');
    const start = source.indexOf('async function getSharedGraphTenantId()');
    const end = source.indexOf('async function filterCompaniesWithSharedGraphTenant(', start);
    assert.ok(start >= 0 && end > start);
    const calls = [];
    const pool = {
        async query(sql, params) {
            calls.push({ sql, params });
            return [[
                activeMapping(1, 'tenant-a'),
                activeMapping(1, null),
                activeMapping(1, ' TENANT-B ')
            ], []];
        }
    };
    const authorize = vm.runInNewContext(
        `${source.slice(start, end)}\nassertSharedGraphTenantForCompany;`,
        {
            getMicrosoftGraphCredentials: async () => ({ tenantId: 'tenant-b' }),
            pool,
            resolveAuthorizedTenantId
        }
    );

    assert.equal(await authorize(1), 'tenant-b');
    assert.equal(calls[0].params[0], 1);
    assert.doesNotMatch(calls[0].sql, /LIMIT\s+1/i);

    pool.query = async () => [[activeMapping(1, 'tenant-a')], []];
    await assert.rejects(authorize(1), {
        code: 'SECURITY_ALERTS_TENANT_MISMATCH',
        statusCode: 403
    });
});

test('capabilities carry only the resolved tenant into tenant-scoped sources', async () => {
    const pool = {
        async query(sql) {
            if (sql.includes('SELECT * FROM StackCTRLClientCapabilities')) return [[], []];
            throw new Error('Unexpected capability persistence query');
        }
    };
    const capabilities = await loadClientCapabilities({
        pool,
        companyId: 1,
        company: { CompanyName: 'Sunbird' },
        sourceTenantId: 'tenant-b',
        persistDefaults: false
    });

    assert.equal(capabilities.find(item => item.sourceKey === 'identity').sourceTenantId, 'tenant-b');
    assert.equal(capabilities.find(item => item.sourceKey === 'governance').sourceTenantId, 'tenant-b');
    assert.equal(Object.hasOwn(capabilities.find(item => item.sourceKey === 'cloudflare_network_security'), 'sourceTenantId'), false);
});

test('identity selects older verified same-tenant evidence instead of a newer wrong-tenant snapshot', async () => {
    const calls = [];
    const candidates = [
        recentSnapshot(20, 'tenant-other'),
        recentSnapshot(10, 'tenant-authorized')
    ];
    const pool = {
        async query(sql, params = []) {
            calls.push({ sql, params });
            if (sql.includes('FROM StackCTRLIdentityEvidenceSnapshots')) return [candidates, []];
            if (sql.includes('FROM StackCTRLIdentityUserEvidence')) {
                assert.equal(params[0], 10);
                return [[{
                    ID: 1,
                    SnapshotID: 10,
                    CompanyID: 1,
                    TenantKey: 'sunbird',
                    ProcessedEvidenceJson: { id: 'same-tenant-user', riskLevel: 'UNKNOWN' }
                }], []];
            }
            throw new Error(`Unexpected query: ${sql}`);
        }
    };

    const result = await SOURCE_ADAPTERS.identity({
        pool,
        companyId: 1,
        capability: {
            companyId: 1,
            profileKey: 'sunbird',
            sourceKey: 'identity',
            sourceTenantId: 'tenant-authorized',
            displayName: 'Identity Protection',
            isExpected: true,
            isEnabled: true,
            refreshMode: 'stored_only',
            freshnessThresholdMinutes: 60,
            configuration: {}
        },
        refresh: false
    });

    assert.equal(result.status, 'available');
    assert.equal(result.rawReference.recordId, 10);
    assert.equal(result.evidence[0].data[0].id, 'same-tenant-user');
    assert.equal(calls.some(call => call.sql.includes('CompanyMicrosoftMapping')), false);
});

test('wrong-tenant and provenance-free snapshots or caches are never returned', async () => {
    const wrongTenantPool = {
        async query(sql) {
            if (sql.includes('FROM StackCTRLIdentityEvidenceSnapshots')) {
                return [[recentSnapshot(20, 'tenant-other')], []];
            }
            throw new Error(`Wrong-tenant evidence should not be queried: ${sql}`);
        }
    };
    const capability = {
        companyId: 1,
        profileKey: 'sunbird',
        sourceKey: 'identity',
        sourceTenantId: 'tenant-authorized',
        displayName: 'Identity Protection',
        isExpected: true,
        isEnabled: true,
        refreshMode: 'stored_only',
        freshnessThresholdMinutes: 60,
        configuration: {}
    };
    const wrongTenantResult = await SOURCE_ADAPTERS.identity({
        pool: wrongTenantPool, companyId: 1, capability, refresh: false
    });
    assert.equal(wrongTenantResult.status, 'missing');
    assert.deepEqual(wrongTenantResult.evidence, []);

    const cachePool = {
        async query(sql) {
            if (sql.includes('FROM IdentityMetricsCache')) return [[{ CompanyID: 1, TotalUsers: 145 }], []];
            if (sql.includes('FROM IdentityUserDetailsCache')) return [[{ CompanyID: 1, UsersPayload: [{ id: 'unscoped' }] }], []];
            if (sql.includes('FROM MicrosoftRoleAssignmentsCache')) return [[{ CompanyID: 1, AssignmentsPayload: { assignments: [] } }], []];
            throw new Error(`Unexpected query: ${sql}`);
        }
    };
    const legacyResult = await SOURCE_ADAPTERS.identity({
        pool: cachePool,
        companyId: 1,
        capability: { ...capability, profileKey: 'standard' },
        refresh: false
    });
    assert.equal(legacyResult.status, 'not_configured');
    assert.deepEqual(legacyResult.evidence, []);
});

test('missing authorized tenant prevents Microsoft reads without disabling non-Microsoft adapters', async () => {
    let queries = 0;
    const pool = {
        async query(sql) {
            queries += 1;
            if (sql.includes('FROM StackCTRLClientCapabilities')) return [[], []];
            throw new Error(`Microsoft evidence query should not run: ${sql}`);
        }
    };
    const capabilities = await loadClientCapabilities({
        pool,
        companyId: 1,
        company: { CompanyName: 'Sunbird' },
        sourceTenantId: null,
        persistDefaults: false
    });
    const graphCapability = capabilities.find(item => item.sourceKey === 'identity');
    assert.equal(Object.hasOwn(graphCapability, 'sourceTenantId'), false);
    assert.equal(queries, 1);
    assert.equal(recordMatchesTenant({ SourceAuditJson: { tenantId: 'tenant-a' } }, 'tenant-a'), true);
    assert.equal(recordMatchesTenant({ SourceAuditJson: { tenantId: 'tenant-a' } }, 'tenant-b'), false);
    assert.equal(recordMatchesTenant({ SourceAuditJson: {} }, 'tenant-a'), false);
});

test('disabled reporting prevents Intelligence collection from resolving tenants or reading evidence', async () => {
    let resolverCalls = 0;
    let databaseCalls = 0;
    const pool = {
        async query() {
            databaseCalls += 1;
            return [[], []];
        }
    };
    const service = createStackCTRLIntelligenceService({
        pool,
        azureOpenAI: { createJsonCompletion: async () => ({ data: {} }) },
        resolveSourceTenantId: async () => {
            resolverCalls += 1;
            return 'tenant-authorized';
        }
    });

    await assert.rejects(service.buildTenantAIContext(1), {
        code: 'INTELLIGENCE_REPORTING_SUSPENDED'
    });
    assert.equal(resolverCalls, 0);
    assert.equal(databaseCalls, 0);
});

test('wrong-tenant refresh cannot replace previously verified same-tenant evidence', async () => {
    const oldSnapshot = recentSnapshot(8, 'tenant-authorized', {
        CollectedAt: new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString(),
        SourceFetchedAt: new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString()
    });
    const pool = {
        async query(sql, params = []) {
            if (sql.includes('FROM StackCTRLIdentityEvidenceSnapshots')) return [[oldSnapshot], []];
            if (sql.includes('FROM StackCTRLIdentityUserEvidence')) {
                assert.equal(params[0], 8);
                return [[{
                    ID: 1,
                    SnapshotID: 8,
                    CompanyID: 1,
                    ProcessedEvidenceJson: { id: 'preserved-user', riskLevel: 'UNKNOWN' }
                }], []];
            }
            throw new Error(`Unexpected query: ${sql}`);
        }
    };
    const result = await SOURCE_ADAPTERS.identity({
        pool,
        companyId: 1,
        capability: {
            companyId: 1,
            profileKey: 'sunbird',
            sourceKey: 'identity',
            sourceTenantId: 'tenant-authorized',
            displayName: 'Identity Protection',
            isExpected: true,
            isEnabled: true,
            refreshMode: 'refresh_if_stale',
            freshnessThresholdMinutes: 60,
            configuration: {}
        },
        refresh: true,
        refreshSource: async () => ({
            sourceTenantId: 'tenant-other',
            users: [{ id: 'wrong-tenant-user' }],
            metrics: { totalUsers: 99 }
        })
    });

    assert.equal(result.status, 'stale');
    assert.equal(result.evidence[0].data[0].id, 'preserved-user');
    assert.equal(result.metrics.totalUsers, 1);
    assert.match(result.refreshErrorMessage, /authorized tenant provenance/);
});

test('non-Microsoft sources remain independent of missing Microsoft tenant context', async () => {
    const queries = [];
    const pool = {
        async query(sql) {
            queries.push(sql);
            return [[], []];
        }
    };
    const cloudflare = await SOURCE_ADAPTERS.cloudflare_network_security({
        pool,
        companyId: 1,
        capability: {
            companyId: 1,
            profileKey: 'sunbird',
            sourceKey: 'cloudflare_network_security',
            displayName: 'Cloudflare Network Security',
            isExpected: true,
            isEnabled: true,
            refreshMode: 'stored_only',
            freshnessThresholdMinutes: 60,
            configuration: {}
        },
        refresh: false
    });
    const operations = await SOURCE_ADAPTERS.operations({
        pool,
        companyId: 1,
        capability: {
            companyId: 1,
            profileKey: 'sunbird',
            sourceKey: 'operations',
            displayName: 'Operations',
            isExpected: true,
            isEnabled: true,
            refreshMode: 'stored_only',
            freshnessThresholdMinutes: 60,
            configuration: {}
        },
        refresh: false
    });

    assert.equal(cloudflare.status, 'missing');
    assert.equal(operations.status, 'missing');
    assert.equal(queries.some(sql => sql.includes('FROM StackCTRLNetworkEvidenceSnapshots')), true);
    assert.equal(queries.some(sql => sql.includes('FROM StackCTRLOperationsEvidenceSnapshots')), true);
    assert.equal(queries.some(sql => sql.includes('CompanyMicrosoftMapping')), false);
});
