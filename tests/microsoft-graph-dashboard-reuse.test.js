const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');

test('Identity dashboard reuses verified MFA evidence without Graph calls for the same tenant and user', async () => {
    const now = Date.parse('2026-11-24T02:00:00Z');
    let calls = 0;
    const resolve = vm.runInNewContext(section('function readVerifiedIdentityMfa', '// APPLICATIONS & SERVICE PRINCIPALS') +
        '\nresolveIdentityDashboardMfa;', {
        fetchUserAuthMethods: async () => { calls++; return ['method']; },
        hasRealMfaMethod: () => true
    });
    const saved = { id: 'user-a', mfaSourceTenantId: 'tenant-a', mfaEnabled: false, mfaStatus: 'complete',
        authMethodCount: 0, mfaObservedAt: '2026-11-24T01:45:00Z' };
    const reused = await resolve('fixture', { id: 'user-a' }, saved, 'tenant-a', now);
    assert.equal(reused.enabled, false);
    assert.equal(reused.observedAt, saved.mfaObservedAt);
    assert.equal(calls, 0);
    await resolve('fixture', { id: 'user-a' }, saved, 'tenant-b', now);
    await resolve('fixture', { id: 'user-b' }, saved, 'tenant-a', now);
    await resolve('fixture', { id: 'user-a' }, saved, 'tenant-a', now + 15 * 60000);
    await resolve('fixture', { id: 'user-a' }, { ...saved, mfaStatus: 'unavailable' }, 'tenant-a', now);
    assert.equal(calls, 4);
});

test('failed MFA refresh retains expired verified evidence without promoting it to current data', async () => {
    const now = Date.parse('2026-11-24T02:00:00Z');
    const resolve = vm.runInNewContext(section('function readVerifiedIdentityMfa', '// APPLICATIONS & SERVICE PRINCIPALS') +
        '\nresolveIdentityDashboardMfa;', {
        fetchUserAuthMethods: async () => { throw new Error('Graph timeout'); }
    });
    const saved = { id: 'user-a', mfaSourceTenantId: 'tenant-a', mfaEnabled: true, mfaStatus: 'complete',
        authMethodCount: 2, mfaObservedAt: '2026-11-24T01:00:00Z' };
    const failed = await resolve('fixture', { id: 'user-a' }, saved, 'tenant-a', now);
    assert.equal(failed.enabled, null);
    assert.equal(failed.lastVerifiedMfa.enabled, true);
    assert.equal(failed.lastVerifiedMfa.observedAt, saved.mfaObservedAt);
    await assert.rejects(resolve('fixture', { id: 'user-a' }, saved, 'tenant-b', now), /Graph timeout/);
});
function section(start, end) {
    const from = server.indexOf(start);
    const to = server.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from);
    return server.slice(from, to);
}

test('authentication methods reuse successful results for five minutes, scoped by bearer and user', async () => {
    let now = 0;
    let fail = false;
    const requests = [];
    const authMethodsCache = new Map();
    const fetchMethods = vm.runInNewContext([
        section('function getCachedAuthMethods', 'function hasRealMfaMethod'),
        section('async function fetchUserAuthMethods', '// APPLICATIONS & SERVICE PRINCIPALS'),
        'fetchUserAuthMethods;'
    ].join('\n'), {
        crypto, authMethodsCache,
        graphCoordinator: require('../services/intelligence/microsoft-graph-coordinator').createGraphCoordinator(),
        AUTH_METHODS_CACHE_TTL_MS: 300000,
        AUTH_METHODS_CACHE_MAX_ENTRIES: 3,
        Date: { now: () => now },
        console: { error() {} },
        async fetchMicrosoftGraphJson(url, bearer, label, options) {
            requests.push({ url, bearer, options });
            if (fail) throw new Error('Graph failed (429)');
            return { value: url.includes('/empty/') ? [] : [{ id: bearer + ':' + url.split('/')[5] }] };
        }
    });
    const first = await fetchMethods('tenant-a-bearer', 'same-user');
    assert.equal(await fetchMethods('tenant-a-bearer', 'same-user'), first);
    assert.notDeepEqual(await fetchMethods('tenant-b-bearer', 'same-user'), first);
    assert.notDeepEqual(await fetchMethods('tenant-a-bearer', 'other-user'), first);
    now = 299999;
    assert.equal(await fetchMethods('tenant-a-bearer', 'same-user'), first);
    assert.equal(requests.length, 3);
    assert.equal(requests[0].options.retries, 1);
    assert.equal(requests[0].options.retryTimeouts, false);
    now = 300000;
    fail = true;
    assert.equal((await fetchMethods('tenant-a-bearer', 'same-user')).length, 0);
    assert.equal((await fetchMethods('tenant-a-bearer', 'same-user')).length, 0);
    assert.equal(requests.length, 5, 'a failure must never become a cached empty success');
    fail = false;
    assert.equal((await fetchMethods('tenant-a-bearer', 'empty')).length, 0);
    assert.equal((await fetchMethods('tenant-a-bearer', 'empty')).length, 0);
    assert.equal(requests.length, 6);
    await fetchMethods('tenant-a-bearer', 'another-user');
    assert.equal(authMethodsCache.size, 3);
    assert.ok([...authMethodsCache.keys()].every(key => !key.includes('bearer')));
});

test('standard sign-ins reuse the URL within a minute and keep different lookback windows distinct', async () => {
    let now = Date.parse('2026-11-23T07:30:00Z');
    const calls = [];
    const signIns = vm.runInNewContext(section('async function fetchMicrosoftSignIns', 'async function fetchUserAuthMethods') +
        '\nfetchMicrosoftSignIns;', {
        Date: class extends Date { static now() { return now; } },
        fetchMicrosoftGraphJson: async url => { calls.push(new URL(url)); return { value: [] }; }
    });
    await signIns('fixture');
    now += 59999;
    await signIns('fixture');
    await signIns('fixture', 1);
    now++;
    await signIns('fixture');

    assert.equal(calls[0].href, calls[1].href);
    assert.notEqual(calls[1].href, calls[2].href);
    assert.match(calls[0].searchParams.get('$filter'), /:30:00\.000Z$/);
    assert.match(calls[3].searchParams.get('$filter'), /:31:00\.000Z$/);
});

test('Identity sign-ins retain page-cap partial results and report request timeouts as unavailable', async () => {
    let fail = false;
    let options;
    const signIns = vm.runInNewContext(section('async function fetchMicrosoftSignIns', 'async function fetchUserAuthMethods') +
        '\nfetchMicrosoftSignIns;', {
        console: { error() {} },
        async fetchMicrosoftGraphJson(url, token, label, requestOptions) {
            options = requestOptions;
            if (fail) {
                const error = new Error('Graph sign-in request timed out');
                error.code = 'GRAPH_REQUEST_TIMEOUT';
                throw error;
            }
            return {
                value: [{ id: 'last-collected-page' }],
                collectionStatus: 'partial',
                collectionWarnings: ['Sign-in collection reached the 5,000-record page cap.'],
                collectionErrorCode: 'GRAPH_PAGE_LIMIT'
            };
        }
    });

    const partial = await signIns('fixture', 30, { withStatus: true });
    assert.equal(options.paginate, true);
    assert.equal(options.allowPartial, true);
    assert.equal(partial.status, 'partial');
    assert.deepEqual(partial.records.map(record => record.id), ['last-collected-page']);
    assert.equal(partial.errorCode, 'GRAPH_PAGE_LIMIT');
    assert.match(partial.warnings[0], /5,000-record page cap/);

    fail = true;
    const unavailable = await signIns('fixture', 30, { withStatus: true });
    assert.equal(unavailable.status, 'unavailable');
    assert.equal(unavailable.records.length, 0);
    assert.equal(unavailable.errorCode, 'GRAPH_REQUEST_TIMEOUT');
});

test('concurrent authentication-method cache misses still share one Graph request', async () => {
    let calls = 0;
    let finish;
    const load = vm.runInNewContext([
        section('function getCachedAuthMethods', 'function hasRealMfaMethod'),
        section('function isRetryableGraphError', 'function beginSunbirdOperation'),
        section('async function fetchUserAuthMethods', '// APPLICATIONS & SERVICE PRINCIPALS'),
        'fetchUserAuthMethods;'
    ].join('\n'), {
        crypto,
        graphCoordinator: require('../services/intelligence/microsoft-graph-coordinator').createGraphCoordinator(),
        authMethodsCache: new Map(),
        microsoftGraphJsonCache: new Map(),
        microsoftGraphJsonPromises: new Map(),
        AUTH_METHODS_CACHE_TTL_MS: 300000,
        AUTH_METHODS_CACHE_MAX_ENTRIES: 4096,
        MICROSOFT_GRAPH_SHARED_CACHE_TTL_MS: 60000,
        MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        logRuntimeOperation() {},
        fetchGraphCollectionPagesWithRetry() {
            calls++;
            return new Promise(resolve => { finish = resolve; });
        }
    });
    const first = load('tenant-a-bearer', 'same-user');
    const joined = load('tenant-a-bearer', 'same-user');
    assert.equal(calls, 1);
    const methods = [{ id: 'method' }];
    finish({ ok: true, value: methods });
    assert.equal(await first, methods);
    assert.equal(await joined, methods);
    assert.equal(await load('tenant-a-bearer', 'same-user'), methods);
    assert.equal(calls, 1);
});

test('workforce MFA reuses current company evidence and keeps failed and remapped observations unknown', async t => {
    const now = Date.parse('2026-11-25T12:00:00Z');
    const users = Array.from({ length: 132 }, (_, index) => ({ id: 'user-' + index }));
    const saved = users.map(({ id }) => ({ id, mfaSourceTenantId: 'tenant-a', mfaStatus: 'complete',
        mfaEnabled: true, authMethodCount: 2, mfaObservedAt: '2026-11-25T11:40:00Z' }));
    saved[130].mfaObservedAt = '2026-11-25T11:30:00Z'; // The freshness boundary requires a fresh lookup.
    saved[131].mfaSourceTenantId = 'tenant-b';
    const requests = [];
    const events = [];
    let peakWorkers = 0;
    const collect = vm.runInNewContext(section('function readVerifiedIdentityMfa', '// APPLICATIONS & SERVICE PRINCIPALS') +
        '\ncollectWorkforceMfa;', {
        Date: class extends Date { static now() { return now; } },
        async loadStoredIdentityUsers(companyId, tenantId, options) {
            assert.equal(companyId, 25);
            assert.equal(tenantId, 'tenant-a');
            assert.equal(options.requireTenant, true);
            assert.equal(options.includeBackfill, false);
            return saved;
        },
        async mapWithConcurrency(items, limit, work) {
            assert.equal(limit, 4);
            let next = 0;
            let active = 0;
            const results = [];
            await Promise.all(Array.from({ length: limit }, async () => {
                while (next < items.length) {
                    const index = next++;
                    peakWorkers = Math.max(peakWorkers, ++active);
                    results[index] = await work(items[index]);
                    active--;
                }
            }));
            return results;
        },
        logRuntimeOperation: (event, fields) => events.push({ event, ...fields }),
        async fetchUserAuthMethods(token, userId, _retries, options) {
            assert.equal(token, 'tenant-a-bearer');
            assert.equal(options.companyId, 25);
            assert.equal(options.requireComplete, true);
            requests.push(userId);
            await new Promise(setImmediate);
            throw Object.assign(new Error('Graph 429'), { status: 429 });
        }
    });
    const result = await collect('tenant-a-bearer', users, 25, 'tenant-a');
    assert.deepEqual(requests, ['user-130', 'user-131']);
    assert.equal(result[0].observedAt, saved[0].mfaObservedAt);
    assert.equal(result[0].enabled, true);
    assert.equal(result[130], null);
    assert.equal(result[131], null);
    assert.deepEqual(events, [{ event: 'graph_workforce_mfa_coverage', companyId: 25, users: 132,
        reusedVerified: 130, unresolved: 2, lookups: 2 }]);
    t.diagnostic(JSON.stringify({ freshSavedEvidence: 130, requestsWithoutReuse: 132, requestsWithReuse: 2, peakWorkers }));
});

test('Governance marks incomplete MFA and throttled sign-ins unavailable without publishing zero totals', async () => {
    const empty = async () => [];
    const load = vm.runInNewContext(section('async function fetchGovernancePayloadFromApi', "app.get('/api/sunbird/governance'") +
        '\nfetchGovernancePayloadFromApi;', {
        console: { warn() {} },
        async assertSharedGraphTenantForCompany(companyId) { assert.equal(companyId, 25); return 'tenant-a'; },
        getMicrosoftGraphToken: async () => 'fixture',
        fetchMicrosoftUsers: async () => [{ id: 'verified' }, { id: 'unknown' }],
        fetchMicrosoftRoleAssignments: empty,
        fetchMicrosoftDevices: empty,
        fetchMicrosoftServicePrincipals: empty,
        fetchCompliancePolicies: empty,
        fetchSecurityAlerts: empty,
        fetchBackupRecoveryPayloadFromApi: async () => ({ success: false }),
        isWorkforceMicrosoftUser: () => true,
        isGuestMicrosoftUser: () => false,
        async fetchMicrosoftSignIns(_token, days, options) {
            assert.equal(days, 30);
            assert.equal(options.companyId, 25);
            assert.equal(options.withStatus, true);
            return { status: 'partial', records: [{ status: { errorCode: 50074 } }] };
        },
        async collectWorkforceMfa(_token, _users, companyId, tenantId) {
            assert.equal(companyId, 25);
            assert.equal(tenantId, 'tenant-a');
            return [{ enabled: true }, null];
        }
    });
    const { rows } = await load(25);
    const mfa = rows.find(row => row.activity === 'Identity check');
    assert.equal(mfa.status, 'Unavailable');
    assert.equal(mfa.evidenceData.mfa_coverage, null);
    assert.equal(mfa.evidenceData.mfa_missing, null);
    assert.equal(mfa.evidenceData.mfa_unknown, 1);
    for (const label of ['Threat landscape', 'Sign-in logs']) {
        const row = rows.find(row => row.activity === label);
        assert.equal(row.status, 'Unavailable');
        assert.equal(row.evidenceData.sign_in_status, 'partial');
        assert.equal(row.evidenceData.failed_sign_ins_30_days, null);
    }
});

test('Security history passes the exact requested sign-in instants through to Graph', async () => {
    const since = '2026-11-01T07:30:12.345Z';
    const until = '2026-11-23T07:30:54.321Z';
    let requested;
    const securitySignIns = vm.runInNewContext(section('async function fetchSecuritySignInRows', 'function ') +
        '\nfetchSecuritySignInRows;', {
        process: { env: {} },
        SECURITY_SIGNINS_FETCH_TIMEOUT_MS: 60000,
        SECURITY_SIGNINS_PAGE_DELAY_MS: 1000,
        fetchGraphCollectionPagesWithRetry: async ({ url }) => {
            requested = new URL(url);
            return { ok: true, value: [], warnings: [] };
        },
        console: { log() {} }
    });
    await securitySignIns('fixture', { range: { since, until, explicit: true } });
    assert.equal(requested.searchParams.get('$filter'), `createdDateTime ge ${since} and createdDateTime le ${until}`);
});
