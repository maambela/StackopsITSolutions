const test = require('node:test');
const assert = require('node:assert/strict');
const { readMfaRegistrationReport } = require('../services/intelligence/microsoft-mfa-registration-reader');

const path = 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails';
const cursor = path + '?$skiptoken=opaque%2Bvalue%3D';
const now = Date.parse('2026-12-01T05:00:00Z');
const options = { token: 'mfa-fixture', tenantId: 'Tenant-A', wallNow: () => now };
const body = (rows, next, status = 200) => new Response(JSON.stringify({
    value: rows, '@odata.nextLink': next
}), { status });
const registration = (id, date = '2026-12-01T00:00:00Z') =>
    ({ id, lastUpdatedDateTime: date, isMfaRegistered: true, isMfaCapable: false });

test('follows opaque pagination, scopes provenance and distinguishes registration, capability and enforcement', async () => {
    const calls = [];
    const report = await readMfaRegistrationReport({ ...options, fetchImpl: async (url, request) => {
        calls.push(url);
        assert.equal(request.redirect, 'error');
        if (url === path) return body([registration('a')], cursor);
        return body([registration('old', '2026-11-28T00:00:00Z'),
            { ...registration('a', '2026-12-01T01:00:00Z'), isMfaRegistered: false }]);
    } });
    assert.deepEqual(calls, [path, cursor]);
    assert.equal(report.status, 'complete');
    assert.equal(report.recordsObserved, 2);
    assert.equal(report.collectedAt, '2026-12-01T05:00:00.000Z');
    assert.deepEqual(report.lookup('a'), {
        source: 'microsoft_graph_user_registration_details', sourceTenantId: 'tenant-a', status: 'reported',
        reportedAt: '2026-12-01T01:00:00Z', isMfaRegistered: false, isMfaCapable: false, isMfaEnforced: null
    });
    assert.equal(report.lookup('old').status, 'stale');
    assert.equal(report.lookup('disabled-or-missing').status, 'unknown');
    assert.equal(report.lookup('disabled-or-missing').isMfaRegistered, null);
    assert.equal(Object.hasOwn(report.lookup('a'), 'mfaEnabled'), false);
});

test('missing report access and failed continuation preserve unknown and partial status', async () => {
    const denied = () => new Response('Forbidden', { status: 403 });
    let report = await readMfaRegistrationReport({ ...options, fetchImpl: async () => denied() });
    assert.equal(report.status, 'unavailable');
    assert.equal(report.error.httpStatus, 403);
    assert.equal(report.lookup('a').status, 'unknown');
    report = await readMfaRegistrationReport({ ...options, fetchImpl: async url =>
        url === path ? body([registration('a')], cursor) : denied()
    });
    assert.equal(report.status, 'partial');
    assert.equal(report.lookup('a').status, 'reported');
    assert.equal(report.lookup('b').status, 'unknown');
});

test('rejects off-scope cursors and bounds pagination and response bytes', async () => {
    let calls = 0;
    const invalid = await readMfaRegistrationReport({ ...options, fetchImpl: async () => {
        calls++;
        return body([registration('a')], 'https://other.example/v1.0/reports/authenticationMethods/userRegistrationDetails');
    } });
    assert.equal(calls, 1);
    assert.equal(invalid.error.code, 'invalid_continuation');
    const capped = await readMfaRegistrationReport({ ...options, maxPages: 1, fetchImpl: async () =>
        body([registration('a')], cursor)
    });
    assert.equal(capped.status, 'partial');
    assert.equal(capped.error.code, 'page_limit');
    const oversized = await readMfaRegistrationReport({ ...options, maxPageBytes: 40, fetchImpl: async () =>
        body([registration('a')])
    });
    assert.equal(oversized.error.code, 'page_bytes');
    assert.equal(oversized.recordsObserved, 0);
});

test('HTTP 206 and conflicting rows cannot claim complete registration evidence', async () => {
    const report = await readMfaRegistrationReport({ ...options, fetchImpl: async () =>
        body([registration('a'), { ...registration('a'), isMfaCapable: true }], null, 206)
    });
    assert.equal(report.status, 'partial');
    assert.equal(report.lookup('a').status, 'unknown');
    assert.equal(report.lookup('a').isMfaCapable, null);
});
