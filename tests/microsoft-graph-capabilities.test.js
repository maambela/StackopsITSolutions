const test = require('node:test');
const assert = require('node:assert/strict');
const {
    classifyGraphCapabilityFailure, createGraphCapabilityCooldown
} = require('../services/intelligence/microsoft-graph-capabilities');

const riskyUsers = '/v1.0/identityProtection/riskyUsers';
const scope = { companyId: 1, tenantId: 'Tenant-A', applicationId: 'App-A', source: riskyUsers };
const unlicensed = { httpStatus: 403, errorDetail: 'Your tenant is not licensed for this feature.' };
const missingEmail = { status: 400, message: "Failed to resolve table or column expression named 'EmailEvents'" };

test('classification requires the specific HTTP status, source and provider message', () => {
    assert.equal(classifyGraphCapabilityFailure(riskyUsers, unlicensed), 'risk_source_unlicensed');
    assert.equal(classifyGraphCapabilityFailure('EmailEvents', missingEmail), 'hunting_table_unavailable');
    assert.equal(classifyGraphCapabilityFailure('IdentityLogonEvents', {
        status: 400, message: 'Failed to resolve table named "IdentityLogonEvents"'
    }), 'hunting_table_unavailable');
    assert.equal(classifyGraphCapabilityFailure('IdentityLogonEvents', missingEmail), null);
    assert.equal(classifyGraphCapabilityFailure('EmailEvents', {
        status: 400, message: "Failed to resolve column named 'NetworkMessageId' in EmailEvents"
    }), null);
    for (const status of [401, 403, 429, 503]) {
        assert.equal(classifyGraphCapabilityFailure('EmailEvents', { ...missingEmail, status }), null);
    }
    assert.equal(classifyGraphCapabilityFailure(riskyUsers, { status: 403, message: 'Insufficient privileges' }), null);
});

test('concurrent probes join and an expired cooldown recovers without returning old evidence', async () => {
    let now = 100;
    let calls = 0;
    const { run } = createGraphCapabilityCooldown({ now: () => now, cooldownMs: 30 });
    const probe = () => { calls++; return unlicensed; };
    const first = run(scope, probe);
    const joined = run({ ...scope, tenantId: 'tenant-a' }, probe);
    assert.strictEqual(joined, first);
    assert.deepEqual(await first, { status: 'probed', result: unlicensed });
    assert.deepEqual(await run(scope, probe), {
        status: 'cooldown', reason: 'risk_source_unlicensed', retryAt: 130
    });
    assert.equal(calls, 1);
    now = 130;
    const verified = { ok: true, observedAt: '2026-12-01T00:00:00Z', value: [{ id: '1' }] };
    assert.strictEqual((await run(scope, () => verified)).result, verified);
    assert.equal((await run(scope, probe)).status, 'probed');
    assert.equal(calls, 2);
});

test('company, tenant, app and source have separate cooldowns and generic failures do not poison a probe', async () => {
    const { run } = createGraphCapabilityCooldown();
    await run(scope, () => unlicensed);
    for (const differentScope of [
        { companyId: 2 }, { tenantId: 'tenant-b' }, { applicationId: 'app-b' }, { source: 'EmailEvents' }
    ]) {
        assert.equal((await run({ ...scope, ...differentScope }, () => ({ status: 429, retryAfterMs: 25 }))).result.retryAfterMs, 25);
        assert.equal((await run({ ...scope, ...differentScope }, () => ({ status: 401 }))).result.status, 401);
    }
    const email = { ...scope, source: 'EmailEvents' };
    await assert.rejects(run(email, () => { throw Object.assign(new Error('connection reset'), { status: 503 }); }), /connection reset/);
    await assert.rejects(run(email, () => { throw Object.assign(new Error(missingEmail.message), { status: 400 }); }), /resolve table/);
    assert.equal((await run(email, () => assert.fail('suppressed'))).status, 'cooldown');
});

test('cooldown and in-flight state are bounded', async () => {
    const { run } = createGraphCapabilityCooldown({ maxEntries: 1, maxActive: 1 });
    let release;
    const pending = run(scope, () => new Promise(resolve => { release = resolve; }));
    assert.deepEqual(await run({ ...scope, companyId: 2 }, () => assert.fail('busy')), { status: 'probe_busy' });
    release(unlicensed);
    await pending;
    await run({ ...scope, companyId: 2 }, () => unlicensed);
    assert.equal((await run(scope, () => ({ ok: true }))).result.ok, true);
});
