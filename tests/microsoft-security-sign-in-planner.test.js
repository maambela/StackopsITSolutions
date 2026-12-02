const test = require('node:test');
const assert = require('node:assert/strict');
const {
    createSecuritySignInPlanner, createSecuritySignInCollector
} = require('../services/intelligence/microsoft-security-sign-in-planner');

const path = 'https://graph.microsoft.com/v1.0/auditLogs/signIns';
const cursor = path + '?$skiptoken=opaque%2Bvalue%3d';
const scope = {
    companyId: 1, tenantId: 'Tenant-A', applicationId: 'App-A',
    since: '2026-12-01T00:00:00Z', until: '2026-12-01T02:00:00Z'
};
const body = (rows, next, status = 200) =>
    new Response(JSON.stringify({ value: rows, '@odata.nextLink': next }), { status });
const row = (id, hour = '00:30') => ({ id, createdDateTime: `2026-12-01T${hour}:00Z` });

test('resumes an opaque cursor verbatim, joins concurrent runs and deduplicates IDs', async () => {
    const calls = [];
    const planner = createSecuritySignInPlanner({ ...scope, maxPages: 1, fetchImpl: async (url, request) => {
        calls.push(url);
        assert.equal(request.redirect, 'error');
        return url === cursor ? body([row('one'), row('two')]) : body([row('one')], cursor);
    } });
    const first = planner.advance({ token: 'sign-in-resume' });
    assert.strictEqual(planner.advance({ token: 'sign-in-resume' }), first);
    const partial = await first;
    assert.equal(partial.status, 'partial');
    assert.equal(partial.completeThrough, null);
    assert.equal(partial.resumable, true);
    assert.equal(new URL(calls[0]).searchParams.get('$top'), '250');
    assert.equal(new URL(calls[0]).searchParams.get('$filter'),
        'createdDateTime ge 2026-12-01T00:00:00.000Z and createdDateTime le 2026-12-01T02:00:00.000Z');
    const completed = await planner.advance({ token: 'sign-in-resume' });
    assert.equal(completed.status, 'complete');
    assert.equal(completed.recordsObserved, 2);
    assert.equal(completed.completeThrough, '2026-12-01T02:00:00.000Z');
    assert.equal(calls[1], cursor);
    const preview = planner.readRecords({ offset: 1, limit: 1 });
    assert.equal(preview[0].id, 'two');
    preview[0].id = 'mutated';
    assert.equal(planner.readRecords({ offset: 1, limit: 1 })[0].id, 'two');
    const restarted = createSecuritySignInPlanner(scope);
    assert.equal(restarted.coverage().completeThrough, null);
    assert.equal(restarted.coverage().recordsObserved, 0);
    const otherTenant = createSecuritySignInPlanner({
        ...scope, tenantId: 'tenant-b', fetchImpl: async () => body([row('one')])
    });
    assert.equal((await otherTenant.advance({ token: 'other-tenant' })).scope.tenantId, 'tenant-b');
    assert.equal(otherTenant.coverage().recordsObserved, 1);
});

test('splits an oversized window and counts a boundary sign-in once', async () => {
    const calls = [];
    const planner = createSecuritySignInPlanner({ ...scope, maxPageBytes: 150, fetchImpl: async url => {
        const filter = new URL(url).searchParams.get('$filter');
        calls.push(filter);
        if (calls.length === 1) return body([{ ...row('big'), unused: 'x'.repeat(1000) }]);
        return body([row('boundary', '01:00')]);
    } });
    const initial = await planner.advance({ token: 'sign-in-oversize' });
    assert.equal(initial.status, 'unavailable');
    assert.equal(initial.error.code, 'page_bytes');
    assert.equal(initial.recordsObserved, 0);
    const finished = await planner.advance({ token: 'sign-in-oversize' });
    assert.equal(finished.status, 'complete');
    assert.equal(finished.recordsObserved, 1);
    assert.match(calls[1], /le 2026-12-01T01:00:00.000Z/);
    assert.match(calls[2], /ge 2026-12-01T01:00:00.000Z/);
});

test('never sends off-scope or repeated continuation URLs', async () => {
    for (const bad of ['https://other.example/v1.0/auditLogs/signIns?next', cursor, path.replace('signIns', 'directoryAudits')]) {
        const sent = [];
        const planner = createSecuritySignInPlanner({ ...scope, fetchImpl: async url => {
            sent.push(url);
            return body([row('one')], bad === cursor && url !== cursor ? cursor : bad);
        } });
        const first = await planner.advance({ token: 'sign-in-invalid-cursor' });
        assert.equal(first.error.code, 'invalid_continuation');
        const second = await planner.advance({ token: 'sign-in-invalid-cursor' });
        assert.equal(second.resumable, false);
        assert.equal(second.completeThrough, null);
        assert.ok(sent.every(url => url.startsWith(path + '?')));
    }
});

test('429 keeps the current cursor and exposes Retry-After', async () => {
    const sent = [];
    const planner = createSecuritySignInPlanner({ ...scope, fetchImpl: async url => {
        sent.push(url);
        return url === cursor
            ? new Response('Throttled', { status: 429, headers: { 'Retry-After': '120' } })
            : body([row('one')], cursor);
    } });
    const partial = await planner.advance({ token: 'sign-in-throttle' });
    assert.equal(partial.status, 'partial');
    assert.equal(partial.error.httpStatus, 429);
    assert.equal(partial.error.retryAfterMs, 120_000);
    assert.equal(partial.resumable, true);
    assert.equal(partial.completeThrough, null);
    assert.equal(sent.length, 2);
    assert.equal(sent[1], cursor);
});

test('retention, row limits and byte limits cannot produce falsely complete coverage', async () => {
    const outside = createSecuritySignInPlanner({ ...scope, availableSince: '2026-12-01T03:00:00Z',
        fetchImpl: async () => assert.fail('outside retention') });
    assert.equal((await outside.advance({ token: 'outside' })).error.code, 'outside_provider_retention');
    const retained = createSecuritySignInPlanner({ ...scope, availableSince: '2026-12-01T01:00:00Z',
        fetchImpl: async () => body([]) });
    assert.equal((await retained.advance({ token: 'retention' })).status, 'partial');
    assert.equal(retained.coverage().completeThrough, '2026-12-01T02:00:00.000Z');
    const limited = createSecuritySignInPlanner({ ...scope, maxRecords: 1, fetchImpl: async () => body([row('a'), row('b')]) });
    assert.equal((await limited.advance({ token: 'limit' })).error.code, 'retained_evidence_limit');
    assert.equal(limited.coverage().recordsObserved, 0);
    assert.equal(limited.coverage().resumable, false);
    const bounded = createSecuritySignInPlanner({ ...scope, maxRunBytes: 180, fetchImpl: async url =>
        url === cursor ? body([row('b'), row('c')]) : body([row('a')], cursor) });
    assert.equal((await bounded.advance({ token: 'bytes' })).error.code, 'run_bytes');
    assert.equal(bounded.coverage().completeThrough, null);
    assert.equal((await bounded.advance({ token: 'bytes' })).status, 'complete');
    assert.equal(bounded.coverage().recordsObserved, 3);
});

test('deadline is shared across pages and an expired cursor replays the original fixed window', async () => {
    let now = 0;
    const sent = [];
    const planner = createSecuritySignInPlanner({ ...scope, timeoutMs: 10, maxPages: 1, now: () => now,
        fetchImpl: async url => {
            sent.push(url);
            if (sent.length === 1) return body([row('a')], cursor);
            if (sent.length === 2) return new Response('Expired cursor', { status: 410 });
            if (sent.length === 3) { now += 11; return body([row('a'), row('b')]); }
            return body([row('a'), row('b')]);
        }
    });
    const token = 'deadline-replay';
    assert.equal((await planner.advance({ token })).status, 'partial');
    assert.equal((await planner.advance({ token })).error.httpStatus, 410);
    assert.equal((await planner.advance({ token })).status, 'partial');
    assert.equal(planner.coverage().recordsObserved, 1);
    assert.equal(sent[2], sent[0]);
    assert.equal((await planner.advance({ token })).status, 'complete');
    assert.equal(planner.coverage().recordsObserved, 2);
});

test('coalesces equivalent concurrent collections and discards plans after tenant remapping', async () => {
    let calls = 0;
    const collector = createSecuritySignInCollector();
    const options = {
        companyId: 1, tenantId: 'Tenant-A', applicationId: 'App-A',
        since: scope.since, until: scope.until, token: 'same-scope-token',
        fetchImpl: async () => {
            calls++;
            await new Promise(resolve => setImmediate(resolve));
            return body([row('one')]);
        }
    };
    const joined = await Promise.all(Array.from({ length: 10 }, () => collector.collect(options)));
    assert.equal(calls, 1);
    assert.ok(joined.every(result => result.status === 'complete' && result.records.length === 1));

    await collector.collect({ ...options, tenantId: 'Tenant-B', token: 'other-tenant-token' });
    assert.equal(calls, 2);
    await collector.collect({ ...options, tenantId: 'Tenant-A', token: 'remapped-tenant-token' });
    assert.equal(calls, 3);
});

test('tenant remapping discards the previous tenant continuation before later collection resumes', async () => {
    const collector = createSecuritySignInCollector();
    const sent = [];
    const tenantA = async url => {
        sent.push(['tenant-a', url]);
        if (!new URL(url).searchParams.has('$skiptoken')) {
            return body([row('a1')], cursor);
        }
        return new Response('Temporary failure', { status: 403 });
    };
    const baseOptions = {
        companyId: 1,
        applicationId: 'App-A',
        since: scope.since,
        until: scope.until,
        token: 'same-token'
    };

    const partial = await collector.collect({ ...baseOptions, tenantId: 'Tenant-A', fetchImpl: tenantA });
    assert.equal(partial.status, 'partial');
    assert.equal(partial.resumable, true);
    assert.equal(sent[1][1], cursor);

    const tenantB = await collector.collect({
        ...baseOptions,
        tenantId: 'Tenant-B',
        token: 'tenant-b-token',
        fetchImpl: async () => body([row('b1')])
    });
    assert.equal(tenantB.status, 'complete');

    const recoveredA = await collector.collect({
        ...baseOptions,
        tenantId: 'Tenant-A',
        fetchImpl: async url => {
            sent.push(['tenant-a-recovered', url]);
            return body([row('a2')]);
        }
    });
    assert.equal(recoveredA.status, 'complete');
    assert.equal(sent.at(-1)[0], 'tenant-a-recovered');
    assert.notEqual(sent.at(-1)[1], cursor);
    assert.equal(new URL(sent.at(-1)[1]).searchParams.get('$filter'),
        'createdDateTime ge 2026-12-01T00:00:00.000Z and createdDateTime le 2026-12-01T02:00:00.000Z');
});
