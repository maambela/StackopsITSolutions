const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const { createGraphCoordinator } = require('../services/intelligence/microsoft-graph-coordinator');
const { fetchGraphCollectionPagesWithRetry } = require('../services/intelligence/microsoft-graph-collection');

test('bounds active requests and the queue, and never dispatches cancelled entries', async () => {
    const coordinator = createGraphCoordinator({ concurrency: 1, maxQueued: 1 });
    const signal = new AbortController().signal;
    let finish;
    const active = coordinator.run(signal, () => new Promise(resolve => { finish = resolve; }));
    const queued = new AbortController();
    const cancelled = coordinator.run(queued.signal, () => assert.fail('cancelled work was dispatched'));
    await assert.rejects(coordinator.run(signal, () => assert.fail('full queue accepted work')), { code: 'GRAPH_QUEUE_FULL' });
    queued.abort();
    await assert.rejects(cancelled, { name: 'AbortError' });
    let dispatched = false;
    const next = coordinator.run(signal, () => { dispatched = true; return 'next'; });
    assert.equal(dispatched, false);
    finish('first');
    assert.equal(await active, 'first');
    assert.equal(await next, 'next');
});

test('inventory can advance in the queue while ordinary work keeps every other contested turn', async () => {
    const coordinator = createGraphCoordinator({ concurrency: 1 });
    const signal = new AbortController().signal;
    const dispatched = [];
    let release;
    const active = coordinator.run(signal, () => new Promise(resolve => { release = resolve; }));
    const enqueue = (name, preferDispatch) => coordinator.run(signal, () => dispatched.push(name), { preferDispatch });
    const waiting = [enqueue('ordinary one'), enqueue('ordinary two'), enqueue('inventory one', true), enqueue('inventory two', true)];
    await Promise.resolve();
    release();
    await Promise.all([active, ...waiting]);
    assert.deepEqual(dispatched, ['inventory one', 'ordinary one', 'inventory two', 'ordinary two']);
});

test('background Graph work is globally limited and yields queue slots to foreground requests', async () => {
    const coordinator = createGraphCoordinator({ concurrency: 6, maxBackgroundActive: 2 });
    const signal = new AbortController().signal;
    const started = [];
    const releases = new Map();
    const background = Array.from({ length: 4 }, (_, index) => coordinator.run(signal, () =>
        new Promise(resolve => {
            const name = `background-${index}`;
            started.push(name);
            releases.set(name, resolve);
        }), { background: true }));
    await Promise.resolve();
    assert.equal(started.length, 2);

    const foreground = coordinator.run(signal, () => {
        started.push('foreground');
        return 'foreground';
    });
    releases.get('background-0')();
    await new Promise(setImmediate);
    assert.equal(started[2], 'foreground');
    assert.equal(await foreground, 'foreground');

    releases.get('background-1')();
    releases.get('background-2')();
    await new Promise(setImmediate);
    releases.get('background-3')();
    await Promise.all(background);
});

test('releases the permit after a failed operation', async () => {
    const coordinator = createGraphCoordinator({ concurrency: 1 });
    const signal = new AbortController().signal;
    const failed = coordinator.run(signal, async () => { throw new Error('body failed'); });
    const next = coordinator.run(signal, () => 'next');
    await assert.rejects(failed, /body failed/);
    assert.equal(await next, 'next');
});

test('a sign-in throttle suppresses further dispatch for that bearer and request family', async () => {
    const url = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=10';
    const requests = [];
    const collect = (token, endpoint = url) => fetchGraphCollectionPagesWithRetry({
        token, url: endpoint, maxAttempts: 1, maxPages: 1,
        fetchImpl: async (requested, init) => {
            requests.push(requested);
            if (requested === url && init.headers.Authorization === 'Bearer throttled-fixture') {
                return new Response('{}', { status: 429, headers: { 'retry-after': '60' } });
            }
            return new Response('{"value":[]}');
        }
    });
    const initial = await collect('throttled-fixture');
    assert.equal(initial.httpStatus, 429);
    const deferred = await collect('throttled-fixture', url.replace('10', '20'));
    assert.equal(deferred.errorCode, 'GRAPH_THROTTLE_ACTIVE');
    assert.equal(deferred.httpStatus, 429);
    assert.ok(deferred.retryAfterMs > 0);
    assert.equal(requests.length, 1);
    assert.equal((await collect('other-fixture')).ok, true);
    assert.equal((await collect('throttled-fixture', 'https://graph.microsoft.com/v1.0/users')).ok, true);
});

test('dashboard collections join identical work, cache complete pages and isolate credentials', async () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const start = source.indexOf('async function fetchMicrosoftGraphJson(url');
    const end = source.indexOf('function beginSunbirdOperation', start);
    const requests = [];
    const events = [];
    let continuation = 'https://graph.microsoft.com/v1.0/users?page=2';
    const load = vm.runInNewContext(source.slice(start, end) + '\nfetchMicrosoftGraphJson;', {
        crypto, Buffer,
        graphCoordinator: createGraphCoordinator(),
        microsoftGraphJsonCache: new Map(),
        microsoftGraphJsonPromises: new Map(),
        MICROSOFT_GRAPH_MAX_RESPONSE_BYTES: 4096,
        MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        MICROSOFT_GRAPH_SHARED_CACHE_TTL_MS: 60000,
        logRuntimeOperation: (event, fields) => events.push({ event, ...fields }),
        readBoundedResponseText: async response => response.text(),
        fetchGraphCollectionPagesWithRetry: options => fetchGraphCollectionPagesWithRetry({
            ...options,
            fetchImpl: async (url, init) => {
                requests.push({ url, bearer: init.headers.Authorization });
                const firstPage = !new URL(url).searchParams.has('page');
                return new Response(JSON.stringify({
                    value: [{ id: firstPage ? 'first' : 'second' }],
                    ...(firstPage ? { '@odata.nextLink': continuation } : {})
                }));
            }
        })
    });
    const url = 'https://graph.microsoft.com/v1.0/users';
    const list = token => load(url, token, 'Microsoft Graph users', { paginate: true });
    const [first, joined] = await Promise.all([list('credential-a'), list('credential-a')]);
    assert.equal(first, joined);
    assert.deepEqual(first.value.map(row => row.id), ['first', 'second']);
    assert.equal(await list('credential-a'), first);
    assert.equal(requests.length, 2);
    await list('credential-b');
    assert.equal(requests.length, 4);
    assert.equal(requests[2].bearer, 'Bearer credential-b');

    continuation = 'https://example.invalid/users';
    await assert.rejects(list('credential-c'), /invalid next link/);
    await assert.rejects(list('credential-c'), /invalid next link/);
    assert.equal(requests.length, 6);
    assert.equal(events.filter(event => event.event === 'graph_collection_result' && !event.complete).length, 2);

    continuation = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?page=2';
    const signInUrl = 'https://graph.microsoft.com/v1.0/auditLogs/signIns';
    const signIns = companyId => load(signInUrl, 'shared-fixture', 'Microsoft Graph sign-ins', { paginate: true, companyId });
    const startCount = requests.length;
    const [one, duplicate, two] = await Promise.all([signIns(1), signIns(1), signIns(2)]);
    assert.equal(one, duplicate);
    assert.notEqual(one, two);
    assert.equal(requests.length - startCount, 4);
    assert.equal(await signIns(1), one);
    assert.equal(requests.length - startCount, 4);
    assert.equal(events.find(event => event.event === 'graph_request_joined' && event.label.endsWith('sign-ins')).companyId, 1);
});

test('paginated application assignment requests retain the background Graph queue class', async () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const start = source.indexOf('async function fetchMicrosoftGraphJson(url');
    const end = source.indexOf('function beginSunbirdOperation', start);
    let collectionOptions;
    const load = vm.runInNewContext(source.slice(start, end) + '\nfetchMicrosoftGraphJson;', {
        crypto, Buffer,
        graphCoordinator: createGraphCoordinator(),
        microsoftGraphJsonCache: new Map(),
        microsoftGraphJsonPromises: new Map(),
        MICROSOFT_GRAPH_MAX_RESPONSE_BYTES: 4096,
        MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        MICROSOFT_GRAPH_SHARED_CACHE_TTL_MS: 60000,
        logRuntimeOperation() {},
        fetchGraphCollectionPagesWithRetry: async options => {
            collectionOptions = options;
            return {
                ok: true, value: [], warnings: [], pageCount: 1, recordsFetched: 0,
                httpStatus: 200, errorCode: null, rateLimits: 0, retryAfterMs: null,
                requestsDispatched: 1
            };
        }
    });
    await load('https://graph.microsoft.com/v1.0/servicePrincipals/app/appRoleAssignedTo', 'fixture', 'App assignments', {
        shared: false, paginate: true, background: true
    });
    assert.equal(collectionOptions.background, true);
});

test('the periodic cache worker skips overlap and runs again after failure', async () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const start = source.indexOf('let dashboardMetricRefreshRunning');
    const end = source.indexOf("app.get('/api/db/identity-metrics'", start);
    const skipped = [];
    let tick;
    let finish;
    let calls = 0;
    vm.runInNewContext(source.slice(start, end), {
        setInterval: callback => { tick = callback; },
        logRuntimeOperation: event => skipped.push(event),
        console: { error() {} },
        upsertDashboardMetricCaches: () => {
            calls++;
            return new Promise(resolve => { finish = resolve; }).then(() => { throw new Error('fixture'); });
        }
    });
    const first = tick();
    await tick();
    assert.equal(calls, 1);
    assert.deepEqual(skipped, ['dashboard_cache_refresh_skipped_overlap']);
    finish();
    await first;
    const next = tick();
    assert.equal(calls, 2);
    finish();
    await next;
});
