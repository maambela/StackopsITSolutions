const assert = require('node:assert/strict');
const fs = require('node:fs');
const { AsyncLocalStorage } = require('node:async_hooks');
const { channel } = require('node:diagnostics_channel');
const test = require('node:test');
const vm = require('node:vm');
const { parseRetryAfterMs } = require('../services/intelligence/microsoft-graph-collection');
const { createGraphCoordinator } = require('../services/intelligence/microsoft-graph-coordinator');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const start = server.indexOf('const graphTokenDiagnosticContext');
const end = server.indexOf('const MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS', start);

function createHarness(fetchToken, { fetchResponse, loadCredentials, timers = { setTimeout, clearTimeout } } = {}) {
    let now = 0;
    const requests = [];
    const diagnostics = [];
    const waits = [];
    let activeMonitors = 0;
    const microsoftTokenCache = new Map();
    const graphCoordinator = createGraphCoordinator({ now: () => now });
    const secretValueCache = new Map([['MICROSOFT_CLIENT_SECRET', 'fixture'], ['MICROSOFT_TENANT_ID', 'tenant']]);
    const getToken = vm.runInNewContext(`let microsoftGraphTokenPromise = null;\nlet microsoftGraphCredentialsCache = {};\n${server.slice(start, end)}\ngetMicrosoftGraphToken;`, {
        microsoftTokenCache,
        secretValueCache,
        graphCoordinator,
        MICROSOFT_GRAPH_TOKEN_TIMEOUT_MS: 1000,
        getMicrosoftGraphCredentials: loadCredentials || (async () => ({ tenantId: 'tenant', clientId: 'client', clientSecret: 'fixture' })),
        fetch: async (url, options) => {
            requests.push({ url, options });
            if (fetchResponse) return fetchResponse(options.signal, requests.length);
            return { ok: true, json: () => fetchToken(requests.length) };
        },
        Date: class extends Date { static now() { return now; } },
        console: {
            log(prefix, json) { if (prefix === '[Runtime]') diagnostics.push(JSON.parse(json)); },
            error() {}
        },
        AsyncLocalStorage,
        channel,
        performance: { now: () => now },
        monitorEventLoopDelay: () => ({
            count: 2,
            max: 22000000,
            enable() { activeMonitors++; },
            disable() { activeMonitors--; }
        }),
        AbortController,
        URLSearchParams,
        parseRetryAfterMs,
        sleep: async ms => { waits.push(ms); now += ms; },
        ...timers
    });
    return { getToken, requests, diagnostics, waits, microsoftTokenCache, secretValueCache, graphCoordinator, activeMonitors: () => activeMonitors, advance: ms => { now += ms; } };
}

test('reuses a valid token and coalesces concurrent refreshes at the margin', async () => {
    const { getToken, requests, advance } = createHarness(call => ({ access_token: `token-${call}`, expires_in: '120' }));
    assert.deepEqual(await Promise.all([getToken(), getToken()]), ['token-1', 'token-1']);
    advance(59999);
    assert.equal(await getToken(), 'token-1');
    advance(1);
    assert.deepEqual(await Promise.all([getToken(), getToken()]), ['token-2', 'token-2']);
    assert.equal(requests.length, 2);
    const { url, options } = requests[0];
    assert.equal(url, 'https://login.microsoftonline.com/tenant/oauth2/v2.0/token');
    assert.equal(options.method, 'POST');
    const form = new URLSearchParams(options.body);
    assert.equal(form.get('grant_type'), 'client_credentials');
    assert.equal(form.get('scope'), 'https://graph.microsoft.com/.default');
});

function controlledDeadline() {
    let callback;
    return {
        setTimeout(handler, delay) {
            assert.equal(delay, 1000);
            callback = handler;
            return 1;
        },
        clearTimeout() { callback = undefined; },
        fire() {
            assert.ok(callback, 'deadline must be active');
            callback();
        },
        get active() { return Boolean(callback); }
    };
}

function stallUntilAborted(signal) {
    return new Promise((resolve, reject) => {
        signal.addEventListener('abort', () => {
            reject(new DOMException('This operation was aborted', 'AbortError'));
        }, { once: true });
    });
}

for (const phase of ['headers', 'success body', 'HTTP-error body']) {
    test(`times out during ${phase} and clears the shared acquisition`, async () => {
        const timers = controlledDeadline();
        let reachedStall;
        const stalled = new Promise(resolve => { reachedStall = resolve; });
        const stall = signal => {
            reachedStall();
            return stallUntilAborted(signal);
        };
        const { getToken, requests, microsoftTokenCache, diagnostics, advance, activeMonitors } = createHarness(undefined, {
            timers,
            fetchResponse(signal, call) {
                if (call > 1) return { ok: true, json: async () => ({ access_token: 'fresh', expires_in: 120 }) };
                if (phase === 'headers') return stall(signal);
                return { ok: phase === 'success body', json: () => stall(signal) };
            }
        });

        const results = Promise.allSettled([getToken(), getToken()]);
        await stalled;
        assert.equal(requests.length, 1);
        advance(1050);
        timers.fire();
        const [first, second] = await results;
        assert.equal(first.status, 'rejected');
        assert.equal(second.status, 'rejected');
        assert.equal(first.reason.code, 'GRAPH_TOKEN_TIMEOUT');
        assert.equal(second.reason, first.reason);
        assert.equal(timers.active, false);
        assert.equal(microsoftTokenCache.size, 0);
        assert.equal(diagnostics.length, 1);
        const [summary] = diagnostics;
        assert.equal(summary.result, 'timeout');
        assert.equal(summary.deadlineMs, 1000);
        assert.equal(summary.abortFiredMs - summary.requestStartedMs, 1050);
        assert.equal(summary.elapsedMs, 1050);
        assert.equal(summary.responseHeadersMs, phase === 'headers' ? undefined : 0);
        assert.equal(summary.responseBodyMs, undefined);
        assert.equal(summary.eventLoopDelayMaxMs, 22);
        assert.equal(activeMonitors(), 0);
        assert.equal(await getToken(), 'fresh');
        assert.equal(requests.length, 2);
        assert.equal(timers.active, false);
    });
}

test('preserves a non-deadline failure code and clears the timer', async () => {
    const timers = controlledDeadline();
    const error = Object.assign(new Error('connection reset'), { code: 'ECONNRESET' });
    const { getToken } = createHarness(undefined, {
        timers,
        fetchResponse: async () => { throw error; }
    });
    await assert.rejects(getToken(), failure => failure === error);
    assert.equal(timers.active, false);
});

test('correlates connection milestones, logs safe metadata once, and removes listeners', async () => {
    const created = channel('undici:request:create');
    const connected = channel('undici:client:connected');
    const sent = channel('undici:client:sendHeaders');
    const socket = {};
    const harness = createHarness(undefined, {
        async fetchResponse(signal, call) {
            const request = { path: '/private-tenant', headers: 'secret-header' };
            created.publish({ request });
            harness.advance(10);
            if (call === 1) connected.publish({ socket });
            harness.advance(5);
            sent.publish({ request, socket, headers: 'secret-header' });
            harness.advance(5);
            return { ok: true, status: 200, json: async () => {
                harness.advance(3);
                return { access_token: 'private-bearer', expires_in: 120 };
            } };
        }
    });
    const channels = [created, connected, sent];
    const initialSubscribers = channels.map(item => item.hasSubscribers);
    await Promise.all([harness.getToken(), harness.getToken()]);
    await harness.getToken();
    assert.equal(harness.diagnostics.length, 1);
    const [{ at, ...summary }] = harness.diagnostics;
    assert.ok(Number.isFinite(Date.parse(at)));
    assert.deepEqual(summary, {
        event: 'graph_token_acquisition', deadlineMs: 1000, result: 'success', connection: 'established',
        requestStartedMs: 0, requestCreatedMs: 0, socketReadyMs: 15, connectionEstablishedMs: 10,
        responseHeadersMs: 20, httpStatus: 200, responseBodyMs: 23, elapsedMs: 23,
        eventLoopDelaySamples: 2, eventLoopDelayMaxMs: 22
    });
    harness.advance(60000);
    await harness.getToken();
    assert.equal(harness.diagnostics[1].connection, 'reused');
    assert.equal(harness.diagnostics[1].connectionEstablishedMs, undefined);
    assert.equal(harness.activeMonitors(), 0);
    assert.deepEqual(channels.map(item => item.hasSubscribers), initialSubscribers);
});

test('keeps the timer active until a complete response body arrives', async () => {
    const timers = controlledDeadline();
    const { getToken, requests } = createHarness(undefined, {
        timers,
        fetchResponse: async () => ({
            ok: true,
            json: async () => {
                assert.equal(timers.active, true);
                return { access_token: 'complete', expires_in: 120 };
            }
        })
    });
    assert.equal(await getToken(), 'complete');
    assert.equal(timers.active, false);
    assert.equal(await getToken(), 'complete');
    assert.equal(requests.length, 1);
});

test('releases the shared token slot when a response body ignores abort', async () => {
    const timers = controlledDeadline();
    let startBody;
    const bodyStarted = new Promise(resolve => { startBody = resolve; });
    const { getToken, requests, diagnostics } = createHarness(undefined, {
        timers,
        fetchResponse: async (_signal, call) => ({
            ok: true,
            json: call === 1 ? () => {
                startBody();
                return new Promise(() => {});
            } : async () => ({ access_token: 'next', expires_in: 120 })
        })
    });
    const pending = getToken();
    await bodyStarted;
    timers.fire();
    await assert.rejects(pending, { code: 'GRAPH_TOKEN_TIMEOUT' });
    assert.equal(diagnostics[0].timeoutPhase, 'body');
    assert.equal(await getToken(), 'next');
    assert.equal(requests.length, 2);
});

test('retries one short provider backoff and suppresses new calls after a long Retry-After', async () => {
    const short = createHarness(undefined, {
        fetchResponse: async (_signal, call) => call === 1
            ? { ok: false, status: 503, headers: { get: () => '0.1' } }
            : { ok: true, json: async () => ({ access_token: 'fresh', expires_in: 120 }) }
    });
    assert.deepEqual(await Promise.all([short.getToken(), short.getToken()]), ['fresh', 'fresh']);
    assert.deepEqual(short.waits, [100]);
    assert.equal(short.diagnostics[0].retryCount, 1);
    const long = createHarness(undefined, {
        fetchResponse: async () => ({ ok: false, status: 429, headers: { get: () => '20' }, json: async () => ({}) })
    });
    await assert.rejects(long.getToken(), /Token request failed/);
    await assert.rejects(long.getToken(), { code: 'GRAPH_TOKEN_THROTTLED', retryAfterMs: 20000 });
    assert.equal(long.requests.length, 1);
});

test('rejects missing or unusable expiry metadata and allows the next acquisition', async () => {
    const invalidLifetimes = [undefined, null, '', 0, -1, 'invalid', 'Infinity', true];
    const { getToken, microsoftTokenCache } = createHarness(call => ({
        access_token: 'fixture', expires_in: call <= invalidLifetimes.length ? invalidLifetimes[call - 1] : 120
    }));
    for (const lifetime of invalidLifetimes) {
        await assert.rejects(getToken(), /invalid expires_in/, String(lifetime));
        assert.equal(microsoftTokenCache.size, 0);
    }
    assert.equal(await getToken(), 'fixture');
});

test('counts acquisition delay against token lifetime and never falls back to the expired cache entry', async () => {
    const harness = createHarness(call => {
        if (call === 2) harness.advance(750);
        return { access_token: `token-${call}`, expires_in: call === 2 ? 60.5 : 120 };
    });
    assert.equal(await harness.getToken(), 'token-1');
    harness.advance(120000);
    await assert.rejects(harness.getToken(), /60-second refresh window/);
    assert.equal(harness.microsoftTokenCache.size, 0);
    assert.equal(await harness.getToken(), 'token-3');
});

test('a body completing past the deadline cannot warm the token cache even if the timer has not run', async () => {
    const timers = controlledDeadline();
    const harness = createHarness(call => {
        if (call === 1) harness.advance(1001);
        return { access_token: `token-${call}`, expires_in: 120 };
    }, { timers });
    await assert.rejects(harness.getToken(), { code: 'GRAPH_TOKEN_TIMEOUT' });
    assert.equal(harness.diagnostics[0].timeoutPhase, 'body');
    assert.equal(harness.microsoftTokenCache.size, 0);
    assert.equal(timers.active, false);
    assert.equal(await harness.getToken(), 'token-2');
});

test('the acquisition deadline also releases callers stalled on credentials before sending a POST', async () => {
    const timers = controlledDeadline();
    let credentialsCalls = 0;
    const harness = createHarness(() => ({ access_token: 'fresh', expires_in: 120 }), {
        timers,
        loadCredentials: async () => ++credentialsCalls === 1
            ? new Promise(() => {})
            : { tenantId: 'tenant', clientId: 'client', clientSecret: 'fixture' }
    });
    const awaited = Promise.allSettled([harness.getToken(), harness.getToken()]);
    timers.fire();
    const results = await awaited;
    assert.ok(results.every(result => result.reason?.code === 'GRAPH_TOKEN_TIMEOUT'));
    assert.equal(harness.diagnostics[0].timeoutPhase, 'credentials');
    assert.equal(harness.requests.length, 0);
    assert.equal(await harness.getToken(), 'fresh');
    assert.equal(harness.requests.length, 1);
});

test('Graph rejection forces a shared refresh and Entra 401 does not retry or leak its body', async () => {
    const harness = createHarness(undefined, { fetchResponse: async (_signal, call) => call === 2
        ? { ok: false, status: 401, json: () => assert.fail('401 body should not block recovery') }
        : { ok: true, status: 200, json: async () => ({ access_token: `token-${call}`, expires_in: 120 }) } });
    assert.equal(await harness.getToken(), 'token-1');
    harness.graphCoordinator.rejectToken('token-1');
    const rejected = await Promise.allSettled([harness.getToken(), harness.getToken()]);
    assert.ok(rejected.every(result => result.reason?.code === 'GRAPH_TOKEN_UNAUTHORIZED'));
    assert.equal(harness.requests.length, 2);
    assert.equal(harness.microsoftTokenCache.size, 0);
    assert.equal(harness.secretValueCache.has('MICROSOFT_CLIENT_SECRET'), false);
    assert.equal(harness.secretValueCache.get('MICROSOFT_TENANT_ID'), 'tenant');
    assert.equal(harness.diagnostics.at(-1).result, 'authentication_failed');
    assert.equal(harness.diagnostics.at(-1).httpStatus, 401);
    await assert.rejects(harness.getToken(), { code: 'GRAPH_TOKEN_UNAUTHORIZED' });
    harness.advance(5000);
    assert.deepEqual(await Promise.all([harness.getToken(), harness.getToken()]), ['token-3', 'token-3']);
    assert.equal(harness.requests.length, 3);
});

test('does not recache the same rejected bearer or expose an invalid-client description', async () => {
    const harness = createHarness(undefined, { fetchResponse: async (_signal, call) => call === 3
        ? { ok: false, status: 400, json: async () => ({ error: 'invalid_client', error_description: 'private diagnostics' }) }
        : { ok: true, status: 200, json: async () => ({ access_token: 'repeated-fixture', expires_in: 120 }) } });
    const first = await harness.getToken();
    harness.graphCoordinator.rejectToken(first);
    await assert.rejects(harness.getToken(), { code: 'GRAPH_TOKEN_REJECTED' });
    assert.equal(harness.microsoftTokenCache.size, 0);
    await assert.rejects(harness.getToken(), { code: 'GRAPH_TOKEN_REJECTED' });
    assert.equal(harness.requests.length, 2);
    harness.advance(5 * 60000 + 1);
    assert.equal(harness.graphCoordinator.isTokenRejected(first), true);
    await assert.rejects(harness.getToken(), { code: 'GRAPH_TOKEN_INVALID_CLIENT', message: /Microsoft Entra returned HTTP 400/ });
    assert.doesNotMatch(JSON.stringify(harness.diagnostics), /private diagnostics|repeated-fixture/);
    assert.equal(harness.diagnostics.at(-1).errorCode, 'GRAPH_TOKEN_INVALID_CLIENT');
});
