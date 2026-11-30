const test = require('node:test');
const assert = require('node:assert/strict');

const {
    parseRetryAfterMs,
    retryDelayMs,
    fetchGraphCollectionWithRetry,
    fetchGraphCollectionPagesWithRetry
} = require('../services/intelligence/microsoft-graph-collection');

function response({ status = 200, body = {}, headers = {} } = {}) {
    const normalizedHeaders = new Map(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), String(value)]));
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: { get(name) { return normalizedHeaders.get(String(name).toLowerCase()) || null; } },
        async json() { return body; },
        async text() { return typeof body === 'string' ? body : JSON.stringify(body); }
    };
}

test('an opted-in collection retries a timed-out attempt within its existing budget', async () => {
    const options = {
        url: 'https://graph.microsoft.com/v1.0/users',
        token: 'fixture', timeoutMs: 60000, maxAttempts: 2,
        waitImpl: async () => {}, now: () => 0
    };
    let calls = 0;
    const fetchImpl = async () => {
        if (++calls === 1) throw new DOMException('Request timed out', 'AbortError');
        return response({ body: { value: [{ id: 'user' }] } });
    };
    const before = await fetchGraphCollectionWithRetry({ ...options, fetchImpl });
    assert.equal(before.errorCode, 'GRAPH_REQUEST_TIMEOUT');
    assert.equal(calls, 1);
    calls = 0;
    const after = await fetchGraphCollectionWithRetry({ ...options, fetchImpl, retryTimeouts: true });
    assert.equal(after.ok, true);
    assert.equal(after.attempts, 2);
    assert.equal(calls, 2);
});

test('a Graph attempt that expires before dispatch records a queue timeout and no HTTP status', async () => {
    let reads = 0;
    const result = await fetchGraphCollectionWithRetry({
        url: 'https://graph.microsoft.com/v1.0/auditLogs/signIns', token: 'fixture', timeoutMs: 1000,
        now: () => ++reads <= 3 ? 0 : 1001,
        fetchImpl: async () => assert.fail('expired attempt reached Graph')
    });
    assert.equal(result.httpStatus, null);
    assert.equal(result.errorCode, 'GRAPH_QUEUE_TIMEOUT');
});

test('deadline expiry during a slow fetch or response parse is reported as a request timeout', async () => {
    for (const slowStage of ['fetch', 'parse']) {
        let now = 0;
        const result = await fetchGraphCollectionWithRetry({
            url: 'https://graph.microsoft.com/v1.0/users',
            token: 'fixture',
            timeoutMs: 1000,
            attemptTimeoutMs: 1000,
            now: () => now,
            coordinator: {
                throttleKey: () => null,
                assertTokenUsable() {},
                assertAvailable() {},
                async run(_signal, operation) { return operation(); }
            },
            fetchImpl: async () => {
                if (slowStage === 'fetch') {
                    now = 1001;
                    throw new TypeError('terminated after deadline');
                }
                return response({ body: { value: [] } });
            },
            readJson: async () => {
                now = 1001;
                return { value: [] };
            }
        });
        assert.equal(result.errorCode, 'GRAPH_REQUEST_TIMEOUT', slowStage);
        assert.equal(result.aborted, true, slowStage);
    }
});

test('parses Graph Retry-After values and bounds retry delays to the source deadline', () => {
    assert.equal(parseRetryAfterMs('4'), 4000);
    assert.equal(retryDelayMs({ retryAfterMs: 4000, attempt: 1, remainingMs: 1500 }), 1500);
    assert.equal(retryDelayMs({ attempt: 2, remainingMs: 10000, baseDelayMs: 1000 }), 2000);
});

test('retries a throttled Graph collection using Retry-After and preserves request metadata', async () => {
    const waits = [];
    let calls = 0;
    let now = 0;
    const result = await fetchGraphCollectionWithRetry({
        url: 'https://graph.microsoft.com/v1.0/auditLogs/signIns',
        token: 'graph-token',
        timeoutMs: 10000,
        now: () => now,
        coordinator: createGraphCoordinator({ now: () => now }),
        fetchImpl: async () => {
            calls += 1;
            return calls === 1
                ? response({
                    status: 429,
                    body: { error: { message: 'Too Many Requests' } },
                    headers: { 'retry-after': '2', 'request-id': 'first-request' }
                })
                : response({
                    body: { value: [{ id: 'signin-1' }] },
                    headers: { 'request-id': 'second-request', 'client-request-id': 'client-request' }
                });
        },
        waitImpl: async milliseconds => { waits.push(milliseconds); now += milliseconds; }
    });

    assert.equal(calls, 2);
    assert.deepEqual(waits, [2000]);
    assert.equal(result.ok, true);
    assert.equal(result.attempts, 2);
    assert.equal(result.recordsFetched, 1);
    assert.equal(result.graphRequestId, 'second-request');
    assert.equal(result.clientRequestId, 'client-request');
});

test('returns a structured unavailable result for known optional endpoint failures', async () => {
    const result = await fetchGraphCollectionWithRetry({
        url: 'https://graph.microsoft.com/v1.0/security/tiIndicators',
        token: 'graph-token',
        optional: true,
        expectedUnavailableStatuses: [400, 403, 404],
        fetchImpl: async () => response({
            status: 400,
            body: { error: { code: 'BadRequest', message: 'Unsupported request' } },
            headers: { 'request-id': 'indicator-request' }
        })
    });

    assert.equal(result.ok, false);
    assert.equal(result.unavailable, true);
    assert.equal(result.httpStatus, 400);
    assert.equal(result.errorCode, 'GRAPH_HTTP_400');
    assert.equal(result.graphRequestId, 'indicator-request');
    assert.match(result.errorDetail, /Unsupported request/);
});

test('does not retry a 429 when Retry-After cannot fit in the deadline', async () => {
    let calls = 0;
    const result = await fetchGraphCollectionWithRetry({
        url: 'https://graph.microsoft.com/v1.0/users',
        token: 'fixture',
        timeoutMs: 1000,
        fetchImpl: async () => {
            calls++;
            return response({ status: 429, headers: { 'retry-after': '90' } });
        },
        waitImpl: async () => assert.fail('server delay does not fit')
    });
    assert.equal(calls, 1);
    assert.equal(result.errorCode, 'GRAPH_HTTP_429');
    assert.equal(result.retryAfterMs, 90000);
});

test('headerless throttling shares one backoff delay with the retry and suppresses other work', async () => {
    const url = 'https://graph.microsoft.com/v1.0/auditLogs/signIns';
    let now = 0;
    let upstream = 0;
    const coordinator = createGraphCoordinator({ now: () => now });
    const result = await fetchGraphCollectionWithRetry({
        url, token: 'headerless-test', now: () => now, coordinator, maxAttempts: 2,
        fetchImpl: async () => ++upstream === 1 ? response({ status: 429 }) : response({ body: { value: [] } }),
        waitImpl: async delay => {
            assert.ok(delay >= 1000 && delay <= 1250);
            const suppressed = await fetchGraphCollectionWithRetry({
                url: url + '?$top=10', token: 'headerless-test', coordinator, now: () => now,
                fetchImpl: () => assert.fail('cooldown request reached the provider')
            });
            assert.equal(suppressed.errorCode, 'GRAPH_THROTTLE_ACTIVE');
            assert.equal(suppressed.requestsDispatched, 0);
            assert.equal(suppressed.retryAfterMs, delay);
            now += delay;
        }
    });
    assert.equal(result.ok, true);
    assert.equal(upstream, 2);
    assert.equal(result.requestsDispatched, 2);
    assert.equal(result.rateLimits, 1);
});

test('a Graph 401 is terminal for the current and queued requests with the same bearer', async () => {
    const coordinator = createGraphCoordinator({ concurrency: 1 });
    let requests = 0;
    let cancelled = 0;
    const readers = token => fetchGraphCollectionWithRetry({
        url: 'https://graph.microsoft.com/v1.0/auditLogs/signIns', token, coordinator, maxAttempts: 5,
        waitImpl: () => assert.fail('a 401 must not retry'),
        fetchImpl: async () => {
            requests++;
            if (token === 'renewed-bearer') return response({ body: { value: [] } });
            return { ...response({ status: 401 }), body: { async cancel() { cancelled++; } },
                text: () => assert.fail('unauthorized response must not wait for the body') };
        }
    });
    const [first, queued] = await Promise.all([readers('rejected-bearer'), readers('rejected-bearer')]);
    assert.equal(first.ok, false);
    assert.equal(first.errorCode, 'GRAPH_HTTP_401');
    assert.equal(first.requestsDispatched, 1);
    assert.equal(queued.ok, false);
    assert.equal(queued.httpStatus, 401);
    assert.equal(queued.errorCode, 'GRAPH_TOKEN_REJECTED');
    assert.equal(queued.requestsDispatched, 0);
    assert.equal(requests, 1);
    assert.equal(cancelled, 1);
    const recovered = await readers('renewed-bearer');
    assert.equal(recovered.ok, true);
    assert.equal(recovered.requestsDispatched, 1);
});

test('validates next links before handing off a page-capped sign-in head', async () => {
    const url = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=250';
    const work = [];
    const result = await fetchGraphCollectionPagesWithRetry({
        url, token: 'self-link-fixture', maxPages: 1,
        onPage: page => work.push(page.nextLink),
        fetchImpl: async () => response({ body: { value: [{ id: 'saved-head' }], '@odata.nextLink': url } })
    });
    assert.deepEqual(work, [null]);
    assert.equal(result.ok, false);
    assert.equal(result.partial, true);
    assert.equal(result.nextLink, null);
    assert.equal(result.errorCode, 'GRAPH_INVALID_NEXT_LINK');
    assert.equal(result.requestsDispatched, 1);
    assert.deepEqual(result.value, [{ id: 'saved-head' }]);
});

test('rejects an invalid or off-origin next link without sending a bearer there', async () => {
    for (const nextLink of ['not a URL', 'https://example.invalid/users']) {
        let calls = 0;
        const result = await fetchGraphCollectionPagesWithRetry({
            url: 'https://graph.microsoft.com/v1.0/users',
            token: 'fixture',
            fetchImpl: async () => {
                calls++;
                return response({ body: { value: [{ id: '1' }], '@odata.nextLink': nextLink } });
            }
        });
        assert.equal(calls, 1);
        assert.equal(result.errorCode, 'GRAPH_INVALID_NEXT_LINK');
        assert.equal(result.partial, true);
    }
});

test('follows Graph next links up to the configured page limit and reports an incomplete collection', async () => {
    const requests = [];
    const result = await fetchGraphCollectionPagesWithRetry({
        url: 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=100',
        token: 'graph-token',
        maxPages: 2,
        fetchImpl: async url => {
            requests.push(url);
            return requests.length === 1
                ? response({
                    body: {
                        value: [{ id: 'page-one' }],
                        '@odata.nextLink': 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=next'
                    },
                    headers: { 'request-id': 'page-one-request' }
                })
                : response({
                    body: {
                        value: [{ id: 'page-two' }],
                        '@odata.nextLink': 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=still-more'
                    },
                    headers: { 'request-id': 'page-two-request' }
                });
        }
    });

    assert.equal(requests.length, 2);
    assert.deepEqual(result.value.map(row => row.id), ['page-one', 'page-two']);
    assert.equal(result.recordsFetched, 2);
    assert.equal(result.pageCount, 2);
    assert.equal(result.pageLimitReached, true);
    assert.equal(result.hasMore, true);
    assert.deepEqual(result.graphRequestIds, ['page-one-request', 'page-two-request']);
    assert.match(result.warnings[0], /limited to 2 page/);
});
const { createGraphCoordinator } = require('../services/intelligence/microsoft-graph-coordinator');
