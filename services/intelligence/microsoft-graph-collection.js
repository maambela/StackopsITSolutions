const { graphCoordinator } = require('./microsoft-graph-coordinator');
const { performance } = require('node:perf_hooks');
const RETRYABLE_GRAPH_STATUSES = new Set([408, 429, 500, 502, 503, 504]);

function numberInRange(value, minimum, maximum, fallback) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? Math.min(maximum, Math.max(minimum, parsed)) : fallback;
}

function headerValue(headers, name) {
    if (!headers || typeof headers.get !== 'function') return null;
    return headers.get(name) || null;
}

function parseRetryAfterMs(value, now = Date.now()) {
    if (!value) return null;
    const seconds = Number(value);
    if (!Number.isNaN(seconds)) return Number.isFinite(seconds) && seconds >= 0 ? Math.ceil(seconds * 1000) : null;
    const dateMs = Date.parse(value);
    return Number.isFinite(dateMs) ? Math.max(0, dateMs - now) : null;
}

function graphResponseMetadata(response = {}) {
    return {
        httpStatus: Number.isFinite(Number(response.status)) ? Number(response.status) : null,
        graphRequestId: headerValue(response.headers, 'request-id'),
        clientRequestId: headerValue(response.headers, 'client-request-id'),
        retryAfterMs: parseRetryAfterMs(headerValue(response.headers, 'retry-after'))
    };
}

function boundedErrorDetail(body) {
    const compact = String(body || '').replace(/\s+/g, ' ').trim();
    return compact ? compact.slice(0, 600) : null;
}

function retryDelayMs({ retryAfterMs, attempt, remainingMs, baseDelayMs = 1000, maxRetryDelayMs = 30000 } = {}) {
    const fallback = Math.min(maxRetryDelayMs, baseDelayMs * (2 ** Math.max(0, attempt - 1)));
    const requested = retryAfterMs === null || retryAfterMs === undefined ? fallback : retryAfterMs;
    return Math.max(0, Math.min(requested, Math.max(0, remainingMs)));
}

function wait(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Fetch a bounded Microsoft Graph collection with a single source-level
 * deadline. It honours Graph's Retry-After response when present and returns
 * request metadata that can be shown in Stack CTRL's authenticated audit.
 */
async function fetchGraphCollectionWithRetry({
    url,
    token,
    fetchImpl = globalThis.fetch,
    readJson = response => response.json(),
    readError = response => response.text(),
    timeoutMs = 60000,
    attemptTimeoutMs = timeoutMs,
    maxAttempts = 3,
    expectedUnavailableStatuses = [],
    optional = false,
    label = 'Microsoft Graph collection',
    baseDelayMs = 1000,
    maxRetryDelayMs = 30000,
    preferDispatch = false,
    background = false,
    retryTimeouts = false,
    now = () => performance.now(),
    waitImpl = wait,
    coordinator = graphCoordinator
} = {}) {
    if (!url) throw new Error('A Microsoft Graph collection URL is required');
    if (!token) throw new Error('A Microsoft Graph access token is required');
    if (typeof fetchImpl !== 'function') throw new Error('A fetch implementation is required');

    const deadline = now() + numberInRange(timeoutMs, 1, 300000, 60000);
    const attemptsAllowed = numberInRange(maxAttempts, 1, 5, 3);
    let lastMetadata = { httpStatus: null, graphRequestId: null, clientRequestId: null, retryAfterMs: null };
    let lastErrorDetail = null;
    let failedRequests = 0, rateLimits = 0, requestsDispatched = 0;

    for (let attempt = 1; attempt <= attemptsAllowed; attempt += 1) {
        const remainingMs = deadline - now();
        if (remainingMs <= 0) break;

        const controller = new AbortController();
        const attemptBudgetMs = Math.min(remainingMs, numberInRange(attemptTimeoutMs, 1, 300000, remainingMs));
        const attemptDeadline = now() + attemptBudgetMs;
        const timeoutHandle = setTimeout(() => controller.abort(), attemptBudgetMs);
        let dispatched = false;
        let attemptMetadata = null;
        const throttleKey = coordinator.throttleKey(url, token);
        let throttleDelay = null;
        const assertDispatchDeadline = () => {
            if (now() >= attemptDeadline && !controller.signal.aborted) controller.abort();
            controller.signal.throwIfAborted();
        };
        const assertWithinDeadline = () => {
            if (now() > attemptDeadline && !controller.signal.aborted) controller.abort();
            controller.signal.throwIfAborted();
        };
        try {
            const { response, payload } = await coordinator.run(controller.signal, async () => {
                assertDispatchDeadline();
                coordinator.assertTokenUsable(token);
                coordinator.assertAvailable(throttleKey);
                dispatched = true;
                requestsDispatched++;
                const response = await fetchImpl(url, {
                    method: 'GET',
                    headers: {
                        Authorization: `Bearer ${token}`,
                        'Content-Type': 'application/json'
                    },
                    signal: controller.signal
                });
                assertWithinDeadline();
                lastMetadata = graphResponseMetadata(response);
                attemptMetadata = lastMetadata;
                if (!response.ok) failedRequests++;
                if (response.status === 429) rateLimits++;
                if (response.status === 429) {
                    throttleDelay = lastMetadata.retryAfterMs ?? Math.ceil(
                        retryDelayMs({ attempt, remainingMs: Infinity, baseDelayMs, maxRetryDelayMs }) + Math.random() * 250
                    );
                    coordinator.recordThrottle(throttleKey, throttleDelay);
                }
                if (response.status === 401) {
                    coordinator.rejectToken(token);
                    response.body?.cancel().catch(() => {});
                    return { response, payload: '' };
                }
                const payload = response.ok ? await readJson(response) : await readError(response).catch(() => '');
                assertWithinDeadline();
                return { response, payload };
            }, { preferDispatch, background });

            if (response.ok) {
                const data = payload;
                if (!Array.isArray(data?.value) || data.value.some(row => !row || typeof row !== 'object' || Array.isArray(row))) throw new Error('Microsoft Graph returned no value collection');
                const value = data.value;
                const hasMore = Boolean(data?.['@odata.nextLink']);
                return {
                    ok: true,
                    optional,
                    value,
                    hasMore,
                    nextLink: data?.['@odata.nextLink'] || null,
                    warnings: response.status === 206 ? [`${label} returned HTTP 206: provider coverage is partial.`] : hasMore ? [`${label} returned the first ${value.length} records; Microsoft Graph has additional pages.`] : [],
                    recordsFetched: value.length,
                    attempts: attempt,
                    ...lastMetadata, failedRequests, rateLimits, requestsDispatched,
                    errorCode: null,
                    errorDetail: null
                };
            }

            lastErrorDetail = boundedErrorDetail(payload);
            const unavailable = expectedUnavailableStatuses.includes(response.status);
            const retryable = RETRYABLE_GRAPH_STATUSES.has(response.status);
            if (!unavailable && retryable && attempt < attemptsAllowed) {
                const delay = throttleDelay ?? (retryDelayMs({
                    retryAfterMs: lastMetadata.retryAfterMs,
                    attempt,
                    remainingMs: deadline - now(),
                    baseDelayMs,
                    maxRetryDelayMs
                }) + (lastMetadata.retryAfterMs === null ? Math.random() * 250 : 0));
                if (deadline - now() > delay) {
                    clearTimeout(timeoutHandle);
                    await waitImpl(delay);
                    continue;
                }
            }

            const availability = unavailable ? 'unavailable' : 'failed';
            const detail = lastErrorDetail ? `: ${lastErrorDetail}` : '';
            return {
                ok: false,
                optional,
                unavailable,
                value: [],
                warnings: [`${label} ${availability}: Microsoft Graph returned ${response.status}${detail}`],
                recordsFetched: 0,
                attempts: attempt,
                ...lastMetadata, failedRequests, rateLimits, requestsDispatched,
                errorCode: `GRAPH_HTTP_${response.status}`,
                errorDetail: lastErrorDetail
            };
        } catch (error) {
            if (now() > attemptDeadline && !controller.signal.aborted) controller.abort();
            const aborted = controller.signal.aborted || error?.name === 'AbortError';
            lastErrorDetail = aborted
                ? dispatched ? `${label} timed out within its ${Math.ceil(attemptBudgetMs)}ms attempt budget`
                    : `${label} reached its deadline while waiting for dispatch`
                : String(error?.message || error).slice(0, 600);
            const retryable = aborted ? retryTimeouts : error instanceof TypeError && !controller.signal.aborted;
            const delay = retryDelayMs({ attempt, remainingMs: deadline - now(), baseDelayMs, maxRetryDelayMs }) + Math.random() * 250;
            if (retryable && attempt < attemptsAllowed && deadline - now() > delay) {
                clearTimeout(timeoutHandle);
                await waitImpl(delay);
                continue;
            }
            return {
                ok: false,
                optional,
                aborted,
                value: [],
                warnings: [`${label} failed: ${lastErrorDetail}`],
                recordsFetched: 0,
                attempts: attempt,
                ...(attemptMetadata || { httpStatus: error?.status ?? null, graphRequestId: null, clientRequestId: null,
                    retryAfterMs: error?.retryAfterMs ?? null }),
                failedRequests, rateLimits, requestsDispatched,
                errorCode: aborted ? (dispatched ? 'GRAPH_REQUEST_TIMEOUT' : 'GRAPH_QUEUE_TIMEOUT')
                    : ['GRAPH_QUEUE_FULL', 'GRAPH_THROTTLE_ACTIVE', 'GRAPH_TOKEN_REJECTED'].includes(error?.code) ? error.code : 'GRAPH_REQUEST_FAILED',
                errorDetail: lastErrorDetail
            };
        } finally {
            clearTimeout(timeoutHandle);
        }
    }

    return {
        ok: false,
        optional,
        aborted: true,
        value: [],
        warnings: [`${label} timed out after ${timeoutMs}ms`],
        recordsFetched: 0,
        attempts: attemptsAllowed,
        ...lastMetadata, failedRequests, rateLimits, requestsDispatched,
        errorCode: 'GRAPH_REQUEST_TIMEOUT',
        errorDetail: lastErrorDetail || `${label} exceeded its collection deadline`
    };
}

/**
 * Reads a bounded number of Graph collection pages. A later-page failure keeps
 * the records that were safely returned but marks the source partial; callers
 * must never treat the partial collection as a clean result.
 */
async function fetchGraphCollectionPagesWithRetry({
    maxPages = Infinity,
    timeoutMs = 60000,
    betweenPagesDelayMs = 0,
    now = () => performance.now(),
    collectionDeadline = Infinity,
    ...options
} = {}) {
    const pageLimit = maxPages === Infinity ? Infinity : numberInRange(maxPages, 1, Number.MAX_SAFE_INTEGER, Infinity);
    const deadline = Math.min(collectionDeadline, now() + numberInRange(timeoutMs, 1000, 300000, 60000));
    const rows = [];
    const requestIds = [];
    let attempts = 0;
    let failedRequests = 0, rateLimits = 0, requestsDispatched = 0;
    let pageCount = 0;
    let nextUrl = options.url;
    let lastResult = null;
    const visited = new Set();
    const identifiers = new Set();
    const providerWarnings = [];

    const sourceUrl = new URL(options.url);
    while (nextUrl && pageCount < pageLimit) {
        visited.add(new URL(nextUrl).href);
        const remainingMs = deadline - now();
        if (remainingMs <= 0) {
            return {
                ok: false,
                optional: Boolean(options.optional),
                value: rows,
                recordsFetched: rows.length,
                attempts, failedRequests, rateLimits, requestsDispatched,
                pageCount,
                pageLimitReached: true,
                hasMore: true,
                nextLink: nextUrl,
                graphRequestIds: requestIds,
                warnings: [`${options.label || 'Microsoft Graph collection'} is partial: page collection timed out after ${timeoutMs}ms.`],
                errorCode: 'GRAPH_COLLECTION_PAGINATION_TIMEOUT',
                errorDetail: 'The collection deadline was reached before the next page could be fetched.'
            };
        }

        const page = await fetchGraphCollectionWithRetry({
            ...options,
            url: nextUrl,
            timeoutMs: remainingMs,
            now
        });
        lastResult = page;
        providerWarnings.push(...(page.warnings || []).filter(warning => /HTTP 206/.test(warning)));
        pageCount += 1;
        attempts += page.attempts || 0;
        failedRequests += page.failedRequests || 0; rateLimits += page.rateLimits || 0;
        requestsDispatched += page.requestsDispatched || 0;
        if (page.graphRequestId) requestIds.push(page.graphRequestId);

        if (!page.ok) {
            return {
                ...page,
                value: rows,
                recordsFetched: rows.length,
                attempts, failedRequests, rateLimits, requestsDispatched,
                pageCount,
                hasMore: Boolean(nextUrl),
                nextLink: nextUrl,
                graphRequestIds: requestIds,
                warnings: [
                    ...page.warnings,
                    ...(rows.length ? [`${options.label || 'Microsoft Graph collection'} is partial: ${rows.length} record(s) were returned before page ${pageCount} failed.`] : [])
                ],
                partial: rows.length > 0
            };
        }

        for (const row of page.value) {
            if (row?.id && identifiers.has(row.id)) continue;
            if (row?.id) identifiers.add(row.id);
            rows.push(row);
        }
        nextUrl = page.nextLink;
        const parsedNext = nextUrl && URL.parse(nextUrl);
        if (nextUrl && (!parsedNext || parsedNext.origin !== sourceUrl.origin ||
            parsedNext.pathname.toLowerCase() !== sourceUrl.pathname.toLowerCase() || visited.has(parsedNext.href))) {
            const warnings = [...providerWarnings, 'Graph pagination returned a repeated or invalid next link.'];
            options.onPage?.({ ...page, nextLink: null, value: page.value, pageCount, recordsFetched: rows.length, failedRequests, rateLimits });
            return { ...page, ok: false, partial: true, value: rows, recordsFetched: rows.length, attempts, pageCount,
                failedRequests, rateLimits, requestsDispatched, graphRequestIds: requestIds, hasMore: true, nextLink: null,
                warnings, errorCode: 'GRAPH_INVALID_NEXT_LINK' };
        }
        options.onPage?.({ ...page, value: page.value, pageCount, recordsFetched: rows.length, failedRequests, rateLimits });
        if (!nextUrl) {
            return {
                ...page,
                value: rows,
                recordsFetched: rows.length,
                attempts, failedRequests, rateLimits, requestsDispatched,
                pageCount,
                pageLimitReached: false,
                hasMore: false,
                nextLink: null,
                graphRequestIds: requestIds,
                warnings: providerWarnings
            };
        }

        const pageDelay = numberInRange(betweenPagesDelayMs, 0, 60000, 0);
        if (pageDelay > 0) {
            const remainingAfterPage = deadline - now();
            if (remainingAfterPage <= pageDelay) {
                return {
                    ...page,
                    ok: false,
                    value: rows,
                    recordsFetched: rows.length,
                    attempts, failedRequests, rateLimits, requestsDispatched,
                    pageCount,
                    pageLimitReached: false,
                    hasMore: true,
                    nextLink: nextUrl,
                    graphRequestIds: requestIds,
                    warnings: [`${options.label || 'Microsoft Graph collection'} is partial: the source deadline was reached before its next paced page could be fetched.`],
                    errorCode: 'GRAPH_COLLECTION_PAGINATION_TIMEOUT',
                    errorDetail: 'The source deadline was reached while pacing Graph collection pages.'
                };
            }
            await (options.waitImpl || wait)(pageDelay);
        }
    }

    return {
        ...lastResult,
        ok: true,
        value: rows,
        recordsFetched: rows.length,
        attempts,
        pageCount,
        failedRequests,
        rateLimits, requestsDispatched,
        pageLimitReached: true,
        hasMore: true,
        nextLink: nextUrl,
        graphRequestIds: requestIds,
        warnings: [`${options.label || 'Microsoft Graph collection'} is limited to ${pageCount} page(s) and ${rows.length} record(s); Microsoft Graph has additional pages.`]
    };
}

module.exports = {
    RETRYABLE_GRAPH_STATUSES,
    parseRetryAfterMs,
    retryDelayMs,
    graphResponseMetadata,
    fetchGraphCollectionWithRetry,
    fetchGraphCollectionPagesWithRetry
};
