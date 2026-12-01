const { performance } = require('node:perf_hooks');
const {
    GRAPH_ORIGIN, GRAPH_PAGE_BYTES, GRAPH_RUN_BYTES, GRAPH_RUN_MS,
    graphLimit, isGraphContinuation, fetchBoundedGraphPage
} = require('./microsoft-graph-bounded-page');

const PATH = '/v1.0/auditLogs/signIns';
const DAY_MS = 86_400_000;
const MIN_WINDOW_MS = 60_000;

function newWindow(start, end) {
    return { start, end, pageSize: 250, next: null, visited: new Set(), replayed: false };
}

function windowUrl(window) {
    const url = new URL(PATH, GRAPH_ORIGIN);
    url.searchParams.set('$top', window.pageSize);
    url.searchParams.set('$filter',
        `createdDateTime ge ${new Date(window.start).toISOString()} and createdDateTime le ${new Date(window.end).toISOString()}`);
    return url.href;
}

function utcMilliseconds(value) {
    if (typeof value !== 'string' || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(value)) return NaN;
    return Date.parse(value);
}

function createSecuritySignInPlanner({
    companyId, tenantId, applicationId, since, until, availableSince, windowMs = DAY_MS,
    maxPages = 19, maxPageBytes = GRAPH_PAGE_BYTES, maxRunBytes = GRAPH_RUN_BYTES,
    maxRecords = 10_000, maxEvidenceBytes = GRAPH_RUN_BYTES, timeoutMs = GRAPH_RUN_MS,
    now = () => performance.now(), fetchImpl
} = {}) {
    if (!Number.isSafeInteger(companyId) || companyId < 1 ||
        ![tenantId, applicationId].every(value => typeof value === 'string' && value.trim())) {
        throw new TypeError('A verified company, tenant and application scope is required');
    }
    const start = utcMilliseconds(since);
    const end = utcMilliseconds(until);
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start || end - start > 31 * DAY_MS) {
        throw new RangeError('A fixed sign-in range of at most 31 days is required');
    }
    const retentionStart = availableSince === undefined ? null : utcMilliseconds(availableSince);
    if (retentionStart !== null && !Number.isFinite(retentionStart)) {
        throw new RangeError('Invalid sign-in retention boundary');
    }
    const coveredStart = Math.min(end, Math.max(start, retentionStart ?? start));
    graphLimit(windowMs, DAY_MS, 'window');
    if (windowMs < MIN_WINDOW_MS) throw new RangeError('Sign-in windows must be at least one minute');
    graphLimit(maxPages, 19, 'page count');
    graphLimit(maxPageBytes, GRAPH_PAGE_BYTES, 'page bytes');
    graphLimit(maxRunBytes, GRAPH_RUN_BYTES, 'run bytes');
    graphLimit(maxEvidenceBytes, GRAPH_RUN_BYTES, 'retained bytes');
    graphLimit(maxRecords, 10_000, 'retained records');
    graphLimit(timeoutMs, GRAPH_RUN_MS, 'deadline');

    // This planner owns exactly one verified scope. A new process starts with no coverage.
    const scope = Object.freeze({ companyId, tenantId: tenantId.trim().toLowerCase(), applicationId: applicationId.trim().toLowerCase() });
    const pending = [];
    const records = new Map();
    let nextStart = coveredStart;
    let completeThrough = coveredStart;
    let retainedBytes = 0;
    let requestsDispatched = 0;
    let attempts = 0;
    const graphRequestIds = [];
    let lastError = coveredStart === end ? { code: 'outside_provider_retention' } : null;
    let terminal = false;
    let inFlight;

    function coverage() {
        const finished = completeThrough === end;
        return {
            scope,
            status: finished && coveredStart === start ? 'complete'
                : records.size || completeThrough > coveredStart ? 'partial' : 'unavailable',
            since: new Date(start).toISOString(), until: new Date(end).toISOString(),
            availableFrom: new Date(coveredStart).toISOString(),
            retentionVerified: retentionStart !== null,
            completeThrough: completeThrough > coveredStart ? new Date(completeThrough).toISOString() : null,
            recordsObserved: records.size, retainedBytes,
            resumable: !finished && !terminal, error: lastError && { ...lastError }
        };
    }

    function retainPage(window, rows) {
        const additions = new Map();
        let bytes = 0;
        for (const row of rows) {
            const timestamp = utcMilliseconds(row.createdDateTime);
            if (typeof row.id !== 'string' || !row.id || !Number.isFinite(timestamp) ||
                timestamp < window.start || timestamp > window.end) return 'invalid_sign_in';
            if (records.has(row.id) || additions.has(row.id)) continue;
            bytes += Buffer.byteLength(JSON.stringify(row));
            if (records.size + additions.size >= maxRecords || retainedBytes + bytes > maxEvidenceBytes) {
                return 'retained_evidence_limit';
            }
            additions.set(row.id, row);
        }
        for (const [id, row] of additions) records.set(id, row);
        retainedBytes += bytes;
        return null;
    }

    function reduceWindow(window) {
        const midpoint = window.start + Math.floor((window.end - window.start) / 2);
        if (midpoint - window.start >= MIN_WINDOW_MS) {
            pending.splice(0, 1, newWindow(window.start, midpoint), newWindow(midpoint, window.end));
        } else if (window.pageSize > 1) {
            pending[0] = { ...newWindow(window.start, window.end), pageSize: Math.floor(window.pageSize / 2) };
        } else {
            terminal = true;
        }
    }

    async function collect(token, signal) {
        const deadline = now() + timeoutMs;
        const budget = { remaining: maxRunBytes };
        let pages = 0;
        while (!terminal && completeThrough < end && pages < maxPages && budget.remaining > 0 && now() < deadline) {
            signal?.throwIfAborted();
            if (!pending.length) {
                const boundary = Math.min(nextStart + windowMs, end);
                pending.push(newWindow(nextStart, boundary));
                nextStart = boundary;
            }
            const window = pending[0];
            const url = window.next || windowUrl(window);
            const page = await fetchBoundedGraphPage({
                url, token, signal, fetchImpl, now, timeoutMs: deadline - now(),
                maxPageBytes: Math.min(maxPageBytes, maxRunBytes), budget,
                label: 'Security sign-ins'
            });
            requestsDispatched += Number(page.requestsDispatched) || 0;
            attempts += Number(page.attempts) || 0;
            if (page.graphRequestId) graphRequestIds.push(page.graphRequestId);
            signal?.throwIfAborted();
            pages++;
            if (!page.ok || page.httpStatus === 206 || budget.limit) {
                lastError = { code: budget.limit || page.errorCode || 'provider_partial', httpStatus: page.httpStatus,
                    retryAfterMs: page.retryAfterMs ?? null };
                if (budget.limit === 'page_bytes' && page.httpStatus === 200) reduceWindow(window);
                else if (!budget.limit && window.next && (page.httpStatus === 410 || page.httpStatus === 400 &&
                    /DirectoryPageTokenNotFound|invalid (?:page token|skip.?token|continuation)|(?:page token|skip.?token|continuation) (?:has )?expired/i.test(page.errorDetail || ''))) {
                    terminal = window.replayed;
                    pending[0] = { ...newWindow(window.start, window.end), pageSize: window.pageSize, replayed: true };
                }
                break;
            }

            const invalidCursor = page.hasMore && (!isGraphContinuation(page.nextLink, PATH) ||
                page.nextLink === url || window.visited.has(page.nextLink));
            if (invalidCursor) {
                lastError = { code: 'invalid_continuation' };
                terminal = window.replayed;
                pending[0] = { ...newWindow(window.start, window.end), pageSize: window.pageSize, replayed: true };
                break;
            }
            const failure = retainPage(window, page.value);
            if (failure) {
                lastError = { code: failure };
                terminal = failure === 'retained_evidence_limit';
                break;
            }

            lastError = null;
            if (!page.hasMore) {
                completeThrough = window.end;
                pending.shift();
                continue;
            }
            window.visited.add(url);
            window.next = page.nextLink;
            if (window.visited.size === 19 && window.end - window.start >= 2 * MIN_WINDOW_MS) reduceWindow(window);
            if (window.visited.size >= 40) terminal = true;
            if (terminal) lastError = { code: 'dense_window_limit' };
        }
        return {
            ...coverage(), pages, attempts, requestsDispatched, graphRequestIds,
            bytesRead: maxRunBytes - budget.remaining
        };
    }

    function advance({ token, signal } = {}) {
        if (!token) throw new TypeError('A Graph token for the verified sign-in scope is required');
        if (!inFlight) inFlight = collect(token, signal).finally(() => { inFlight = null; });
        return inFlight;
    }

    function readRecords({ offset = 0, limit = 100 } = {}) {
        graphLimit(limit, 250, 'preview rows');
        if (!Number.isSafeInteger(offset) || offset < 0) throw new RangeError('Invalid sign-in offset');
        const page = [];
        let index = 0;
        for (const record of records.values()) {
            if (index++ < offset) continue;
            page.push(structuredClone(record));
            if (page.length >= limit) break;
        }
        return page;
    }

    return { advance, coverage, readRecords };
}

function createSecuritySignInCollector({ now = Date.now, maxEntries = 128, completedTtlMs = 60_000 } = {}) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1024 ||
        !Number.isSafeInteger(completedTtlMs) || completedTtlMs < 1 || completedTtlMs > 5 * 60_000) {
        throw new RangeError('Invalid sign-in collector cache limits');
    }
    const plans = new Map();

    async function collect({ companyId, tenantId, applicationId, since, until, token, signal, fetchImpl } = {}) {
        if (!Number.isSafeInteger(Number(companyId)) || Number(companyId) < 1 ||
            typeof tenantId !== 'string' || !tenantId.trim() ||
            typeof applicationId !== 'string' || !applicationId.trim() || !token) {
            throw new TypeError('Verified company, tenant, application and token context are required.');
        }
        const scope = {
            companyId: Number(companyId),
            tenantId: tenantId.trim().toLowerCase(),
            applicationId: applicationId.trim().toLowerCase()
        };
        let entry = plans.get(scope.companyId);
        const sameScope = entry && entry.scope.tenantId === scope.tenantId &&
            entry.scope.applicationId === scope.applicationId;
        if (!sameScope || entry?.coverage?.status === 'complete' &&
            (!entry.completedAt || now() - entry.completedAt >= completedTtlMs)) {
            entry = {
                scope,
                planner: createSecuritySignInPlanner({
                    ...scope, since, until, ...(fetchImpl ? { fetchImpl } : {})
                }),
                completedAt: null
            };
            plans.delete(scope.companyId);
            plans.set(scope.companyId, entry);
            while (plans.size > maxEntries) plans.delete(plans.keys().next().value);
        } else {
            plans.delete(scope.companyId);
            plans.set(scope.companyId, entry);
        }

        const result = entry.coverage?.status === 'complete' && entry.completedAt
            ? { ...entry.coverage, pages: 0, attempts: 0, requestsDispatched: 0, graphRequestIds: [], bytesRead: 0 }
            : await entry.planner.advance({ token, signal });
        entry.coverage = entry.planner.coverage();
        if (result.status === 'complete') entry.completedAt ||= now();

        const records = [];
        for (let offset = 0; offset < result.recordsObserved; offset += 250) {
            records.push(...entry.planner.readRecords({ offset, limit: 250 }));
        }
        const collectedAt = new Date(now()).toISOString();
        return {
            ...result,
            scope,
            records,
            collectedAt,
            status: result.status,
            ok: result.status === 'complete',
            hasMore: result.resumable,
            warnings: result.status === 'complete' ? [] : [`Sign-in evidence is ${result.status}.`]
        };
    }

    return { collect };
}

module.exports = { createSecuritySignInPlanner, createSecuritySignInCollector };
