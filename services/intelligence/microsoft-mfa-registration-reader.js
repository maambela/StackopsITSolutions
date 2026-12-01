const { performance } = require('node:perf_hooks');
const {
    GRAPH_ORIGIN, GRAPH_PAGE_BYTES, GRAPH_RUN_BYTES, GRAPH_RUN_MS,
    graphLimit, isGraphContinuation, fetchBoundedGraphPage
} = require('./microsoft-graph-bounded-page');

const PATH = '/v1.0/reports/authenticationMethods/userRegistrationDetails';
const SOURCE = 'microsoft_graph_user_registration_details';
const REPORT_DELAY_MS = 36 * 60 * 60_000;

function normalizeRegistration(row) {
    if (typeof row.id !== 'string' || !row.id) return null;
    const updated = Date.parse(row.lastUpdatedDateTime);
    return {
        source: SOURCE,
        reportedAt: Number.isFinite(updated) ? row.lastUpdatedDateTime : null,
        isMfaRegistered: typeof row.isMfaRegistered === 'boolean' ? row.isMfaRegistered : null,
        isMfaCapable: typeof row.isMfaCapable === 'boolean' ? row.isMfaCapable : null,
        isMfaEnforced: null
    };
}

async function readMfaRegistrationReport({
    token, tenantId, fetchImpl, signal, now = () => performance.now(), wallNow = Date.now,
    maxPages = 20, maxPageBytes = GRAPH_PAGE_BYTES, maxRunBytes = GRAPH_RUN_BYTES, timeoutMs = GRAPH_RUN_MS
} = {}) {
    if (!token || typeof tenantId !== 'string' || !tenantId.trim()) {
        throw new TypeError('A Graph token and verified report tenant are required');
    }
    graphLimit(maxPages, 20, 'page count');
    graphLimit(maxPageBytes, GRAPH_PAGE_BYTES, 'page bytes');
    graphLimit(maxRunBytes, GRAPH_RUN_BYTES, 'run bytes');
    graphLimit(timeoutMs, GRAPH_RUN_MS, 'deadline');

    const sourceTenantId = tenantId.trim().toLowerCase();
    const deadline = now() + timeoutMs;
    const budget = { remaining: maxRunBytes };
    const visited = new Set();
    const registrations = new Map();
    let next = new URL(PATH, GRAPH_ORIGIN).href;
    let error = null;
    let providerPartial = false;

    while (next && !error && visited.size < maxPages && budget.remaining > 0 && now() < deadline) {
        const url = next;
        visited.add(url);
        const page = await fetchBoundedGraphPage({
            url, token, signal, fetchImpl, now, timeoutMs: deadline - now(), maxPageBytes, budget,
            label: 'MFA registration report'
        });
        signal?.throwIfAborted();
        if (!page.ok || budget.limit) {
            error = { code: budget.limit || page.errorCode || 'report_request_failed',
                httpStatus: page.httpStatus ?? null, retryAfterMs: page.retryAfterMs ?? null };
            break;
        }
        providerPartial ||= page.httpStatus === 206;
        for (const row of page.value) {
            const evidence = normalizeRegistration(row);
            if (!evidence) {
                providerPartial = true;
                continue;
            }
            const existing = registrations.get(row.id);
            const updated = Date.parse(evidence.reportedAt);
            const previousUpdate = Date.parse(existing?.reportedAt);
            if (!existing || Number.isFinite(updated) && (!Number.isFinite(previousUpdate) || updated > previousUpdate)) {
                registrations.set(row.id, evidence);
            } else if ((updated === previousUpdate || (!evidence.reportedAt && !existing.reportedAt)) &&
                (evidence.isMfaRegistered !== existing.isMfaRegistered || evidence.isMfaCapable !== existing.isMfaCapable)) {
                providerPartial = true;
                registrations.set(row.id, { ...existing, isMfaRegistered: null, isMfaCapable: null });
            }
        }
        next = page.nextLink;
        if (next && (!isGraphContinuation(next, PATH) || visited.has(next))) error = { code: 'invalid_continuation' };
    }
    signal?.throwIfAborted();
    if (next && !error) {
        error = { code: visited.size >= maxPages ? 'page_limit' : budget.remaining <= 0 ? 'run_bytes' : 'deadline' };
    }
    const collectedAt = wallNow();
    function lookup(userId) {
        const evidence = registrations.get(userId);
        if (!evidence) {
            return { status: 'unknown', source: SOURCE, sourceTenantId, reportedAt: null,
                isMfaRegistered: null, isMfaCapable: null, isMfaEnforced: null };
        }
        const age = wallNow() - Date.parse(evidence.reportedAt);
        const status = !evidence.reportedAt || age < 0 || (evidence.isMfaRegistered === null && evidence.isMfaCapable === null)
            ? 'unknown' : age > REPORT_DELAY_MS ? 'stale' : 'reported';
        return { ...evidence, sourceTenantId, status,
            ...(status === 'unknown' && { isMfaRegistered: null, isMfaCapable: null }) };
    }

    return {
        source: SOURCE, sourceTenantId,
        status: !error && !providerPartial ? 'complete' : registrations.size ? 'partial' : 'unavailable',
        collectedAt: new Date(collectedAt).toISOString(), recordsObserved: registrations.size,
        pages: visited.size, bytesRead: maxRunBytes - budget.remaining, error, lookup
    };
}

module.exports = { readMfaRegistrationReport };
