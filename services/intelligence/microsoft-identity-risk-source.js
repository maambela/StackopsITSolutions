const GRAPH_ROOT = 'https://graph.microsoft.com/v1.0';
const { createGraphCapabilityCooldown } = require('./microsoft-graph-capabilities');
const graphCapabilityCooldown = createGraphCapabilityCooldown();

const IDENTITY_RISK_ENDPOINTS = Object.freeze({
    riskDetections: '/identityProtection/riskDetections?$top=100&$orderby=activityDateTime%20desc',
    riskyUsers: '/identityProtection/riskyUsers?$top=100'
});

async function fetchGraphCollection({
    path,
    label,
    token,
    fetchImpl = globalThis.fetch,
    graph,
    capabilityCooldown = graphCapabilityCooldown,
    companyId,
    tenantId,
    applicationId,
    timeoutMs = 30000
} = {}) {
    const { fetchGraphCollectionPagesWithRetry } = require('./microsoft-graph-collection');
    const url = `${GRAPH_ROOT}${path}`;
    const collect = () => (graph || fetchGraphCollectionPagesWithRetry)({
        url, token, fetchImpl, timeoutMs, label, expectedUnavailableStatuses: [400, 403, 404]
    });
    let result;
    if (companyId != null || tenantId != null || applicationId != null) {
        if (!Number.isSafeInteger(Number(companyId)) || Number(companyId) < 1 ||
            typeof tenantId !== 'string' || !tenantId.trim() ||
            typeof applicationId !== 'string' || !applicationId.trim()) {
            throw new TypeError('Identity risk capability checks require verified company, tenant and application scope.');
        }
        const probe = await capabilityCooldown.run({
            companyId: Number(companyId),
            tenantId,
            applicationId,
            source: new URL(url).pathname
        }, collect);
        result = probe.status === 'probed'
            ? probe.result
            : {
                ok: false,
                value: [],
                recordsFetched: 0,
                hasMore: false,
                warnings: [`Identity risk source probe ${probe.status}; no provider request was sent.`],
                httpStatus: probe.reason === 'risk_source_unlicensed' ? 403 : null,
                errorCode: probe.reason ? `GRAPH_${probe.reason.toUpperCase()}` : 'GRAPH_CAPABILITY_PROBE_BUSY',
                errorDetail: probe.reason || 'A scoped source probe is already at its concurrency limit.',
                attempts: 0
            };
    } else {
        result = await collect();
    }
    const status = result.ok && !result.hasMore && !result.warnings?.length && result.httpStatus !== 206
        ? 'complete' : (result.ok && result.hasMore) || (result.value || []).length ? 'partial' : 'unavailable';
    return { ...result, value: result.value || [], records: result.value || [], status };

}

async function fetchMicrosoftIdentityRiskEvidence(token, options = {}) {
    const [riskDetections, riskyUsers] = await Promise.all([
        fetchGraphCollection({
            ...options,
            token,
            path: IDENTITY_RISK_ENDPOINTS.riskDetections,
            label: 'Identity risk detections'
        }),
        fetchGraphCollection({
            ...options,
            token,
            path: IDENTITY_RISK_ENDPOINTS.riskyUsers,
            label: 'Risky users'
        })
    ]);

    const audit = result => ({
        status: result.status,
        recordsFetched: result.recordsFetched,
        httpStatus: result.httpStatus ?? null,
        errorCode: result.errorCode ?? null,
        errorDetail: result.errorDetail ?? null,
        retryAfterMs: result.retryAfterMs ?? null
    });
    return {
        riskDetections: riskDetections.records,
        riskyUsers: riskyUsers.records,
        sources: {
            riskDetections: audit(riskDetections),
            riskyUsers: audit(riskyUsers)
        },
        warnings: [...(riskDetections.warnings || []), ...(riskyUsers.warnings || [])]
    };
}

module.exports = {
    IDENTITY_RISK_ENDPOINTS,
    fetchGraphCollection,
    fetchMicrosoftIdentityRiskEvidence
};
