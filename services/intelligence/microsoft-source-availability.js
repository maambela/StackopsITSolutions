const MICROSOFT_SOURCE_KEYS = new Set([
    'identity', 'devices', 'security_alerts', 'email_security', 'applications', 'backup',
    'governance', 'compliance'
]);
const TENANT_SCOPED_SOURCE_KEYS = MICROSOFT_SOURCE_KEYS;

function sameMicrosoftTenant(observed, expected) {
    const scope = String(expected || '').trim().toLowerCase();
    return Boolean(scope && String(observed || '').trim().toLowerCase() === scope);
}

function microsoftSourceReason(result = {}) {
    const code = result.errorCode || result.code;
    const httpStatus = Number(result.httpStatus ?? result.statusCode ?? result.status ?? /^GRAPH_HTTP_(\d{3})$/.exec(code || '')?.[1]);
    if (result.status === 'reused' || result.reused) return 'cached';
    if (result.status === 'disabled') return 'disabled';
    if (['SECURITY_ALERTS_TENANT_MISMATCH', 'GRAPH_TENANT_MAPPING_AMBIGUOUS'].includes(code)) return 'tenant_scope_mismatch';
    if (code === 'GRAPH_CREDENTIALS_UNAVAILABLE' || code === 'GRAPH_TENANT_NOT_CONFIGURED') return 'not_configured';
    if (code === 'GRAPH_ENDPOINT_UNSUPPORTED') return 'unsupported';
    if (httpStatus === 403 && /tenant is not licensed|(?:license|licence|subscription) (?:is )?required|does not have (?:an? |the )?(?:active |valid )?(?:license|licence|subscription)/i.test(result.errorDetail || '')) return 'license_required';
    if (httpStatus === 401 || ['GRAPH_TOKEN_INVALID_CLIENT', 'GRAPH_TOKEN_UNAUTHORIZED', 'GRAPH_TOKEN_REJECTED'].includes(code)) return 'authentication_failed';
    if (httpStatus === 403 && /insufficient privileges|missing (?:application )?(?:permissions|roles|scopes)/i.test(result.errorDetail || '')) return 'permission_required';
    if (httpStatus === 403) return 'permission_or_entitlement';
    if (httpStatus === 429 || code === 'GRAPH_THROTTLE_ACTIVE' || code === 'GRAPH_TOKEN_THROTTLED') return 'throttled';
    if (code === 'GRAPH_QUEUE_TIMEOUT' || code === 'GRAPH_QUEUE_FULL') return 'local_capacity';
    if (result.aborted || /_TIMEOUT$/.test(code || '')) return 'deadline_exceeded';
    if (httpStatus >= 500) return 'service_error';
    if (code === 'GRAPH_REPORT_SCHEMA_INVALID') return 'unexpected_report';
    if (result.partial || result.hasMore || httpStatus === 206 || result.status === 'partial' || code === 'GRAPH_COLLECTION_INCOMPLETE') return 'incomplete';
    if (result.complete === true || result.completed === true || result.status === 'complete') {
        if (result.recordsFetched === 0) return 'verified_empty';
        return 'complete';
    }
    return 'unverified';
}

module.exports = { MICROSOFT_SOURCE_KEYS, TENANT_SCOPED_SOURCE_KEYS, microsoftSourceReason, sameMicrosoftTenant };
