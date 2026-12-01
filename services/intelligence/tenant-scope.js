function normalizeTenantId(value) {
    return String(value || '').trim().toLowerCase();
}

function sameTenantId(value, expected) {
    const expectedTenant = normalizeTenantId(expected);
    return Boolean(expectedTenant && normalizeTenantId(value) === expectedTenant);
}

function resolveAuthorizedTenantId(companyId, configuredTenantId, activeMappings) {
    const numericCompanyId = Number(companyId);
    const expectedTenantId = String(configuredTenantId || '').trim();
    if (!Number.isInteger(numericCompanyId) || numericCompanyId <= 0 || !expectedTenantId) return null;
    if (!Array.isArray(activeMappings)) return null;

    return activeMappings.some(mapping =>
        Number(mapping.CompanyID ?? numericCompanyId) === numericCompanyId &&
        Number(mapping.IsActive ?? 1) === 1 &&
        sameTenantId(mapping.TenantID, expectedTenantId)
    ) ? expectedTenantId : null;
}

function parseJson(value) {
    if (value && typeof value === 'object') return value;
    if (typeof value !== 'string' || !value.trim()) return null;
    try {
        return JSON.parse(value);
    } catch (_) {
        return null;
    }
}

function sourceTenantIdFromRecord(record) {
    if (!record || typeof record !== 'object') return null;
    const direct = record.sourceTenantId || record.SourceTenantID || record.TenantID || record.tenantId;
    if (direct) return direct;

    for (const field of ['SourceAuditJson', 'sourceAudit', 'Payload', 'UsersPayload', 'AssignmentsPayload']) {
        const value = parseJson(record[field]);
        if (!value || typeof value !== 'object') continue;
        const tenantId = value.sourceTenantId || value.tenantId || value.TenantID ||
            value.sourceAudit?.sourceTenantId || value.sourceAudit?.tenantId ||
            value.sourceAudit?.sourceAudit?.sourceTenantId;
        if (tenantId) return tenantId;
    }
    return null;
}

function recordMatchesTenant(record, tenantId) {
    return sameTenantId(sourceTenantIdFromRecord(record), tenantId);
}

module.exports = {
    normalizeTenantId,
    sameTenantId,
    resolveAuthorizedTenantId,
    sourceTenantIdFromRecord,
    recordMatchesTenant
};
