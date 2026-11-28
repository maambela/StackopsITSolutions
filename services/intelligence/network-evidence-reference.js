const referenceKey = 'recordSourceSnapshotId';

function sourceAudit(snapshot) {
    const audit = snapshot.SourceAuditJson;
    return typeof audit === 'string' ? JSON.parse(audit) : audit || {};
}

function matchesNetworkObservation(snapshot, { companyId, tenantKey, accountScope, evidenceHash, recordCount }) {
    return Boolean(snapshot && Number(snapshot.IsComplete) === 1 && snapshot.CollectionStatus === 'complete' &&
        Number(snapshot.CompanyID) === Number(companyId) && snapshot.TenantKey === tenantKey &&
        typeof accountScope === 'string' && /^[a-f0-9]{64}$/.test(accountScope) &&
        sourceAudit(snapshot).accountScope === accountScope &&
        /^[a-f0-9]{64}$/.test(evidenceHash) && snapshot.EvidenceSha256 === evidenceHash &&
        recordCount > 0 && Number(snapshot.EvidenceRecordCount) === recordCount);
}

async function resolveNetworkEvidenceSource(database, snapshot, { lock = false } = {}) {
    const audit = sourceAudit(snapshot);
    if (!Object.hasOwn(audit, referenceKey)) return snapshot.ID;

    const id = audit[referenceKey];
    if (Number.isSafeInteger(id) && id > 0 && id < Number(snapshot.ID)) {
        const [[anchor]] = await database.query(
            `SELECT ID, CompanyID, TenantKey, CollectionStatus, IsComplete,
                    EvidenceRecordCount, EvidenceSha256, SourceAuditJson
             FROM StackCTRLNetworkEvidenceSnapshots WHERE ID = ? AND CompanyID = ? AND TenantKey = ?${lock ? ' FOR SHARE' : ''}`,
            [id, snapshot.CompanyID, snapshot.TenantKey]
        );
        if (matchesNetworkObservation(anchor, {
            companyId: snapshot.CompanyID, tenantKey: snapshot.TenantKey, accountScope: audit.accountScope,
            evidenceHash: snapshot.EvidenceSha256, recordCount: Number(snapshot.EvidenceRecordCount)
        }) && !Object.hasOwn(sourceAudit(anchor), referenceKey)) return id;
    }
    throw Object.assign(new Error('Network evidence reference could not be verified.'), {
        code: 'NETWORK_EVIDENCE_REFERENCE_INVALID'
    });
}

module.exports = { matchesNetworkObservation, resolveNetworkEvidenceSource };
