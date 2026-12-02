const crypto = require('crypto');
const { assertCollectionOwner } = require('./graph-collection-ownership');
const { buildGovernanceDashboardSource } = require('./governance-dashboard-source');
const { buildRiskEngine } = require('./risk-engine');

const GOVERNANCE_EVIDENCE_SCHEMA = [
    `CREATE TABLE IF NOT EXISTS StackCTRLGovernanceEvidenceSnapshots (
        ID BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        CompanyID BIGINT NOT NULL,
        TenantKey VARCHAR(100) NOT NULL,
        CollectionTrigger VARCHAR(50) NOT NULL,
        SourceSystem VARCHAR(100) NOT NULL DEFAULT 'Microsoft Graph via StackCTRL',
        SourceEndpoint VARCHAR(255) NOT NULL,
        CollectionStatus VARCHAR(30) NOT NULL,
        IsComplete TINYINT(1) NOT NULL DEFAULT 0,
        CollectedAt DATETIME(3) NOT NULL,
        SourceFetchedAt DATETIME(3) NULL,
        EvidenceRecordCount INT NOT NULL DEFAULT 0,
        ExpectedRecordCount INT NOT NULL DEFAULT 0,
        OmittedRecordCount INT NOT NULL DEFAULT 0,
        CompletenessPercent DECIMAL(6,2) NOT NULL DEFAULT 0,
        TotalRows INT NOT NULL DEFAULT 0,
        ApiConnectedRows INT NOT NULL DEFAULT 0,
        ManualRowsExcluded INT NOT NULL DEFAULT 0,
        AttentionRequiredRows INT NOT NULL DEFAULT 0,
        ConnectedRows INT NOT NULL DEFAULT 0,
        GovernanceScore DECIMAL(6,2) NOT NULL DEFAULT 0,
        RecommendationsCount INT NOT NULL DEFAULT 0,
        StackCTRLRiskScore DECIMAL(6,2) NULL,
        StackCTRLHealthScore DECIMAL(6,2) NULL,
        DashboardMetricsJson JSON NOT NULL,
        SourceAuditJson JSON NULL,
        EvidenceSha256 CHAR(64) NULL,
        IncompleteReason TEXT NULL,
        ErrorMessage TEXT NULL,
        CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (ID),
        KEY ix_governance_evidence_latest (CompanyID, IsComplete, CollectedAt, ID),
        KEY ix_governance_evidence_status (CollectionStatus, CollectedAt)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
    `CREATE TABLE IF NOT EXISTS StackCTRLGovernanceEvidence (
        ID BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        SnapshotID BIGINT UNSIGNED NOT NULL,
        CompanyID BIGINT NOT NULL,
        TenantKey VARCHAR(100) NOT NULL,
        EvidenceKind VARCHAR(30) NOT NULL,
        SourceID VARCHAR(255) NULL,
        Title VARCHAR(500) NOT NULL,
        Area VARCHAR(100) NULL,
        Status VARCHAR(50) NULL,
        ProcessedEvidenceJson JSON NOT NULL,
        CollectedAt DATETIME(3) NOT NULL,
        CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (ID),
        UNIQUE KEY uq_governance_evidence_snapshot_source (SnapshotID, EvidenceKind, SourceID),
        KEY ix_governance_evidence_snapshot (SnapshotID, ID),
        CONSTRAINT fk_governance_evidence_snapshot
            FOREIGN KEY (SnapshotID) REFERENCES StackCTRLGovernanceEvidenceSnapshots(ID)
            ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`
];

function mysqlDateTime(value) {
    if (!value) return null;
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return null;
    return date.toISOString().slice(0, 19).replace('T', ' ');
}

function governanceSourceId(row, index) {
    const key = row.sourceId || row.id || row.controlId || row.policyId || row.entityId || `governance-row-${index + 1}`;
    return String(key).slice(0, 255);
}

function deriveGovernanceEvidence(payload = {}) {
    const dashboardSource = buildGovernanceDashboardSource({
        rows: payload.rows || [],
        summary: payload.summary || payload.dashboardMetrics || {},
        sourceFetchedAt: payload.fetchedAt
    });
    const metrics = dashboardSource.dashboardMetrics;
    const sourceAudit = payload.sourceAudit || {};
    const sourceKeys = Array.isArray(sourceAudit.requiredSources)
        ? sourceAudit.requiredSources
        : Object.keys(sourceAudit.sources || {});
    const sourceStatuses = sourceKeys.map(key => sourceAudit.sources?.[key]);
    const sourceCollectionComplete = sourceAudit.complete === true
        && sourceStatuses.length > 0
        && sourceStatuses.every(source => source?.status === 'available' || source?.complete === true);
    const riskEngine = sourceCollectionComplete && metrics.governanceScore !== null ? buildRiskEngine({
        sources: [{ sourceKey: 'governance', status: 'available', isExpected: true, metrics, dashboardMetrics: metrics }],
        dataCompleteness: { score: 100 }
    }) : null;
    const stackctrlHealthScore = riskEngine?.domainHealthScores.governance ?? null;
    const stackctrlRiskScore = riskEngine?.domainRiskScores.governance ?? null;
    const dashboardMetrics = { ...metrics, stackctrlRiskScore, stackctrlHealthScore };
    const usedSourceIds = new Set();
    const evidenceRows = dashboardSource.rows.map((row, index) => {
        const baseSourceId = governanceSourceId(row, index);
        const sourceId = usedSourceIds.has(baseSourceId)
            ? `${baseSourceId.slice(0, 230)}-${index + 1}`
            : baseSourceId;
        usedSourceIds.add(sourceId);
        return {
        kind: 'governance_row',
        sourceId,
        title: `${row.area || 'Governance'} - ${row.activity || 'Review'}`.slice(0, 500),
        area: row.area || null,
        status: row.reviewStatus || 'pending',
        processed: row
        };
    });
    const omittedRecordCount = metrics.manualRowsExcluded || 0;
    const sourceSucceeded = payload.success === true;
    const isComplete = sourceSucceeded && sourceCollectionComplete;
    const hasNoApiEvidence = evidenceRows.length === 0 && omittedRecordCount > 0;
    const collectionStatus = hasNoApiEvidence
        ? 'blocked'
        : !sourceSucceeded
        ? 'failed'
        : isComplete && evidenceRows.length === 0
            ? 'complete_empty'
            : isComplete ? 'complete' : 'completed_with_warnings';
    const incompleteReason = hasNoApiEvidence
        ? 'No API-connected evidence rows found after filtering manual evidence.'
        : !sourceSucceeded
        ? 'The processed Governance dashboard did not complete successfully.'
        : !sourceCollectionComplete
            ? 'One or more governance evidence sources were unavailable or unverified.'
            : null;
    return {
        evidenceRows,
        dashboardMetrics,
        stackctrlRiskScore,
        stackctrlHealthScore,
        expectedRecordCount: evidenceRows.length,
        omittedRecordCount,
        completenessPercent: isComplete ? 100 : 0,
        isComplete,
        collectionStatus,
        incompleteReason
    };
}

function createGovernanceEvidenceStore({ pool, logger = console, now = () => new Date() } = {}) {
    if (!pool?.query) throw new Error('Governance evidence storage requires a database pool');
    async function ensureSchema() {
        for (const statement of GOVERNANCE_EVIDENCE_SCHEMA) await pool.query(statement);
        logger.log('[Governance Evidence] Schema ready: StackCTRLGovernanceEvidenceSnapshots, StackCTRLGovernanceEvidence');
        return { tables: ['StackCTRLGovernanceEvidenceSnapshots', 'StackCTRLGovernanceEvidence'] };
    }
    async function persistProcessedEvidence({ companyId, tenantKey = 'sunbird', payload, collectionTrigger = 'scheduled_daily', sourceEndpoint = 'Microsoft Graph processed by StackCTRL Governance' } = {}) {
        const numericCompanyId = Number(companyId);
        if (!Number.isFinite(numericCompanyId) || numericCompanyId <= 0) throw new Error('A valid companyId is required');
        const evidence = deriveGovernanceEvidence(payload);
        const collectedAt = now();
        const sourceFetchedAt = Object.prototype.hasOwnProperty.call(payload || {}, 'sourceFetchedAt')
            ? payload.sourceFetchedAt
            : payload?.fetchedAt || collectedAt;
        logger.log('[Governance Evidence] Preparing snapshot', {
            companyId: numericCompanyId,
            collectionTrigger,
            sourcePayloadRowCount: evidence.dashboardMetrics.totalRows,
            apiConnectedRowsKept: evidence.evidenceRows.length,
            manualRowsExcluded: evidence.omittedRecordCount,
            collectionStatus: evidence.collectionStatus,
            incompleteReason: evidence.incompleteReason
        });
        const connection = typeof pool.getConnection === 'function' ? await pool.getConnection() : pool;
        const ownsConnection = connection !== pool;
        let snapshotId = null;
        try {
            if (typeof connection.beginTransaction === 'function') await connection.beginTransaction();
            await assertCollectionOwner(connection, companyId);
            const metrics = evidence.dashboardMetrics;
            const [snapshotResult] = await connection.query(
                `INSERT INTO StackCTRLGovernanceEvidenceSnapshots
                 (CompanyID, TenantKey, CollectionTrigger, SourceEndpoint, CollectionStatus, IsComplete,
                  CollectedAt, SourceFetchedAt, EvidenceRecordCount, ExpectedRecordCount, OmittedRecordCount,
                  CompletenessPercent, TotalRows, ApiConnectedRows, ManualRowsExcluded, AttentionRequiredRows,
                  ConnectedRows, GovernanceScore, RecommendationsCount, StackCTRLRiskScore, StackCTRLHealthScore,
                  DashboardMetricsJson, SourceAuditJson, EvidenceSha256, IncompleteReason, ErrorMessage)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    numericCompanyId, tenantKey, collectionTrigger, sourceEndpoint,
                    evidence.collectionStatus, evidence.isComplete ? 1 : 0,
                    mysqlDateTime(collectedAt), mysqlDateTime(sourceFetchedAt),
                    evidence.evidenceRows.length, evidence.expectedRecordCount, evidence.omittedRecordCount, evidence.completenessPercent,
                    metrics.totalRows, metrics.apiConnectedRows, metrics.manualRowsExcluded, metrics.attentionRequiredRows,
                    metrics.connectedRows, metrics.governanceScore ?? 0, metrics.recommendationsCount,
                    evidence.stackctrlRiskScore, evidence.stackctrlHealthScore, JSON.stringify(metrics),
                    JSON.stringify({
                        source: 'stackctrl_processed_governance_dashboard',
                        tenantId: payload?.sourceAudit?.sourceTenantId || payload?.sourceTenantId || null,
                        collectionTrigger,
                        sourceEndpoint,
                        sourceAudit: payload?.sourceAudit || null,
                        sourcePayloadRowCount: metrics.totalRows,
                        apiConnectedRowsKept: metrics.apiConnectedRows,
                        manualRowsExcluded: evidence.omittedRecordCount,
                        collectionStatus: evidence.collectionStatus,
                        isComplete: evidence.isComplete,
                        incompleteReason: evidence.incompleteReason
                    }),
                    crypto.createHash('sha256').update(JSON.stringify({ rows: evidence.evidenceRows, dashboardMetrics: metrics })).digest('hex'),
                    evidence.incompleteReason,
                    evidence.incompleteReason
                ]
            );
            snapshotId = snapshotResult.insertId;
            for (const row of evidence.evidenceRows) {
                await connection.query(
                    `INSERT INTO StackCTRLGovernanceEvidence
                     (SnapshotID, CompanyID, TenantKey, EvidenceKind, SourceID, Title, Area, Status, ProcessedEvidenceJson, CollectedAt)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                    [snapshotId, numericCompanyId, tenantKey, row.kind, row.sourceId, row.title, row.area, row.status, JSON.stringify(row.processed), mysqlDateTime(collectedAt)]
                );
            }
            await assertCollectionOwner(connection, companyId);
            if (typeof connection.commit === 'function') await connection.commit();
        } catch (error) {
            if (typeof connection.rollback === 'function') await connection.rollback();
            throw error;
        } finally {
            if (ownsConnection && typeof connection.release === 'function') connection.release();
        }
        logger.log('[Governance Evidence] Snapshot stored', {
            snapshotId,
            companyId: numericCompanyId,
            sourcePayloadRowCount: evidence.dashboardMetrics.totalRows,
            apiConnectedRowsKept: evidence.evidenceRows.length,
            manualRowsExcluded: evidence.omittedRecordCount,
            collectionStatus: evidence.collectionStatus,
            isComplete: evidence.isComplete,
            errorMessage: evidence.incompleteReason
        });
        return { snapshotId, companyId: numericCompanyId, collectedAt: collectedAt.toISOString(), recordCount: evidence.evidenceRows.length, omittedRecordCount: evidence.omittedRecordCount, isComplete: evidence.isComplete, collectionStatus: evidence.collectionStatus, errorMessage: evidence.incompleteReason, dashboardMetrics: evidence.dashboardMetrics };
    }
    async function recordCollectionFailure({ companyId, tenantKey = 'sunbird', collectionTrigger = 'scheduled_daily', sourceEndpoint, error } = {}) {
        const [result] = await pool.query(
            `INSERT INTO StackCTRLGovernanceEvidenceSnapshots
             (CompanyID, TenantKey, CollectionTrigger, SourceEndpoint, CollectionStatus, IsComplete, CollectedAt,
              EvidenceRecordCount, ExpectedRecordCount, OmittedRecordCount, CompletenessPercent, DashboardMetricsJson, SourceAuditJson, IncompleteReason, ErrorMessage)
             VALUES (?, ?, ?, ?, 'failed', 0, ?, 0, 0, 0, 0, ?, ?, ?, ?)`,
            [Number(companyId), tenantKey, collectionTrigger, sourceEndpoint || 'Microsoft Graph processed by StackCTRL Governance', mysqlDateTime(now()), JSON.stringify({}), JSON.stringify({ sourcePayloadRowCount: 0, apiConnectedRowsKept: 0, manualRowsExcluded: 0, collectionStatus: 'failed', isComplete: false, incompleteReason: 'Governance evidence collection did not complete.', credentialSource: 'environment' }), 'Governance evidence collection did not complete.', String(error?.message || error).slice(0, 5000)]
        );
        logger.error('[Governance Evidence] Collection failure stored', { snapshotId: result.insertId, companyId: Number(companyId), collectionTrigger, errorMessage: String(error?.message || error) });
        return { snapshotId: result.insertId, companyId: Number(companyId), status: 'failed' };
    }
    return { ensureSchema, persistProcessedEvidence, recordCollectionFailure, deriveGovernanceEvidence };
}

module.exports = { GOVERNANCE_EVIDENCE_SCHEMA, createGovernanceEvidenceStore, deriveGovernanceEvidence };
