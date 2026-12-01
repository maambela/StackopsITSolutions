const MAX_EVIDENCE_AGE_MS = 24 * 60 * 60 * 1000;
const SNAPSHOT_CANDIDATE_LIMIT = 12;

function parseJson(value, fallback = null) {
    if (value && typeof value === 'object') return value;
    if (typeof value !== 'string' || !value.trim()) return fallback;
    try {
        return JSON.parse(value);
    } catch (_) {
        return fallback;
    }
}

function tenantMatches(snapshot, tenantId, tenantField) {
    const audit = parseJson(snapshot.SourceAuditJson, {});
    const sourceTenantId = audit?.[tenantField] || audit?.tenantId || audit?.sourceTenantId;
    return String(sourceTenantId || '').trim().toLowerCase() === String(tenantId || '').trim().toLowerCase();
}

function freshness(snapshot, now) {
    const audit = parseJson(snapshot.SourceAuditJson, {});
    const fetchedAt = audit?.dashboardFetchedAt || snapshot.SourceFetchedAt || snapshot.CollectedAt;
    const databaseTimestamp = typeof fetchedAt === 'string' && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?$/.test(fetchedAt)
        ? `${fetchedAt.replace(' ', 'T')}Z`
        : fetchedAt;
    const fetchedTime = new Date(databaseTimestamp).getTime();
    const ageMs = now - fetchedTime;
    if (!Number.isFinite(fetchedTime) || ageMs < 0 || ageMs > MAX_EVIDENCE_AGE_MS) return null;
    return { fetchedAt: new Date(fetchedTime).toISOString(), ageMs };
}

function hasCompleteReports(reports) {
    return ['oneDrive', 'sharePoint', 'exchange'].every(key => {
        const report = reports?.[key];
        return report === true || report?.available === true;
    });
}

function createDashboardCanonicalEvidenceReader({ pool, logger = console, now = () => Date.now() } = {}) {
    if (!pool?.query) throw new Error('Canonical dashboard evidence requires a database pool');

    async function readSource({
        companyId,
        sourceKey,
        snapshotTable,
        evidenceTable,
        tenantKey = 'sunbird',
        tenantId,
        tenantField = 'tenantId',
        statuses = ['complete']
    }) {
        const [snapshots] = await pool.query(
            `SELECT * FROM ${snapshotTable}
             WHERE CompanyID = ? AND TenantKey = ? AND IsComplete = 1
               AND CollectionStatus IN (${statuses.map(() => '?').join(', ')})
             ORDER BY CollectedAt DESC, ID DESC LIMIT ?`,
            [companyId, tenantKey, ...statuses, SNAPSHOT_CANDIDATE_LIMIT]
        );
        for (const snapshot of snapshots || []) {
            if (!tenantMatches(snapshot, tenantId, tenantField)) continue;
            const timing = freshness(snapshot, now());
            if (!timing) continue;

            const [rows] = await pool.query(
                `SELECT * FROM ${evidenceTable}
                 WHERE SnapshotID = ? AND CompanyID = ? AND TenantKey = ?
                 ORDER BY ID`,
                [snapshot.ID, companyId, tenantKey]
            );
            if (!Array.isArray(rows) ||
                rows.length !== Number(snapshot.EvidenceRecordCount) ||
                rows.length !== Number(snapshot.ExpectedRecordCount) ||
                Number(snapshot.OmittedRecordCount) !== 0) continue;
            const records = rows.map(row => parseJson(row.ProcessedEvidenceJson));
            if (records.some(record => !record || typeof record !== 'object' || Array.isArray(record))) continue;

            const sourceAudit = parseJson(snapshot.SourceAuditJson, {});
            const metrics = parseJson(snapshot.DashboardMetricsJson, {});
            return {
                records,
                rows,
                metrics,
                sourceAudit,
                provenance: {
                    sourceKey,
                    snapshotId: snapshot.ID,
                    collectedAt: snapshot.CollectedAt,
                    sourceFetchedAt: timing.fetchedAt,
                    sourceEndpoint: snapshot.SourceEndpoint || null,
                    collectionTrigger: snapshot.CollectionTrigger || null,
                    ageMs: timing.ageMs
                }
            };
        }
        return null;
    }

    async function load(companyId, tenantId) {
        if (!Number.isFinite(Number(companyId)) || Number(companyId) <= 0) {
            throw new Error('A valid companyId is required to read canonical dashboard evidence');
        }
        if (!String(tenantId || '').trim()) {
            throw new Error('An authorized Microsoft tenantId is required to read canonical dashboard evidence');
        }

        const loadOne = async (sourceKey, options) => {
            try {
                return await readSource({ sourceKey, tenantId, companyId: Number(companyId), ...options });
            } catch (error) {
                logger.warn(`[Canonical Evidence] ${sourceKey} could not be read; retaining bounded Graph fallback.`, {
                    companyId: Number(companyId),
                    error: error.message
                });
                return null;
            }
        };
        const [identitySnapshot, deviceSnapshot, applicationsSnapshot, emailSnapshot, backupSnapshot] = await Promise.all([
            loadOne('identity', {
                snapshotTable: 'StackCTRLIdentityEvidenceSnapshots',
                evidenceTable: 'StackCTRLIdentityUserEvidence'
            }),
            loadOne('devices', {
                snapshotTable: 'StackCTRLDeviceEvidenceSnapshots',
                evidenceTable: 'StackCTRLDeviceEvidence',
                statuses: ['complete', 'completed_with_warnings']
            }),
            loadOne('applications', {
                snapshotTable: 'StackCTRLApplicationsEvidenceSnapshots',
                evidenceTable: 'StackCTRLApplicationsEvidence'
            }),
            loadOne('email_security', {
                snapshotTable: 'StackCTRLEmailEvidenceSnapshots',
                evidenceTable: 'StackCTRLEmailEvidence',
                tenantField: 'sourceTenantId'
            }),
            loadOne('backup', {
                snapshotTable: 'StackCTRLBackupEvidenceSnapshots',
                evidenceTable: 'StackCTRLBackupEvidence'
            })
        ]);

        const identityUsers = identitySnapshot?.records || [];
        const workforceUsers = identityUsers.filter(user => user.isWorkforce === true || String(user.userType || '').toLowerCase() === 'member');
        const identityUserTypesKnown = identityUsers.every(user =>
            user.isWorkforce === true || user.isWorkforce === false ||
            ['member', 'guest'].includes(String(user.userType || '').toLowerCase())
        );
        const identity = identitySnapshot && identityUsers.length > 0
            ? {
                users: identityUsers,
                rolesComplete: identityUsers.every(user => user.rolesStatus === 'complete' && Array.isArray(user.roles)),
                mfaComplete: workforceUsers.length > 0 && identityUserTypesKnown && workforceUsers.every(user =>
                    typeof user.mfaEnabled === 'boolean' &&
                    user.mfaStatus === 'complete' &&
                    String(user.mfaSourceTenantId || '').trim().toLowerCase() === String(tenantId).trim().toLowerCase()
                ),
                provenance: identitySnapshot.provenance
            }
            : null;

        const applicationAudit = applicationsSnapshot?.sourceAudit || {};
        const applicationCoverage = applicationAudit.evidenceCompleteness || {};
        const applicationInventoryComplete = applicationCoverage.applicationInventory?.status === 'complete'
            && Number(applicationCoverage.applicationInventory.expectedCount) === applicationsSnapshot?.records.length;
        const applicationAssignmentsComplete = applicationCoverage.assignments?.status === 'complete'
            && Number(applicationCoverage.assignments.expectedApplications) === applicationsSnapshot?.records.length
            && Number(applicationCoverage.assignments.completedApplications) === applicationsSnapshot?.records.length;
        const applications = applicationsSnapshot && applicationsSnapshot.records.length > 0 &&
            applicationInventoryComplete && applicationAssignmentsComplete
            ? { records: applicationsSnapshot.records, provenance: applicationsSnapshot.provenance }
            : null;

        const emailAudit = emailSnapshot?.sourceAudit?.sourceAudit || emailSnapshot?.sourceAudit || {};
        const email = emailSnapshot && emailAudit.alertsComplete === true &&
            emailAudit.incidentsComplete === true &&
            emailAudit.mailActivityOk === true
            ? {
                alerts: emailSnapshot.rows.filter(row => row.EvidenceKind === 'alert')
                    .map(row => parseJson(row.ProcessedEvidenceJson)),
                incidents: emailSnapshot.rows.filter(row => row.EvidenceKind === 'incident')
                    .map(row => parseJson(row.ProcessedEvidenceJson)),
                provenance: emailSnapshot.provenance
            }
            : null;

        const backupAudit = backupSnapshot?.sourceAudit || {};
        const backup = backupSnapshot && hasCompleteReports(backupAudit.reports)
            ? { metrics: backupSnapshot.metrics, sourceAudit: backupAudit, provenance: backupSnapshot.provenance }
            : null;

        return {
            identity,
            devices: deviceSnapshot && deviceSnapshot.records.length > 0
                ? { records: deviceSnapshot.records, provenance: deviceSnapshot.provenance }
                : null,
            applications,
            email,
            backup
        };
    }

    return { load };
}

module.exports = {
    MAX_EVIDENCE_AGE_MS,
    createDashboardCanonicalEvidenceReader
};
