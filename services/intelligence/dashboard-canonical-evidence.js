const MAX_EVIDENCE_AGE_MS = 24 * 60 * 60 * 1000;
const SNAPSHOT_CANDIDATE_LIMIT = 12;
const SOURCE_FRESHNESS_MS = {
    identity: 60 * 60 * 1000,
    devices: 60 * 60 * 1000,
    email_security: 60 * 60 * 1000,
    security_alerts: 30 * 60 * 1000,
    applications: 6 * 60 * 60 * 1000,
    backup: 6 * 60 * 60 * 1000
};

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

function freshness(snapshot, now, freshnessMs) {
    const audit = parseJson(snapshot.SourceAuditJson, {});
    const fetchedAt = audit?.dashboardFetchedAt || snapshot.SourceFetchedAt || snapshot.CollectedAt;
    const databaseTimestamp = typeof fetchedAt === 'string' && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?$/.test(fetchedAt)
        ? `${fetchedAt.replace(' ', 'T')}Z`
        : fetchedAt;
    const fetchedTime = new Date(databaseTimestamp).getTime();
    const ageMs = now - fetchedTime;
    if (!Number.isFinite(fetchedTime) || ageMs < 0) return null;
    return {
        fetchedAt: new Date(fetchedTime).toISOString(),
        ageMs,
        status: ageMs <= freshnessMs ? 'fresh' : 'stale'
    };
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
        statuses = ['complete'],
        includeIncomplete = false
    }) {
        const [snapshots] = await pool.query(
            `SELECT * FROM ${snapshotTable}
             WHERE CompanyID = ? AND TenantKey = ? ${includeIncomplete ? '' : 'AND IsComplete = 1'}
               AND CollectionStatus IN (${statuses.map(() => '?').join(', ')})
             ORDER BY CollectedAt DESC, ID DESC LIMIT ?`,
            [companyId, tenantKey, ...statuses, SNAPSHOT_CANDIDATE_LIMIT]
        );
        for (const snapshot of snapshots || []) {
            if (!tenantMatches(snapshot, tenantId, tenantField)) continue;
            const timing = freshness(snapshot, now(), SOURCE_FRESHNESS_MS[sourceKey] || MAX_EVIDENCE_AGE_MS);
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
                    freshnessStatus: timing.status,
                    sourceEndpoint: snapshot.SourceEndpoint || null,
                    collectionTrigger: snapshot.CollectionTrigger || null,
                    ageMs: timing.ageMs,
                    isComplete: Boolean(Number(snapshot.IsComplete)),
                    expectedRecordCount: Number(snapshot.ExpectedRecordCount)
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
                logger.warn(`[Canonical Evidence] ${sourceKey} evidence could not be read.`, {
                    companyId: Number(companyId),
                    error: error.message
                });
                return null;
            }
        };
        const [identitySnapshot, deviceSnapshot, applicationsSnapshot, emailSnapshot, backupSnapshot, securitySnapshot] = await Promise.all([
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
                tenantField: 'sourceTenantId',
                statuses: ['complete', 'incomplete'],
                includeIncomplete: true
            }),
            loadOne('backup', {
                snapshotTable: 'StackCTRLBackupEvidenceSnapshots',
                evidenceTable: 'StackCTRLBackupEvidence'
            }),
            loadOne('security_alerts', {
                snapshotTable: 'StackCTRLSecurityEvidenceSnapshots',
                evidenceTable: 'StackCTRLSecurityEvidence',
                statuses: ['complete', 'completed_with_warnings']
            })
        ]);

        const identityUsers = identitySnapshot?.records || [];
        const workforceUsers = identityUsers.filter(user => user.isWorkforce === true || String(user.userType || '').toLowerCase() === 'member');
        const identityUserTypesKnown = identityUsers.every(user =>
            user.isWorkforce === true || user.isWorkforce === false ||
            ['member', 'guest'].includes(String(user.userType || '').toLowerCase())
        );
        const identityVerifiedEmpty = identitySnapshot &&
            identityUsers.length === 0 &&
            Number(identitySnapshot.provenance.expectedRecordCount) === 0;
        const identity = identitySnapshot && (identityUsers.length > 0 || identityVerifiedEmpty)
            ? {
                users: identityUsers,
                inventoryComplete: true,
                rolesComplete: identityUsers.length
                    ? identityUsers.every(user => user.rolesStatus === 'complete' && Array.isArray(user.roles))
                    : identityVerifiedEmpty,
                roleAssignments: identityUsers.flatMap(user => (user.roles || []).map(role => ({
                    principalId: user.id,
                    roleName: typeof role === 'string' ? role : role?.name || role?.roleName || ''
                })).filter(assignment => assignment.principalId && assignment.roleName)),
                mfaComplete: workforceUsers.length > 0 && identityUserTypesKnown && workforceUsers.every(user =>
                    typeof user.mfaEnabled === 'boolean' &&
                    user.mfaStatus === 'complete' &&
                    String(user.mfaSourceTenantId || '').trim().toLowerCase() === String(tenantId).trim().toLowerCase()
                ),
                provenance: identitySnapshot.provenance,
                freshnessStatus: identitySnapshot.provenance.freshnessStatus
            }
            : null;

        const applicationAudit = applicationsSnapshot?.sourceAudit || {};
        const applicationCoverage = applicationAudit.evidenceCompleteness || {};
        const applicationInventoryComplete = applicationCoverage.applicationInventory?.status === 'complete'
            && Number(applicationCoverage.applicationInventory.expectedCount) === applicationsSnapshot?.records.length;
        const applicationAssignmentsComplete = applicationCoverage.assignments?.status === 'complete'
            && Number(applicationCoverage.assignments.expectedApplications) === applicationsSnapshot?.records.length
            && Number(applicationCoverage.assignments.completedApplications) === applicationsSnapshot?.records.length;
        const applications = applicationsSnapshot &&
            applicationInventoryComplete && applicationAssignmentsComplete
            ? {
                records: applicationsSnapshot.records,
                inventoryComplete: true,
                assignmentsComplete: true,
                provenance: applicationsSnapshot.provenance,
                freshnessStatus: applicationsSnapshot.provenance.freshnessStatus
            }
            : null;

        const emailAudit = emailSnapshot?.sourceAudit?.sourceAudit || emailSnapshot?.sourceAudit || {};
        const alerts = emailSnapshot?.rows.filter(row => row.EvidenceKind === 'alert')
            .map(row => parseJson(row.ProcessedEvidenceJson)) || [];
        const incidents = emailSnapshot?.rows.filter(row => row.EvidenceKind === 'incident')
            .map(row => parseJson(row.ProcessedEvidenceJson)) || [];
        const email = emailSnapshot && (emailAudit.alertsComplete === true || emailAudit.incidentsComplete === true)
            ? {
                alerts: emailAudit.alertsComplete === true ? alerts : null,
                incidents: emailAudit.incidentsComplete === true ? incidents : null,
                alertsComplete: emailAudit.alertsComplete === true,
                incidentsComplete: emailAudit.incidentsComplete === true,
                mailActivityComplete: emailAudit.mailActivityOk === true,
                provenance: emailSnapshot.provenance,
                freshnessStatus: emailSnapshot.provenance.freshnessStatus
            }
            : null;

        const backupAudit = backupSnapshot?.sourceAudit || {};
        const backup = backupSnapshot && hasCompleteReports(backupAudit.reports)
            ? {
                metrics: backupSnapshot.metrics,
                sourceAudit: backupAudit,
                provenance: backupSnapshot.provenance,
                freshnessStatus: backupSnapshot.provenance.freshnessStatus
            }
            : null;

        const policyCount = deviceSnapshot?.sourceAudit?.policyCount;
        const policyCountAvailable = policyCount !== null && policyCount !== undefined &&
            Number.isFinite(Number(policyCount));
        const security = securitySnapshot
            ? {
                records: securitySnapshot.records,
                alerts: securitySnapshot.rows.filter(row => row.EvidenceKind === 'alert')
                    .map(row => parseJson(row.ProcessedEvidenceJson)),
                incidents: securitySnapshot.rows.filter(row => row.EvidenceKind === 'incident')
                    .map(row => parseJson(row.ProcessedEvidenceJson)),
                sourceAudit: securitySnapshot.sourceAudit,
                provenance: securitySnapshot.provenance,
                freshnessStatus: securitySnapshot.provenance.freshnessStatus
            }
            : null;

        return {
            identity,
            devices: deviceSnapshot
                ? {
                    records: deviceSnapshot.records,
                    inventoryComplete: true,
                    policyCount: policyCountAvailable ? Number(policyCount) : null,
                    policyPreview: Array.isArray(deviceSnapshot.sourceAudit.policies)
                        ? deviceSnapshot.sourceAudit.policies
                        : [],
                    provenance: deviceSnapshot.provenance,
                    freshnessStatus: deviceSnapshot.provenance.freshnessStatus
                }
                : null,
            applications,
            email,
            backup,
            security
        };
    }

    return { load };
}

module.exports = {
    MAX_EVIDENCE_AGE_MS,
    createDashboardCanonicalEvidenceReader
};
