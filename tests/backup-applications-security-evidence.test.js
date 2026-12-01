const { buildBackupDashboardPayload } = require('../services/intelligence/backup-dashboard-processor');
const { deriveBackupEvidence } = require('../services/intelligence/backup-evidence-store');
const { createBackupEvidenceStore } = require('../services/intelligence/backup-evidence-store');
const { buildApplicationsDashboardPayload } = require('../services/intelligence/applications-dashboard-processor');
const { createApplicationsEvidenceStore, deriveApplicationsEvidence } = require('../services/intelligence/applications-evidence-store');
const { buildSecurityDashboardPayload } = require('../services/intelligence/security-dashboard-processor');
const { deriveSecurityEvidence } = require('../services/intelligence/security-evidence-store');

const test = require('node:test');
const assert = require('node:assert/strict');

test('backup evidence metrics and row count align with dashboard model', () => {
    const payload = buildBackupDashboardPayload({
        payload: {
            success: true,
            sourceAudit: {
                complete: true,
                reports: {
                    oneDrive: { available: true },
                    sharePoint: { available: true },
                    exchange: { available: true }
                }
            },
            summary: { totalStorageGB: 120, oneDriveStorageGB: 40, sharePointStorageGB: 50, exchangeStorageGB: 30, activeUsersCount: 12, inactiveUsersCount: 3, servicesCovered: 3 },
            storage: {
                byService: { onedrive: 40, sharepoint: 50, exchange: 30 },
                users: [{ user: 'a@x.com', storage: 10 * 1024 ** 3, lastActivity: '2026-06-20' }],
                sites: [{ url: 'https://site', storage: 5 * 1024 ** 3, lastActivity: '2026-06-18' }],
                inactiveUsers: []
            }
        }
    });
    const evidence = deriveBackupEvidence(payload);
    assert.equal(evidence.dashboardMetrics.totalStorageGB, 120);
    assert.equal(evidence.dashboardMetrics.usageReportCoveragePercent, 100);
    assert.equal(evidence.dashboardMetrics.backupCoverageScore, null);
    assert.equal(evidence.evidenceRows.length, 2);
    assert.equal(evidence.isComplete, true);
});

test('applications evidence stores one row per application', () => {
    const payload = buildApplicationsDashboardPayload({
        payload: {
            success: true,
            applications: [
                { id: 'app-1', displayName: 'App One', isExternal: true, scopeCount: 12, roleCount: 4, userCount: 25 },
                { id: 'app-2', displayName: 'App Two', isExternal: false, scopeCount: 2, roleCount: 1, userCount: 5 }
            ],
            evidenceCompleteness: {
                applicationInventory: { status: 'complete', expectedCount: 2 },
                assignments: { status: 'complete', expectedApplications: 2, completedApplications: 2 }
            },
            userCount: 100,
            groupCount: 20
        }
    });
    const evidence = deriveApplicationsEvidence(payload);
    assert.equal(evidence.evidenceRows.length, 2);
    assert.equal(evidence.dashboardMetrics.totalApplications, 2);
    assert.equal(evidence.dashboardMetrics.applicationRecordsCollected, 2);
    assert.equal(evidence.dashboardMetrics.externalApplications, 1);
    assert.notEqual(evidence.dashboardMetrics.applicationGovernanceScore, null);
    assert.equal(evidence.isComplete, true);
});

test('Backup and Applications evidence snapshots persist their resolved tenant scope', async () => {
    const auditPayloads = [];
    const connection = {
        async beginTransaction() {},
        async commit() {},
        async rollback() {},
        release() {},
        async query(sql, parameters) {
            if (sql.includes('INSERT INTO StackCTRLBackupEvidenceSnapshots')
                || sql.includes('INSERT INTO StackCTRLApplicationsEvidenceSnapshots')) {
                    const auditIndex = sql.includes('StackCTRLBackupEvidenceSnapshots') ? 26 : 25;
                    auditPayloads.push(JSON.parse(parameters[auditIndex]));
                return [{ insertId: auditPayloads.length }, []];
            }
            return [{ affectedRows: 1 }, []];
        }
    };
    const pool = { query: async () => [[], []], getConnection: async () => connection };
    const backupStore = createBackupEvidenceStore({ pool, logger: { log() {} } });
    const applicationsStore = createApplicationsEvidenceStore({ pool, logger: { log() {} } });

    await backupStore.persistProcessedEvidence({
        companyId: 1,
        payload: {
            success: true,
            sourceTenantId: 'tenant-A',
            summary: { totalStorageGB: 1, servicesCovered: 3 },
            storage: { byService: { onedrive: 1, sharepoint: 0, exchange: 0 }, users: [], sites: [], inactiveUsers: [] }
        }
    });
    await applicationsStore.persistProcessedEvidence({
        companyId: 1,
        payload: { success: true, sourceTenantId: 'tenant-A', applications: [] }
    });

    assert.equal(auditPayloads.length, 2);
    assert.equal(auditPayloads[0].tenantId, 'tenant-A');
    assert.equal(auditPayloads[1].tenantId, 'tenant-A');
});

test('security evidence stores alerts, incidents, sign-ins, and indicators', () => {
    const payload = buildSecurityDashboardPayload({
        payload: {
            success: true,
            summary: { totalAlerts: 3, highSeverityAlerts: 1, activeIncidents: 1, threatIndicators: 2, usersUnderAttack: 1, securityScore: 72 },
            alerts: [{ id: 'a1', title: 'Alert', severity: 'high', status: 'newalert' }, { id: 'a2', title: 'Low', severity: 'low', status: 'resolved' }],
            incidents: [{ id: 'i1', displayName: 'Incident', severity: 'high', status: 'active' }],
            threats: [{ id: 't1', indicator: '1.1.1.1', severity: 'medium' }],
            signIns: { suspicious: [{ id: 's1', user: 'user@x.com', status: 'Failed' }] },
            recommendations: [{ priority: 'critical', title: 'Review alerts' }]
        }
    });
    const evidence = deriveSecurityEvidence(payload);
    assert.equal(evidence.evidenceRows.length, 5);
    assert.equal(evidence.dashboardMetrics.totalAlerts, 3);
    assert.equal(evidence.dashboardMetrics.highSeverityAlerts, 1);
    assert.equal(evidence.isComplete, true);
});

test('Security Alerts does not synthesize a score when the source provides none', () => {
    const payload = buildSecurityDashboardPayload({
        payload: {
            success: true,
            alerts: [{ id: 'a1', title: 'Alert', severity: 'high' }],
            incidents: [],
            threats: [],
            signIns: { suspicious: [] },
            summary: { totalAlerts: 1 }
        }
    });
    const evidence = deriveSecurityEvidence(payload);
    assert.equal(payload.summary.securityScore, null);
    assert.equal(evidence.dashboardMetrics.securityScore, null);

    const empty = buildSecurityDashboardPayload({
        payload: { success: true, alerts: [], incidents: [], threats: [], signIns: { suspicious: [] }, summary: {} }
    });
    assert.equal(empty.summary.securityScore, null);
});

test('partial Security Alerts collection preserves rows and exposes auditable omissions', () => {
    const evidence = deriveSecurityEvidence({
        success: true,
        collectionStatus: 'completed_with_warnings',
        warnings: ['Microsoft Graph incidents timed out; continuing with alerts and sign-ins.'],
        summary: { totalAlerts: 2, highSeverityAlerts: 1, activeIncidents: 0, threatIndicators: 1 },
        alerts: [{ id: 'a1', severity: 'high' }, { id: 'a2', severity: 'low' }],
        incidents: [],
        threats: [{ id: 't1', indicator: '1.1.1.1' }],
        signIns: { suspicious: [] },
        collection: {
            status: 'completed_with_warnings',
            sources: {
                alerts: { status: 'complete', recordsFetched: 2 },
                incidents: { status: 'timeout', recordsFetched: 0 },
                threatIndicators: { status: 'complete', recordsFetched: 1 },
                signIns: { status: 'complete', recordsFetched: 4, recordsPrepared: 0, recordsOmitted: 4, omissionReason: 'Only suspicious sign-ins are Security Alerts evidence.' }
            },
            accounting: { recordsFetched: 7, recordsPrepared: 3, recordsOmitted: 4 }
        }
    });

    assert.equal(evidence.evidenceRows.length, 3);
    assert.equal(evidence.collectionStatus, 'completed_with_warnings');
    assert.equal(evidence.expectedRecordCount, 7);
    assert.equal(evidence.omittedRecordCount, 4);
    assert.match(evidence.warnings.join(' '), /incidents timed out/i);
    assert.equal(evidence.isComplete, true);
    assert.equal(evidence.completenessPercent, 42.86);
    assert.equal(evidence.dashboardMetrics.securityScore, null);
});
