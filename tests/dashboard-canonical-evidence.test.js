const assert = require('node:assert/strict');
const test = require('node:test');
const { createDashboardCanonicalEvidenceReader, MAX_EVIDENCE_AGE_MS } = require('../services/intelligence/dashboard-canonical-evidence');

const NOW = Date.parse('2026-03-10T12:00:00.000Z');
const TENANT = 'tenant-a';

function fixtures(overrides = {}) {
    const snapshot = (id, audit, extra = {}) => ({
        ID: id,
        CompanyID: 25,
        TenantKey: 'sunbird',
        IsComplete: 1,
        CollectionStatus: 'complete',
        CollectedAt: '2026-03-10 11:30:00.000',
        SourceFetchedAt: '2026-03-10 11:30:00.000',
        EvidenceRecordCount: 1,
        ExpectedRecordCount: 1,
        OmittedRecordCount: 0,
        SourceAuditJson: audit,
        DashboardMetricsJson: {},
        ...extra
    });
    const row = (snapshotId, processed, extra = {}) => ({
        ID: snapshotId * 10,
        SnapshotID: snapshotId,
        CompanyID: 25,
        TenantKey: 'sunbird',
        ProcessedEvidenceJson: processed,
        ...extra
    });
    const data = {
        StackCTRLIdentityEvidenceSnapshots: [snapshot(1, { tenantId: TENANT })],
        StackCTRLIdentityUserEvidence: [row(1, {
            id: 'user-a',
            userType: 'Member',
            isWorkforce: true,
            roles: ['Global Administrator'],
            rolesStatus: 'complete',
            mfaEnabled: true,
            mfaStatus: 'complete',
            mfaSourceTenantId: TENANT
        })],
        StackCTRLDeviceEvidenceSnapshots: [snapshot(2, { tenantId: TENANT })],
        StackCTRLDeviceEvidence: [row(2, { id: 'device-a', complianceState: 'unknown', isEncrypted: null })],
        StackCTRLApplicationsEvidenceSnapshots: [snapshot(3, {
            tenantId: TENANT,
            evidenceCompleteness: {
                applicationInventory: { status: 'complete', expectedCount: 1 },
                assignments: { status: 'complete', expectedApplications: 1, completedApplications: 1 }
            }
        })],
        StackCTRLApplicationsEvidence: [row(3, { id: 'app-a', displayName: 'App A', scopeCount: 2, roleCount: 1 })],
        StackCTRLEmailEvidenceSnapshots: [snapshot(4, {
            sourceTenantId: TENANT,
            sourceAudit: { alertsComplete: true, incidentsComplete: true, mailActivityOk: true }
        }, { EvidenceRecordCount: 2, ExpectedRecordCount: 2 })],
        StackCTRLEmailEvidence: [
            row(4, { id: 'alert-a', severity: 'high' }, { EvidenceKind: 'alert' }),
            row(4, { id: 'incident-a', severity: 'medium' }, { EvidenceKind: 'incident' })
        ],
        StackCTRLBackupEvidenceSnapshots: [snapshot(5, {
            tenantId: TENANT,
            reports: {
                oneDrive: { available: true, sourceDate: '2026-03-09' },
                sharePoint: { available: true, sourceDate: '2026-03-09' },
                exchange: { available: true, sourceDate: '2026-03-09' }
            },
            reportSourceDates: { oneDrive: '2026-03-09', sharePoint: '2026-03-09', exchange: '2026-03-09' }
        }, { DashboardMetricsJson: { totalStorageGB: 12, activeUsersCount: 4 } })],
        StackCTRLBackupEvidence: [row(5, { user: 'user-a', storage: 12 }, { EvidenceKind: 'user' })]
    };
    return { ...data, ...overrides };
}

function createPool(data, { delay = false } = {}) {
    let active = 0;
    let peak = 0;
    const queries = [];
    return {
        queries,
        get peak() { return peak; },
        async query(sql, params) {
            queries.push({ sql, params });
            active++;
            peak = Math.max(peak, active);
            if (delay) await new Promise(resolve => setImmediate(resolve));
            const table = /FROM\s+([A-Za-z0-9_]+)/i.exec(sql)?.[1];
            active--;
            return [data[table] || []];
        }
    };
}

test('canonical evidence is reused only for complete, fresh snapshots matching company and authorized tenant', async () => {
    const pool = createPool(fixtures(), { delay: true });
    const reader = createDashboardCanonicalEvidenceReader({ pool, now: () => NOW });
    const evidence = await reader.load(25, TENANT);

    assert.equal(pool.peak, 6);
    assert.equal(evidence.identity.rolesComplete, true);
    assert.equal(evidence.identity.mfaComplete, true);
    assert.equal(evidence.devices.records[0].isEncrypted, null);
    assert.equal(evidence.applications.records[0].scopeCount, 2);
    assert.equal(evidence.email.alerts[0].id, 'alert-a');
    assert.equal(evidence.email.incidents[0].id, 'incident-a');
    assert.deepEqual(evidence.backup.sourceAudit.reportSourceDates, {
        oneDrive: '2026-03-09', sharePoint: '2026-03-09', exchange: '2026-03-09'
    });
    assert.equal(evidence.identity.provenance.sourceFetchedAt, '2026-03-10T11:30:00.000Z');
    assert.ok(pool.queries.every(({ sql, params }) => {
        if (sql.includes('StackCTRL') && /WHERE CompanyID/i.test(sql)) {
            return params[0] === 25 && params[1] === 'sunbird';
        }
        return params[1] === 25 && params[2] === 'sunbird';
    }));
});

test('tenant mismatch, incomplete assignments and missing rows are rejected while old verified evidence is marked stale', async () => {
    const data = fixtures();
    data.StackCTRLDeviceEvidenceSnapshots[0].SourceAuditJson.tenantId = 'tenant-b';
    data.StackCTRLApplicationsEvidenceSnapshots[0].SourceAuditJson.evidenceCompleteness.assignments.completedApplications = 0;
    data.StackCTRLEmailEvidenceSnapshots[0].SourceAuditJson.sourceTenantId = 'tenant-b';
    data.StackCTRLBackupEvidenceSnapshots[0].SourceFetchedAt = new Date(NOW - MAX_EVIDENCE_AGE_MS - 1).toISOString();
    data.StackCTRLIdentityUserEvidence = [];
    const evidence = await createDashboardCanonicalEvidenceReader({
        pool: createPool(data),
        now: () => NOW
    }).load(25, TENANT);

    assert.equal(evidence.identity, null);
    assert.equal(evidence.devices, null);
    assert.equal(evidence.applications, null);
    assert.equal(evidence.email, null);
    assert.equal(evidence.backup.freshnessStatus, 'stale');
});

test('email alert and incident completeness is independent of unavailable mail activity', async () => {
    const data = fixtures();
    Object.assign(data.StackCTRLEmailEvidenceSnapshots[0], {
        IsComplete: 0,
        CollectionStatus: 'incomplete',
        EvidenceRecordCount: 2,
        ExpectedRecordCount: 2,
        SourceAuditJson: {
            sourceTenantId: TENANT,
            sourceAudit: { alertsComplete: true, incidentsComplete: true, mailActivityOk: false }
        }
    });
    const evidence = await createDashboardCanonicalEvidenceReader({
        pool: createPool(data),
        now: () => NOW
    }).load(25, TENANT);

    assert.deepEqual(evidence.email.alerts.map(item => item.id), ['alert-a']);
    assert.deepEqual(evidence.email.incidents.map(item => item.id), ['incident-a']);
    assert.equal(evidence.email.alertsComplete, true);
    assert.equal(evidence.email.incidentsComplete, true);
    assert.equal(evidence.email.mailActivityComplete, false);
});

test('verified tenant-scoped Security evidence is reusable with its source audit and provenance', async () => {
    const data = fixtures({
        StackCTRLSecurityEvidenceSnapshots: [{
            ID: 6,
            CompanyID: 25,
            TenantKey: 'sunbird',
            IsComplete: 1,
            CollectionStatus: 'complete',
            CollectedAt: '2026-03-10 11:30:00.000',
            SourceFetchedAt: '2026-03-10 11:30:00.000',
            EvidenceRecordCount: 1,
            ExpectedRecordCount: 1,
            OmittedRecordCount: 0,
            SourceAuditJson: { tenantId: TENANT, requestId: 'security-source-1' },
            DashboardMetricsJson: {}
        }],
        StackCTRLSecurityEvidence: [{
            ID: 60,
            SnapshotID: 6,
            CompanyID: 25,
            TenantKey: 'sunbird',
            EvidenceKind: 'alert',
            ProcessedEvidenceJson: { id: 'security-alert-a' }
        }]
    });
    const evidence = await createDashboardCanonicalEvidenceReader({
        pool: createPool(data),
        now: () => NOW
    }).load(25, TENANT);

    assert.equal(evidence.security.alerts[0].id, 'security-alert-a');
    assert.equal(evidence.security.sourceAudit.requestId, 'security-source-1');
    assert.equal(evidence.security.provenance.snapshotId, 6);
});

test('verified empty inventories remain distinct from missing sources and policy previews stay bounded', async () => {
    const data = fixtures();
    for (const [snapshotTable, evidenceTable] of [
        ['StackCTRLIdentityEvidenceSnapshots', 'StackCTRLIdentityUserEvidence'],
        ['StackCTRLDeviceEvidenceSnapshots', 'StackCTRLDeviceEvidence'],
        ['StackCTRLApplicationsEvidenceSnapshots', 'StackCTRLApplicationsEvidence']
    ]) {
        Object.assign(data[snapshotTable][0], { EvidenceRecordCount: 0, ExpectedRecordCount: 0 });
        data[evidenceTable] = [];
    }
    data.StackCTRLApplicationsEvidenceSnapshots[0].SourceAuditJson = {
        tenantId: TENANT,
        evidenceCompleteness: {
            applicationInventory: { status: 'complete', expectedCount: 0 },
            assignments: { status: 'complete', expectedApplications: 0, completedApplications: 0 }
        }
    };
    data.StackCTRLDeviceEvidenceSnapshots[0].SourceAuditJson = {
        tenantId: TENANT,
        policyCount: 9,
        policies: [{ id: 'preview-1' }, { id: 'preview-2' }]
    };

    const evidence = await createDashboardCanonicalEvidenceReader({
        pool: createPool(data),
        now: () => NOW
    }).load(25, TENANT);

    assert.deepEqual(evidence.identity.users, []);
    assert.equal(evidence.identity.inventoryComplete, true);
    assert.equal(evidence.identity.rolesComplete, true);
    assert.deepEqual(evidence.devices.records, []);
    assert.equal(evidence.devices.inventoryComplete, true);
    assert.equal(evidence.devices.policyCount, 9);
    assert.equal(evidence.devices.policyPreview.length, 2);
    assert.deepEqual(evidence.applications.records, []);
    assert.equal(evidence.applications.inventoryComplete, true);
});

test('database read failures are logged and leave bounded fallback collection available', async () => {
    const warnings = [];
    const reader = createDashboardCanonicalEvidenceReader({
        pool: { async query() { throw new Error('database unavailable'); } },
        logger: { warn: (...args) => warnings.push(args) },
        now: () => NOW
    });
    const evidence = await reader.load(25, TENANT);
    assert.deepEqual(evidence, {
        identity: null, devices: null, applications: null, email: null, backup: null, security: null
    });
    assert.equal(warnings.length, 6);
});

test('reader rejects unscoped requests rather than guessing a tenant', async () => {
    const reader = createDashboardCanonicalEvidenceReader({ pool: createPool(fixtures()) });
    await assert.rejects(reader.load(25, ''), /authorized Microsoft tenantId/);
});
