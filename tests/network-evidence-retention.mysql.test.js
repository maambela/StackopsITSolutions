const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const test = require('node:test');
const mysql = require('mysql2/promise');
const { NETWORK_EVIDENCE_SCHEMA, createNetworkEvidenceStore } = require('../services/intelligence/network-evidence-store');
const { planCompany1Retention, applyCompany1Retention } = require('../services/intelligence/network-evidence-retention');
const { createStackCTRLIntelligenceScheduler } = require('../services/intelligence/scheduler');

test('Company 1 cleanup preserves dependencies and removes only a reviewed, bounded batch on MySQL 8.4.7', {
    skip: process.env.STACKCTRL_ISOLATED_MYSQL_TEST !== '1'
}, async t => {
    const options = { host: '127.0.0.1', port: 13387, user: 'root', password: '', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const database = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    let pool, created;
    try {
        const [[instance]] = await admin.query('SELECT VERSION() AS version, @@datadir AS datadir');
        assert.equal(instance.version, '8.4.7');
        assert.match(instance.datadir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        pool = mysql.createPool({ ...options, database });
        for (const sql of NETWORK_EVIDENCE_SCHEMA) await pool.query(sql);
        await pool.query('CREATE TABLE StackCTRLTenantEvidenceSnapshots (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME, ContextJson JSON, EvidenceJson JSON, MetricsJson JSON, SourceFreshnessJson JSON)');
        await pool.query('CREATE TABLE StackCTRLTenantAIOutputs (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME)');
        await pool.query('CREATE TABLE SunbirdReports (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME, Payload LONGTEXT)');
        await pool.query('CREATE TABLE StackCTRLIntelligenceScheduleRuns (ID BIGINT PRIMARY KEY, CompanyID BIGINT, ScheduleID BIGINT, ScheduleKey VARCHAR(50), RunType VARCHAR(50), TriggerType VARCHAR(50), Status VARCHAR(50), SnapshotID BIGINT, IntelligenceRunID BIGINT, ErrorMessage TEXT, StartedAt DATETIME, CompletedAt DATETIME, CreatedAt DATETIME, CollectionSummaryJson JSON, HistoricalContextJson JSON)');
        await pool.query("INSERT INTO StackCTRLTenantEvidenceSnapshots VALUES (1, 1, '2020-01-01', JSON_OBJECT('kept', 1), NULL, NULL, NULL)");
        await pool.query("INSERT INTO SunbirdReports VALUES (1, 1, '2020-01-01', 'saved report')");
        const summary = JSON.stringify({ context: 'x'.repeat(1_000_000) });
        await pool.query("INSERT INTO StackCTRLIntelligenceScheduleRuns (ID, CompanyID, RunType, Status, StartedAt, CollectionSummaryJson) VALUES (1, 1, 'collection', 'failed', '2020-01-01', ?), (2, 1, 'graph_collection_claim', 'claimed', '2020-01-01', NULL)", [summary]);
        const scheduler = createStackCTRLIntelligenceScheduler({ pool, intelligenceService: {} });
        const oldStatus = await scheduler.getSchedulerStatus(1);
        const leanStatus = await scheduler.getSchedulerStatus(1, { includePayloads: false });
        assert.equal(oldStatus.recentRuns[0].CollectionSummaryJson.context.length, 1_000_000);
        assert.equal(leanStatus.recentRuns[0].CollectionSummaryJson, undefined);
        assert.equal(leanStatus.failedRuns[0].ID, oldStatus.failedRuns[0].ID);
        const avoided = Buffer.byteLength(JSON.stringify(oldStatus)) - Buffer.byteLength(JSON.stringify(leanStatus));
        assert.ok(avoided >= 2_000_000);
        t.diagnostic('Metadata-only status avoided ' + avoided + ' response bytes on one 1 MB failed run.');

        const store = createNetworkEvidenceStore({ pool, now: () => new Date('2020-01-01T00:00:00Z'), logger: { log() {} } });
        const failed = async (companyId = 1) => (await store.recordCollectionFailure({ companyId, error: 'x'.repeat(4000) })).snapshotId;
        const ids = [];
        for (let i = 0; i < 28; i++) ids.push(await failed());
        const other = await failed(25);
        const complete = await store.persistProcessedEvidence({ companyId: 1, payload: {
            success: true, overview: { identityProviders: 0 }, apps: [{ id: 'kept', name: 'Kept' }]
        } });
        await pool.query("UPDATE StackCTRLNetworkEvidenceSnapshots SET SourceAuditJson = JSON_SET(SourceAuditJson, '$.recordSourceSnapshotId', ?) WHERE ID = ?", [ids[0], complete.snapshotId]);
        await pool.query("INSERT INTO StackCTRLNetworkEvidence (SnapshotID, CompanyID, TenantKey, EvidenceKind, Name, ProcessedEvidenceJson, CollectedAt) VALUES (?, 1, 'sunbird', 'access_app', 'Kept', JSON_OBJECT(), '2020-01-01')", [ids[1]]);
        const plan = await planCompany1Retention(pool, { before: '2025-01-01' });
        assert.equal(plan.rows.length, 25);
        assert.equal(plan.approval.snapshotIds.length, 23);
        assert.equal(plan.rows[0].status, 'protected_dependency');
        assert.equal(plan.rows[1].status, 'protected_dependency');
        assert.equal(plan.nextAfterId, ids[24]);
        assert.ok(plan.eligibleLogicalPayloadBytes > 92_000);
        assert.equal(plan.largeTableSamples.SunbirdReports.rows[0].ID, 1);
        assert.equal(plan.largeTableSamples.StackCTRLIntelligenceScheduleRuns.rows.length, 1);
        const [[before]] = await pool.query('SELECT COUNT(*) AS n FROM StackCTRLNetworkEvidenceSnapshots');
        assert.equal(before.n, 30, 'dry run leaves every row in place');
        const blocker = await pool.getConnection();
        try {
            await blocker.beginTransaction();
            await blocker.query('SELECT ID FROM StackCTRLNetworkEvidenceSnapshots WHERE ID = ? FOR UPDATE', [ids[2]]);
            await assert.rejects(applyCompany1Retention(pool, plan.approval), { code: 'ER_LOCK_NOWAIT' });
        } finally {
            await blocker.rollback();
            blocker.release();
        }
        await assert.rejects(applyCompany1Retention(pool, { ...plan.approval, snapshotIds: [complete.snapshotId] }), /batch changed/);
        await assert.rejects(applyCompany1Retention(pool, { ...plan.approval, snapshotIds: [ids[0]] }), /evidence or a reference/);
        await assert.rejects(applyCompany1Retention(pool, { ...plan.approval, snapshotIds: [other] }), /batch changed/);
        await pool.query('CREATE TABLE ExternalDependency (ID BIGINT UNSIGNED, FOREIGN KEY (ID) REFERENCES StackCTRLNetworkEvidenceSnapshots(ID) ON DELETE CASCADE)');
        await assert.rejects(applyCompany1Retention(pool, plan.approval), /foreign key/i);
        await pool.query('DROP TABLE ExternalDependency');
        await pool.query('CREATE TRIGGER unexpected_delete BEFORE DELETE ON StackCTRLNetworkEvidenceSnapshots FOR EACH ROW SET @fixture_deleted = OLD.ID');
        await assert.rejects(applyCompany1Retention(pool, plan.approval), /DELETE trigger/);
        await pool.query('DROP TRIGGER unexpected_delete');
        assert.equal((await applyCompany1Retention(pool, plan.approval)).deletedHeaders, 23);
        const [kept] = await pool.query('SELECT ID FROM StackCTRLNetworkEvidenceSnapshots ORDER BY ID');
        assert.deepEqual(kept.map(row => row.ID), [ids[0], ids[1], ...ids.slice(25), other, complete.snapshotId]);
        const [[largest]] = await pool.query('SELECT (SELECT COUNT(*) FROM StackCTRLIntelligenceScheduleRuns) AS runs, (SELECT COUNT(*) FROM StackCTRLTenantEvidenceSnapshots) AS snapshots, (SELECT COUNT(*) FROM SunbirdReports) AS reports');
        assert.deepEqual(largest, { runs: 2, snapshots: 1, reports: 1 });
        t.diagnostic('Approved cleanup removed 23 isolated failed headers containing about ' + plan.eligibleLogicalPayloadBytes + ' logical payload bytes.');
    } finally {
        try {
            await pool?.end();
            if (created) await admin.query('DROP DATABASE ??', [database]);
        } finally {
            await admin.end();
        }
    }
});
