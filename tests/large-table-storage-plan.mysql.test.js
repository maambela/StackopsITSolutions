const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const test = require('node:test');
const { promisify } = require('node:util');
const mysql = require('mysql2/promise');
const { assessLargeTableStorage } = require('../services/intelligence/large-table-storage-plan');
const { NETWORK_EVIDENCE_SCHEMA } = require('../services/intelligence/network-evidence-store');
const { IDENTITY_EVIDENCE_SCHEMA } = require('../services/intelligence/identity-evidence-store');
const { SECURITY_EVIDENCE_SCHEMA } = require('../services/intelligence/security-evidence-store');

test('Company 1 storage inventory and lossless table compression round trip on MySQL 8.4.7', {
    skip: process.env.STACKCTRL_ISOLATED_MYSQL_TEST !== '1'
}, async t => {
    const options = { host: '127.0.0.1', port: 13387, user: 'root', password: '', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const database = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    const date = '2020-01-01';
    let db, created;
    try {
        const [[instance]] = await admin.query('SELECT VERSION() AS version, @@datadir AS datadir, @@max_allowed_packet AS packet');
        assert.equal(instance.version, '8.4.7');
        assert.equal(instance.packet, 33554432);
        assert.match(instance.datadir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        db = await mysql.createConnection({ ...options, database });
        for (const [parentSql, childSql] of [NETWORK_EVIDENCE_SCHEMA, IDENTITY_EVIDENCE_SCHEMA, SECURITY_EVIDENCE_SCHEMA]) {
            const parent = parentSql.match(/CREATE TABLE IF NOT EXISTS (\w+)/)[1];
            await db.query('CREATE TABLE ?? (ID BIGINT UNSIGNED PRIMARY KEY, CompanyID BIGINT, TenantKey VARCHAR(100), IsComplete TINYINT) ENGINE=InnoDB', [parent]);
            await db.query(childSql);
            await db.query('INSERT INTO ?? VALUES (1,1,\'sunbird\',1), (2,1,\'sunbird\',0), (3,25,\'foreign\',1)', [parent]);
        }
        await db.query('CREATE TABLE StackCTRLTenantEvidenceSnapshots (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME, ContextJson JSON, EvidenceJson JSON, MetricsJson JSON, SourceFreshnessJson JSON, KEY (CompanyID,CreatedAt)) ENGINE=InnoDB');
        await db.query('CREATE TABLE SunbirdReports (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME, IsCurrent TINYINT, PublishedAt DATETIME, EnterpriseRunID BIGINT, EnterpriseSnapshotID BIGINT, Payload LONGTEXT, KEY (CompanyID,CreatedAt)) ENGINE=InnoDB');
        await db.query('CREATE TABLE StackCTRLIntelligenceMetrics (ID BIGINT PRIMARY KEY, CompanyID BIGINT, SnapshotID BIGINT, PeriodEnd DATETIME, JsonValue JSON, TextValue TEXT, KEY (CompanyID,SnapshotID), FOREIGN KEY (SnapshotID) REFERENCES StackCTRLTenantEvidenceSnapshots(ID)) ENGINE=InnoDB');
        await db.query('CREATE TABLE StackCTRLIntelligenceScheduleRuns (ID BIGINT PRIMARY KEY, CompanyID BIGINT, StartedAt DATETIME, CompletedAt DATETIME, RunType VARCHAR(50), Status VARCHAR(50), SnapshotID BIGINT, IntelligenceRunID BIGINT, ParentRunID BIGINT, CollectionSummaryJson JSON, HistoricalContextJson JSON, RequestedOutputTypes JSON, ErrorMessage TEXT, KEY (CompanyID,StartedAt)) ENGINE=InnoDB');
        const payload = Array.from({ length: 720 }, (_, n) => ({
            id: createHash('sha256').update(String(n)).digest('hex'),
            user: 'synthetic-user-' + n, source: 'operational dashboard', team: 'Support ' + n % 9,
            outcome: 'audited – vérifié', counters: { knownUsers: n, score: n % 100, status: 'complete' },
            history: [{ outcome: 'allowed', risk: 'informational', description: 'Conditional policy reviewed and evidence preserved' }]
        }));
        const metrics = { total: payload.length, source: 'synthetic – stackctrl' };
        for (let id = 1; id <= 40; id++) {
            const companyId = id === 40 ? 25 : 1;
            const evidence = JSON.stringify(payload);
            const context = { evidence: payload, metrics, period: id, previous: payload.slice(0, 80) };
            await db.query('INSERT INTO StackCTRLTenantEvidenceSnapshots VALUES (?, ?, ?, ?, ?, ?, JSON_OBJECT())',
                [id, companyId, date, JSON.stringify(context), evidence, JSON.stringify(metrics)]);
            await db.query('INSERT INTO SunbirdReports VALUES (?, ?, ?, ?, ?, NULL, ?, ?)',
                [id, companyId, date, id === 39 ? 1 : 0, id === 39 ? date : null, id === 38 ? id : null, JSON.stringify({ context, evidence: payload })]);
            await db.query('INSERT INTO StackCTRLIntelligenceScheduleRuns VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, JSON_OBJECT(), JSON_ARRAY(), NULL)',
                [id, companyId, date, date, id === 39 ? 'graph_collection_claim' :
                    id === 38 ? 'manual_execution_claim' : 'manual_snapshot', 'complete', id, JSON.stringify({ context })]);
        }
        const groups = [
            ['StackCTRLNetworkEvidence', 'EvidenceKind,Name,ProcessedEvidenceJson', ['access_app', 'App', '?']],
            ['StackCTRLIdentityUserEvidence', 'Name, UserType, RiskLevel, AccountStatus, RolesJson, ProcessedEvidenceJson', ['User', 'Internal', 'safe', 'Active', '[]', '?']],
            ['StackCTRLSecurityEvidence', 'EvidenceKind,Title,ProcessedEvidenceJson', ['alert', 'Alert', '?']]
        ];
        for (const [name, columns, template] of groups) {
            const rows = payload.map((record, index) => [
                index === 719 ? 3 : index > 705 ? 2 : 1, index === 718 ? 25 : 1,
                'sunbird', date, ...template.map(value => value === '?' ? JSON.stringify({ ...record, permissions: payload.slice(0, 5) }) : value)
            ]);
            await db.query('INSERT INTO ?? (SnapshotID, CompanyID, TenantKey, CollectedAt, ' + columns + ') VALUES ?', [name, rows]);
        }
        const metricRows = payload.map((record, index) => [
            index + 1, 1, 1, date, JSON.stringify({ ...record, history: payload.slice(0, 8) }), record.outcome
        ]);
        await db.query('INSERT INTO StackCTRLIntelligenceMetrics (ID,CompanyID,SnapshotID,PeriodEnd,JsonValue,TextValue) VALUES ?', [metricRows]);
        const digest = async (name, columns) => (await db.query(
            'SELECT ID, CompanyID, ' + columns.map(() => 'SHA2(CAST(?? AS BINARY), 256) AS ??').join(', ') +
            ' FROM ?? ORDER BY ID', [...columns.flatMap(column => [column, column]), name]
        ))[0];
        const largeColumns = {
            StackCTRLTenantEvidenceSnapshots: ['ContextJson', 'EvidenceJson', 'MetricsJson', 'SourceFreshnessJson'],
            StackCTRLNetworkEvidence: ['ProcessedEvidenceJson'], SunbirdReports: ['Payload'],
            StackCTRLIdentityUserEvidence: ['ProcessedEvidenceJson', 'RolesJson', 'RolesText'],
            StackCTRLIntelligenceMetrics: ['JsonValue', 'TextValue'], StackCTRLSecurityEvidence: ['ProcessedEvidenceJson'],
            StackCTRLIntelligenceScheduleRuns: ['CollectionSummaryJson', 'HistoricalContextJson', 'RequestedOutputTypes', 'ErrorMessage']
        };
        await db.query('CREATE PROCEDURE fixture_storage_consumer() SELECT ID FROM StackCTRLNetworkEvidence LIMIT 1');
        const { stdout } = await promisify(execFile)(process.execPath, [
            require.resolve('../scripts/stackctrl-retention.js'), '--assess-large-tables', '2025-01-01'
        ], {
            env: {
                ...process.env, DB_HOST: options.host, DB_PORT: String(options.port),
                DB_SOCKET_PATH: '', DB_USER: options.user, DB_PASSWORD: '', DB_NAME: database
            }
        });
        const plan = JSON.parse(stdout);
        assert.equal(plan.dryRun, true);
        assert.equal(plan.companyId, 1);
        assert.ok(plan.visibleNetworkEvidenceConsumers.some(row =>
            row.ObjectSchema === database && row.ObjectName === 'fixture_storage_consumer'));
        assert.ok(plan.foreignKeys.some(row => row.ParentTable.toLowerCase() === 'stackctrltenantevidencesnapshots'));
        assert.ok(plan.tables.StackCTRLTenantEvidenceSnapshots.rows.every(row => row.ID < 40 &&
            row.EvidenceJsonDuplicateBytes > 200000 && row.MetricsJsonDuplicateBytes > 0));
        assert.equal(plan.tables.StackCTRLIntelligenceScheduleRuns.rows[0].Retention, 'preserve_collector_lease');
        assert.equal(plan.tables.StackCTRLIntelligenceScheduleRuns.rows[1].Retention, 'preserve_manual_execution_claim');
        assert.ok(plan.tables.StackCTRLIntelligenceScheduleRuns.rows[1].ContextJsonDuplicateBytes > 200000);
        assert.equal(plan.tables.SunbirdReports.rows[0].Retention, 'preserve_published_or_current');
        assert.equal(plan.tables.SunbirdReports.rows[1].Retention, 'preserve_linked_report');
        assert.equal(plan.tables.StackCTRLNetworkEvidence.rows[0].Retention, 'hold_missing_or_foreign_parent');
        assert.equal(plan.tables.StackCTRLNetworkEvidence.rows[1].Retention, 'hold_incomplete_observation');
        assert.equal(plan.tables.StackCTRLIntelligenceMetrics.rows[0].Retention, 'preserve_snapshot_metrics');
        assert.ok(Object.values(plan.tables).every(table => table.sampleStatus === 'sampled' && table.rows.length === 8));
        const old = await assessLargeTableStorage(db, { before: '2025-01-01', windows: { StackCTRLNetworkEvidence: [1, 2] } });
        assert.deepEqual(old.tables.StackCTRLNetworkEvidence.rows.map(row => row.ID), [2, 1]);
        assert.ok(old.tables.StackCTRLNetworkEvidence.rows.every(row => row.Retention === 'preserve_complete_observation'));
        await assert.rejects(assessLargeTableStorage(db, { before: '2025-01-01', windows: { SunbirdReports: [2, 1] } }), /ascending/);
        const measurements = [];
        for (const [name, column] of Object.entries(largeColumns)) {
            const before = await digest(name, column);
            const original = plan.tables[name];
            assert.equal(original.compression.status, 'requires_rebuild_approval');
            await db.query(original.compression.applySql);
            assert.deepEqual(await digest(name, column), before);
            const [[compressed]] = await db.query(
                'SELECT ROW_FORMAT AS RowFormat, ALLOCATED_SIZE AS AllocatedBytes FROM information_schema.INNODB_TABLESPACES WHERE NAME = ?',
                [original.space.SpaceName]
            );
            assert.equal(compressed.RowFormat, 'Compressed');
            assert.ok(Number(compressed.AllocatedBytes) < Number(original.space.AllocatedBytes));
            measurements.push([name, original.space.AllocatedBytes, compressed.AllocatedBytes]);
        }
        t.diagnostic('Allocated file bytes before and after compression: ' + JSON.stringify(measurements));
        for (const [name, column] of Object.entries(largeColumns)) {
            const before = await digest(name, column);
            await db.query(plan.tables[name].compression.rollbackSql);
            assert.deepEqual(await digest(name, column), before);
        }
        const reverted = await assessLargeTableStorage(db, { before: '2025-01-01' });
        assert.ok(Object.values(reverted.tables).every(table => table.RowFormat === 'Dynamic'));
        assert.deepEqual(reverted.foreignKeys, plan.foreignKeys);
    } finally {
        try {
            await db?.end();
            if (created) await admin.query('DROP DATABASE ??', [database]);
        } finally {
            await admin.end();
        }
    }
});
