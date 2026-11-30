const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const mysql = require('mysql2/promise');
const { readCatalog, rowQuery, quote } = require('../services/intelligence/company-archive-catalog');
const { sha, serialized, verifyGroup } = require('../services/intelligence/snapshot-cleanup-verification');
const { cleanupTables, roots, metrics, statuses, schedule } = require('../services/intelligence/company1-cleanup-dependencies');
const { manualScope, prepareManualCleanup, checkManualWriters, lockManualWriters, renderBatch, approval: manualApproval, freeze } =
    require('../services/intelligence/company1-manual-cleanup');

test('Company 1 manual cleanup workflow on disposable MySQL 8.4.7', {
    skip: process.env.STACKCTRL_ARCHIVE_ISOLATED_MYSQL_TEST !== '1',
    timeout: 90000
}, async () => {
    const prefix = randomUUID().replaceAll('-', '').slice(0, 12);
    const schema = 'stackctrl_test_' + prefix;
    const appUser = 'writer_' + prefix;
    const password = randomUUID();
    const base = { host: '127.0.0.1', port: 13387, user: 'root', charset: 'UTF8MB4_UNICODE_CI' };
    const admin = await mysql.createConnection(base);
    const [[identity]] = await admin.query('SELECT VERSION() AS version, @@datadir AS dir, @@server_uuid AS uuid,' +
        ' @@global.log_bin AS binaryLogging, @@max_allowed_packet AS packet,' +
        ' @@global.enforce_gtid_consistency AS enforceGtid, @@global.binlog_format AS binlogFormat');
    assert.equal(identity.version, '8.4.7');
    assert.match(identity.dir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
    assert.equal(identity.packet, 33554432);
    assert.equal(Number(identity.binaryLogging), 1);
    assert.equal(identity.binlogFormat, 'ROW');
    const connections = [];
    const open = async (user, pw) => {
        const db = await mysql.createConnection({ ...base, database: schema, user, password: pw });
        connections.push(db);
        await db.query("SET SESSION time_zone='+00:00'");
        return db;
    };
    try {
        await admin.query('CREATE DATABASE ' + quote(schema));
        const inspector = await open('root');
        const indexes = {
            StackCTRLIntelligenceRuns: 'idx_run_snapshot', StackCTRLEnterpriseReportRuns: 'ix_enterprise_runs_snapshot',
            StackCTRLCompactIntelligenceContexts: 'IX_CompactContext_SnapshotID', StackCTRLEnterpriseSynthesis: 'ix_enterprise_synthesis_snapshot',
            StackCTRLTenantAIOutputs: 'idx_ai_output_snapshot', StackCTRLTenantDomainIntelligence: 'ix_enterprise_domain_snapshot',
            StackCTRLEnterpriseIntelligenceItems: 'ix_enterprise_items_snapshot', StackCTRLTenantRiskRegister: 'idx_risk_snapshot',
            StackCTRLTenantRecommendations: 'idx_recommendation_snapshot', StackCTRLTenantTrendAnalysis: 'idx_trend_snapshot'
        };
        const special = {
            [roots]: 'TenantKey VARCHAR(30) NOT NULL, SnapshotType VARCHAR(20) NOT NULL, CreatedAt DATETIME NOT NULL,' +
                ' DataCompletenessScore INT DEFAULT 100, KEY idx_snapshots_company_created(CompanyID,CreatedAt,ID),' +
                ' KEY idx_snapshots_company_id(CompanyID,ID)',
            [metrics]: 'SnapshotID BIGINT UNSIGNED, SourceStatusID BIGINT UNSIGNED, MetricName VARCHAR(60), TextValue TEXT,' +
                ' NumericValue DECIMAL(20,5), JsonValue JSON, KEY idx_metric_snapshot(SnapshotID), KEY idx_metric_source_status(SourceStatusID)',
            [statuses]: 'SnapshotID BIGINT UNSIGNED, Status VARCHAR(30), IsExpected BOOL, KEY idx_source_status_snapshot(SnapshotID)',
            [schedule]: 'RunType VARCHAR(50) NOT NULL, SnapshotID BIGINT UNSIGNED, DeduplicationKey VARCHAR(255) UNIQUE,' +
                ' CollectionSummaryJson JSON, HistoricalContextJson JSON, RequestedOutputTypes JSON',
            StackCTRLIntelligenceHistoricalComparisons: 'CurrentSnapshotID BIGINT UNSIGNED, BaselineSnapshotID BIGINT UNSIGNED,' +
                ' UNIQUE KEY uq_historical_comparison(CompanyID,CurrentSnapshotID), KEY idx_historical_baseline(CompanyID,BaselineSnapshotID)',
            SunbirdReports: 'EnterpriseSnapshotID BIGINT UNSIGNED, Payload LONGTEXT'
        };
        for (const table of cleanupTables) {
            const shared = 'SnapshotID BIGINT UNSIGNED' + (indexes[table] ? ', KEY ' + quote(indexes[table]) + '(SnapshotID)' : '');
            await inspector.query('CREATE TABLE ' + quote(table) + ' (ID BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,' +
                ' CompanyID BIGINT NOT NULL, Body JSON, ' + (special[table] || shared) + ') ENGINE=InnoDB');
        }
        await inspector.query("INSERT INTO ?? (ID,CompanyID,TenantKey,SnapshotType,CreatedAt) VALUES ?", [roots,
            [...Array.from({ length: 3438 }, (_, i) => [i + 42, 1, 'tenant-a', 'daily', '2020-01-01 00:00:00']),
                [4000, 1, 'tenant-a', 'daily', '2026-11-01 00:00:00'], [4001, 1, 'tenant-a', 'daily', '2026-11-02 00:00:00'],
                [5000, 2, 'tenant-b', 'daily', '2026-11-02 00:00:00']]]);
        await inspector.query('INSERT INTO StackCTRLIntelligenceHistoricalComparisons (CompanyID,CurrentSnapshotID,BaselineSnapshotID) VALUES ?',
            [Array.from({ length: 346 }, (_, i) => [1, i + 3000, i + 3000])]);
        await inspector.query('INSERT INTO ?? (ID,CompanyID,SnapshotID,Status,IsExpected) VALUES ?', [statuses,
            [[1, 1, 42, 'available', 1], [2, 1, 43, 'available', 1], [3, 2, 5000, 'available', 1],
                [4, 1, 4000, 'available', 1], [5, 1, 4001, 'available', 1]]]);
        await inspector.query('INSERT INTO ?? (CompanyID,SnapshotID,SourceStatusID,MetricName) VALUES ?', [metrics,
            [[1, 42, 1, 'm'], [1, 43, 2, 'm'], [2, 5000, 3, 'm']]]);
        await inspector.query('INSERT INTO SunbirdReports (CompanyID,Payload) VALUES (2,?)', [JSON.stringify({ snapshotId: '44' })]);
        const { tables: definitions } = await readCatalog(inspector, [roots, metrics, statuses]);
        const plan = {
            version: 1, companyId: 1, cutoff: '2026-10-23 00:00:00', archiveSha256: 'a'.repeat(64),
            source: { schemaName: schema, serverUuid: identity.uuid }, definitions, groups: []
        };
        for (const snapshotId of ['42', '43', '44', '45', '46']) {
            const expected = {}, archived = {};
            for (const table of definitions) {
                const column = table.name === roots ? 'ID' : 'SnapshotID';
                const [rows] = await inspector.query(rowQuery(table, 'SELECT ' + table.columns.map(col => quote(col.name)).join(',') +
                    ' FROM ' + quote(table.name) + ' WHERE ' + column + '=? ORDER BY ID', [snapshotId]));
                const bytes = rows.map(serialized).join('');
                expected[table.name] = rows.length;
                archived[table.name] = { count: rows.length, serializedBytes: Buffer.byteLength(bytes), sha256: sha(bytes) };
            }
            const group = { snapshotId, expected, archived, holds: [] };
            await verifyGroup(inspector, plan, group);
            plan.groups.push(group);
        }
        await admin.query("CREATE USER ?@'localhost' IDENTIFIED BY ?", [appUser, password]);
        await admin.query("GRANT SELECT,INSERT,UPDATE,DELETE ON ??.* TO ?@'localhost'", [schema, appUser]);
        const app = await open(appUser, password);
        const writerAccounts = [{ user: appUser, host: 'localhost' }];
        await admin.query('SET GLOBAL enforce_gtid_consistency=ON');
        // Simulate the already completed pilot and one live row drifting from its archive.
        await inspector.query('DELETE FROM ?? WHERE SnapshotID=42', [metrics]);
        await inspector.query('DELETE FROM ?? WHERE SnapshotID=42', [statuses]);
        await inspector.query('DELETE FROM ?? WHERE ID=42', [roots]);
        await app.query("UPDATE ?? SET Body=JSON_OBJECT('drift',true) WHERE ID=46", [roots]);
        let writerRollback;
        const lockedWriters = await lockManualWriters(inspector, plan, writerAccounts, async sql => {
            assert.equal((await checkManualWriters(inspector, plan, writerAccounts)).grants[0].locked, 'N');
            writerRollback = sql;
        });
        assert.ok(writerRollback.includes(`ALTER USER '${appUser}'@'localhost' ACCOUNT UNLOCK;`));
        assert.equal(lockedWriters.grants[0].locked, 'Y');
        assert.equal(lockedWriters.fenced, false);
        assert.ok(lockedWriters.sessions.length);
        app.destroy();
        assert.equal((await checkManualWriters(inspector, plan, writerAccounts)).fenced, true);
        const epochName = 'sc_c1_window_' + randomUUID().replaceAll('-', '');
        const [[epochLock]] = await inspector.query('SELECT GET_LOCK(?,0) AS ok, CONNECTION_ID() AS id', [epochName]);
        assert.equal(epochLock.ok, 1);
        const epoch = { name: epochName, connectionId: epochLock.id };
        const manualReview = {
            fabricOwner: 'Fixture BI owner', sqlOwner: 'Fixture SQL owner', evidence: 'fixture review',
            fullRefreshReviewed: true, directSqlReviewed: true, writerAccounts, excludedSnapshotIds: ['45'],
            scopeHash: sha(serialized(manualScope(plan))), approval: manualApproval, writerFence: freeze
        };
        const manual = await prepareManualCleanup(inspector, plan, manualReview, () => {});
        assert.deepEqual(manual.eligible.map(row => row.snapshotId), ['43']);
        assert.ok(manual.held.some(row => row.snapshotId === '44' && row.reason === 'retained_live_reference'));
        assert.ok(manual.held.some(row => row.snapshotId === '45' && row.reason === 'external_reader'));
        assert.ok(manual.held.some(row => row.snapshotId === '46' && row.reason === 'archive_hash_mismatch'));
        const studioSql = renderBatch(plan, manual.batches[0], 1, writerAccounts, epoch);
        const studio = async (sql) => {
            const session = await mysql.createConnection({ ...base, database: schema, multipleStatements: true });
            try { return (await session.query(sql))[0]; } finally {
                await session.rollback().catch(() => {});
                session.destroy();
            }
        };
        const batchResult = result => result.find(item => Array.isArray(item) && item[0]?.GroupsChecked)?.[0];
        await admin.query("ALTER USER ?@'localhost' ACCOUNT UNLOCK", [appUser]);
        await assert.rejects(studio(studioSql), { code: 'ER_CHECK_CONSTRAINT_VIOLATED' });
        await admin.query("ALTER USER ?@'localhost' ACCOUNT LOCK", [appUser]);
        await admin.query("UPDATE ??.?? SET NumericValue=42 WHERE ID=2", [schema, metrics]);
        assert.equal(batchResult(await studio(studioSql)).GroupsHeld, '1');
        await admin.query("UPDATE ??.?? SET NumericValue=NULL WHERE ID=2", [schema, metrics]);
        const deleted = batchResult(await studio(studioSql));
        assert.equal(Number(deleted.GroupsDeleted), 1);
        assert.equal(deleted.SnapshotsDeleted, 1);
        assert.equal(deleted.MetricsDeleted, 1);
        assert.equal(deleted.SourceStatusesDeleted, 1);
        assert.equal(Number(batchResult(await studio(studioSql)).GroupsAlreadyAbsent), 1);
        assert.equal((await studio(studioSql + studioSql)).filter(item => Array.isArray(item) && item[0]?.GroupsChecked).length, 2);
        const resumedManual = await prepareManualCleanup(inspector, plan, manualReview, () => {});
        assert.equal(resumedManual.eligible.length, 0);
        assert.ok(resumedManual.held.some(row => row.snapshotId === '43' && row.reason === 'already_absent'));
        await inspector.query('SELECT RELEASE_LOCK(?)', [epochName]);
        await assert.rejects(studio(studioSql), { code: 'ER_CHECK_CONSTRAINT_VIOLATED' });
    } finally {
        for (const connection of connections) connection.destroy();
        await admin.query('DROP DATABASE IF EXISTS ' + quote(schema));
        await admin.query("DROP USER IF EXISTS ?@'localhost'", [appUser]);
        assert.match(identity.enforceGtid, /^(OFF|ON|WARN)$/);
        await admin.query('SET GLOBAL enforce_gtid_consistency=' + identity.enforceGtid);
        await admin.end();
    }
});
