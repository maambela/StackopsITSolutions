const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const test = require('node:test');
const mysql = require('mysql2/promise');
const { NETWORK_EVIDENCE_SCHEMA, createNetworkEvidenceStore } = require('../services/intelligence/network-evidence-store');
const { planCompany1Retention, applyCompany1Retention, planNetworkHistoryRetention } = require('../services/intelligence/network-evidence-retention');
const { claimKey } = require('../services/intelligence/graph-collection-ownership');
const { readFileSync } = require('node:fs');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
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
        await pool.query("INSERT INTO StackCTRLIntelligenceScheduleRuns (ID, CompanyID, RunType, Status, StartedAt, CollectionSummaryJson) VALUES (1, 1, 'collection', 'failed', '2020-01-01', ?), (2, 1, 'graph_collection_claim', 'claimed', '2020-01-01', NULL), (3, 1, 'manual_execution_claim', 'started', '2020-01-01', NULL)", [summary]);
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

test('Network history plans stay read-only and bounded on a 51 MiB MySQL 8.4.7 buffer pool', {
    skip: process.env.STACKCTRL_NETWORK_RETENTION_MYSQL_TEST !== '1',
    timeout: 240000
}, async t => {
    const base = { host: '127.0.0.1', port: 13389, user: 'root', timezone: 'Z' };
    const admin = await mysql.createConnection(base);
    const identifier = randomUUID().replaceAll('-', '');
    const database = 'stackctrl_test_' + identifier;
    const user = 'retention_' + identifier.slice(0, 15);
    const password = randomUUID();
    let created = false, accountCreated = false, fixture, reader;
    try {
        const [[settings]] = await admin.query(`SELECT VERSION() AS version, @@datadir AS datadir,
            @@innodb_buffer_pool_size AS bufferPool, @@binlog_cache_size AS binlogCache, @@max_allowed_packet AS packet,
            @@global.log_bin AS binlog`);
        assert.equal(settings.version, '8.4.7');
        assert.match(settings.datadir, /[\\/]stackctrl-mysql-test-bba9a56f447a4120ac06452ce23d337a[\\/]data[\\/]?$/i);
        assert.equal(settings.bufferPool, 51 * 1024 ** 2);
        assert.equal(settings.binlogCache, 1024 ** 2);
        assert.equal(settings.packet, 32 * 1024 ** 2);
        assert.equal(settings.binlog, 1);
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        fixture = await mysql.createConnection({ ...base, database });
        for (const sql of NETWORK_EVIDENCE_SCHEMA) await fixture.query(sql);
        for (const sql of readFileSync(require.resolve('../sql/stackctrl-intelligence-schedules.sql'), 'utf8').split(';')) {
            if (sql.trim()) await fixture.query(sql);
        }
        await fixture.query('CREATE TABLE StackCTRLIntelligenceSourceStatus (ID BIGINT UNSIGNED PRIMARY KEY, CompanyID BIGINT, SourceKey VARCHAR(80), RawReferenceJson JSON) ENGINE=InnoDB');
        await fixture.query('CREATE TABLE FixtureNumbers (n INT PRIMARY KEY) ENGINE=InnoDB');
        await fixture.query('INSERT INTO FixtureNumbers VALUES ?', [Array.from({ length: 16973 }, (_, i) => [i + 1])]);

        const a = 'a'.repeat(64);
        const b = 'b'.repeat(64);
        const hash = 'f'.repeat(64);
        const old = '2020-01-01 00:00:00.000';
        const fresh = '2025-01-01 00:00:00.000';
        const observations = [
            [1, 1, 'alpha', a, 2973], [2, 1, 'alpha', a, 16973], [3, 1, 'alpha', a, 2973],
            [4, 1, 'alpha', a, 1], [5, 1, 'alpha', a, 1], [6, 1, 'alpha', b, 1],
            [7, 1, 'beta', a, 1], [8, 1, 'alpha', a, 2973, fresh, 3],
            [9, 2, 'alpha', a, 1, fresh], [10, 1, 'alpha', null, 1],
            [11, 1, 'alpha', a, 2], [12, 1, 'alpha', a, 1], [13, 1, 'alpha', a, 1],
            [4014, 2, 'unrelated', b, 1, fresh, 13], [15, 1, 'alpha', a, 2973, old, 3],
            [16, 1, 'alpha', a, 1, old, 9], [17, 1, 'alpha', a, 1, old, undefined, 0], [18, 3, 'alpha', a, 1],
            ...Array.from({ length: 96 }, (_, i) => [100 + i, 1 + (i % 2), 'alpha', a, i === 0 ? 16973 : 2973, fresh]),
            ...Array.from({ length: 300 }, (_, i) => [1000 + i, 2, 'alpha', a, 0, fresh])
        ];
        let evidenceCount = 0, maximumId = 0;
        const fixturePayload = JSON.stringify({ details: 'x'.repeat(420) });
        for (const [id, company, tenant, account, count, collectedAt = old, source, complete = 1] of observations) {
            const audit = { accountScope: account, recordSourceSnapshotId: source };
            await fixture.query(`INSERT INTO StackCTRLNetworkEvidenceSnapshots
                (ID,CompanyID,TenantKey,CollectionTrigger,SourceEndpoint,CollectionStatus,IsComplete,CollectedAt,
                EvidenceRecordCount,ServiceCoverageJson,AccessActivityJson,DashboardMetricsJson,SourceAuditJson,EvidenceSha256)
                VALUES (?,?,?,'fixture','local',?,?,?,?,'{}','{}','{}',?,?)`,
            [id, company, tenant, complete ? 'complete' : 'collecting', complete, collectedAt, count, JSON.stringify(audit), hash]);
            const physical = source ? 0 : id === 11 ? 1 : count;
            if (!physical) continue;
            const [result] = await fixture.query(`INSERT INTO StackCTRLNetworkEvidence
                (SnapshotID,CompanyID,TenantKey,EvidenceKind,SourceID,Name,Status,ProcessedEvidenceJson,CollectedAt)
                SELECT ?,?,?,'access_app',n,'fixture row','active',?,? FROM FixtureNumbers WHERE n<=?`,
            [id, id === 12 ? 2 : company, tenant, fixturePayload, collectedAt, physical]);
            evidenceCount += result.affectedRows;
            maximumId = result.insertId + physical - 1;
        }
        await fixture.query(`INSERT INTO StackCTRLIntelligenceSourceStatus
            SELECT n, 2, 'another_source', JSON_OBJECT('table','OtherSnapshots','recordId',n) FROM FixtureNumbers WHERE n<=1024`);
        await fixture.query(`INSERT INTO StackCTRLIntelligenceSourceStatus VALUES
            (1025,1,'cloudflare_network_security',JSON_OBJECT('table','StackCTRLNetworkEvidenceSnapshots, StackCTRLNetworkEvidence','recordId',4))`);
        await admin.query("CREATE USER ?@'localhost' IDENTIFIED BY ?", [user, password]);
        accountCreated = true;
        await admin.query("GRANT SELECT ON ??.* TO ?@'localhost'", [database, user]);
        reader = mysql.createPool({ ...base, database, user, password, connectionLimit: 1 });
        const readerSession = await reader.getConnection();
        const sessionId = readerSession.threadId;
        readerSession.release();
        const [[thread]] = await admin.query('SELECT THREAD_ID AS id FROM performance_schema.threads WHERE PROCESSLIST_ID=?', [sessionId]);
        const [[startEvent]] = await admin.query(`SELECT COALESCE(MAX(EVENT_ID),0) AS id
            FROM performance_schema.events_statements_history_long WHERE THREAD_ID=?`, [thread.id]);
        const before = '2025-01-01';
        const review = { companyId: 1, before, reportsReviewed: true, externalConsumersReviewed: true,
            evidence: 'disposable fixture', protectedSnapshotIds: ['5'] };
        const baseline = process.memoryUsage();
        const peak = { rss: baseline.rss, heapUsed: baseline.heapUsed };
        const commands = [];
        const instrumented = {
            async getConnection() {
                const connection = await reader.getConnection();
                return {
                    query: async (sql, values) => {
                        commands.push({ sql, values });
                        const result = await connection.query(sql, values);
                        const current = process.memoryUsage();
                        peak.rss = Math.max(peak.rss, current.rss);
                        peak.heapUsed = Math.max(peak.heapUsed, current.heapUsed);
                        return result;
                    },
                    commit: () => connection.commit(), rollback: () => connection.rollback(),
                    release: () => connection.release(), destroy: () => connection.destroy()
                };
            }
        };
        const started = performance.now();
        const plan = await planNetworkHistoryRetention(instrumented, { companyId: 1, before, consumerReview: review });
        const elapsed = performance.now() - started;
        const [[statistics]] = await admin.query(`SELECT COUNT(*) AS statements, SUM(ROWS_EXAMINED) AS rowsExamined,
            MAX(TIMER_WAIT)/1000000000 AS slowestQueryMs, MAX(MAX_TOTAL_MEMORY) AS peakMySQLStatementBytes
            FROM performance_schema.events_statements_history_long
            WHERE THREAD_ID=? AND EVENT_ID>? AND SQL_TEXT LIKE '%/* network_history_retention */%'`, [thread.id, startEvent.id]);
        assert.ok(Number(statistics.statements) >= 15);
        assert.ok(Number(statistics.rowsExamined) < evidenceCount / 2, 'one plan does not scan most of the historical evidence table');
        assert.ok(commands.every(({ sql }) => /^(SELECT|SET TRANSACTION |START TRANSACTION .*READ ONLY)/i.test(sql.trim())));
        for (const index of ['ix_network_evidence_latest', 'ix_network_evidence_snapshot']) {
            const command = commands.find(({ sql }) => sql.includes('FORCE INDEX (' + index + ')'));
            const [[explain]] = await reader.query('EXPLAIN FORMAT=JSON ' + command.sql, command.values);
            assert.match(explain.EXPLAIN, new RegExp('"key"\\s*:\\s*"' + index + '"'));
            assert.doesNotMatch(explain.EXPLAIN, /"using_filesort"\s*:\s*true/);
        }
        const byId = new Map(plan.rows.map(row => [row.snapshotId, row]));
        const has = (id, reason) => assert.ok(byId.get(id)?.protections.includes(reason), JSON.stringify(byId.get(id)));
        assert.deepEqual(plan.rows.filter(row => row.status === 'eligible').map(row => row.snapshotId), ['1', '2', '15']);
        assert.equal(plan.eligible.evidenceRows, 2973 + 16973);
        assert.equal(plan.deletionAuthorized, false);
        await assert.rejects(applyCompany1Retention(reader, plan), /reviewed Company 1 batch/);
        assert.ok(plan.eligible.logicalPayloadBytes > 8 * 1024 ** 2);
        assert.equal(byId.get('15').evidenceRows, 0, 'aliases contribute no duplicate physical child rows');
        has('3', 'referenced_physical_source');
        has('4', 'stored_report_reference');
        has('5', 'reviewed_consumer_hold');
        has('6', 'latest_complete_for_scope');
        has('7', 'latest_complete_for_scope');
        has('10', 'unknown_account_scope');
        has('11', 'evidence_count_or_scope_mismatch');
        has('12', 'evidence_count_or_scope_mismatch');
        has('13', 'referenced_physical_source');
        has('16', 'unverified_reference');
        for (const id of ['8', '9', '4014', '17', '18']) assert.equal(byId.has(id), false);
        assert.equal(plan.headerInventory.scanned, observations.length);
        assert.equal(plan.reportInventory.scanned, 1025);

        const pending = await planNetworkHistoryRetention(reader, { companyId: 1, before, pageSize: 1 });
        assert.equal(pending.eligible.snapshots, 0);
        assert.equal(pending.pendingConsumerReview.evidenceRows, 2973);
        assert.equal(pending.nextCursor.id, '1');
        const second = await planNetworkHistoryRetention(reader, { companyId: 1, before, pageSize: 1, cursor: pending.nextCursor });
        assert.equal(second.rows[0].snapshotId, '2', 'same-time pagination advances by ID');
        await assert.rejects(planNetworkHistoryRetention(reader, { companyId: 2, before, cursor: pending.nextCursor }), /nextCursor/);
        const { stdout } = await promisify(execFile)(process.execPath, [
            require.resolve('../scripts/stackctrl-retention.js'), '--plan-network-history', before, '1'
        ], { env: { ...process.env, DB_HOST: base.host, DB_PORT: String(base.port), DB_SOCKET_PATH: '',
            DB_NAME: database, DB_USER: user, DB_PASSWORD: password } });
        assert.equal(JSON.parse(stdout).pendingConsumerReview.evidenceRows, 2973 + 16973 + 1);
        const [[logical]] = await fixture.query(`SELECT SUM(JSON_STORAGE_SIZE(ProcessedEvidenceJson) + OCTET_LENGTH(EvidenceKind)
            + OCTET_LENGTH(SourceID) + OCTET_LENGTH(Name) + OCTET_LENGTH(Status)) AS bytes FROM StackCTRLNetworkEvidence WHERE SnapshotID=1`);
        assert.ok(byId.get('1').logicalPayloadBytes >= Number(logical.bytes));
        await fixture.query(`INSERT INTO StackCTRLIntelligenceScheduleRuns
            (CompanyID,ScheduleKey,RunType,TriggerType,DeduplicationKey,CollectionSummaryJson)
            VALUES (1,'cloudflare_network_security','graph_collection_claim','internal',?,
                JSON_OBJECT('owner','fixture','expiresAt',UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3))*1000+600000))`,
        [claimKey(1, 'cloudflare-network', 'cloudflare_network_security')]);
        const busy = await planNetworkHistoryRetention(reader, { companyId: 1, before, consumerReview: review });
        assert.equal(busy.status, 'collector_active_or_unverified');
        assert.equal(busy.eligible.snapshots, 0);
        const otherCompany = await planNetworkHistoryRetention(reader, { companyId: 2, before });
        assert.equal(otherCompany.status, 'planned');
        const soleSnapshot = await planNetworkHistoryRetention(reader, { companyId: 3, before });
        assert.deepEqual(soleSnapshot.rows.map(row => row.snapshotId), ['18']);
        assert.ok(soleSnapshot.rows[0].protections.includes('latest_complete_for_company'));
        const [[unchanged]] = await fixture.query(`SELECT (SELECT COUNT(*) FROM StackCTRLNetworkEvidenceSnapshots) AS headers,
            (SELECT COUNT(*) FROM StackCTRLNetworkEvidence) AS children, (SELECT MAX(ID) FROM StackCTRLNetworkEvidence) AS lastId,
            (SELECT COUNT(*) FROM StackCTRLIntelligenceScheduleRuns WHERE RunType='graph_collection_claim') AS leases`);
        assert.deepEqual(unchanged, { headers: observations.length, children: evidenceCount, lastId: maximumId, leases: 1 });

        const [[allocated]] = await fixture.query(`SELECT DATA_LENGTH + INDEX_LENGTH AS bytes FROM information_schema.TABLES
            WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='StackCTRLNetworkEvidence'`);
        t.diagnostic(JSON.stringify({ evidenceRowsInFixture: evidenceCount, fixtureAllocatedBytesEstimated: Number(allocated.bytes),
            headersInFixture: observations.length, planElapsedMs: Number(elapsed.toFixed(2)),
            sampledHeapIncreaseBytes: peak.heapUsed - baseline.heapUsed, sampledRssIncreaseBytes: peak.rss - baseline.rss,
            statements: Number(statistics.statements), rowsExamined: Number(statistics.rowsExamined),
            slowestQueryMs: Number(statistics.slowestQueryMs), peakMySQLStatementBytes: Number(statistics.peakMySQLStatementBytes),
            evidenceRowsScanned: plan.evidenceRowsScanned,
            eligibleRows: plan.eligible.evidenceRows, eligibleLogicalBytes: plan.eligible.logicalPayloadBytes }));
    } finally {
        await reader?.end();
        await fixture?.end();
        if (accountCreated) await admin.query("DROP USER ?@'localhost'", [user]);
        if (created) await admin.query('DROP DATABASE ??', [database]);
        await admin.end();
    }
});
