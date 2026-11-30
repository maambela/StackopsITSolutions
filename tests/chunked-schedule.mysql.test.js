const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { availableParallelism } = require('node:os');
const { readFileSync } = require('node:fs');
const mysql = require('mysql2/promise');
const { createStackCTRLIntelligenceScheduler, writeChunkedScheduleRun } = require('../services/intelligence/scheduler');
const { createStackCTRLIntelligenceService } = require('../services/stackctrl-intelligence');
const { createSqlPayloadDiagnostics, measureQuery } = require('../services/intelligence/sql-payload-diagnostics');
const { inflateRawSync } = require('node:zlib');
const { loadSunbirdReportPayload, persistSunbirdReport } = require('../services/intelligence/sunbird-report-storage');
const { readReportingRows, createReportingRowBudget } = require('../services/intelligence/reporting-read-budget');

test('oversized schedule payloads publish, replace and hydrate atomically on constrained MySQL 8.4.7', {
    skip: process.env.STACKCTRL_CHUNKED_SCHEDULE_MYSQL_TEST !== '1',
    timeout: 240000
}, async t => {
    const options = { host: '127.0.0.1', port: 13389, user: 'root', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const schema = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    const releaseSettings = require('../services/intelligence/release-settings');
    let chunkedWrites = true;
    t.mock.method(releaseSettings, 'reportingMode', () => 'enabled');
    t.mock.method(releaseSettings, 'chunkedSnapshotsEnabled', () => chunkedWrites);
    let pool, created = false;
    try {
        const [[server]] = await admin.query(`SELECT VERSION() AS version, @@datadir AS dir, @@innodb_buffer_pool_size AS bufferPool,
            @@binlog_cache_size AS binlogCache, @@max_allowed_packet AS packet, @@global.log_bin AS binlog`);
        assert.match(server.dir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        assert.deepEqual([server.version, server.bufferPool, server.binlogCache, server.packet, server.binlog],
            ['8.4.7', 51 * 1024 ** 2, 1024 ** 2, 32 * 1024 ** 2, 1]);
        await admin.query('CREATE DATABASE ??', [schema]);
        created = true;
        pool = mysql.createPool({ ...options, database: schema, connectionLimit: 4 });
        for (const name of ['stackctrl-intelligence-schedules.sql', 'stackctrl-intelligence-payload-chunks.sql']) {
            for (const sql of readFileSync(require.resolve('../sql/' + name), 'utf8').split(';')) {
                if (sql.trim()) await pool.query(sql);
            }
        }
        await pool.query(`CREATE TABLE StackCTRLTenantEvidenceSnapshots (
            ID BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT NOT NULL, TenantKey VARCHAR(128),
            PeriodStart DATETIME, PeriodEnd DATETIME, SnapshotType VARCHAR(80), CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
            DataCompletenessScore INT, CreatedByUserID BIGINT, CreatedByEmail VARCHAR(255),
            SourceFreshnessJson JSON, MetricsJson JSON, EvidenceJson JSON, ContextJson JSON) ENGINE=InnoDB`);
        await pool.query('CREATE TABLE StackCTRLTenantAIOutputs (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME)');
        const large = 'x'.repeat(34 * 1024 ** 2) + 'é🙂';
        const tenant = { companyId: 1, tenantKey: 'fixture' };
        const built = { ...tenant, sources: [], sourceFreshness: {}, metrics: {}, evidence: [], dataCompletenessScore: 100,
            periodStart: new Date('2026-11-30'), periodEnd: new Date('2026-11-30'),
            dataCompleteness: { score: 100 }, context: { tenant, evidence: [], metrics: {}, note: large } };
        const logger = { info() {}, warn() {}, error() {} };
        const snapshotWriter = createStackCTRLIntelligenceService({ pool, azureOpenAI: {}, logger });
        const intelligenceService = { buildTenantAIContext: async () => built,
            createSnapshotFromBuiltContext: snapshotWriter.createSnapshotFromBuiltContext };
        const scheduler = createStackCTRLIntelligenceScheduler({ pool, intelligenceService, logger });

        function memory() {
            global.gc?.();
            const baseline = process.memoryUsage();
            const peak = { ...baseline };
            return {
                sample() {
                    const now = process.memoryUsage();
                    for (const key of ['rss', 'heapUsed', 'external']) peak[key] = Math.max(peak[key], now[key]);
                },
                result() {
                    return Object.fromEntries(['rss', 'heapUsed', 'external'].map(key => [key + 'IncreaseBytes', peak[key] - baseline[key]]));
                }
            };
        }
        const firstPersistence = memory();
        const persistence = memory();
        let maximumCommandBytes = 0;
        const monitor = (measure, hook) => ({
            query: (...args) => pool.query(...args),
            async getConnection() {
                const db = await pool.getConnection();
                return new Proxy(db, { get(target, key) {
                    if (key === 'query') return async (...args) => {
                        measure.sample();
                        if (typeof args[0] === 'string' && /^(INSERT INTO|UPDATE) StackCTRLIntelligence/.test(args[0])) {
                            maximumCommandBytes = Math.max(maximumCommandBytes, measureQuery(db, args[0], args[1], {}).commandBytes || 0);
                        }
                        const result = await db.query(...args);
                        measure.sample();
                        if (hook) await hook(args[0]);
                        return result;
                    };
                    return typeof target[key] === 'function' ? target[key].bind(target) : target[key];
                } });
            }
        });
        const measuredScheduler = createStackCTRLIntelligenceScheduler({ pool: monitor(firstPersistence), intelligenceService, logger });
        const started = performance.now();
        const tick = await measuredScheduler.runScheduledTick({ companyId: 1, now: new Date('2026-11-30T06:15:00Z') });
        const run = tick.companies[0].runs[0];
        assert.equal(run.status, 'completed');
        const firstWriteMs = performance.now() - started;
        const firstHydration = memory();
        const readback = memory();
        const size = async (id, type = 'schedule') => (await pool.query(`SELECT COUNT(*) AS chunks,
            COALESCE(SUM(OCTET_LENGTH(Payload)),0) AS bytes, COALESCE(MAX(OCTET_LENGTH(Payload)),0) AS largest
            FROM StackCTRLIntelligencePayloadChunks WHERE CompanyID=1 AND OwnerType=? AND OwnerID=?`, [type, id]))[0][0];
        const initial = await size(run.runId);
        assert.ok(Number(initial.bytes) < 256 * 1024);
        assert.ok(Number(initial.largest) <= 1024 ** 2);
        let inserts = 0;
        const write = async (details, { company = 1, fail = false } = {}) => {
            const db = await monitor(persistence).getConnection();
            try {
                const diagnostics = createSqlPayloadDiagnostics(db, { companyId: company, logger });
                await writeChunkedScheduleRun(db, { async query(operation, sql, args, config) {
                    if (operation === 'intelligence_payload_chunk_insert') inserts++;
                    const result = await diagnostics.query(operation, sql, args, config);
                    if (fail && operation === 'intelligence_schedule_update') throw new Error('injected after header update');
                    return result;
                } }, company, run.runId, details);
            } finally {
                db.release();
            }
        };
        const [rows] = await pool.query('SELECT CollectionSummaryJson FROM StackCTRLIntelligenceScheduleRuns WHERE ID=?', [run.runId]);
        assert.ok(rows[0].CollectionSummaryJson.$stackctrlPayload);
        const initialReader = createStackCTRLIntelligenceScheduler({ pool: monitor(firstHydration), intelligenceService: {}, logger });
        const firstReadAt = performance.now();
        let status = await initialReader.getSchedulerStatus(1);
        const firstReadMs = performance.now() - firstReadAt;
        firstHydration.sample();
        const summary = status.recentRuns[0].CollectionSummaryJson;
        assert.equal(summary.context.note, large);
        status = null;
        for (let i = 0; i < 3; i++) await write({ collectionSummary: summary });
        assert.equal(inserts, 0);
        assert.deepEqual(await size(run.runId), initial);
        await assert.rejects(write({ collectionSummary: { context: { note: 'other' } } }, { company: 2 }), /unavailable/);
        const replacement = { collectionSummary: { context: { note: large + ' replacement' } } };
        await assert.rejects(write(replacement, { fail: true }), /injected/);
        assert.deepEqual(await size(run.runId), initial);
        assert.equal((await scheduler.getSchedulerStatus(1)).recentRuns[0].CollectionSummaryJson.context.note, large);
        let published = false;
        const racingReader = createStackCTRLIntelligenceScheduler({ pool: monitor(readback, async sql => {
            if (published || !sql.includes('SELECT scheduleRun.*')) return;
            published = true;
            await write(replacement);
        }), intelligenceService: {}, logger });
        assert.equal((await racingReader.getSchedulerStatus(1)).recentRuns[0].CollectionSummaryJson.context.note, large,
            'reader keeps its earlier version through a concurrent replacement and chunk removal');
        const replaced = await size(run.runId);
        assert.equal(replaced.chunks, initial.chunks);
        assert.equal((await scheduler.getSchedulerStatus(1)).recentRuns[0].CollectionSummaryJson.context.note, large + ' replacement');
        await write({ collectionSummary: { context: { note: 'inline replacement' } } });
        assert.equal((await size(run.runId)).chunks, 0);
        const utfBoundary = 'x'.repeat(768 * 1024 - Buffer.byteLength('{"note":"') - 1) + '🙂';
        const shared = { note: utfBoundary };
        await write({ collectionSummary: shared, historicalContext: shared });
        assert.equal((await size(run.runId)).chunks, 2, 'both fields share one document');
        const sharedRead = (await scheduler.getSchedulerStatus(1)).recentRuns[0];
        assert.equal(sharedRead.CollectionSummaryJson, sharedRead.HistoricalContextJson, 'one hydration per shared document');
        await write({ collectionSummary: { context: { note: 'inline replacement' } } });
        assert.equal((await size(run.runId)).chunks, 2, 'replacing one field preserves the other field’s chunks');
        assert.equal((await scheduler.getSchedulerStatus(1)).recentRuns[0].HistoricalContextJson.note, utfBoundary);
        await write({ historicalContext: { note: large }, errorMessage: 'a'.repeat(33000) });
        const historical = await size(run.runId);
        await write({ status: 'failed' });
        assert.equal((await size(run.runId)).chunks, historical.chunks - 1);
        assert.equal((await scheduler.getSchedulerStatus(1)).recentRuns[0].HistoricalContextJson.note, large);

        const uncertain = createStackCTRLIntelligenceScheduler({
            pool: {
                query: (...args) => pool.query(...args),
                async getConnection() {
                    const db = await pool.getConnection();
                    const commit = db.commit.bind(db);
                    // The server commits, but the application loses the acknowledgement.
                    db.commit = async () => { await commit(); throw new Error('lost commit acknowledgement'); };
                    return db;
                }
            },
            intelligenceService: { buildTenantAIContext: async () => ({ ...built, context: { note: 'commit fixture' } }) },
            logger
        });
        const uncertainRun = (await uncertain.runScheduledTick({ companyId: 1, now: new Date('2026-11-30T06:30:00Z') })).companies[0].runs[0];
        assert.equal(uncertainRun.code, 'INTELLIGENCE_SCHEDULE_COMMIT_OUTCOME_UNKNOWN');
        const [[confirmed]] = await pool.query('SELECT Status, CollectionSummaryJson FROM StackCTRLIntelligenceScheduleRuns WHERE ID=?', [uncertainRun.runId]);
        assert.equal(confirmed.Status, 'completed');
        assert.equal(confirmed.CollectionSummaryJson.context.note, 'commit fixture');

        const manual = await scheduler.runNow({ companyId: 1 });
        assert.equal(manual.status, 'completed');
        const [[manualStored]] = await pool.query('SELECT CollectionSummaryJson FROM StackCTRLIntelligenceScheduleRuns WHERE ID=?', [manual.runId]);
        assert.equal(manualStored.CollectionSummaryJson.context.$stackctrlFrozenScheduleContext, String(manual.snapshot.snapshotId));
        assert.equal((await size(manual.runId)).chunks, 0);
        const firstManualBytes = Number((await size(manual.snapshot.snapshotId, 'snapshot')).bytes);
        assert.ok(firstManualBytes < 256 * 1024);
        const manualAgain = await scheduler.runNow({ companyId: 1 });
        assert.equal(manualAgain.status, 'completed');
        assert.notEqual(manualAgain.snapshot.snapshotId, manual.snapshot.snapshotId);
        assert.equal((await size(manualAgain.runId)).chunks, 0);
        assert.equal(Number((await size(manualAgain.snapshot.snapshotId, 'snapshot')).bytes), firstManualBytes);
        const relink = await pool.getConnection();
        try {
            await assert.rejects(writeChunkedScheduleRun(relink, createSqlPayloadDiagnostics(relink, { companyId: 1, logger }),
                1, manual.runId, { snapshotId: manualAgain.snapshot.snapshotId }), /replacement collection summary/);
        } finally {
            relink.release();
        }
        chunkedWrites = false;
        const lean = await scheduler.getSchedulerStatus(1, { includePayloads: false });
        assert.ok(lean.recentRuns.every(row => !Object.hasOwn(row, 'CollectionSummaryJson')));
        const full = await scheduler.getSchedulerStatus(1);
        assert.equal(full.recentRuns.find(row => row.ID === manual.runId).CollectionSummaryJson.context.note, large);
        t.diagnostic(JSON.stringify({ availableCpu: availableParallelism(), firstWriteMs: Number(firstWriteMs.toFixed(2)),
            firstReadMs: Number(firstReadMs.toFixed(2)), initial, afterIdenticalRewrites: initial, replaced, afterInlineReplacementChunks: 0,
            manualScheduleChunks: 0, twoManualSnapshotChunkBytes: firstManualBytes * 2,
            firstPersistence: firstPersistence.result(), firstHydration: firstHydration.result(),
            repeatedPersistence: persistence.result(), racingHydration: readback.result(), maximumCommandBytes }));
        let refusedChunkReads = 0;
        const refusedMemory = memory();
        const guardedReader = createStackCTRLIntelligenceScheduler({ pool: monitor(refusedMemory, sql => {
            if (sql.startsWith('SELECT Payload FROM StackCTRLIntelligencePayloadChunks')) refusedChunkReads++;
        }), intelligenceService: {}, logger });
        await assert.rejects(guardedReader.getSchedulerStatus(1, { payloadBudget: 48 * 1024 ** 2 }), { code: 'INTELLIGENCE_HISTORY_TOO_LARGE' });
        assert.equal(refusedChunkReads, 0);
        t.diagnostic(JSON.stringify({ refusedChunkReads, refusedHistory: refusedMemory.result() }));
        assert.equal((await initialReader.getSchedulerStatus(1, { runId: String(manual.runId), payloadBudget: 48 * 1024 ** 2 }))
            .recentRuns[0].CollectionSummaryJson.context.note, large);
        assert.deepEqual((await initialReader.getSchedulerStatus(2, { runId: String(manual.runId), includePayloads: false })).recentRuns, []);

        await pool.query('CREATE TABLE Companies (ID BIGINT PRIMARY KEY) ENGINE=InnoDB');
        await pool.query('INSERT INTO Companies VALUES (1), (2)');
        await pool.query(`CREATE TABLE SunbirdReports (
            ID BIGINT AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT, ReportType VARCHAR(20), PeriodStart DATETIME, PeriodEnd DATETIME,
            HealthScore INT, ReportStatus VARCHAR(30), Payload LONGTEXT NOT NULL, GeneratedByUserID BIGINT, EnterpriseRunID BIGINT,
            EnterpriseSnapshotID BIGINT, IsCurrent TINYINT DEFAULT 0, PublishedAt DATETIME,
            KEY report_company (CompanyID, ReportType, IsCurrent)) ENGINE=InnoDB`);
        const report = { companyId: 1, reportType: 'daily', periodStart: '2026-11-30', periodEnd: '2026-11-30',
            generatedByUserId: null, enterpriseRunId: 8, publishCurrent: true, logger };
        const small = { summary: { healthScore: 92, status: 'ready', totalEvents: 1 }, content: 'legacy report' };
        const oversized = { ...small, content: large, events: ['frozen'], domainInsights: { latestSnapshotId: manual.snapshot.snapshotId } };
        const old = await persistSunbirdReport(pool, { ...report, payload: small });
        await assert.rejects(persistSunbirdReport(pool, { ...report, payload: oversized }), { code: 'SNAPSHOT_SQL_PAYLOAD_TOO_LARGE' });
        const current = async () => (await pool.query('SELECT ID, Payload FROM SunbirdReports WHERE CompanyID=1 AND IsCurrent=1'))[0];
        assert.deepEqual(await current(), [{ ID: old, Payload: JSON.stringify(small) }]);
        chunkedWrites = true;
        await pool.query(`CREATE TRIGGER reject_report_chunk BEFORE INSERT ON StackCTRLIntelligencePayloadChunks FOR EACH ROW
            BEGIN IF NEW.OwnerType = 'report' AND NEW.Ordinal = 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'fixture'; END IF; END`);
        await assert.rejects(persistSunbirdReport(pool, { ...report, payload: oversized }), { code: 'ER_SIGNAL_EXCEPTION' });
        assert.deepEqual(await current(), [{ ID: old, Payload: JSON.stringify(small) }]);
        assert.equal((await pool.query("SELECT COUNT(*) AS rowsStored FROM StackCTRLIntelligencePayloadChunks WHERE OwnerType='report'"))[0][0].rowsStored, 0);
        await pool.query('DROP TRIGGER reject_report_chunk');
        const publishedId = await persistSunbirdReport(pool, { ...report, payload: oversized });
        const [publishedReport] = await current();
        assert.equal(publishedReport.ID, publishedId);
        chunkedWrites = false;
        assert.deepEqual(await loadSunbirdReportPayload(pool, 1, publishedReport), oversized);
        await assert.rejects(loadSunbirdReportPayload(pool, 2, publishedReport), { code: 'INTELLIGENCE_PAYLOAD_INVALID' });
        await assert.rejects(readReportingRows(pool, 'SELECT REPEAT(?, 4096) AS TextValue', ['a'], createReportingRowBudget(2048)), { statusCode: 413 });
        assert.deepEqual(await readReportingRows(pool, 'SELECT ID FROM SunbirdReports WHERE CompanyID=? ORDER BY ID', [1]), [{ ID: old }, { ID: publishedId }]);

        // Compare identical chunk rows on clean tablespaces. Give both formats
        // the same index and page layout, and leave undo churn out of this comparison.
        await pool.query('CREATE TABLE CompressedFixture LIKE StackCTRLIntelligencePayloadChunks');
        await pool.query('CREATE TABLE LegacyFixture LIKE StackCTRLIntelligencePayloadChunks');
        const storedRows = (await pool.query(`SELECT CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload
            FROM StackCTRLIntelligencePayloadChunks WHERE CompanyID=1 AND OwnerType='report' AND OwnerID=? ORDER BY Ordinal`, [publishedId]))[0];
        let legacyCommandBytes = 0;
        const originalChunkInsert = `INSERT INTO StackCTRLIntelligencePayloadChunks (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload)
                     VALUES (?, ?, ?, ?, ?, ?)`;
        for (const row of storedRows) {
            const values = Object.values(row);
            await pool.query('INSERT INTO CompressedFixture (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload) VALUES (?)', [values]);
            if (row.Payload.startsWith('~')) values[5] = inflateRawSync(Buffer.from(row.Payload.slice(1), 'base64')).toString('base64');
            legacyCommandBytes = Math.max(legacyCommandBytes, Buffer.byteLength(pool.format(originalChunkInsert, values)) + 1);
            await pool.query('INSERT INTO LegacyFixture (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload) VALUES (?)', [values]);
        }
        const [tablespaces] = await pool.query(`SELECT NAME, FILE_SIZE, ALLOCATED_SIZE FROM INFORMATION_SCHEMA.INNODB_TABLESPACES
            WHERE NAME IN (?, ?) ORDER BY NAME`, [schema + '/CompressedFixture', schema + '/LegacyFixture']);
        const [[legacy]] = await pool.query('SELECT SUM(OCTET_LENGTH(Payload)) AS PayloadBytes FROM LegacyFixture');
        const [[compressed]] = await pool.query('SELECT SUM(OCTET_LENGTH(Payload)) AS PayloadBytes FROM CompressedFixture');
        t.diagnostic(JSON.stringify({ tablespaces, legacy, compressed, legacyCommandBytes, publishedReportChunks: storedRows.length }));
    } finally {
        await pool?.end();
        if (created) await admin.query('DROP DATABASE ??', [schema]);
        await admin.end();
    }
});
