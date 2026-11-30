const test = require('node:test');
const assert = require('node:assert/strict');
const { hash, randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { availableParallelism } = require('node:os');
const { monitorEventLoopDelay } = require('node:perf_hooks');
const vm = require('node:vm');
const express = require('express');
const mysql = require('mysql2/promise');
const { createStackCTRLIntelligenceService } = require('../services/stackctrl-intelligence');
const { createStackCTRLIntelligenceScheduler } = require('../services/intelligence/scheduler');
const { createEnterpriseIntelligenceService } = require('../services/enterprise-intelligence');
const { loadSunbirdReportPayload, persistSunbirdReport } = require('../services/intelligence/sunbird-report-storage');
const { createStackCTRLIntelligenceRouter } = require('../routes/stackctrl-intelligence');
const { createPowerBIReportingRouter } = require('../routes/powerbi-reporting');
const { withReportingRead } = require('../services/intelligence/reporting-read-budget');

const domains = ['identity', 'devices', 'email', 'security', 'applications', 'network'];
const logger = { info() {}, warn() {}, error() {} };

function evidenceFixture(count, sequence) {
    const companyId = 1;
    const tenantKey = 'local-fixture';
    const date = new Date('2026-11-30T07:00:00Z');
    const grouped = domains.map(() => []);
    for (let index = 0; index < count; index++) {
        const domain = index % domains.length;
        const seed = sequence + '/' + index;
        const entity = hash('sha256', seed + '/entity');
        const host = 'host-' + (index % 2171) + '.example.test';
        const shared = { recordId: seed, occurredAt: date.toISOString(), correlationId: entity,
            outcome: index % 7 ? 'succeeded' : 'failed', region: ['ZA', 'GB', 'DE'][index % 3],
            subscription: 'fixture-' + (index % 24), labels: ['monitoring', index % 5 ? 'managed' : 'external', 'é/測試'] };
        const details = [
            { user: 'user-' + (index % 1932) + '@example.test', roles: ['Reader', 'Operator'], methods: ['passkey', 'TOTP'] },
            { deviceName: host, model: 'Fixture workstation', osVersion: '10.0.' + index % 25000, compliant: Boolean(index % 7) },
            { messageId: entity + '@example.test', recipient: 'user-' + index % 1932 + '@example.test', verdict: ['Spam', 'Delivered', 'Phish'][index % 3] },
            { detection: 'Unusual application sign-in', severity: ['low', 'medium', 'high'][index % 3], host },
            { application: 'app-' + index % 79, scopes: ['Directory.Read', 'Audit.Read'], users: index % 27 },
            { action: ['allow', 'block', 'log'][index % 3], host, policy: 'gateway-' + index % 116,
                cidr: '192.0.2.' + index % 255, destination: '/v1/records/' + index }
        ];
        grouped[domain].push({ ...shared, ...details[domain],
            evidenceDigests: Array.from({ length: 3 + index % 8 }, (_, part) => hash('sha256', seed + '/' + part)) });
    }
    const sources = domains.map((sourceKey, index) => ({
        sourceKey, displayName: sourceKey, status: 'fresh', isExpected: true, evidence: grouped[index],
        freshness: { lastUpdated: date.toISOString(), ageMinutes: 0 }, metrics: { count: grouped[index].length }, warnings: []
    }));
    const evidence = sources.flatMap(source => source.evidence.map(data => ({ sourceKey: source.sourceKey, data })));
    const metrics = Object.fromEntries(sources.map(source => [source.sourceKey, source.metrics]));
    return { companyId, tenantKey, sources, evidence, metrics, sourceFreshness: {}, dataCompletenessScore: 100,
        dataCompleteness: { score: 100 }, periodStart: date, periodEnd: date,
        context: { tenant: { companyId, tenantKey }, sources, evidence, metrics } };
}

test('varied local Intelligence writes, Power BI, dashboard projection and frozen report hydration under load', {
    skip: process.env.STACKCTRL_INTELLIGENCE_READINESS_MYSQL_TEST !== '1',
    timeout: 240000
}, async t => {
    const options = { host: '127.0.0.1', port: 13389, user: 'root', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const schema = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    const releaseSettings = require('../services/intelligence/release-settings');
    t.mock.method(releaseSettings, 'reportingMode', () => 'enabled');
    t.mock.method(releaseSettings, 'chunkedSnapshotsEnabled', () => true);    let created = false, pool, server, interval;
    try {
        const [[settings]] = await admin.query(`SELECT VERSION() AS version, @@datadir AS dir,
            @@innodb_buffer_pool_size AS bufferPool, @@binlog_cache_size AS binlogCache,
            @@max_allowed_packet AS packet, @@global.log_bin AS binlog`);
        assert.match(settings.dir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        assert.deepEqual([settings.version, settings.bufferPool, settings.binlogCache, settings.packet, settings.binlog],
            ['8.4.7', 51 * 1024 ** 2, 1024 ** 2, 32 * 1024 ** 2, 1]);
        assert.equal(availableParallelism(), 1);
        await admin.query('CREATE DATABASE ??', [schema]);
        created = true;
        pool = mysql.createPool({ ...options, database: schema, connectionLimit: 8 });
        for (const file of ['stackctrl-intelligence-schedules.sql', 'stackctrl-intelligence-payload-chunks.sql']) {
            for (const sql of readFileSync(require.resolve('../sql/' + file), 'utf8').split(';')) {
                if (sql.trim()) await pool.query(sql);
            }
        }
        const ddl = [
            `CREATE TABLE StackCTRLTenantEvidenceSnapshots (ID BIGINT AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT,
                TenantKey VARCHAR(128), PeriodStart DATETIME, PeriodEnd DATETIME, SnapshotType VARCHAR(80),
                CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP, DataCompletenessScore INT, CreatedByUserID BIGINT,
                CreatedByEmail VARCHAR(255), SourceFreshnessJson JSON, MetricsJson JSON, EvidenceJson JSON, ContextJson JSON,
                KEY scoped(CompanyID, ID)) ENGINE=InnoDB`,
            `CREATE TABLE StackCTRLIntelligenceSourceStatus (ID BIGINT AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT, SnapshotID BIGINT,
                SourceKey VARCHAR(64), DisplayName VARCHAR(64), Status VARCHAR(32), IsExpected TINYINT,
                LastUpdated DATETIME, AgeMinutes INT, EvidenceCount INT, MetricsJson JSON, WarningsJson JSON,
                RawReferenceJson JSON, ErrorMessage TEXT) ENGINE=InnoDB`,
            `CREATE TABLE StackCTRLIntelligenceMetrics (ID BIGINT AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT, SnapshotID BIGINT,
                SourceStatusID BIGINT, SourceKey VARCHAR(64), MetricName VARCHAR(150), MetricLabel VARCHAR(180), MetricType VARCHAR(32),
                NumericValue DOUBLE, TextValue TEXT, BooleanValue TINYINT, JsonValue JSON, PeriodStart DATETIME, PeriodEnd DATETIME) ENGINE=InnoDB`,
            'CREATE TABLE StackCTRLTenantAIOutputs (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME) ENGINE=InnoDB',
            'CREATE TABLE Companies (ID BIGINT PRIMARY KEY) ENGINE=InnoDB',
            'INSERT INTO Companies VALUES (1)',
            `CREATE TABLE SunbirdReports (ID BIGINT AUTO_INCREMENT PRIMARY KEY, CompanyID BIGINT,
                ReportType VARCHAR(20), PeriodStart DATETIME, PeriodEnd DATETIME, HealthScore INT, ReportStatus VARCHAR(30),
                Payload LONGTEXT, GeneratedByUserID BIGINT, EnterpriseRunID BIGINT, EnterpriseSnapshotID BIGINT, IsCurrent TINYINT,
                PublishedAt DATETIME, KEY scoped(CompanyID, ID)) ENGINE=InnoDB`
        ];
        for (const sql of ddl) await pool.query(sql);
        const writer = createStackCTRLIntelligenceService({ pool, azureOpenAI: {}, logger });
        const scheduler = createStackCTRLIntelligenceScheduler({ pool, intelligenceService: writer, logger });
        const enterprise = createEnterpriseIntelligenceService({ pool, azureOpenAI: {}, schedulerService: scheduler, logger });
        const app = express();
        const auth = (req, _res, next) => { req.user = { role: 'admin' }; next(); };
        app.use('/scheduler', createStackCTRLIntelligenceRouter({ authenticateToken: auth,
            getAccessContextByUser: async () => ({ companyId: 1 }), intelligenceService: writer, schedulerService: scheduler }));
        app.use('/powerbi', createPowerBIReportingRouter({ logger, enterpriseIntelligenceService: enterprise,
            reportingService: { authenticate: async () => {} } }));
        // The lightweight dashboard probe stands in for full production dashboard assembly.
        let hydrationActive = 0;
        let hydrationPeak = 0;
        let readsTotal = 0;
        let sample = () => {};
        app.get('/ops', async (_req, res) => {
            const [[row]] = await pool.query('SELECT ID, DataCompletenessScore FROM StackCTRLTenantEvidenceSnapshots WHERE CompanyID=1 ORDER BY ID DESC LIMIT 1');
            res.json(row);
        });
        const serverSource = readFileSync(require.resolve('../server'), 'utf8');
        const pdfStart = serverSource.indexOf("app.get('/api/sunbird/reports/:id/pdf'");
        const pdfEnd = serverSource.indexOf("app.put('/api/sunbird/reports/settings'", pdfStart);
        assert.ok(pdfStart >= 0 && pdfEnd > pdfStart);
        vm.runInNewContext(serverSource.slice(pdfStart, pdfEnd), {
            app, pool, authenticateToken: auth, withReportingRead,
            getReportContext: async () => ({ context: { companyId: 1 } }),
            async loadSunbirdReportPayload(...args) {
                hydrationPeak = Math.max(hydrationPeak, ++hydrationActive);
                try {
                    const payload = await loadSunbirdReportPayload(...args);
                    readsTotal += payload.evidence.length;
                    sample();
                    return payload;
                } finally {
                    hydrationActive--;
                }
            },
            // Exercise the real PDF route through hydration. Rendering and audit
            // output are fixtures so the benchmark needs no production fonts or data.
            generateSunbirdReportPdf: async () => Buffer.from('%PDF-1.4\n% local route fixture'),
            withSunbirdReportTimeout: work => work(),
            writeSunbirdReportLog: async () => {},
            console: { log() {}, error() {} }, process: { env: {} }
        });
        server = await new Promise(resolve => { const listener = app.listen(0, '127.0.0.1', () => resolve(listener)); });
        const base = 'http://127.0.0.1:' + server.address().port;
        const get = async url => {
            const before = performance.now();
            const response = await fetch(base + url, { signal: AbortSignal.timeout(45000) });
            const body = await response.arrayBuffer();
            return { status: response.status, bytes: body.byteLength, ms: Math.round(performance.now() - before),
                ...(response.status === 503 ? { retryAfter: response.headers.get('Retry-After') } : {}) };
        };
        const runFixture = count => writer.createSnapshotFromBuiltContext({ built: evidenceFixture(count, randomUUID()) });
        const small = 2400, heavy = 16973;
        await runFixture(small);
        assert.equal((await get('/powerbi/raw/latest/1')).status, 200);
        const bigFixture = evidenceFixture(heavy, 'report-seed');
        const logicalSnapshotBytes = Buffer.byteLength(JSON.stringify(bigFixture.context));
        const reportPayload = { summary: { healthScore: 81, status: 'ready' }, evidence: bigFixture.evidence };
        const logicalReportBytes = Buffer.byteLength(JSON.stringify(reportPayload));
        const reportId = await persistSunbirdReport(pool, { logger, companyId: 1, reportType: 'daily',
            periodStart: '2026-11-30', periodEnd: '2026-11-30', generatedByUserId: null, payload: reportPayload });
        const heavySnapshot = await runFixture(heavy);
        assert.equal((await get('/powerbi/raw/latest/1')).status, 413);
        for (const key of ['fixture-a', 'fixture-b']) {
            await pool.query(`INSERT INTO StackCTRLIntelligenceScheduleRuns
                (CompanyID, ScheduleKey, RunType, TriggerType, DeduplicationKey, Status, SnapshotID, CollectionSummaryJson)
                VALUES (1, ?, 'manual_snapshot', 'manual', ?, 'completed', ?, ?)`, [key, key, heavySnapshot.snapshotId,
                JSON.stringify({ context: { $stackctrlFrozenScheduleContext: String(heavySnapshot.snapshotId) } })]);
        }
        const scheduler413 = await get('/scheduler/scheduler/status?companyId=1');
        assert.equal(scheduler413.status, 413);
        assert.equal((await get('/scheduler/scheduler/status?companyId=1&includePayloads=false')).status, 200);
        const writeFixtures = [small, heavy, heavy].map(count => evidenceFixture(count, randomUUID()));
        global.gc?.();
        const mib = bytes => Math.round(bytes / 1024 ** 2 * 10) / 10;
        const baseline = process.memoryUsage();
        const peak = { ...baseline };
        sample = () => {
            const now = process.memoryUsage();
            for (const key of ['rss', 'heapUsed', 'external']) peak[key] = Math.max(peak[key], now[key]);
        };
        const loop = monitorEventLoopDelay({ resolution: 10 });
        loop.enable();
        interval = setInterval(sample, 10).unref();
        const start = performance.now();
        const reads = [
            ...Array.from({ length: 8 }, () => get('/api/sunbird/reports/' + reportId + '/pdf')),
            ...Array.from({ length: 12 }, () => get('/ops')),
            ...Array.from({ length: 4 }, () => get('/scheduler/scheduler/status?companyId=1&includePayloads=false')),
            ...Array.from({ length: 7 }, () => get('/powerbi/raw/latest/1'))
        ];
        const writes = writeFixtures.map(async built => {
            const before = performance.now();
            const result = await writer.createSnapshotFromBuiltContext({ built });
            sample();
            assert.ok(result.snapshotId);
            return Math.round(performance.now() - before);
        });
        const results = await Promise.all(reads);
        const writesMs = await Promise.all(writes);
        sample();
        clearInterval(interval);
        loop.disable();
        const [[chunks]] = await pool.query(`SELECT COUNT(*) AS count, SUM(OCTET_LENGTH(Payload)) AS bytes,
            MAX(OCTET_LENGTH(Payload)) AS largest FROM StackCTRLIntelligencePayloadChunks`);
        t.diagnostic(JSON.stringify({ mysql: settings.version, cpu: availableParallelism(), records: { small, heavy },
            logicalSnapshotBytes, logicalReportBytes, chunks, durationMs: Math.round(performance.now() - start),
            baselineRssMiB: mib(baseline.rss), peakRssMiB: mib(peak.rss), osMaxRssMiB: mib(process.resourceUsage().maxRSS * 1024),
            peakHeapMiB: mib(peak.heapUsed), peakExternalMiB: mib(peak.external), eventLoopP99Ms: Math.round(loop.percentile(99) / 1e6),
            hydrationPeak, readsTotal, scheduler413, writesMs, reportRequests: results.slice(0, 8), opsRequests: results.slice(8, 20),
            statusRequests: results.slice(20, 24), powerBiRequests: results.slice(24) }));
        assert.ok(results.slice(8, 24).every(result => result.status === 200));
        assert.ok(results.slice(24).every(result => [413, 503].includes(result.status)));
        assert.ok(results.slice(0, 8).some(result => result.status === 200));
        assert.ok(results.slice(0, 8).some(result => result.status === 503));
        assert.ok(results.filter(result => result.status === 503).every(result => result.retryAfter === '2'));
        assert.equal(hydrationPeak, 1);
        assert.ok(process.resourceUsage().maxRSS * 1024 < 2 * 1024 ** 3, 'local Node RSS crossed 2 GiB');
    } finally {
        clearInterval(interval);
        if (server) await new Promise(resolve => server.close(resolve));
        await pool?.end();
        if (created) await admin.query('DROP DATABASE ??', [schema]);
        await admin.end();
    }
});
