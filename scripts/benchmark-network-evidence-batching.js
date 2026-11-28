const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const Module = require('node:module');
const { performance } = require('node:perf_hooks');
const mysql = require('mysql2/promise');
const current = require('../services/intelligence/network-evidence-store');
const { runWithCollectionOwnership } = require('../services/intelligence/graph-collection-ownership');

function loadBaseline(ref) {
    const revision = execFileSync('git', ['rev-parse', '--verify', ref + '^{commit}'], { encoding: 'utf8' }).trim();
    const filename = require.resolve('../services/intelligence/network-evidence-store');
    const baseline = new Module(filename, module);
    baseline.filename = filename;
    baseline.paths = module.paths;
    baseline._compile(execFileSync('git', ['show', revision + ':services/intelligence/network-evidence-store.js'], {
        encoding: 'utf8'
    }), filename);
    return { revision, createStore: baseline.exports.createNetworkEvidenceStore };
}

function buildFixture(count) {
    const apps = Array.from({ length: Math.min(100, Math.floor(count / 10)) }, (_, index) => ({
        id: 'app-' + index, name: 'Portal "' + index + '"', domain: 'portal.example.test',
        type: 'self_hosted', policy: { action: 'allow', groups: ['engineering', 'operations'] }
    }));
    const accessLogs = Array.from({ length: count - apps.length }, (_, index) => ({
        id: 'event-' + index, userEmail: 'user-' + (index % 150) + '@example.test', appName: "Partner's portal",
        country: 'ZA', ipAddress: '192.0.2.' + (index % 255), action: index % 7 ? 'allow' : 'block',
        timestamp: '2026-11-28T12:00:00.000Z', note: 'policy-é😀 \\" '.repeat(18 + index % 50)
    }));
    return { success: true, overview: { identityProviders: 1 }, fetchedAt: '2026-11-28T12:00:00.000Z', apps, accessLogs };
}

function median(values) {
    return [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
}

async function main() {
    assert.equal(process.env.STACKCTRL_ISOLATED_MYSQL_TEST, '1', 'Explicitly opt in to the disposable loopback MySQL benchmark');
    assert.equal(typeof global.gc, 'function', 'Run the benchmark with node --expose-gc');
    const arg = process.argv[2];
    assert.ok(arg && /^[a-f0-9]{7,40}$/i.test(arg), 'Supply the pre-batching Git commit SHA');
    const baseline = loadBaseline(arg);
    const options = { host: '127.0.0.1', port: 13387, user: 'root', password: '', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const database = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    let pool, created, active;
    try {
        const [[server]] = await admin.query('SELECT VERSION() AS version, @@datadir AS datadir, @@global.max_allowed_packet AS packetLimit');
        assert.match(server.datadir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        assert.equal(server.version, '8.4.7');
        assert.equal(server.packetLimit, 32 * 1024 ** 2);
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        pool = mysql.createPool({ ...options, database, connectionLimit: 4 });
        pool.on('connection', raw => {
            const write = raw.writePacket;
            raw.writePacket = function (packet) {
                if (active && packet.buffer[packet.start + 4] === 3) {
                    const bytes = packet.end - packet.start - 4;
                    active.sqlCommands++;
                    active.maxCommandBytes = Math.max(active.maxCommandBytes, bytes);
                    const prefix = packet.buffer.toString('utf8', packet.start + 5, Math.min(packet.end, packet.start + 44));
                    if (prefix.startsWith('INSERT INTO StackCTRLNetworkEvidence ')) {
                        active.recordInserts++;
                        if (bytes > active.maxRecordInsertBytes) {
                            active.maxRecordInsertBytes = bytes;
                            active.sampleMemory();
                        }
                    }
                }
                return write.call(this, packet);
            };
        });
        for (const sql of current.NETWORK_EVIDENCE_SCHEMA) await pool.query(sql);
        const ddl = fs.readFileSync(require.resolve('../server'), 'utf8')
            .match(/CREATE TABLE IF NOT EXISTS StackCTRLIntelligenceScheduleRuns \([\s\S]*?\) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4/)[0];
        await pool.query(ddl);
        const wrappedPool = {
            query: pool.query.bind(pool),
            async getConnection() {
                const connection = await pool.getConnection();
                const timing = active;
                const begin = connection.beginTransaction.bind(connection);
                const commit = connection.commit.bind(connection);
                connection.beginTransaction = () => {
                    timing.transactionStarted = performance.now();
                    return begin();
                };
                connection.commit = async () => {
                    await commit();
                    timing.transactionMs = performance.now() - timing.transactionStarted;
                };
                return connection;
            }
        };
        const variants = { sequential: baseline.createStore, batched: current.createNetworkEvidenceStore };
        const result = { mysql: server.version, packetLimit: server.packetLimit, baseline: baseline.revision, runs: [], medians: [] };
        const logger = { log() {}, info() {}, warn() {} };
        for (const records of [2973, 16973]) {
            const payload = buildFixture(records);
            for (let cycle = 0; cycle < 3; cycle++) {
                for (const variant of cycle % 2 ? ['batched', 'sequential'] : ['sequential', 'batched']) {
                    const store = variants[variant]({ pool: wrappedPool, logger });
                    global.gc();
                    const startMemory = process.memoryUsage();
                    const stats = { records, variant, cycle: cycle + 1, sqlCommands: 0, recordInserts: 0,
                        maxCommandBytes: 0, maxRecordInsertBytes: 0, peakHeapDeltaBytes: 0, peakRssDeltaBytes: 0 };
                    const sampleMemory = () => {
                        const memory = process.memoryUsage();
                        stats.peakHeapDeltaBytes = Math.max(stats.peakHeapDeltaBytes, memory.heapUsed - startMemory.heapUsed);
                        stats.peakRssDeltaBytes = Math.max(stats.peakRssDeltaBytes, memory.rss - startMemory.rss);
                    };
                    active = { ...stats, sampleMemory };
                    const sampled = setInterval(sampleMemory, 10);
                    const start = performance.now();
                    let saved;
                    try {
                        saved = await runWithCollectionOwnership(pool, { companyId: 1, tenantId: 'cloudflare-network',
                            source: 'cloudflare_network_security', ttlMs: 120000, logger }, () =>
                            store.persistProcessedEvidence({ companyId: 1, collectionStartedAt: new Date(), payload }));
                        sampleMemory();
                    } finally {
                        clearInterval(sampled);
                        Object.assign(stats, { elapsedMs: performance.now() - start, transactionMs: active.transactionMs,
                            sqlCommands: active.sqlCommands, recordInserts: active.recordInserts,
                            maxCommandBytes: active.maxCommandBytes, maxRecordInsertBytes: active.maxRecordInsertBytes });
                        active = null;
                    }
                    assert.equal(saved.recordCount, records);
                    const [[stored]] = await pool.query('SELECT COUNT(*) AS n FROM StackCTRLNetworkEvidence WHERE SnapshotID = ?', [saved.snapshotId]);
                    assert.equal(stored.n, records);
                    result.runs.push(stats);
                    await pool.query('DELETE FROM StackCTRLNetworkEvidenceSnapshots WHERE ID = ?', [saved.snapshotId]);
                }
            }
            for (const variant of Object.keys(variants)) {
                const runs = result.runs.filter(run => run.records === records && run.variant === variant);
                const fields = ['elapsedMs', 'transactionMs', 'sqlCommands', 'recordInserts', 'maxCommandBytes',
                    'maxRecordInsertBytes', 'peakHeapDeltaBytes', 'peakRssDeltaBytes'];
                result.medians.push({ records, variant, ...Object.fromEntries(fields.map(field => [
                    field, Number(median(runs.map(run => run[field])).toFixed(2))
                ])) });
            }
        }
        console.log(JSON.stringify(result, null, 2));
    } finally {
        try {
            await pool?.end();
            if (created) await admin.query('DROP DATABASE ??', [database]);
        } finally {
            await admin.end();
        }
    }
}

main().catch(error => {
    console.error(error.code || error.message);
    process.exitCode = 1;
});
