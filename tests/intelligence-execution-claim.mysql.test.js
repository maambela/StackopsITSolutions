const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { createRequire } = require('node:module');
const { randomUUID } = require('node:crypto');
const mysql = require('mysql2/promise');
const releaseSettings = require('../services/intelligence/release-settings');
const { createStackCTRLIntelligenceScheduler } = require('../services/intelligence/scheduler');

const claimKey = 'stackctrl:manual-intelligence-execution';
const policyPath = require.resolve('../services/intelligence/reporting-policy');

function loadPolicyInstance() {
    const loaded = { exports: {} };
    const load = new Function('require', 'module', 'exports', fs.readFileSync(policyPath, 'utf8'));
    load(createRequire(policyPath), loaded, loaded.exports);
    return loaded.exports;
}

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

function interceptPool(pool, intercept) {
    return {
        async getConnection() {
            const connection = await pool.getConnection();
            return {
                query(sql, params) {
                    return intercept({ connection, sql, params, next: () => connection.query(sql, params) });
                },
                release: () => connection.release(),
                destroy: () => connection.destroy()
            };
        }
    };
}

test('isolated MySQL keeps manual Intelligence ownership durable and fail-closed', {
    skip: process.env.STACKCTRL_INTELLIGENCE_EXECUTION_MYSQL_TEST !== '1'
}, async () => {
    const options = { host: '127.0.0.1', port: 13387, user: 'root', password: '', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const database = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    const pools = [];
    let created = false;
    const originalMode = releaseSettings.reportingMode;
    releaseSettings.reportingMode = () => 'manual';

    const createPool = () => {
        const pool = mysql.createPool({ ...options, database, connectionLimit: 4, multipleStatements: true });
        pools.push(pool);
        return pool;
    };
    const countClaims = async pool => {
        const [[row]] = await pool.query(
            'SELECT COUNT(*) AS count FROM StackCTRLIntelligenceScheduleRuns WHERE DeduplicationKey = ?',
            [claimKey]
        );
        return Number(row.count);
    };

    try {
        const [[instance]] = await admin.query('SELECT @@datadir AS dataDir');
        assert.match(instance.dataDir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i,
            'Refusing to write outside the explicitly disposable local MySQL instance');
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        const poolA = createPool();
        const poolB = createPool();
        await poolA.query(fs.readFileSync(path.join(__dirname, '../sql/stackctrl-intelligence-schedules.sql'), 'utf8'));
        await poolA.query('CREATE TABLE StackCTRLTenantEvidenceSnapshots (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME) ENGINE=InnoDB');
        await poolA.query('CREATE TABLE StackCTRLTenantAIOutputs (ID BIGINT PRIMARY KEY, CompanyID BIGINT, CreatedAt DATETIME) ENGINE=InnoDB');
        const policyA = loadPolicyInstance();
        const policyB = loadPolicyInstance();
        policyA.configureManualExecutionPool(poolA);
        policyB.configureManualExecutionPool(poolB);
        const scheduler = createStackCTRLIntelligenceScheduler({ pool: poolA, intelligenceService: {} });

        let otherCompanyRan = false;
        await assert.rejects(policyA.runManualIntelligence(2, () => { otherCompanyRan = true; }), {
            code: 'INTELLIGENCE_MANUAL_COMPANY_FORBIDDEN'
        });
        assert.equal(otherCompanyRan, false);
        assert.equal(await countClaims(poolA), 0);

        assert.equal(await policyA.runManualIntelligence(1, async () => 'completed'), 'completed');
        assert.equal(await countClaims(poolA), 0);

        const started = deferred();
        const finish = deferred();
        const first = policyA.runManualIntelligence(1, async () => {
            started.resolve();
            await finish.promise;
            return 'completed after contention';
        });
        await started.promise;
        let competitorRan = false;
        await assert.rejects(policyB.runManualIntelligence(1, () => { competitorRan = true; }), {
            code: 'INTELLIGENCE_EXECUTION_BUSY'
        });
        assert.equal(competitorRan, false);
        assert.equal(await countClaims(poolB), 1);
        finish.resolve();
        assert.equal(await first, 'completed after contention');
        assert.equal(await countClaims(poolA), 0);

        const competingCode = `
            const mysql = require('mysql2/promise');
            const releaseSettings = require('./services/intelligence/release-settings');
            releaseSettings.reportingMode = () => 'manual';
            const policy = require('./services/intelligence/reporting-policy');
            const pool = mysql.createPool(JSON.parse(process.argv[1]));
            policy.configureManualExecutionPool(pool);
            policy.runManualIntelligence(1, async () => {
                require('node:fs').writeSync(1, 'CLAIM_HELD\\\\n');
                await new Promise(resolve => process.stdin.once('data', resolve));
            }).then(() => process.exit(0)).catch(error => {
                require('node:fs').writeSync(2, String(error.stack || error));
                process.exit(2);
            });
        `;
        const contenderCode = `
            const mysql = require('mysql2/promise');
            const releaseSettings = require('./services/intelligence/release-settings');
            releaseSettings.reportingMode = () => 'manual';
            const policy = require('./services/intelligence/reporting-policy');
            const pool = mysql.createPool(JSON.parse(process.argv[1]));
            policy.configureManualExecutionPool(pool);
            policy.runManualIntelligence(1, () => process.exit(0)).catch(error => {
                require('node:fs').writeSync(2, String(error.code || error));
                process.exit(error.code === 'INTELLIGENCE_EXECUTION_BUSY' ? 4 : 5);
            });
        `;
        const childOptions = JSON.stringify({ ...options, database, connectionLimit: 2 });
        const firstProcess = spawn(process.execPath, ['-e', competingCode, childOptions], {
            cwd: path.join(__dirname, '..'), stdio: ['pipe', 'pipe', 'pipe']
        });
        let firstOutput = '';
        let firstError = '';
        firstProcess.stdout.on('data', chunk => { firstOutput += chunk.toString(); });
        firstProcess.stderr.on('data', chunk => { firstError += chunk.toString(); });
        await new Promise((resolve, reject) => {
            const timeout = setTimeout(() => reject(new Error('First application process did not acquire its claim.')), 15000);
            const check = () => {
                if (firstOutput.includes('CLAIM_HELD')) {
                    clearTimeout(timeout);
                    resolve();
                }
            };
            firstProcess.stdout.on('data', check);
            firstProcess.once('error', error => { clearTimeout(timeout); reject(error); });
            firstProcess.once('exit', code => {
                if (!firstOutput.includes('CLAIM_HELD')) {
                    clearTimeout(timeout);
                    reject(new Error(`First application process exited early (${code}): ${firstError}`));
                }
            });
        });
        const contender = spawnSync(process.execPath, ['-e', contenderCode, childOptions], {
            cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 15000
        });
        assert.equal(contender.status, 4, contender.stderr);
        assert.match(contender.stderr, /INTELLIGENCE_EXECUTION_BUSY/);
        firstProcess.stdin.end('continue\\n');
        const firstExit = await new Promise((resolve, reject) => {
            const timeout = setTimeout(() => reject(new Error('First application process did not release its claim.')), 15000);
            firstProcess.once('error', error => { clearTimeout(timeout); reject(error); });
            firstProcess.once('exit', (code, signal) => {
                clearTimeout(timeout);
                resolve({ code, signal });
            });
        });
        assert.equal(firstExit.code, 0, firstError);
        assert.equal(await countClaims(poolA), 0);

        let lostConnectionId;
        const connectionLossPolicy = loadPolicyInstance();
        connectionLossPolicy.configureManualExecutionPool(interceptPool(poolA, async ({ connection, sql, next }) => {
            if (sql.includes('INSERT INTO StackCTRLIntelligenceScheduleRuns')) {
                const [[identity]] = await connection.query('SELECT CONNECTION_ID() AS id');
                lostConnectionId = Number(identity.id);
            }
            return next();
        }));
        const connectionStarted = deferred();
        const finishAfterDisconnect = deferred();
        const runningAfterDisconnect = connectionLossPolicy.runManualIntelligence(1, async () => {
            connectionStarted.resolve();
            await finishAfterDisconnect.promise;
        });
        await connectionStarted.promise;
        assert.ok(Number.isSafeInteger(lostConnectionId));
        await admin.query(`KILL ${lostConnectionId}`);
        await assert.rejects(policyB.runManualIntelligence(1, () => assert.fail('Overlapping execution started')), {
            code: 'INTELLIGENCE_EXECUTION_BUSY'
        });
        assert.equal(await countClaims(poolB), 1);
        finishAfterDisconnect.resolve();
        await runningAfterDisconnect;
        assert.equal(await countClaims(poolA), 0);
        assert.equal(await policyB.runManualIntelligence(1, async () => 'reconnected'), 'reconnected');

        const uncertainInsertPolicy = loadPolicyInstance();
        uncertainInsertPolicy.configureManualExecutionPool(interceptPool(poolA, async ({ sql, next }) => {
            if (sql.includes('INSERT INTO StackCTRLIntelligenceScheduleRuns')) {
                await next();
                throw Object.assign(new Error('Simulated connection loss after insert commit'), {
                    code: 'PROTOCOL_CONNECTION_LOST'
                });
            }
            return next();
        }));
        assert.equal(await uncertainInsertPolicy.runManualIntelligence(1, async () => 'verified owner'), 'verified owner');
        assert.equal(await countClaims(poolA), 0);

        const uncertainNoCommitPolicy = loadPolicyInstance();
        uncertainNoCommitPolicy.configureManualExecutionPool(interceptPool(poolA, async ({ sql, next }) => {
            if (sql.includes('INSERT INTO StackCTRLIntelligenceScheduleRuns')) {
                throw Object.assign(new Error('Simulated connection loss before insert'), {
                    code: 'PROTOCOL_CONNECTION_LOST'
                });
            }
            return next();
        }));
        let uncertainWorkRan = false;
        await assert.rejects(uncertainNoCommitPolicy.runManualIntelligence(1, () => { uncertainWorkRan = true; }), {
            code: 'INTELLIGENCE_EXECUTION_CLAIM_UNCERTAIN'
        });
        assert.equal(uncertainWorkRan, false);
        assert.equal(await countClaims(poolA), 0);

        const uncertainDeletePolicy = loadPolicyInstance();
        uncertainDeletePolicy.configureManualExecutionPool(interceptPool(poolA, async ({ sql, next }) => {
            if (sql.includes('DELETE FROM StackCTRLIntelligenceScheduleRuns')) {
                await next();
                throw Object.assign(new Error('Simulated connection loss after delete commit'), {
                    code: 'PROTOCOL_CONNECTION_LOST'
                });
            }
            return next();
        }));
        assert.equal(await uncertainDeletePolicy.runManualIntelligence(1, async () => 'released'), 'released');
        assert.equal(await countClaims(poolA), 0);

        const childCode = `
            const mysql = require('mysql2/promise');
            const releaseSettings = require('./services/intelligence/release-settings');
            releaseSettings.reportingMode = () => 'manual';
            const policy = require('./services/intelligence/reporting-policy');
            const pool = mysql.createPool(JSON.parse(process.argv[1]));
            policy.configureManualExecutionPool(pool);
            policy.runManualIntelligence(1, async () => {
                require('node:fs').writeSync(1, 'CLAIM_CREATED\\\\n');
                process.exit(0);
            }).catch(error => {
                require('node:fs').writeSync(2, String(error.stack || error));
                process.exit(2);
            });
        `;
        const child = spawnSync(process.execPath, ['-e', childCode, JSON.stringify({
            ...options, database, connectionLimit: 2
        })], { cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 15000 });
        assert.equal(child.status, 0, child.stderr);
        assert.match(child.stdout, /CLAIM_CREATED/);
        const [[abandoned]] = await poolA.query(
            'SELECT ID, CompanyID, CreatedByEmail, Status FROM StackCTRLIntelligenceScheduleRuns WHERE DeduplicationKey = ?',
            [claimKey]
        );
        assert.ok(abandoned);
        assert.equal(abandoned.CompanyID, 1);
        assert.equal(abandoned.Status, 'started');
        const schedulerStatus = await scheduler.getSchedulerStatus(1, { includePayloads: false });
        assert.deepEqual(schedulerStatus.recentRuns, []);
        await assert.rejects(policyB.runManualIntelligence(1, () => assert.fail('Abandoned claim was taken over')), {
            code: 'INTELLIGENCE_EXECUTION_BUSY'
        });

        const [recovered] = await poolA.query(
            `DELETE FROM StackCTRLIntelligenceScheduleRuns
             WHERE ID = ? AND CompanyID = 1 AND DeduplicationKey = ?
               AND CreatedByEmail = ? AND Status = 'started'`,
            [abandoned.ID, claimKey, abandoned.CreatedByEmail]
        );
        assert.equal(recovered.affectedRows, 1);
        assert.equal(await policyB.runManualIntelligence(1, async () => 'recovered'), 'recovered');
        assert.equal(await countClaims(poolA), 0);

        const staleStarted = deferred();
        const finishStale = deferred();
        const staleOwner = policyA.runManualIntelligence(1, async () => {
            staleStarted.resolve();
            await finishStale.promise;
        });
        await staleStarted.promise;
        const [[oldClaim]] = await poolA.query(
            'SELECT ID, CreatedByEmail FROM StackCTRLIntelligenceScheduleRuns WHERE DeduplicationKey = ?',
            [claimKey]
        );
        // Simulate out-of-band replacement only to prove a stale owner cannot delete the new claim.
        await poolA.query('DELETE FROM StackCTRLIntelligenceScheduleRuns WHERE ID = ?', [oldClaim.ID]);

        const newStarted = deferred();
        const finishNew = deferred();
        const newOwner = policyB.runManualIntelligence(1, async () => {
            newStarted.resolve();
            await finishNew.promise;
        });
        await newStarted.promise;
        finishStale.resolve();
        await assert.rejects(staleOwner, { code: 'INTELLIGENCE_EXECUTION_CLAIM_UNCERTAIN' });
        const [[current]] = await poolA.query(
            'SELECT ID, CreatedByEmail FROM StackCTRLIntelligenceScheduleRuns WHERE DeduplicationKey = ?',
            [claimKey]
        );
        assert.notEqual(String(current.ID), String(oldClaim.ID));
        assert.notEqual(current.CreatedByEmail, oldClaim.CreatedByEmail);
        finishNew.resolve();
        await newOwner;
        assert.equal(await countClaims(poolA), 0);
    } finally {
        releaseSettings.reportingMode = originalMode;
        await Promise.all(pools.map(pool => pool.end().catch(() => {})));
        if (created) await admin.query('DROP DATABASE ??', [database]).catch(() => {});
        await admin.end();
    }
});
