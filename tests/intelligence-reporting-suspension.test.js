const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const express = require('express');
const policy = require('../services/intelligence/reporting-policy');
const releaseSettings = require('../services/intelligence/release-settings');
const { chunkedSnapshotsEnabled } = require('../services/intelligence/intelligence-payload-chunks');
const { createStackCTRLIntelligenceService } = require('../services/stackctrl-intelligence');
const { createStackCTRLIntelligenceScheduler } = require('../services/intelligence/scheduler');
const { createEnterpriseIntelligenceService } = require('../services/enterprise-intelligence');
const { createAdminIntelligenceService } = require('../services/admin-intelligence');
const { createAdminIntelligenceRouter } = require('../routes/admin-intelligence');
const { createStackCTRLIntelligenceRouter } = require('../routes/stackctrl-intelligence');

const suspended = { code: 'INTELLIGENCE_REPORTING_SUSPENDED' };
const source = fs.readFileSync(require.resolve('../server'), 'utf8');

function createManualClaimPool() {
    let claim = null;
    let nextId = 0;
    let acquired = 0;
    let released = 0;
    return {
        getConnection: async () => ({
            async query(sql, params = []) {
                if (sql.includes('INSERT INTO StackCTRLIntelligenceScheduleRuns')) {
                    acquired += 1;
                    if (claim) throw Object.assign(new Error('Duplicate key'), { code: 'ER_DUP_ENTRY' });
                    claim = {
                        ID: ++nextId,
                        CompanyID: params[0],
                        DeduplicationKey: params[1],
                        CreatedByEmail: params[2],
                        Status: 'started'
                    };
                    return [{ insertId: claim.ID }, []];
                }
                if (sql.includes('SELECT ID, CreatedByEmail')) {
                    return [[claim && claim.DeduplicationKey === params[0] ? claim : null].filter(Boolean), []];
                }
                if (sql.includes('DELETE FROM StackCTRLIntelligenceScheduleRuns')) {
                    if (claim && String(claim.ID) === String(params[0]) &&
                        claim.CompanyID === params[1] && claim.DeduplicationKey === params[2] &&
                        claim.CreatedByEmail === params[3] && claim.Status === 'started') {
                        claim = null;
                        released += 1;
                        return [{ affectedRows: 1 }, []];
                    }
                    return [{ affectedRows: 0 }, []];
                }
                throw new Error('Unexpected manual claim query: ' + sql);
            },
            release() {},
            destroy() {}
        }),
        get claim() { return claim; },
        get acquired() { return acquired; },
        get released() { return released; }
    };
}

test('release modes gate automatic work and expose only the intended reporting state', async t => {
    assert.equal(releaseSettings.reportingMode(), 'disabled');
    assert.equal(releaseSettings.manualCompanyId(), 1);
    assert.equal(releaseSettings.chunkedSnapshotsEnabled(), false);
    const mode = t.mock.method(releaseSettings, 'reportingMode', () => 'disabled');
    assert.equal(policy.reportingMode(), 'disabled');
    assert.equal(policy.reportingEnabled(), false);
    await assert.rejects(policy.runManualIntelligence(1, () => 'unexpected'), suspended);
    assert.deepEqual(await policy.reportingTask(() => 'unexpected', true)(),
        { status: 'disabled', ...suspended });

    mode.mock.mockImplementation(() => 'manual');
    assert.equal(policy.reportingEnabled(), false);
    policy.configureManualExecutionPool(createManualClaimPool());
    t.after(() => policy.configureManualExecutionPool(null));
    let executions = 0;
    assert.deepEqual(await policy.reportingTask(() => { executions += 1; return 'unexpected'; }, true)(),
        { status: 'disabled', ...suspended });
    await assert.rejects(policy.runManualIntelligence(2, () => { executions += 1; }), {
        code: 'INTELLIGENCE_MANUAL_COMPANY_FORBIDDEN'
    });
    assert.equal(await policy.runManualIntelligence(1, () => { executions += 1; return 'manual'; }), 'manual');
    assert.equal(executions, 1);

    mode.mock.mockImplementation(() => 'enabled');
    assert.equal(policy.reportingEnabled(), true);
    assert.equal(await policy.runManualIntelligence(2, () => 'enabled'), 'enabled');
    assert.equal(await policy.reportingTask(() => 'automatic-enabled', true)(), 'automatic-enabled');
});

test('manual execution is company-scoped, durably claimed, and rejects overlap', async t => {
    t.mock.method(releaseSettings, 'reportingMode', () => 'manual');
    const pool = createManualClaimPool();
    policy.configureManualExecutionPool(pool);
    t.after(() => policy.configureManualExecutionPool(null));
    let releaseWork;
    const waiting = new Promise(resolve => { releaseWork = resolve; });

    let ran = 0;
    await assert.rejects(policy.runManualIntelligence(2, () => { ran += 1; }), {
        code: 'INTELLIGENCE_MANUAL_COMPANY_FORBIDDEN'
    });

    const first = policy.runManualIntelligence(1, async () => {
        ran += 1;
        await waiting;
        return 'done';
    });
    await assert.rejects(policy.runManualIntelligence(1, () => { ran += 1; }), {
        code: 'INTELLIGENCE_EXECUTION_BUSY'
    });
    releaseWork();
    assert.equal(await first, 'done');
    assert.equal(ran, 1);
    assert.equal(pool.acquired, 1);
    assert.equal(pool.released, 1);
    assert.equal(pool.claim, null);

    pool.getConnection = async () => ({
        async query(sql, params = []) {
            if (sql.includes('INSERT INTO StackCTRLIntelligenceScheduleRuns')) {
                throw Object.assign(new Error('Duplicate key'), { code: 'ER_DUP_ENTRY' });
            }
            if (sql.includes('SELECT ID, CreatedByEmail')) return [[pool.claim], []];
            throw new Error('Unexpected manual claim query: ' + sql);
        },
        release() {},
        destroy() {}
    });
    await assert.rejects(policy.runManualIntelligence(1, () => { ran += 1; }), {
        code: 'INTELLIGENCE_EXECUTION_BUSY'
    });
    assert.equal(ran, 1);

    policy.configureManualExecutionPool({
        async getConnection() { throw new Error('Database unavailable'); }
    });
    await assert.rejects(policy.runManualIntelligence(1, () => { ran += 1; }), {
        code: 'INTELLIGENCE_EXECUTION_CLAIM_UNCERTAIN'
    });
    assert.equal(ran, 1);
});

test('manual HTTP execution preserves admin authorization and rejects other companies before processing', async t => {
    t.mock.method(releaseSettings, 'reportingMode', () => 'manual');
    policy.configureManualExecutionPool(createManualClaimPool());
    t.after(() => policy.configureManualExecutionPool(null));
    const runAnalysis = t.mock.fn(async () => ({ runId: 7 }));
    const app = express();
    app.use(express.json());
    app.use('/admin', createAdminIntelligenceRouter({
        authenticateToken: (req, _res, next) => { req.user = { role: req.get('X-Test-Role') || 'admin' }; next(); },
        adminIntelligenceService: {
            runAnalysis,
            getTenant: async () => ({})
        }
    }));
    const server = await new Promise(resolve => { const listener = app.listen(0, '127.0.0.1', () => resolve(listener)); });
    t.after(() => server.close());
    const base = `http://127.0.0.1:${server.address().port}/admin/tenant`;

    const client = await fetch(`${base}/1/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Test-Role': 'client' },
        body: '{}'
    });
    assert.equal(client.status, 403);
    assert.equal(runAnalysis.mock.callCount(), 0);

    const otherCompany = await fetch(`${base}/2/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(otherCompany.status, 403);
    const denied = await otherCompany.json();
    assert.equal(denied.code, 'INTELLIGENCE_MANUAL_COMPANY_FORBIDDEN');
    assert.match(denied.message, /restricted to Company 1/);
    assert.equal(runAnalysis.mock.callCount(), 0);

    const companyOne = await fetch(`${base}/1/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(companyOne.status, 201);
    assert.equal(runAnalysis.mock.callCount(), 1);
});

test('reporting entry points exit before database work and forced schedules cannot bypass suspension', async t => {
    for (const key of ['STACKCTRL_INTELLIGENCE_REPORTING_ENABLED', 'STACKCTRL_CHUNKED_SNAPSHOTS_ENABLED']) {
        const prior = process.env[key];
        process.env[key] = 'true';
        t.after(() => {
            if (prior === undefined) delete process.env[key];
            else process.env[key] = prior;
        });
    }
    assert.equal(policy.reportingEnabled(), false);
    assert.equal(chunkedSnapshotsEnabled(), false);
    const pool = { query: t.mock.fn(async () => [[]]), getConnection: t.mock.fn() };
    const azureOpenAI = { createJsonCompletion: t.mock.fn() };
    const service = createStackCTRLIntelligenceService({ pool, azureOpenAI, refreshSource: t.mock.fn() });
    const scheduler = createStackCTRLIntelligenceScheduler({ pool, intelligenceService: service });
    const enterprise = createEnterpriseIntelligenceService({ pool, azureOpenAI, schedulerService: scheduler });
    const admin = createAdminIntelligenceService({ pool, azureOpenAI, intelligenceService: service, schedulerService: scheduler });
    for (const method of [
        service.bootstrap, service.createSnapshot, service.createSnapshotFromBuiltContext, service.analyseSnapshot,
        service.buildTenantAIContext, service.buildCompactContext, service.runPeriodIntelligence,
        scheduler.runNow, scheduler.createScheduledSnapshot, scheduler.runTenantDataCollection,
        scheduler.getHistoricalSnapshotContext, scheduler.runScheduledAzureAnalysis, scheduler.detectCriticalIntelligenceTriggers,
        enterprise.runEnterpriseReport, enterprise.publishCompletedRun, enterprise.runEnterpriseSynthesis, enterprise.runRollupReport,
        admin.createSnapshot, admin.runAnalysis, admin.runPeriod, admin.buildCompactContext, admin.runFullTest
    ]) {
        await assert.rejects(method({ companyId: 1, force: true }), suspended);
    }
    for (const method of [service.bootstrapAvailableTenants, scheduler.runScheduledTick, enterprise.runScheduledTick, enterprise.runDailyAutomationTick]) {
        assert.deepEqual(await method({ companyId: 1, force: true }), { status: 'disabled', ...suspended });
    }
    assert.equal(pool.query.mock.callCount(), 0);
    assert.equal(pool.getConnection.mock.callCount(), 0);
    assert.equal(azureOpenAI.createJsonCompletion.mock.callCount(), 0);
    assert.deepEqual(await service.getLatest({ companyId: 1 }), { outputs: [], risks: [], recommendations: [], trends: [] });
});

test('paused authenticated POSTs reject early and historical GETs still respond', async t => {
    const app = express();
    const authenticateToken = (req, _res, next) => { req.user = { role: 'admin' }; next(); };
    const getAccessContextByUser = t.mock.fn(async () => ({ companyId: 1 }));
    const createSnapshot = t.mock.fn();
    app.use('/intelligence', createStackCTRLIntelligenceRouter({
        authenticateToken, getAccessContextByUser, intelligenceService: { createSnapshot }, schedulerService: {}
    }));
    app.use('/admin', createAdminIntelligenceRouter({
        authenticateToken, adminIntelligenceService: { createSnapshot, getTenant: async () => ({ history: [{ ID: 81 }] }) }
    }));
    const server = await new Promise(resolve => { const listener = app.listen(0, '127.0.0.1', () => resolve(listener)); });
    t.after(() => server.close());
    const base = 'http://127.0.0.1:' + server.address().port;
    for (const path of ['/intelligence/context', '/intelligence/analyze', '/intelligence/scheduler/run-now',
        '/admin/tenant/1/snapshot', '/admin/tenant/1/enterprise/domain', '/admin/tenant/1/enterprise/42/publish-report']) {
        const result = await fetch(base + path, { method: 'POST' });
        assert.equal(result.status, 409);
        assert.equal((await result.json()).code, suspended.code);
    }
    assert.equal(getAccessContextByUser.mock.callCount(), 0);
    assert.equal(createSnapshot.mock.callCount(), 0);
    const saved = await fetch(base + '/admin/tenant/1');
    assert.equal(saved.status, 200);
    assert.deepEqual((await saved.json()).history, [{ ID: 81 }]);
});

test('the external daily trigger still runs independent Identity backfill while reporting is paused', async t => {
    const backfill = t.mock.fn(async () => 1);
    const report = t.mock.fn();
    let handler;
    const from = source.indexOf("app.post(['/api/internal/automation/enterprise-hourly'");
    const to = source.indexOf('const adminIntelligenceService', from);
    vm.runInNewContext(source.slice(from, to), {
        app: { post(_routes, callback) { handler = callback; } },
        process: { env: { STACKCTRL_AUTOMATION_TRIGGER_SECRET: 'fixture' } },
        hasValidEnterpriseAutomationTrigger: () => true,
        parseCloudSchedulerScheduleTime: () => new Date(),
        beginSunbirdOperation: () => ({ step() {}, finish() {} }),
        enterpriseIntelligenceService: { runDailyAutomationTick: policy.reportingTask(report, true) },
        runScheduledIdentityBackfill: backfill
    });
    const response = { status(code) { this.code = code; return this; }, json(value) { return value; } };
    const result = await handler({ path: '/api/internal/automation/enterprise-daily', get() {} }, response);
    assert.deepEqual({ ...result }, { success: true, status: 'disabled', ...suspended });
    assert.equal(response.code, 200);
    assert.equal(backfill.mock.callCount(), 1);
    assert.equal(report.mock.callCount(), 0);
});

test('manual mode suppresses externally triggered Enterprise Intelligence while retaining evidence backfill', async t => {
    t.mock.method(releaseSettings, 'reportingMode', () => 'manual');
    const backfill = t.mock.fn(async () => 1);
    const report = t.mock.fn();
    let handler;
    const from = source.indexOf("app.post(['/api/internal/automation/enterprise-hourly'");
    const to = source.indexOf('const adminIntelligenceService', from);
    vm.runInNewContext(source.slice(from, to), {
        app: { post(_routes, callback) { handler = callback; } },
        process: { env: { STACKCTRL_AUTOMATION_TRIGGER_SECRET: 'fixture' } },
        hasValidEnterpriseAutomationTrigger: () => true,
        parseCloudSchedulerScheduleTime: () => new Date(),
        beginSunbirdOperation: () => ({ step() {}, finish() {} }),
        enterpriseIntelligenceService: { runDailyAutomationTick: policy.reportingTask(report, true) },
        runScheduledIdentityBackfill: backfill
    });
    const response = { status(code) { this.code = code; return this; }, json(value) { return value; } };
    const result = await handler({ path: '/api/internal/automation/enterprise-daily', get() {} }, response);
    assert.deepEqual({ ...result }, { success: true, status: 'disabled', ...suspended });
    assert.equal(response.code, 200);
    assert.equal(backfill.mock.callCount(), 1);
    assert.equal(report.mock.callCount(), 0);
});

test('an admitted operation finishes its nested work after suspension and new work is refused', async t => {
    t.mock.method(releaseSettings, 'reportingMode', () => 'enabled');
    let resume;
    const blocked = new Promise(resolve => { resume = resolve; });
    const operation = policy.runReporting(async () => {
        await blocked;
        return policy.runReporting(() => 'completed');
    });
    const drained = policy.drainReporting();
    await assert.rejects(policy.runReporting(() => assert.fail('new reporting job started')), suspended);
    resume();
    assert.equal(await operation, 'completed');
    await drained;
});
