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

test('an admitted operation finishes its nested work after suspension and new work is refused', async t => {
    t.mock.method(releaseSettings, 'reportingEnabled', () => true);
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
