const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function loadReportTimeoutHelper() {
    const source = fs.readFileSync('server.js', 'utf8');
    const start = source.indexOf('function withSunbirdReportTimeout(task, timeoutMs, label) {');
    const end = source.indexOf('async function fetchSunbirdPowerBIIntelligence', start);
    assert.ok(start >= 0 && end > start, 'report timeout helper must be present');
    return vm.runInNewContext(`${source.slice(start, end)}; withSunbirdReportTimeout;`, { setTimeout, clearTimeout, Promise, Error });
}

test('live report timeout rejects a stalled optional read with a classified error', async () => {
    const withSunbirdReportTimeout = loadReportTimeoutHelper();
    await assert.rejects(
        () => withSunbirdReportTimeout(() => new Promise(resolve => setTimeout(resolve, 50)), 10, 'Test live read'),
        error => error.code === 'SUNBIRD_REPORT_TIMEOUT' && /Test live read exceeded 10ms/.test(error.message)
    );
});

test('reports endpoint keeps live enrichment bounded and treats the view audit as optional', () => {
    const source = fs.readFileSync('server.js', 'utf8');
    const start = source.indexOf("app.get('/api/sunbird/reports'");
    const end = source.indexOf("app.get('/api/sunbird/reports/live-evidence'", start);
    const route = source.slice(start, end);
    assert.match(route, /domainTimeoutMs: SUNBIRD_REPORT_LIVE_DOMAIN_TIMEOUT_MS/);
    assert.match(route, /SUNBIRD_REPORT_LIVE_FINAL_TIMEOUT_MS/);
    assert.match(route, /SUNBIRD_REPORT_LIVE_IDENTITY_TIMEOUT_MS/);
    assert.match(route, /'Report view audit'/);
    assert.match(route, /saved_report_fallback/);
    const serviceSource = fs.readFileSync('services/enterprise-intelligence.js', 'utf8');
    assert.match(serviceSource, /queryTimeoutMs > 0 \? \{ sql, timeout:/);
    const schema = fs.readFileSync('sql/stackctrl-enterprise-intelligence.sql', 'utf8');
    assert.match(schema, /ix_domain_intelligence_latest_lookup/);
    assert.match(schema, /ix_enterprise_synthesis_latest_lookup/);
    assert.match(route, /client_request_aborted/);
    assert.match(route, /live_domain_intelligence_complete/);
    assert.match(route, /live_final_synthesis_complete/);
    assert.match(route, /report_load_failed/);
    assert.match(source, /traceId/);
    assert.match(source, /elapsedMs/);
});
test('enterprise intelligence schema migration is MySQL compatible', () => {
    const schema = fs.readFileSync('sql/stackctrl-enterprise-intelligence.sql', 'utf8');
    assert.doesNotMatch(schema, /CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS/i);
    assert.match(schema, /KEY ix_domain_intelligence_latest_lookup \(CompanyID, DomainKey, Status, ID\)/);
    assert.match(schema, /KEY ix_enterprise_synthesis_latest_lookup \(CompanyID, Status, ID\)/);
    const server = fs.readFileSync('server.js', 'utf8');
    assert.match(server, /async function ensureTableExists\(tableName\)/);
    assert.match(server, /async function ensureTableColumn\(tableName, columnName, definition\)/);
    assert.match(server, /error\.code === 'ER_DUP_FIELDNAME'/);
    assert.match(server, /Optional legacy invoice migrations must not prevent startup/);
});
test('enterprise daily automation protects the trigger and acknowledges deferred work with HTTP 202', async () => {
    const enterpriseSource = fs.readFileSync('services/enterprise-intelligence.js', 'utf8');
    assert.match(enterpriseSource, /loadScheduledEnterpriseCompanyIds/);
    assert.match(enterpriseSource, /SELECT CompanyID FROM SunbirdReportSettings/);
    assert.match(enterpriseSource, /event: 'scheduled_tenant_discovery'/);
    const serverSource = fs.readFileSync('server.js', 'utf8');
    assert.match(serverSource, /STACKCTRL_AUTOMATION_TRIGGER_SECRET/);
    assert.match(serverSource, /\/api\/internal\/automation\/enterprise-hourly/);
    assert.match(serverSource, /enterprise_daily_trigger/);
    assert.match(serverSource, /finalizeSunbirdDailyAutomation/);
    assert.match(serverSource, /x-cloudscheduler-scheduletime/);
    assert.match(serverSource, /ENTERPRISE_AI_AUTOMATION_ENABLED \|\| 'false'/);

    const start = serverSource.indexOf("app.post(['/api/internal/automation/enterprise-hourly'");
    const end = serverSource.indexOf('const adminIntelligenceService', start);
    assert.ok(start >= 0 && end > start);
    let handler;
    let result;
    const scheduledTime = new Date('2026-11-30T06:00:00Z');
    const trigger = test.mock.fn(async () => result);
    const backfill = test.mock.fn(async () => 1);
    vm.runInNewContext(serverSource.slice(start, end), {
        app: { post(_paths, callback) { handler = callback; } },
        process: { env: { STACKCTRL_AUTOMATION_TRIGGER_SECRET: 'fixture' } },
        hasValidEnterpriseAutomationTrigger: req => req.authorized,
        parseCloudSchedulerScheduleTime: value => {
            assert.equal(value, scheduledTime.toISOString());
            return scheduledTime;
        },
        beginSunbirdOperation: () => ({ step() {}, finish() {} }),
        enterpriseIntelligenceService: { runDailyAutomationTick: trigger },
        runScheduledIdentityBackfill: backfill
    });
    const invoke = async authorized => {
        const response = { status(code) { this.code = code; return this; }, json(body) { this.body = body; } };
        await handler({ authorized, path: '/api/internal/automation/enterprise-daily', get: () => scheduledTime.toISOString() }, response);
        return response;
    };
    assert.equal((await invoke(false)).code, 403);
    assert.equal(trigger.mock.callCount(), 0);
    assert.equal(backfill.mock.callCount(), 0);
    for (const [status, code] of [['deferred', 202], ['completed', 200], ['failed', 500]]) {
        result = { status, companies: [] };
        const response = await invoke(true);
        assert.equal(response.code, code);
        assert.equal(response.body.status, status);
        assert.equal(response.body.success, code < 400);
    }
    assert.equal(backfill.mock.callCount(), 3);
    assert.equal(trigger.mock.calls[0].arguments[0].force, true);
    assert.equal(trigger.mock.calls[0].arguments[0].now, scheduledTime);
});
