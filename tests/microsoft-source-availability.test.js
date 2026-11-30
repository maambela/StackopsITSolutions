const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { MICROSOFT_SOURCE_KEYS, microsoftSourceReason } = require('../services/intelligence/microsoft-source-availability');
const { runSourceAdapter } = require('../services/intelligence/source-adapters');
const { buildDeviceDashboardPayload } = require('../services/intelligence/device-dashboard-processor');

const server = fs.readFileSync(require.resolve('../server'), 'utf8').replace(/\r\n/g, '\n');
function section(from, to) {
    const start = server.indexOf(from);
    const end = server.indexOf(to, start + from.length);
    assert.ok(start >= 0 && end > start);
    return server.slice(start, end);
}

test('only an explicitly complete Microsoft source with a measured zero is verified empty', () => {
    const cases = [
        [{ complete: true, recordsFetched: 0 }, 'verified_empty'],
        [{ complete: true, recordsFetched: 1 }, 'complete'],
        [{ recordsFetched: 0 }, 'unverified'],
        [{ partial: true, recordsFetched: 0 }, 'incomplete'],
        [{ complete: true, httpStatus: 206, recordsFetched: 0 }, 'incomplete'],
        [{ reused: true, recordsFetched: 0 }, 'cached'],
        [{ status: 'disabled' }, 'disabled'],
        [{ errorCode: 'GRAPH_HTTP_403' }, 'permission_or_entitlement'],
        [{ httpStatus: 403, errorDetail: 'Your tenant is not licensed for this feature' }, 'license_required'],
        [{ httpStatus: 403, errorDetail: 'Insufficient privileges to complete the operation.' }, 'permission_required'],
        [{ code: 'GRAPH_TENANT_MAPPING_AMBIGUOUS' }, 'tenant_scope_mismatch'],
        [{ statusCode: 401 }, 'authentication_failed'],
        [{ statusCode: 400, code: 'GRAPH_TOKEN_INVALID_CLIENT' }, 'authentication_failed'],
        [{ errorCode: 'GRAPH_QUEUE_TIMEOUT' }, 'local_capacity'],
        [{ errorCode: 'GRAPH_REQUEST_TIMEOUT' }, 'deadline_exceeded'],
        [{ errorCode: 'GRAPH_THROTTLE_ACTIVE' }, 'throttled'],
        [{ statusCode: 503 }, 'service_error'],
        [{ statusCode: 503, code: 'GRAPH_TENANT_NOT_CONFIGURED' }, 'not_configured'],
        [{ statusCode: 403, code: 'SECURITY_ALERTS_TENANT_MISMATCH' }, 'tenant_scope_mismatch']
    ];
    for (const [outcome, reason] of cases) assert.equal(microsoftSourceReason(outcome), reason);
});

test('disabled Microsoft domains report disabled before accessing storage or refreshing', async () => {
    for (const sourceKey of MICROSOFT_SOURCE_KEYS) {
        const result = await runSourceAdapter({
            companyId: 7, refresh: true,
            capability: { sourceKey, displayName: sourceKey, isExpected: true, isEnabled: false },
            pool: { query() { assert.fail('Storage should not be called'); } },
            refreshSource() { assert.fail('Provider should not be called'); }
        });
        assert.equal(result.status, 'not_configured');
        assert.equal(result.availabilityReason, 'disabled', sourceKey);
    }
});

test('optional Intune enrichment uses v2 and preserves partial and permission outcomes', async () => {
    let response;
    const load = vm.runInNewContext(section('async function fetchSecurityAlerts(', '/**\n * Route: GET /api/microsoft-devices') + '\nfetchSecurityAlerts;', {
        console: { error() {} }, MICROSOFT_GRAPH_REQUEST_TIMEOUT_MS: 15000,
        fetchGraphCollectionPagesWithRetry: async options => {
            assert.equal(options.url, 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50');
            assert.equal(options.maxPages, 1);
            return response;
        }
    });
    response = { ok: true, value: [{ id: 'alert', serviceSource: 'microsoftDefenderForEndpoint' }], hasMore: true };
    const partial = buildDeviceDashboardPayload({ alerts: await load('fixture', { withCoverage: true }) });
    assert.equal(partial.alerts[0].vendorInformation, 'microsoftDefenderForEndpoint');
    assert.deepEqual(partial.warnings, ['device_security_alerts_partial']);
    response = { ok: false, httpStatus: 403, errorCode: 'GRAPH_HTTP_403' };
    const denied = await load('fixture', { withCoverage: true });
    assert.equal(denied.complete, false);
    assert.equal(microsoftSourceReason(denied), 'permission_or_entitlement');
    assert.deepEqual(buildDeviceDashboardPayload({ alerts: denied }).warnings, ['device_security_alerts_unavailable']);
});

test('Microsoft 365 refuses partial reports, preserves failure metadata and accepts a verified header-only report', async () => {
    const messages = [];
    let status = 206;
    const helpers = vm.runInNewContext([
        section('async function fetchGraphReportCSV(', '/**\n * Route: GET /api/backup-recovery'),
        '({ fetchGraphReportCSV, parseGraphReportCSV });'
    ].join('\n'), {
        console: { log: (...fields) => messages.push(fields), error() {} },
        fetchGraphResponseWithDeadline: async () => ({ response: { ok: status < 400, status }, body: 'Site URL,Storage Used (Byte)\n' })
    });
    await assert.rejects(helpers.fetchGraphReportCSV('fixture', 'fixture', 'SharePoint'), { status: 206 });
    status = 403;
    await assert.rejects(helpers.fetchGraphReportCSV('fixture', 'fixture', 'SharePoint'), { status: 403 });
    status = 200;
    const csv = await helpers.fetchGraphReportCSV('fixture', 'fixture', 'SharePoint');
    assert.equal(helpers.parseGraphReportCSV(csv, 'SharePoint', ['Site URL']).length, 0);
    helpers.parseGraphReportCSV(csv + 'private.example.test,42', 'SharePoint', ['Site URL']);
    assert.doesNotMatch(JSON.stringify(messages), /private\.example/);
    assert.throws(() => helpers.parseGraphReportCSV(csv, 'Exchange', ['Mailbox']), { code: 'GRAPH_REPORT_SCHEMA_INVALID' });
});
