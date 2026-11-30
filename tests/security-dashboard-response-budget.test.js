const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { serializeSecurityDashboardResponse, securityEvidencePage } = require('../services/intelligence/raw-evidence-delivery');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const routeStart = server.indexOf("app.get('/api/security-events', authenticateToken");
const routeEnd = server.indexOf("app.post('/api/security-events/audit'", routeStart);

test('large Security responses retain dashboard data and advertise paginated history in both delivery modes', async () => {
    const presentation = { description: 'é'.repeat(48 * 1024) };
    const rawRecords = Array.from({ length: 420 }, (_, i) => ({ uid: '7:' + i, presentation }));
    assert.ok(Buffer.byteLength(JSON.stringify(rawRecords)) > 32 * 1024 * 1024);
    const payload = {
        success: true,
        summary: { totalAlerts: 44, activeIncidents: 3 },
        alerts: [{ id: 'alert-1' }],
        incidents: [{ id: 'incident-1' }],
        mitre: [],
        signIns: { all: 45000, usersUnderAttack: [] },
        findings: [{ id: 'finding-1', evidence: [{ uid: '7:419' }] }],
        rawRecords,
        rawEvidence: { rawRecordCount: 2400 },
        collection: { accounting: { recordsFetched: 45000 } }
    };
    const range = { explicit: true, since: '2026-11-01T00:00:00Z', until: '2026-11-23T00:00:00Z' };
    let route;
    vm.runInNewContext(server.slice(routeStart, routeEnd), {
        app: { get(path, auth, handler) { route = handler; } },
        authenticateToken() {},
        canViewSecurityDiagnostics: () => true,
        getTenantByEmail: () => ({ companyId: 7, clientId: 'sunbird' }),
        readSecurityGraphScope: async () => ({ sourceTenantId: 'tenant-original' }),
        rawEvidencePoller: { register() {} },
        securityEvidenceRange: () => range,
        fetchSecurityEventsPayloadFromApi: async options => {
            assert.equal(options.rawPreviewOnly, true);
            return payload;
        },
        rawEvidenceJournal: { subscribe: () => () => {} },
        rawEvidenceClientEvent: event => event,
        buildSecurityDashboardPayload: ({ payload }) => payload,
        SECURITY_ALERT_STORAGE_ENABLED: false,
        serializeSecurityDashboardResponse,
        setInterval, clearInterval,
        console: { log() {}, error() {} }
    });
    let body, type;
    await route({ query: {}, user: { email: 'fixture@example.test' } }, {
        set() {},
        type(value) { type = value; return this; },
        send(value) { body = value; }
    });
    assert.equal(type, 'application/json');
    assert.ok(Buffer.byteLength(body) <= 24 * 1024 * 1024);
    const response = JSON.parse(body);
    assert.deepEqual(response.findings, payload.findings);
    assert.deepEqual(response.summary, payload.summary);
    assert.deepEqual(response.collection.accounting, payload.collection.accounting);
    assert.equal(response.signIns.all, 45000);
    assert.equal(response.rawEvidence.rawRecordCount, 2400);
    assert.equal(response.rawRecords[0].uid, '7:0');
    assert.ok(response.rawRecords.length > 0 && response.rawRecords.length < rawRecords.length);
    assert.equal(response.evidencePreview.total, 2400);
    assert.equal(response.evidencePreview.shown, response.rawRecords.length);
    assert.equal(response.evidencePreview.truncated, true);
    const history = new URL(response.evidencePreview.historyEndpoint, 'https://fixture.example');
    assert.equal(history.pathname, '/api/security-events/history');
    assert.equal(history.searchParams.get('since'), range.since);
    assert.equal(history.searchParams.get('until'), range.until);
    assert.equal(payload.rawRecords.length, 420);

    const events = [];
    let ended = false;
    await route({ query: { stream: '1' }, user: { email: 'fixture@example.test' } }, {
        set() {},
        flushHeaders() { this.headersSent = true; },
        write(line) { events.push(JSON.parse(line)); },
        end() { ended = true; }
    });
    assert.equal(ended, true);
    assert.deepEqual(events.map(event => event.type), ['start', 'complete']);
    assert.deepEqual(events[1].payload, response);
});

test('preview preparation interprets a bounded sample while counting all deduplicated provider rows', () => {
    const { summarizeRawSecurityRecords } = require('../services/intelligence/raw-security-records');
    const graph = { companyId: 7, provider: 'Microsoft Graph', endpoint: '/alerts' };
    const cloudflare = { companyId: 7, provider: 'Cloudflare', endpoint: '/notifications' };
    const inputs = [
        { scope: graph, payload: { id: '1', title: 'first' } },
        { scope: graph, payload: { id: '2' } },
        { scope: graph, payload: { id: '1', title: 'updated' } },
        { scope: cloudflare, payload: { id: '1' } }
    ];
    const preview = summarizeRawSecurityRecords(inputs, 1);
    assert.equal(preview.count, 3);
    assert.equal(preview.cloudflareCount, 1);
    assert.deepEqual(preview.records.map(record => record.title), ['updated']);
});

test('small Security payloads keep their preview and oversized details do not block the summary', () => {
    const body = JSON.parse(serializeSecurityDashboardResponse({
        rawRecords: [{ uid: '7:1', presentation: { title: 'Preview' } }]
    }));
    assert.equal(body.evidencePreview.truncated, false);
    assert.equal(body.evidencePreview.shown, 1);
    const description = '\u0000'.repeat(16384);
    const alerts = Array.from({ length: 480 }, (_, i) => ({ id: i, severity: 'high', description, rawPayload: { private: 'original only' } }));
    assert.ok(Buffer.byteLength(JSON.stringify(alerts)) > 32 * 1024 * 1024);
    const result = serializeSecurityDashboardResponse({ alerts, summary: { totalAlerts: 480, highSeverityAlerts: 480 } });
    assert.ok(Buffer.byteLength(result) < 300 * 1024);
    const dashboard = JSON.parse(result);
    assert.deepEqual(dashboard.summary, { totalAlerts: 480, highSeverityAlerts: 480 });
    assert.equal(dashboard.detailTotals.alertSeverity.high, 480);
    assert.deepEqual(dashboard.detailPreview.alerts, { total: 480, shown: dashboard.alerts.length });
    assert.ok(dashboard.alerts.length > 0 && dashboard.alerts.length < 480);
    assert.equal(dashboard.alerts[0].id, 0);
    assert.doesNotMatch(result, /original only/);
    assert.equal(alerts[0].description, description);
});

test('unavailable sources cannot produce verified zeroes while complete and partial evidence survives', () => {
    const result = JSON.parse(serializeSecurityDashboardResponse({
        success: true,
        dashboardCoverage: { alerts: false, incidents: true, signIns: false },
        summary: { totalAlerts: 2, highSeverityAlerts: 0, activeIncidents: 0, suspiciousSignIns: 0, securityScore: 98 },
        signIns: { all: 0, suspicious: [] },
        collection: { sources: { alerts: { status: 'partial' }, incidents: { status: 'complete' }, signIns: { status: 'unavailable' } } }
    }));
    assert.equal(result.success, true);
    assert.equal(result.retrieval.coverage[0].status, 'partial');
    assert.equal(result.signIns.all, null);
    assert.deepEqual(result.summary, {
        totalAlerts: 2, highSeverityAlerts: null, activeIncidents: 0, suspiciousSignIns: null, securityScore: null
    });
});

test('history byte limits keep the cursor at the last delivered record', () => {
    const presentation = { description: '\u0000'.repeat(5000) };
    const records = Array.from({ length: 200 }, (_, i) => ({ uid: '7:' + i, presentation, rawPayload: { original: true } }));
    let after = '';
    const recovered = [];
    do {
        const start = records.findIndex(row => row.uid === after) + 1;
        const page = securityEvidencePage(records.slice(start), null, row => row.uid);
        assert.ok(Buffer.byteLength(JSON.stringify(page)) < 2 * 1024 * 1024 + 512);
        assert.ok(page.records.every(row => row.detailTruncated && !Object.hasOwn(row, 'rawPayload')));
        recovered.push(...page.records.map(row => row.uid));
        after = page.next;
    } while (after);
    assert.deepEqual(recovered, records.map(row => row.uid));
});

test('bounded dashboard Graph fetches flag partial pagination without reusing an incremental window', async () => {
    const { createRawEvidenceJournal } = require('../services/intelligence/raw-evidence-journal');
    const journal = createRawEvidenceJournal({});
    const calls = [];
    const baseUrl = 'https://graph.microsoft.com/v1.0/security/alerts_v2';
    const range = { since: '2026-11-01T00:00:00.000Z', until: '2026-11-23T00:00:00.000Z' };
    const responseForPage = (page, next) => new Response(JSON.stringify({ value: [{ id: String(page) }],
        ...(next ? { '@odata.nextLink': `${baseUrl}?page=${page + 1}` } : {}) }));
    const setup = journal.collection(7, { range });
    await setup.graph({ url: baseUrl, token: 'dashboard-fixture', fetchImpl: async () => responseForPage(1, false) });
    await journal.flush(7);
    const dashboard = journal.collection(7, { range, dashboardSnapshot: async (response, limit) => {
        assert.ok(limit <= 4 * 1024 * 1024);
        return response.text();
    } });
    const result = await dashboard.graph({ url: baseUrl, token: 'dashboard-fixture', fetchImpl: async url => {
        const parsed = new URL(url);
        calls.push(parsed);
        return responseForPage(Number(parsed.searchParams.get('page') || 1), true);
    } });
    assert.match(calls[0].searchParams.get('$filter'), /ge 2026-11-01T00:00:00.000Z/);
    assert.equal(calls.length, 20);
    assert.equal(result.value.length, 20);
    assert.equal(result.hasMore, true);
    assert.equal(result.pageLimitReached, true);
    assert.match(result.warnings.join(' '), /additional pages/i);
    assert.equal(journal.sources(7).find(source => source.endpoint === new URL(baseUrl).pathname).status, 'partial');
    assert.equal(setup.getState('Microsoft Graph', new URL(baseUrl).pathname).continuation, null);
    assert.equal((await journal.history(8)).records.length, 0);
});
