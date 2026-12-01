const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { identityAdapter } = require('../services/intelligence/source-adapters');
const { buildIdentityDashboardSource, buildSavedIdentityDashboard } = require('../services/intelligence/identity-dashboard-source');
const { mergeVerifiedEmailSources, readEmailAlertTargets, countEmailAlertTargets, selectScopedEmailDashboard } = require('../services/intelligence/email-dashboard-processor');
const { buildApplicationsDashboardSource } = require('../services/intelligence/applications-dashboard-source');
const { buildBackupDashboardSource } = require('../services/intelligence/backup-dashboard-source');
const { buildGovernanceDashboardSource } = require('../services/intelligence/governance-dashboard-source');
const { buildComplianceDashboardSource } = require('../services/intelligence/compliance-dashboard-source');
const { resolveAuthorizedTenantId } = require('../services/intelligence/tenant-scope');

const server = fs.readFileSync(require.resolve('../server'), 'utf8');
const client = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
function section(source, start, end) {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from);
    return source.slice(from, to);
}

test('Email evidence keeps Defender alerts, mailbox activity and targeted users separate', () => {
    const elements = new Map();
    const state = { threat: 'auto', search: '', severity: 'all', status: 'all', sort: 'newest' };
    let model;
    const { renderTable, renderVip, openUserEvidence, setup } = vm.runInNewContext([
        section(client, 'function setupSunbirdEmailDashboard', 'function readSunbirdEmailSnapshot'),
        section(client, 'function renderSunbirdEmailTable', 'function applySunbirdEmailTableFilter'),
        section(client, 'function applySunbirdEmailTableFilter', 'function openSunbirdEmailEvidence'),
        section(client, 'function renderSunbirdEmailVipPanel', 'function renderSunbirdEmailFeedPanel'),
        section(client, 'function openSunbirdEmailUserEvidence', '\nfunction '),
        '({ renderTable: renderSunbirdEmailTable, renderVip: renderSunbirdEmailVipPanel, openUserEvidence: openSunbirdEmailUserEvidence, setup: setupSunbirdEmailDashboard });'
    ].join('\n'), {
        document: { getElementById(id) {
            if (!elements.has(id)) elements.set(id, {
                classList: { add() {} },
                setAttribute(name, value) { this[name] = value; },
                addEventListener(name, handler) { this[name] = handler; }
            });
            return elements.get(id);
        } },
        sunbirdEmailTableState: state,
        escapeIdentityText: String,
        formatSunbirdDeviceDate: String,
        getSunbirdEmailThreatType: () => 'phishing',
        getSunbirdEmailSender: () => 'Sender',
        getSunbirdEmailTargetUser: () => 'Target',
        getSunbirdEmailAction: () => 'Blocked',
        goBackToProjects() {},
        buildSunbirdEmailModel: () => model,
        getSunbirdEmailAlertsForUser: () => []
    });
    model = {
        alerts: [{ title: 'Defender phishing alert', severity: 'high', status: 'resolved' }],
        sourceAudit: { alertsComplete: true, mailActivityOk: true },
        mailActivity: { reportRefreshDate: '2026-11-23' },
        evidence: {
            affectedUsers: [],
            mailActivityUsers: [
                { displayName: 'Mailbox A', userPrincipalName: 'mailbox-a@example.test', lastActivityDate: '2026-11-22', sendCount: 0, receiveCount: 9, readCount: 3 },
                { displayName: 'shared@example.test', userPrincipalName: 'shared@example.test' }
            ]
        }
    };
    const body = () => elements.get('sunbird-email-body').innerHTML;
    setup();
    renderTable(model);
    assert.match(body(), /Defender phishing alert/);
    assert.doesNotMatch(body(), /Mailbox A/);
    assert.equal(elements.get('sunbird-email-activity-heading').hidden, true);
    assert.doesNotMatch(renderVip(model), /Mailbox A|mail activity event/);
    assert.match(renderVip(model), /No targeted mailbox evidence in collected alerts/);
    openUserEvidence('Mailbox A');
    const modal = elements.get('sunbird-email-evidence-modal').innerHTML;
    assert.match(modal, /No collected alerts match this mailbox/);
    assert.doesNotMatch(modal, /Mail activity|2026-11-22/);

    const savedAlerts = model.alerts;
    model.alerts = [];
    renderTable(model);
    assert.match(body(), /Mailbox A/);
    assert.equal(elements.get('sunbird-email-alert-heading').hidden, true);
    assert.equal(elements.get('sunbird-email-show-activity')['aria-pressed'], 'true');
    elements.get('sunbird-email-show-alerts').click();
    assert.match(body(), /Defender returned no email alerts in the last verified collection/);
    assert.doesNotMatch(body(), /Mailbox A/);
    assert.equal(elements.get('sunbird-email-show-alerts')['aria-pressed'], 'true');
    assert.equal(elements.get('sunbird-email-threat-filter').disabled, false);

    model.alerts = savedAlerts;
    elements.get('sunbird-email-threat-filter').change({ target: { value: 'phishing' } });
    assert.match(body(), /Defender phishing alert/);
    elements.get('sunbird-email-threat-filter').change({ target: { value: 'malware' } });
    assert.match(body(), /No email alerts match the current filters/);
    elements.get('sunbird-email-show-activity').click();
    assert.match(body(), /Mailbox A \(mailbox-a@example\.test\)/);
    assert.match(body(), /data-label="Mailbox">shared@example\.test<\/td>/);
    elements.get('sunbird-email-search').input({ target: { value: 'mailbox-a@example.test' } });
    assert.match(body(), /Mailbox A \(mailbox-a@example\.test\)/);
    assert.doesNotMatch(body(), /shared@example\.test/);
    assert.match(body(), /Mailbox A[\s\S]*2026-11-22[\s\S]*2026-11-23[\s\S]*data-label="Sent">0</);
    assert.doesNotMatch(body(), /Severity|Status|Defender phishing alert/);
    assert.equal(elements.get('sunbird-email-alert-heading').hidden, true);
    assert.equal(elements.get('sunbird-email-status-filter').disabled, true);
    assert.equal(elements.get('sunbird-email-threat-filter').disabled, true);
    model.sourceAudit.mailActivityOk = false;
    renderTable(model);
    assert.match(body(), /Mailbox activity is unavailable/);

    elements.get('sunbird-email-show-alerts').click();
    model.alerts = [];
    model.sourceAudit.alertsComplete = false;
    renderTable(model);
    assert.match(body(), /Email alert evidence is unavailable or incomplete/);
    assert.match(renderVip(model), /Targeted mailbox evidence is unavailable/);
    assert.equal(elements.get('sunbird-email-status-filter').disabled, false);
});

test('direct Microsoft dashboards read saved evidence, and browser fallback reads are cache-only', () => {
    const routes = {
        '/api/sunbird/identity-dashboard': /serveSavedSunbirdIdentity/,
        '/api/microsoft-devices': /readSavedDeviceDashboard/,
        '/api/email-security': /serveSavedMicrosoftPayload/,
        '/api/microsoft-applications': /serveSavedMicrosoftPayload/,
        '/api/backup-recovery': /serveSavedMicrosoftPayload/
    };
    for (const [route, savedReader] of Object.entries(routes)) {
        const handler = section(server, `app.get('${route}',`, '\n});');
        assert.match(handler, savedReader);
        assert.doesNotMatch(handler, /fetch\(|getMicrosoftGraphToken|runOwnedDashboardCacheMiss/);
    }
    for (const match of client.matchAll(/fetch\('\/api\/db\/(?:identity-(?:details|metrics)|device-metrics|email-security|applications|backup-recovery)[^']*'/g)) {
        assert.match(match[0], /\?cacheOnly=1'/);
    }
});

test('Device Protection reads the authenticated company inventory using the same access mapping as its metrics', async () => {
    let handler;
    vm.runInNewContext(section(server, "app.get('/api/microsoft-devices',", '\n});') + '\n});', {
        app: { get(_path, _auth, route) { handler = route; } },
        authenticateToken() {},
        getAccessContextByUser: async user => user.authorized ? { companyId: 7, accessType: 'sunbird' } : null,
        assertSharedGraphTenantForCompany: async id => assert.equal(id, 7),
        readSavedDeviceDashboard: async id => { assert.equal(id, 7); return { success: true, devices: [{ deviceName: 'Managed laptop' }] }; }
    });
    let data;
    const response = { set() {}, json(value) { data = value; }, sendStatus(code) { return code; } };
    await handler({ user: { authorized: true, companyId: 9 } }, response);
    assert.equal(data.devices[0].deviceName, 'Managed laptop');
    assert.equal(data.tenant, 'sunbird');
    assert.equal(await handler({ user: { authorized: false, companyId: 9 } }, response), 403);
});

test('Device card maps evidence metrics and renders pending fields as Loading in their own containers', () => {
    const { updateCard, metricValue, createCard } = vm.runInNewContext([
        section(client, 'function toMetricValue(', '\nfunction normalizeSummaryMetrics('),
        section(client, 'function updateDevicesProjectCard(', '\nasync function fetchEmailCardData('),
        section(client, 'function createProjectCard(', '\nfunction buildProjectPreviewModel('),
        '({ updateCard: updateDevicesProjectCard, metricValue: toMetricValue, createCard: createProjectCard });'
    ].join('\n'), {
        latestDevicesCardData: null,
        isOlderMicrosoftDashboardData: () => false,
        updateMicrosoftDashboardCardTimestamp() {},
        saveProjectCardToCache() {},
        displayCurrentProject() {},
        microsoftDashboardCardsNeedRender: false,
        document: { createElement: () => ({ setAttribute() {}, querySelector: () => null }) },
        setNonSunbirdBlurGate() {},
        shouldBlurGateForNonSunbird: () => false,
        isSummaryProjectCard: () => true,
        normalizeSummaryMetrics: project => project.cardMetrics,
        getSummaryCardStatusMeta: () => ({ status: 'loading' }),
        microsoftProjectCardFooter: (_project, footer) => footer,
        escapeIdentityText: String
    });
    const project = { id: 3, isDevicesCard: true };
    updateCard(project, {
        success: true,
        metrics: {
            totalDevices: 36,
            nonCompliantDevices: 4,
            notEncryptedDevices: 2,
            staleDevices: 5
        }
    }, false);

    assert.deepEqual(Array.from(project.cardMetrics, metric => metric.value), [
        ': 36', ': 4', ': 2', ': 5'
    ]);
    assert.equal(metricValue(': Unavailable', 'Loading…'), 'Loading…');

    const loadingCard = createCard({
        id: 3,
        name: 'Device Protection',
        type: 'Device Management & Compliance',
        status: 'loading',
        isDevicesCard: true,
        risks: {},
        cardMetrics: project.cardMetrics.map(metric => ({ ...metric, value: ': Unavailable' }))
    });
    assert.equal((loadingCard.innerHTML.match(/>Loading…</g) || []).length, 4);
    assert.doesNotMatch(loadingCard.innerHTML, /Temporarily unavailable|metric-skeleton/);
});

test('dashboard snapshots reject an older collection and a previous signed-in session', () => {
    const storage = new Map([['userEmail', 'first@example.test'], ['loginTime', '100']]);
    const api = vm.runInNewContext(section(client, 'function microsoftDashboardSession()', 'function hasRealProjectMetrics(') +
        '\n({ read: readMicrosoftDashboardCache, write: writeMicrosoftDashboardCache, older: isOlderMicrosoftDashboardData });', {
        isSessionValid: () => true,
        sessionStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) }
    });
    const newest = { fetchedAt: '2026-11-23T21:00:00Z', count: 132 };
    const older = { fetchedAt: '2026-11-23T20:00:00Z', count: 48 };
    api.write('identity', newest);
    api.write('identity', older);
    assert.equal(api.older(older, newest), true);
    assert.equal(api.older({}, newest), true);
    assert.equal(api.read('identity').count, 132);
    storage.set('userEmail', 'second@example.test');
    storage.set('loginTime', '101');
    assert.equal(api.read('identity'), null);
});

test('shared Graph tenant guard selects only the configured active tenant mapping', async () => {
    const mappings = [
        { TenantID: 'sunbird', IsActive: 1 },
        { TenantID: ' StackOps ', IsActive: 1 },
        { TenantID: null, IsActive: 1 }
    ];
    let configuredTenantId = ' SUNBIRD ';
    const queries = [];
    const guard = vm.runInNewContext(section(server, 'async function getSharedGraphTenantId', 'async function getSecurityAlertsGraphTokenForCompany') +
        '\nassertSharedGraphTenantForCompany;', {
        pool: {
            async query(sql, [companyId]) {
                assert.equal(companyId, 25);
                queries.push(sql);
                return [mappings.map(row => ({ ...row, CompanyID: companyId }))];
            }
        },
        getMicrosoftGraphCredentials: async () => ({ tenantId: configuredTenantId }),
        resolveAuthorizedTenantId
    });
    assert.equal(await guard(25), 'SUNBIRD');
    assert.match(queries.at(-1), /cm\.IsActive = 1/);
    assert.doesNotMatch(queries.at(-1), /LIMIT\s+1/i);

    configuredTenantId = 'stackops';
    assert.equal(await guard(25), 'stackops');
    configuredTenantId = 'unmapped-tenant';
    await assert.rejects(guard(25), {
        statusCode: 403,
        code: 'SECURITY_ALERTS_TENANT_MISMATCH'
    });
});

test('Microsoft sign-in keeps duplicate mappings in one company isolated from cross-company tenant mappings', async () => {
    let mappings = [
        { companyId: 25, tenantId: 'sunbird', active: true },
        { companyId: 25, tenantId: ' SUNBIRD ', active: true }
    ];
    const resolve = vm.runInNewContext(section(server, 'async function getCompanyForEntraTenant', 'async function getUserByEntraIdentity') +
        '\ngetCompanyForEntraTenant;', {
        pool: {
            async query(sql, [tenantId]) {
                assert.match(sql, /SELECT DISTINCT cm\.CompanyID/);
                const normalizedTenant = String(tenantId).trim().toLowerCase();
                const companyIds = [...new Set(mappings.filter(mapping => mapping.active
                    && mapping.tenantId.trim().toLowerCase() === normalizedTenant).map(mapping => mapping.companyId))];
                return [companyIds.map(companyId => ({ companyId }))];
            }
        }
    });
    assert.deepEqual(await resolve('sunbird'), { companyId: 25 });
    mappings.push({ companyId: 26, tenantId: 'sunbird', active: true });
    await assert.rejects(resolve('sunbird'), /mapped to more than one StackCTRL company/);
});

test('application inventory counts direct users and rejects an incomplete assignment collection', async () => {
    let fail = false;
    const load = vm.runInNewContext(section(server, 'async function fetchApplicationsPayloadFromApi', 'async function fetchEmailMetricsFromApi') +
        '\nfetchApplicationsPayloadFromApi;', {
        crypto: require('node:crypto'),
        applicationCollectionCoordinator: { runPayload: (_scope, operation) => operation() },
        sameMicrosoftTenant: require('../services/intelligence/microsoft-source-availability').sameMicrosoftTenant,
        fetchMicrosoftServicePrincipals: async () => [{ id: 'app', publisherName: 'Example', appOwnerOrganizationId: 'tenant-a' }],
        fetchMicrosoftUsers: async () => [],
        fetchMicrosoftGroups: async () => [],
        async fetchAppRoleAssignments() {
            if (fail) throw new Error('Graph 429');
            return [{ principalType: 'User', principalId: 'user-1' }, { principalType: 'User', principalId: 'user-1' },
                { principalType: 'Group', principalDisplayName: 'Staff', principalId: 'group-1' }, { principalType: 'ServicePrincipal' }];
        },
        mapWithConcurrency: (rows, limit, callback) => Promise.all(rows.map(callback)),
        console: { warn() {} }
    });
    const inventory = await load('fixture', { sourceTenantId: 'tenant-a' });
    assert.equal(inventory.applications[0].userCount, 1);
    assert.equal(inventory.applications[0].type, 'Internal');
    assert.equal(inventory.applications[0].assignedGroups[0], 'Staff');
    fail = true;
    await assert.rejects(load('fixture'), /access evidence is incomplete/);
});

test('direct Microsoft users and roles reject a mismatched tenant before fetching directory data', async () => {
    for (const resource of ['users', 'roles']) {
        let handler;
        vm.runInNewContext(section(server, `app.get('/api/microsoft-${resource}',`, '\n});') + '\n});', {
            app: { get(_path, _auth, route) { handler = route; } },
            authenticateToken() {},
            getAccessContextByUser: async () => ({ companyId: 7, accessType: 'sunbird' }),
            assertSharedGraphTenantForCompany: async id => {
                assert.equal(id, 7);
                throw Object.assign(new Error('Mapped tenant mismatch'), { statusCode: 403 });
            },
            getMicrosoftGraphToken: () => assert.fail('mismatched tenant dispatched to Graph'),
            fetchRoleAssignmentsFromApi: () => assert.fail('mismatched tenant fetched roles'),
            console: { log() {}, warn() {}, error() {} }
        });
        const res = { status(code) { this.statusCode = code; return this; }, json() {} };
        await handler({ user: { email: 'fixture@example.test' } }, res);
        assert.equal(res.statusCode, 403);
    }
});

test('Identity cache-only refresh serves the authenticated company snapshot, never the legacy list', async () => {
    const users = Array.from({ length: 132 }, (_, index) => ({ id: String(index), userType: index < 48 ? 'Member' : 'Guest' }));
    const queries = [];
    const operationEvents = [];
    let complete = true;
    let snapshotTenantId = 'tenant-25';
    let handler;
    const pool = {
        async query(sql, parameters) {
            queries.push(sql);
            if (sql.includes('CompanyMicrosoftMapping')) {
                assert.deepEqual(Array.from(parameters), [25]);
                return [[{ MicrosoftTenantID: 6, TenantID: 'tenant-25' }]];
            }
            if (sql.includes('StackCTRLIdentityEvidenceSnapshots')) {
                assert.equal(parameters[0], 25);
                assert.ok(parameters.includes('sunbird'));
                assert.ok(parameters.includes('tenant-25'));
                return [complete ? [{
                    ID: 11558, CompanyID: 25, IsComplete: 1, CollectionStatus: 'complete',
                    EvidenceRecordCount: 132, CollectedAt: '2026-11-23T21:00:09Z',
                    SourceAuditJson: JSON.stringify({ tenantId: snapshotTenantId }),
                    DashboardMetricsJson: JSON.stringify({ totalUsers: 132, workforceUsers: 48, activeUsers: 5 })
                }] : []];
            }
            if (sql.includes('StackCTRLIdentityUserEvidence')) {
                assert.deepEqual(Array.from(parameters), [11558, 25, 'sunbird']);
                return [users.map(user => ({ ProcessedEvidenceJson: JSON.stringify(user) }))];
            }
            assert.fail('unexpected cache lookup');
        }
    };
    vm.runInNewContext(section(server, 'async function serveSavedSunbirdIdentity', '\napp.get(') +
        '\nhandler = serveSavedSunbirdIdentity;', {
        set handler(value) { handler = value; },
        app: { get(path, auth, fn) { handler = fn; } },
        authenticateToken() {},
        beginSunbirdOperation(req, operationName) {
            assert.equal(operationName, 'identity_dashboard');
            return {
                step(name) { operationEvents.push(`step:${name}`); },
                finish(status, details) { operationEvents.push(`finish:${status}:${details.statusCode}`); }
            };
        },
        verifySunbirdUser: async () => ({ clientId: 'sunbird', companyId: 25 }),
        async assertSharedGraphTenantForCompany(companyId) { assert.equal(companyId, 25); return 'tenant-25'; },
        pool, identityAdapter,
        readIdentityDashboardMetrics: (_company, tenantId, users, metrics) =>
            buildSavedIdentityDashboard(users, metrics, tenantId),
        readIdentityBackfill: async () => null,
        mergeBackfillUsers: rows => rows,
        async getCachedRoleAssignments(companyId) { assert.equal(companyId, 25); return { roleAssignments: [] }; },
        console: { log() {}, warn() {}, error() {} }
    });
    async function request(query = { cacheOnly: '1' }) {
        const res = { statusCode: 200, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; return this; } };
        await handler({ query, user: { email: 'fixture@example.test' }, once(event) { assert.equal(event, 'aborted'); } }, res);
        return res;
    }
    const response = await request();
    assert.equal(response.statusCode, 200);
    assert.equal(response.body.summary.totalUsers, 132);
    assert.equal(response.body.summary.workforceUsers, 48);
    assert.equal(response.body.fetchedAt, '2026-11-23T21:00:09.000Z');
    assert.ok(operationEvents.includes('step:shared_tenant_validation_start'));
    assert.ok(operationEvents.includes('step:identity_snapshot_load_complete'));
    assert.ok(operationEvents.includes('step:backfill_load_complete'));
    assert.ok(operationEvents.includes('finish:success:200'));
    assert.equal((await request({})).body.summary.totalUsers, 132);
    snapshotTenantId = 'different-tenant';
    const wrongTenant = await request();
    assert.equal(wrongTenant.statusCode, 503);
    assert.equal(wrongTenant.body.success, false);
    snapshotTenantId = 'tenant-25';
    complete = false;
    const missing = await request();
    assert.equal(missing.statusCode, 503);
    assert.equal(missing.body.success, false);
    assert.ok(queries.every(sql => !/\bidentity_users\b/i.test(sql)));
});

test('saved Identity display restores scoped, verified MFA with its original timestamp', () => {
    const observedAt = '2026-11-24T17:00:00Z';
    const now = Date.parse('2026-11-24T18:00:00Z');
    const saved = { id: 'a', isWorkforce: true, userType: 'Member', rolesStatus: 'complete', roles: [],
        riskLevel: 'SAFE', lastSignIn: { dateTime: '2026-11-24T17:30:00Z', observationStatus: 'observed' },
        mfaStatus: 'unavailable', lastVerifiedMfa: { enabled: true, count: 2, observedAt, tenantId: 'tenant-a' } };
    const metrics = {
        activeUsers: null,
        signInCollection: { status: 'complete', windowDays: 1 },
        fetchedAt: '2026-11-24T18:00:00Z'
    };
    const dashboard = buildSavedIdentityDashboard([saved], metrics, 'tenant-a', now);
    assert.equal(dashboard.metrics.mfaCoverage, 100);
    assert.equal(dashboard.metrics.securityScore, 100);
    assert.equal(dashboard.metrics.securityScoreStatus, 'partially_assessed');
    assert.equal(dashboard.metrics.mfaOutdated, true);
    assert.equal(dashboard.metrics.mfaObservedAt, '2026-11-24T17:00:00.000Z');
    assert.equal(dashboard.metrics.activeUsers, null);
    assert.equal(dashboard.users[0].mfaStatus, 'stale');
    assert.equal(saved.mfaStatus, 'unavailable');
    assert.equal(buildSavedIdentityDashboard([saved], metrics, 'tenant-b', now).metrics.mfaCoverage, null);
    assert.equal(buildSavedIdentityDashboard([{ ...saved, lastVerifiedMfa: null }], {}, 'tenant-a', now).metrics.securityScore, null);
    assert.equal(buildSavedIdentityDashboard([{ ...saved, rolesStatus: 'unavailable' }], {}, 'tenant-a', now).metrics.securityScore, null);
});

test('live source and saved Identity scoring share activity eligibility and coverage rules', () => {
    const assessedAt = '2026-11-24T18:00:00.000Z';
    const users = Array.from({ length: 145 }, (_, index) => {
        const observed = index < 43;
        const prior = index >= 43 && index < 61;
        const privileged = index >= 55 && index < 61;
        return {
            id: `user-${index}`,
            userType: index < 61 ? 'Member' : 'Guest',
            isWorkforce: index < 61,
            isExternal: index >= 61,
            roles: privileged ? ['Global Administrator'] : [],
            hasAdminRole: privileged,
            rolesStatus: 'complete',
            mfaEnabled: index !== 60,
            mfaStatus: 'complete',
            riskLevel: observed ? 'SAFE' : index === 60 ? 'HIGH' : 'UNKNOWN',
            lastSignIn: {
                dateTime: observed
                    ? '2026-11-24T12:00:00.000Z'
                    : prior ? '2026-11-21T12:00:00.000Z' : null,
                observationStatus: observed ? 'observed' : prior ? 'no_recent_sign_in' : 'no_recorded_sign_in'
            }
        };
    });
    const metrics = {
        signInCollection: { status: 'complete', windowDays: 1 },
        fetchedAt: assessedAt
    };
    const live = buildIdentityDashboardSource({ metricsRow: metrics, usersRows: users }).dashboardMetrics;
    const saved = buildSavedIdentityDashboard(users, metrics, 'tenant-a', Date.parse(assessedAt)).metrics;

    assert.equal(live.securityScore, 94);
    assert.equal(saved.securityScore, live.securityScore);
    assert.equal(saved.securityScoreStatus, 'partially_assessed');
    assert.equal(saved.securityScoreComponents.signInRisk.eligibleUsers, 43);
    assert.equal(saved.securityScoreComponents.signInRisk.assessedUsers, 43);
    assert.equal(saved.securityScoreComponents.signInRisk.directoryCoveragePercent, 29.7);
    assert.equal(saved.securityScoreComponents.signInRisk.usersWithoutWindowActivity, 102);
});

test('Identity client normalization keeps unverified risk classifications unknown', () => {
    const normalize = vm.runInNewContext(
        section(client, 'function normalizeSunbirdIdentityUser', 'function getIdentityDaysSinceSignIn') +
        '\nnormalizeSunbirdIdentityUser;'
    );
    assert.equal(normalize({ riskLevel: 'SAFE', mfaEnabled: null }).riskLevel, 'UNKNOWN');
    assert.equal(normalize({
        riskLevel: 'SAFE',
        mfaEnabled: true,
        rolesStatus: 'complete',
        lastSignIn: { dateTime: '2026-11-23T12:00:00Z', observationStatus: 'observed' }
    }).riskLevel, 'SAFE');
});

test('Device client does not turn unknown encryption or sync into confirmed issues', () => {
    const helpers = vm.runInNewContext(
        section(client, 'function calculateSunbirdDeviceSecurityScore', 'function getSunbirdDeviceRiskRank') +
        '\n({ normalizeEncryption: normalizeSunbirdDeviceEncryption, days: getSunbirdDeviceDaysSinceSync, reasons: getSunbirdDeviceIssueReasons, risk: getSunbirdDeviceRiskLevel });'
    );
    const device = { isEncrypted: null, complianceState: 'compliant', lastSyncDateTime: 'invalid-date', managementAgent: 'mdm' };
    assert.equal(helpers.normalizeEncryption(device), null);
    assert.equal(helpers.days(device), null);
    assert.equal(helpers.reasons(device).includes('Not encrypted'), false);
    assert.equal(helpers.reasons(device).some(reason => /stale|dead/i.test(reason)), false);
    assert.equal(helpers.risk(device), 'unknown');
});

test('incomplete Identity snapshots keep earlier verified aggregates and their original timestamps', async () => {
    const previousAt = '2026-11-23T12:00:00.000Z';
    const fetchedAt = '2026-11-24T12:00:00.000Z';
    const user = { id: 'a', userType: 'Member', isWorkforce: true, roles: ['Global Administrator'], rolesStatus: 'complete',
        riskLevel: 'SAFE', mfaEnabled: true, mfaStatus: 'complete', mfaObservedAt: previousAt,
        lastSignIn: { dateTime: '2020-11-23T11:00:00Z', observationStatus: 'observed' } };
    const read = vm.runInNewContext(section(server, 'async function readIdentityDashboardMetrics', 'async function collectIdentityDashboardPayload') +
        '\nreadIdentityDashboardMetrics;', {
        buildSavedIdentityDashboard,
        loadStoredIdentityUsers: async (company, tenant, options) => {
            assert.equal(company, 25);
            assert.equal(tenant, 'tenant-a');
            assert.equal(options.requireTenant, true);
            options.visitSnapshot([user], { activeUsers: 0, signInCollectionStatus: 'complete' }, previousAt);
        },
        console
    });
    const saved = await read(25, 'tenant-a', [{ ...user, mfaEnabled: null, rolesStatus: 'unavailable' }], {}, fetchedAt);
    assert.equal(saved.metrics.mfaCoverage, 100);
    assert.equal(saved.metrics.privilegedMfaCoverage, 100);
    assert.equal(saved.metrics.verifiedMetricTimestamps.privilegedMfaCoverage, previousAt);
    assert.equal(saved.metrics.securityScore, null);
    assert.equal(saved.metrics.activeUsers, 0);
    assert.equal(saved.metrics.verifiedMetricTimestamps.securityScore, undefined);
    assert.equal(saved.metrics.verifiedMetricTimestamps.privilegedUsers, previousAt);
    assert.equal(saved.users[0].mfaEnabled, null);
});

test('saved Identity score fallback restores the assessment and component evidence from its source snapshot', async () => {
    const previousAt = '2026-11-23T12:00:00.000Z';
    const currentAt = '2026-11-24T12:00:00.000Z';
    const user = {
        id: 'a',
        userType: 'Member',
        isWorkforce: true,
        roles: [],
        rolesStatus: 'complete',
        mfaEnabled: true,
        mfaStatus: 'complete',
        riskLevel: 'SAFE',
        lastSignIn: { dateTime: previousAt, observationStatus: 'observed' }
    };
    const read = vm.runInNewContext(section(server, 'async function readIdentityDashboardMetrics', 'async function collectIdentityDashboardPayload') +
        '\nreadIdentityDashboardMetrics;', {
        buildSavedIdentityDashboard,
        loadStoredIdentityUsers: async (_company, _tenant, options) => {
            options.visitSnapshot([user], {
                signInCollection: { status: 'complete', windowDays: 1 },
                fetchedAt: previousAt
            }, previousAt);
        },
        console
    });
    const saved = await read(25, 'tenant-a', [{ ...user, mfaEnabled: null, mfaStatus: 'unavailable', rolesStatus: 'unavailable' }], {
        signInCollection: { status: 'partial', windowDays: 1 }
    }, currentAt);

    assert.equal(saved.metrics.securityScore, 100);
    assert.equal(saved.metrics.securityScoreStatus, 'fully_assessed');
    assert.equal(saved.metrics.securityScoreComponents.signInRisk.eligibleUsers, 1);
    assert.equal(saved.metrics.verifiedMetricTimestamps.securityScore, previousAt);
});

test('privileged MFA uses verified privileged accounts even when a non-admin MFA lookup fails', () => {
    const admin = { id: 'admin', isWorkforce: true, roles: ['Global Administrator'], rolesStatus: 'complete',
        mfaEnabled: false, mfaStatus: 'complete' };
    const member = { ...admin, id: 'member', roles: [], mfaEnabled: null, mfaStatus: 'unavailable' };
    const dashboard = buildSavedIdentityDashboard([admin, member], {}, 'tenant-a');
    assert.equal(dashboard.metrics.mfaCoverage, null);
    assert.equal(dashboard.metrics.privilegedMfaCoverage, 0);
    assert.equal(buildSavedIdentityDashboard([member], {}, 'tenant-a').metrics.privilegedMfaCoverage, null);
    assert.equal(buildSavedIdentityDashboard([admin, { ...member, rolesStatus: 'stale' }], {}, 'tenant-a')
        .metrics.privilegedMfaCoverage, null);
});

test('privileged MFA displays saved registrations and reports incomplete coverage separately', () => {
    const observedAt = '2026-11-24T17:00:00Z';
    const now = Date.parse('2026-11-24T18:00:00Z');
    const admin = { id: 'admin', isWorkforce: true, roles: ['Global Administrator'], rolesStatus: 'complete',
        mfaEnabled: true, mfaStatus: 'complete' };
    const second = { ...admin, id: 'second', mfaEnabled: null, mfaStatus: 'unavailable' };
    const partial = buildSavedIdentityDashboard([admin, second], {}, 'tenant-a', now).metrics;
    assert.equal(partial.privilegedMfaStatus, 'partial');
    assert.equal(partial.privilegedMfaCoverage, null);
    assert.equal(partial.privilegedMfaMinimum, 50);

    second.lastVerifiedMfa = { enabled: false, count: 0, observedAt, tenantId: 'tenant-a' };
    const saved = buildSavedIdentityDashboard([admin, second], {}, 'tenant-a', now).metrics;
    assert.equal(saved.privilegedMfaStatus, 'saved');
    assert.equal(saved.privilegedMfaCoverage, 50);
    assert.equal(buildSavedIdentityDashboard([admin, second], {}, 'tenant-b', now).metrics.privilegedMfaStatus, 'partial');
    assert.equal(buildSavedIdentityDashboard([{ ...admin, roles: [] }], {}, 'tenant-a', now).metrics.privilegedMfaStatus, 'not_applicable');
});

test('Email targets combine native Graph user and mailbox evidence with legacy formats', () => {
    const first = { evidence: [
        { '@odata.type': '#microsoft.graph.security.userEvidence', userAccount: {
            azureAdUserId: 'object-id-A', userPrincipalName: 'target@example.test'
        } },
        { '@odata.type': '#microsoft.graph.security.mailboxEvidence', primaryAddress: 'Target@example.test' },
        { '@odata.type': '#microsoft.graph.security.ipEvidence' }
    ] };
    const second = { userStates: [{ aadUserId: 'object-id-a', accountName: 'new-name@example.test' }] };
    const third = { evidence: [{ '@odata.type': '#microsoft.graph.security.mailboxEvidence', primaryAddress: 'second@example.test' }] };
    const targets = countEmailAlertTargets([first, second, third].map(alert => ({ userStates: readEmailAlertTargets(alert) })));
    assert.deepEqual(targets, [
        { user: 'new-name@example.test', threatCount: 2 },
        { user: 'second@example.test', threatCount: 1 }
    ]);
});

test('reused Exchange data keeps its old provenance as Defender source evidence advances', () => {
    const activityAt = '2026-11-24T17:00:00.000Z';
    const incomingAt = '2026-11-24T17:05:00.000Z';
    const previous = { success: true, fetchedAt: activityAt, mailActivity: { users: [{ reportRefreshDate: '2026-11-23' }] },
        sourceAudit: { sourceTenantId: 'tenant-a', mailActivityOk: true, sourceTimestamps: { mailActivity: activityAt },
            sourceAttemptIds: { mailActivity: 'previous' } } };
    const incoming = { success: true, sourceAudit: { sourceTenantId: 'tenant-a', attemptId: 'new', mailActivityOk: true,
        alertsComplete: true, sourceOutcomes: { alerts: { status: 'complete' }, mailActivity: { status: 'reused' } } } };
    const merged = mergeVerifiedEmailSources(previous, incoming, new Date(incomingAt));
    assert.equal(merged.sourceAudit.sourceTimestamps.mailActivity, activityAt);
    assert.equal(merged.sourceAudit.sourceAttemptIds.mailActivity, 'previous');
    assert.equal(merged.sourceAudit.sourceAttemptIds.alerts, 'new');
    const isolated = mergeVerifiedEmailSources(previous, { ...incoming, sourceAudit: { ...incoming.sourceAudit, sourceTenantId: 'tenant-b' } }, new Date(incomingAt));
    assert.equal(isolated.sourceAudit.mailActivityOk, false);
    assert.equal(isolated.mailActivity, undefined);
});

test('Email Observed Alert Score uses only verified saved alert evidence and the historical weights', () => {
    const element = { classList: { add() {} }, setAttribute() {} };
    let model;
    const ui = vm.runInNewContext([
        section(client, 'function getEmailThreatDisplayMetrics', 'function getSecurityDashboardMetrics'),
        section(client, 'function getSunbirdEmailTargetedUserChartItems', 'function buildSunbirdEmailRecommendations'),
        section(client, 'function getSunbirdObservedAlertScore', 'function renderSunbirdEmailInsights'),
        section(client, 'function emailAlertChartStatus', 'function renderSunbirdEmailCharts'),
        section(client, 'function renderSunbirdEmailHealthGraph', 'function renderSunbirdEmailPanels'),
        section(client, 'function openSunbirdEmailEvidence', '\nfunction '),
        '({ chart: getSunbirdEmailTargetedUserChartItems, metrics: renderSunbirdEmailMetrics, health: renderSunbirdEmailHealthGraph, evidence: openSunbirdEmailEvidence, score: getSunbirdObservedAlertScore });'
    ].join('\n'), {
        document: { getElementById: () => element },
        escapeIdentityText: String,
        buildSunbirdEmailModel: () => model,
        getSunbirdEmailEvidenceRows: key => key === 'allAlerts' ? [{ title: 'Collected alert', subtitle: '', meta: 'High' }] : [],
        microsoftDashboardUpdateText: ({ fetchedAt }) => `Last updated ${fetchedAt}`,
        sunbirdEmailDashboardData: {}
    });
    model = { sourceAudit: { alertsComplete: true, incidentsComplete: true }, alerts: [],
        summary: { securityScore: 100, activeThreats: 0 },
        evidence: { affectedUsers: [], mailActivityUsers: [{ sendCount: 1258 }] } };
    assert.equal(ui.chart(model).length, 0);
    ui.metrics(model);
    assert.match(element.innerHTML, /No alerts[\s\S]*Observed Alert Score/);
    assert.doesNotMatch(element.innerHTML, /100%/);
    assert.match(ui.health(model), /No collected alerts to resolve/);
    ui.evidence('observedAlertScore');
    assert.match(element.innerHTML, /No collected email alerts to score/);

    model.alerts.push({ severity: 'high' }, { severity: 'medium' });
    Object.assign(model.summary, { securityScore: 100, activeThreats: 1, threatResolutionRate: 50 });
    model.sourceAudit.sourceTimestamps = { alerts: '2026-11-25T01:00:00Z' };
    model.sourceAudit.sourceOutcomes = { alerts: { status: 'failed' } };
    model.fetchedAt = '2026-11-25T02:00:00Z';
    ui.metrics(model);
    assert.match(element.innerHTML, /83%[\s\S]*Observed Alert Score/);
    assert.match(element.innerHTML, />1<\/div>\s*<div[^>]+>Active Threats/);
    assert.doesNotMatch(element.innerHTML, /100%/);
    assert.match(ui.health(model), /Resolved[\s\S]*50%/);
    assert.doesNotMatch(ui.health(model), /83%|Exposure/);
    ui.evidence('observedAlertScore');
    assert.match(element.innerHTML, /18 per critical alert, 12 per high, 5 per medium and 2 per low/);
    assert.match(element.innerHTML, /83% from 2 collected alerts/);
    assert.match(element.innerHTML, /Refresh incomplete.*Last updated 2026-11-25T01:00:00Z/);
    assert.match(element.innerHTML, /Collected alert/);
    assert.doesNotMatch(element.innerHTML, /2026-11-25T02:00:00Z/);
    assert.doesNotMatch(element.innerHTML, /View in Table/);

    const score = severities => ui.score({ ...model, alerts: severities.map(severity => ({ severity })) });
    assert.equal(score(['critical', 'high', 'medium', 'low', 'unknown']).value, 61);
    assert.equal(score([...Array(30).fill('low'), 'critical']).value, 40);
    assert.equal(score(Array(7).fill('critical')).value, 0);
    model.sourceAudit.alertsComplete = false;
    assert.equal(ui.score(model), null);
    ui.metrics(model);
    assert.match(element.innerHTML, /Unknown<\/div>\s*<div[^>]+>Observed Alert Score/);
    ui.evidence('observedAlertScore');
    assert.match(element.innerHTML, /Verified email alert coverage is unavailable/);
    assert.doesNotMatch(element.innerHTML, /83%|Collected alert/);

    model.sourceAudit.alertsComplete = true;
    model.evidence.affectedUsers.push({ user: 'fixture@example.test', threatCount: 2 });
    assert.equal(ui.chart(model)[0].value, 2);
});

test('Email charts distinguish verified zero, missing coverage, and an incomplete refresh', () => {
    const chart = vm.runInNewContext(section(client, 'function emailAlertChartStatus', 'function renderSunbirdEmailRiskTrendChart') +
        '\nemailAlertChartStatus;', { microsoftDashboardUpdateText: () => 'Outdated · Updated 23 Nov' });
    assert.equal(chart({}).verified, false);
    assert.equal(chart({ sourceAudit: { sourceOutcomes: { alerts: { status: 'failed' } } } }).label, 'Collection failed');
    assert.equal(chart({ sourceAudit: { alertsComplete: true, sourceTimestamps: { alerts: '2026-11-23T10:00Z' } } }).verified, true);
    assert.match(chart({ fetchedAt: '2026-11-23T10:00Z', sourceAudit: {
        alertsComplete: true, sourceOutcomes: { alerts: { status: 'partial' } }
    } }).label, /^Refresh incomplete · Outdated/);
});

test('Email merge rejects legacy and remapped evidence and publishes failure transitions without changing verified values', () => {
    const date = minute => new Date(`2026-11-24T17:${minute}:00Z`);
    const incoming = (tenant, status, count) => ({
        success: true, summary: { activeThreats: count },
        sourceAudit: { sourceTenantId: tenant, alertsComplete: status === 'complete', sourceOutcomes: { alerts: { status } } }
    });
    const legacy = { success: true, fetchedAt: date('00').toISOString(),
        sourceAudit: { alertsComplete: true }, summary: { activeThreats: 17 } };
    const unknown = mergeVerifiedEmailSources(legacy, incoming('tenant-a', 'failed', 0), date('01'));
    assert.equal(unknown.sourceAudit.alertsComplete, false);
    assert.equal(unknown.summary.activeThreats, undefined);
    assert.equal(unknown.fetchedAt, null);
    const partiallyTagged = selectScopedEmailDashboard({ ...legacy, sourceAudit: {
        ...legacy.sourceAudit, sourceTenantId: 'tenant-a', incidentsComplete: true, sourceAttemptIds: { incidents: 'known' }
    }, summary: { ...legacy.summary, activeIncidents: 2 } }, 'tenant-a');
    assert.equal(partiallyTagged.sourceAudit.alertsComplete, false);
    assert.equal(partiallyTagged.summary.activeThreats, undefined);
    assert.equal(partiallyTagged.summary.activeIncidents, 2);
    const first = mergeVerifiedEmailSources(unknown, incoming('tenant-a', 'complete', 3), date('02'));
    const failed = mergeVerifiedEmailSources(first, incoming('tenant-a', 'failed', 0), date('04'));
    assert.equal(failed.summary.activeThreats, 3);
    assert.equal(failed.fetchedAt, first.fetchedAt);
    assert.equal(failed.sourceAudit.sourceTimestamps.alerts, date('02').toISOString());
    assert.equal(failed.sourceAudit.sourceOutcomes.alerts.status, 'failed');
    assert.equal(failed.sourceAudit.sourceOutcomes.alerts.at, date('04').toISOString());
    assert.equal(mergeVerifiedEmailSources(failed, incoming('tenant-a', 'failed', 0), date('05')), null);
    const recovered = mergeVerifiedEmailSources(failed, incoming('tenant-a', 'complete', 0), date('06'));
    assert.equal(recovered.summary.activeThreats, 0);
    assert.equal(recovered.sourceAudit.sourceOutcomes.alerts.status, 'complete');
    assert.equal(mergeVerifiedEmailSources(recovered, incoming('tenant-a', 'failed', 0), date('05')), null);
    const remapped = mergeVerifiedEmailSources(recovered, incoming('tenant-b', 'failed', 0), date('07'));
    assert.equal(remapped.sourceAudit.alertsComplete, false);
    assert.equal(remapped.summary.activeThreats, undefined);
});

test('Email snapshots publish each verified source independently and reject late results', () => {
    const date = minute => new Date(`2026-11-24T17:${minute}:00Z`);
    const alerts = { success: true, sourceAudit: { sourceTenantId: 'tenant-a', alertsComplete: true },
        alerts: [], summary: { activeThreats: 0, highSeverityAlerts: 0 } };
    const activity = { success: true, sourceAudit: { sourceTenantId: 'tenant-a', mailActivityOk: true },
        mailActivity: { users: [] }, summary: { activeMailboxes: 42 } };
    const incidents = { success: true, sourceAudit: { sourceTenantId: 'tenant-a', incidentsComplete: true },
        incidents: [], summary: { activeIncidents: 0 } };
    const first = mergeVerifiedEmailSources(null, activity, date('10'));
    const second = mergeVerifiedEmailSources(first, alerts, date('20'));
    assert.equal(second.summary.activeThreats, 0);
    assert.equal(second.summary.activeMailboxes, 42);
    assert.equal(second.sourceAudit.incidentsComplete, false);
    const third = mergeVerifiedEmailSources(second, incidents, date('15'));
    assert.equal(third.summary.activeIncidents, 0);
    assert.equal(third.sourceAudit.sourceTimestamps.mailActivity, date('10').toISOString());
    assert.equal(third.sourceAudit.sourceTimestamps.incidents, date('15').toISOString());
    assert.equal(third.fetchedAt, date('20').toISOString());
    assert.equal(mergeVerifiedEmailSources(third, activity, date('09')), null);
    assert.equal(mergeVerifiedEmailSources(third, { success: true, sourceAudit: {} }, date('25')), null);
    const updated = mergeVerifiedEmailSources(third, activity, date('30'));
    assert.equal(updated.sourceAudit.sourceTimestamps.alerts, date('20').toISOString());
    assert.equal(updated.summary.activeIncidents, 0);
});

test('Applications score requires complete non-empty inventory and assignment evidence', () => {
    const applicationsRows = [
        { id: 'app-1', isExternal: true, scopeCount: 12, roleCount: 4, directAssignedUserCount: 25, assignedGroups: ['group-1'] },
        { id: 'app-2', isExternal: false, scopeCount: 2, roleCount: 1, directAssignedUserCount: 5, assignedGroups: [] }
    ];
    const complete = buildApplicationsDashboardSource({
        applicationsRows,
        evidenceCompleteness: {
            applicationInventory: { status: 'complete', expectedCount: 2 },
            assignments: { status: 'complete', expectedApplications: 2, completedApplications: 2 }
        }
    });
    assert.equal(complete.dashboardMetrics.applicationGovernanceScore, 60);
    assert.equal(complete.dashboardMetrics.applicationGovernanceScoreSource, 'StackCTRL-derived assessment');
    assert.equal(complete.dashboardMetrics.directAssignmentsOnly, true);
    assert.equal(complete.dashboardMetrics.groupMembershipExpanded, false);
    assert.equal(complete.apps[0].effectiveAccessUserCount, null);

    for (const evidenceCompleteness of [
        {},
        { applicationInventory: { status: 'complete', expectedCount: 1 }, assignments: { status: 'complete', expectedApplications: 2, completedApplications: 2 } },
        { applicationInventory: { status: 'complete', expectedCount: 2 }, assignments: { status: 'partial', expectedApplications: 2, completedApplications: 1 } },
        {
            applicationInventory: { status: 'complete', expectedCount: 0 },
            assignments: { status: 'complete', expectedApplications: 0, completedApplications: 0 }
        }
    ]) {
        const apps = evidenceCompleteness.applicationInventory?.expectedCount === 0 ? [] : applicationsRows;
        const result = buildApplicationsDashboardSource({ applicationsRows: apps, evidenceCompleteness });
        assert.equal(result.dashboardMetrics.applicationGovernanceScore, null);
    }
});

test('Applications client keeps legacy and partial inventories unassessed', () => {
    const ui = vm.runInNewContext([
        section(client, 'function normalizeSunbirdApplicationsData', 'function readSunbirdApplicationsSnapshot'),
        section(client, 'function calculateSunbirdApplicationsGovernanceScore', '\nfunction buildSunbirdApplicationsRecommendations'),
        '({ normalize: normalizeSunbirdApplicationsData, score: calculateSunbirdApplicationsGovernanceScore });'
    ].join('\n'), {
        calculateAppRisk: app => ({ level: app.isExternal ? 'high' : 'safe' })
    });
    const legacy = ui.normalize({ applications: [{ id: 'legacy-app', userCount: 0 }] });
    assert.equal(legacy.inventoryComplete, false);
    assert.equal(legacy.summary.totalApplications, null);
    assert.equal(ui.score(legacy.applications, legacy), null);

    const complete = ui.normalize({
        applications: [{ id: 'app-1', isExternal: true, scopeCount: 12, roleCount: 4, directAssignedUserCount: 25 }],
        evidenceCompleteness: {
            applicationInventory: { status: 'complete', expectedCount: 1 },
            assignments: { status: 'complete', expectedApplications: 1, completedApplications: 1 }
        }
    });
    assert.equal(complete.inventoryComplete, true);
    assert.equal(complete.assignmentsComplete, true);
    assert.equal(ui.score(complete.applications, complete), 20);
});

test('Applications refresh keeps verified cards and assignment evidence until a newer complete snapshot is available', async () => {
    const requests = [];
    const subtitle = {};
    const project = { id: 8, isApplicationsCard: true };
    const dashboard = {};
    const elements = { 'projects-view': { style: {} }, 'sunbird-applications-dashboard': dashboard };
    const ui = vm.runInNewContext([
        'let sunbirdApplicationsPayload = null, applicationsData = [], microsoftDashboardEvidenceScope = "1:tenant";',
        'let sunbirdApplicationsRefreshFailed = false, microsoftDashboardCardsNeedRender = false;',
        'const sunbirdApplicationsRefreshes = new Set();',
        section(client, 'async function fetchApplicationsData()', '// Show detailed app access'),
        section(client, 'function normalizeSunbirdApplicationsData', 'function saveSunbirdApplicationsSnapshot'),
        section(client, 'function microsoftDashboardSourceTime', 'function isOlderMicrosoftDashboardData'),
        section(client, 'function isNewerVerifiedMicrosoftDashboardSnapshot', 'function updateMicrosoftDashboardFreshnessStatus'),
        section(client, 'function microsoftProjectCardFooter', 'function shouldIgnoreEmailDashboard'),
        section(client, 'function buildSunbirdApplicationsModel', 'function openSunbirdApplicationsDashboard'),
        section(client, 'function calculateSunbirdApplicationsGovernanceScore', 'window.openSunbirdApplicationsDashboard'),
        section(client, 'function renderSunbirdApplicationsDashboard', 'function renderSunbirdApplicationsMetrics'),
        '({ fetch: fetchApplicationsData, footer: () => microsoftProjectCardFooter(mockProjects[0]),',
        'model: buildSunbirdApplicationsModel, payload: () => sunbirdApplicationsPayload })'
    ].join('\n'), {
        mockProjects: [project], SUNBIRD_APPLICATIONS_CACHE_KEY: 'fixture',
        localStorage: { getItem: () => 'fixture' },
        document: { getElementById: id => elements[id], querySelector: () => subtitle },
        fetch: () => new Promise(resolve => requests.push(resolve)),
        isSunbirdUser: () => true, microsoftDashboardRefreshScopeKey: () => 'scope',
        microsoftDashboardFreshnessLimit: () => Infinity, microsoftDashboardUpdateText: () => 'Last updated earlier',
        readMicrosoftDashboardCache: () => null, saveSunbirdApplicationsSnapshot() {}, saveProjectCardToCache() {},
        updateMicrosoftDashboardCardTimestamp() {}, displayCurrentProject() {},
        renderSunbirdApplicationsBillingState() {}, renderSunbirdApplicationsMetrics() {},
        renderSunbirdApplicationsInsights() {}, renderSunbirdApplicationsCharts() {}, renderSunbirdApplicationsPanels() {},
        renderSunbirdApplicationsTable() {}, buildSunbirdApplicationsPermissionBuckets: () => []
    });
    const complete = (date, count) => ({
        success: true, sourceTenantId: 'tenant', fetchedAt: date,
        applications: [{ id: 'app-1', directAssignedUserCount: count }],
        evidenceCompleteness: {
            applicationInventory: { status: 'complete', expectedCount: 1 },
            assignments: { status: 'complete', expectedApplications: 1, completedApplications: 1 }
        }
    });
    const load = ui.fetch();
    assert.equal(ui.footer(), 'Loading...');
    assert.equal(subtitle.textContent, 'Loading...');
    requests.shift()({ ok: false });
    await load;
    assert.equal(ui.footer(), 'Unavailable');
    assert.equal(subtitle.textContent, 'Unavailable');

    const first = ui.fetch();
    requests.shift()({ ok: true, json: async () => complete('2026-12-01T07:00:00Z', 24) });
    await first;
    const previous = ui.payload();
    assert.equal(ui.model().applications[0].directAssignedUserCount, 24);
    assert.equal(project.cardMetrics[3].value, ': 1');

    const refresh = ui.fetch();
    assert.equal(ui.footer(), 'Refreshing...');
    assert.equal(subtitle.textContent, 'Refreshing...');
    assert.equal(ui.model().applications[0].directAssignedUserCount, 24);
    const partial = complete('2026-12-01T08:00:00Z', 0);
    partial.evidenceCompleteness.assignments.status = 'partial';
    requests.shift()({ ok: true, json: async () => partial });
    await refresh;
    assert.strictEqual(ui.payload(), previous);
    assert.match(ui.footer(), /^Outdated/);
    assert.match(subtitle.textContent, /^Outdated/);
    assert.equal(project.cardMetrics[3].value, ': 1');

    const failedOverlap = ui.fetch();
    const recovered = ui.fetch();
    const reject = requests.shift();
    requests.shift()({ ok: true, json: async () => complete('2026-12-01T09:00:00Z', 30) });
    await recovered;
    reject({ ok: false });
    await failedOverlap;
    assert.equal(ui.model().applications[0].directAssignedUserCount, 30);
    assert.equal(ui.footer(), 'Last updated earlier');
});

test('Backup report metrics distinguish unavailable, empty, stale, and invalid evidence', () => {
    const unknown = buildBackupDashboardSource({
        payload: { storage: { users: [{ user: 'user', storage: 'invalid', lastActivity: 'not-a-date' }] } }
    });
    assert.equal(unknown.dashboardMetrics.usageReportCoveragePercent, null);
    assert.equal(unknown.dashboardMetrics.backupConfigured, null);
    assert.equal(unknown.rows[0].storageGB, null);
    assert.equal(unknown.rows[0].activityAge, null);
    assert.equal(unknown.staleRows.length, 0);

    const verifiedEmpty = buildBackupDashboardSource({
        payload: {
            sourceAudit: { reports: { oneDrive: { available: true }, sharePoint: { available: true }, exchange: { available: true } } },
            storage: { users: [], inactiveUsers: [], sites: [] }
        }
    });
    assert.equal(verifiedEmpty.dashboardMetrics.usageReportCoveragePercent, 100);
    assert.equal(verifiedEmpty.dashboardMetrics.backupCoverageScore, null);
    assert.equal(verifiedEmpty.dashboardMetrics.backupConfigured, null);

    const partial = buildBackupDashboardSource({
        payload: {
            sourceAudit: { reports: { oneDrive: { available: true }, sharePoint: { available: false }, exchange: { available: true } } },
            storage: { users: [{ user: 'user', storage: 0, lastActivity: '2020-01-01' }], sites: [], inactiveUsers: [] }
        }
    });
    assert.equal(partial.dashboardMetrics.usageReportCoveragePercent, 67);
    assert.equal(partial.dashboardMetrics.sharePointStorageGB, null);
    assert.equal(partial.staleRows.length, 1);
});

test('Governance distinguishes collection freshness from actual human review', () => {
    const source = buildGovernanceDashboardSource({
        rows: [{
            id: 'source-1',
            dataSource: 'Microsoft Graph users',
            sourceStatus: 'available',
            status: 'Connected',
            sourceFetchedAt: '2025-01-01T00:00:00.000Z'
        }],
        now: () => Date.parse('2026-01-01T00:00:00.000Z')
    });
    assert.equal(source.rows[0].sourceFreshnessStatus, 'stale');
    assert.equal(source.rows[0].reviewedAt, null);
    assert.equal(source.rows[0].reviewStatus, 'pending');
    assert.equal(source.dashboardMetrics.governanceScore, null);
});

test('Compliance scoring uses verified controls only and withholds empty or insufficient assessments', () => {
    const controls = Array.from({ length: 7 }, (_, index) => ({
        id: `control-${index}`,
        name: `Control ${index}`,
        sourceStatus: index < 5 ? 'available' : index === 5 ? 'partial' : 'unavailable',
        evidenceCompleteness: index < 5 ? 'complete' : index === 5 ? 'partial' : 'unavailable',
        insight: index === 0 ? '🔴 Failed' : '🟢 Passed',
        evidenceData: {
            status: index < 5 ? 'Complete' : 'Unavailable',
            source_status: index < 5 ? 'available' : index === 5 ? 'partial' : 'unavailable',
            evidence_completeness: index < 5 ? 'complete' : index === 5 ? 'partial' : 'unavailable'
        }
    }));
    const partial = buildComplianceDashboardSource({ controls });
    assert.equal(partial.dashboardMetrics.complianceScore, 80);
    assert.equal(partial.dashboardMetrics.scoreDenominator, 5);
    assert.equal(partial.dashboardMetrics.scoreCoveragePercent, 71);
    assert.equal(partial.dashboardMetrics.assessmentStatus, 'partial');
    assert.equal(partial.dashboardMetrics.failingControls, 1);

    const insufficient = buildComplianceDashboardSource({ controls: controls.slice(0, 4) });
    assert.equal(insufficient.dashboardMetrics.complianceScore, null);
    assert.equal(insufficient.dashboardMetrics.assessmentStatus, 'insufficient_evidence');
    assert.equal(buildComplianceDashboardSource({ controls: [] }).dashboardMetrics.complianceScore, null);

    const unavailable = buildComplianceDashboardSource({
        controls: [{
            id: 'unavailable-control',
            sourceStatus: 'unavailable',
            evidenceCompleteness: 'unavailable',
            insight: '🔴 Failed',
            complianceStatus: 'failed',
            evidenceData: { source_status: 'unavailable', evidence_completeness: 'unavailable' }
        }]
    });
    assert.equal(unavailable.controls[0].status, 'Manual review required');
    assert.equal(unavailable.controls[0].complianceStatus, 'manual_review_required');
    assert.equal(unavailable.controls[0].insightTone, 'manual_review_required');
    assert.equal(unavailable.dashboardMetrics.failingControls, 0);
});

test('a late download of an older Exchange report cannot replace newer mailbox activity', () => {
    const report = (reportRefreshDate, activeMailboxes) => ({
        success: true, sourceAudit: { sourceTenantId: 'tenant-a', mailActivityOk: true },
        mailActivity: { users: [{ reportRefreshDate }] }, summary: { activeMailboxes }
    });
    const saved = mergeVerifiedEmailSources(null, report('2026-11-24', 42), new Date('2026-11-24T20:00:00Z'));
    const incoming = { ...report('2026-11-23', 40), alerts: [],
        sourceAudit: { sourceTenantId: 'tenant-a', mailActivityOk: true, alertsComplete: true } };
    const merged = mergeVerifiedEmailSources(saved, incoming, new Date('2026-11-24T21:00:00Z'));
    assert.equal(merged.summary.activeMailboxes, 42);
    assert.equal(merged.mailActivity.users[0].reportRefreshDate, '2026-11-24');
    assert.equal(merged.sourceAudit.sourceTimestamps.mailActivity, '2026-11-24T20:00:00.000Z');
    assert.equal(merged.sourceAudit.alertsComplete, true);
});

test('active mailbox evidence matches the active population while mail events show all report rows', () => {
    const evidence = vm.runInNewContext(section(client, 'function getSunbirdEmailEvidenceRows', '\nfunction ') +
        '\ngetSunbirdEmailEvidenceRows;');
    const model = { sourceAudit: { mailActivityOk: true }, evidence: { mailActivityUsers: [
        { userPrincipalName: 'active@example.test', lastActivityDate: '2026-11-23' },
        { userPrincipalName: 'inactive@example.test', lastActivityDate: '' }
    ] } };
    assert.equal(evidence('activeMailboxes', model).length, 1);
    assert.equal(evidence('mailActivityUsers', model).length, 2);
    assert.equal(evidence('mailActivityUsers', { ...model, sourceAudit: {} }).length, 0);
});

test('Email card displays zero only for covered sources and keeps mailbox activity separate', async () => {
    const project = { id: 5 };
    const calls = [];
    let payload;
    const card = vm.runInNewContext([
        section(client, 'async function fetchEmailCardData', '// Calculate simple risk logic'),
        section(client, 'function getEmailThreatDisplayMetrics', 'function buildSunbirdEmailModel'),
        section(client, 'function shouldIgnoreEmailDashboard', 'function hasRealProjectMetrics'),
        'fetchEmailCardData;'
    ].join('\n'), {
        mockProjects: [project],
        latestEmailCardData: null,
        localStorage: { getItem: () => 'fixture' },
        hasRealProjectMetrics: () => true,
        isOlderMicrosoftDashboardData: () => false,
        microsoftDashboardUpdateText: () => 'Last updated',
        updateMicrosoftDashboardCardTimestamp: () => {},
        fetch: async endpoint => {
            calls.push(endpoint);
            return { ok: Boolean(payload), json: async () => payload || { success: false } };
        },
        getSunbirdMetricNumber: (values, keys, fallback) => fallback,
        buildSunbirdEmailThreatBreakdown: () => ({}),
        calculateSunbirdEmailResolutionRate: () => 0,
        saveSunbirdEmailSnapshot() {},
        saveProjectCardToCache() {},
        displayCurrentProject() {},
        document: { getElementById: () => null },
        console: { error() {} }
    });
    const zeros = { activeThreats: 0, highSeverityAlerts: 0, affectedUsersCount: 0, activeIncidents: 0 };
    payload = {
        success: true,
        summary: { ...zeros, mailActivity: { activeMailboxes: 42, totalMailActivity: 14060 } },
        sourceAudit: { alertsOk: true, alertsComplete: false, incidentsComplete: true, warnings: ['More alerts are available'] }
    };
    const values = () => Array.from(project.cardMetrics, metric => metric.value);
    await card();
    assert.deepEqual(values(), [': Unknown', ': Unknown', ': Unknown', ': 0']);
    assert.match(project.cardFooter, /Threat data incomplete.*42 active mailboxes.*14060 mail events/);
    payload = { ...payload, sourceAudit: { alertsOk: true, incidentsOk: true, warnings: [] } };
    await card();
    assert.deepEqual(values(), [': Unknown', ': Unknown', ': Unknown', ': 0']);
    payload = { ...payload, sourceAudit: { alertsComplete: true, incidentsComplete: true } };
    await card();
    assert.deepEqual(values(), [': 0', ': 0', ': 0', ': 0']);
    payload = { ...payload, sourceAudit: undefined };
    await card();
    assert.deepEqual(values(), Array(4).fill(': 0'));
    payload = null;
    await card();
    assert.deepEqual(values(), Array(4).fill(': 0'));
    payload = { success: true, summary: zeros,
        sourceAudit: { alertsComplete: true, incidentsComplete: true, emailDetectionsComplete: true },
        emailDetections: { observed: 150, windowDays: 30, phishing: 12, phishingInInbox: 0,
            malware: 3, spam: 18, impersonation: 2 } };
    await card();
    assert.deepEqual(values(), [': 12', ': 0', ': 0', ': 0']);
    assert.match(project.cardFooter, /3 malware.*18 spam.*2 impersonation/);
    assert.deepEqual(calls, Array(6).fill('/api/db/email-security?cacheOnly=1'));
});

test('Security client keeps a missing score unavailable instead of deriving one from empty evidence', () => {
    const ui = vm.runInNewContext([
        section(client, 'function normalizeSunbirdSecurityData', 'function normalizeSunbirdSecurityIndicator'),
        section(client, 'function getSecurityDashboardMetrics', 'function getObservedSecurityCount'),
        '({ normalize: normalizeSunbirdSecurityData, metrics: getSecurityDashboardMetrics });'
    ].join('\n'), {
        augmentSunbirdSecurityDataWithCloudflare: data => data,
        normalizeSunbirdSecurityIndicator: () => null,
        buildSunbirdSecurityMitre: () => [],
        buildSunbirdSecurityTargetedUsers: () => [],
        countSunbirdSecurityBy: () => [],
        buildSunbirdSecurityTimeline: () => [],
        buildSunbirdSecurityRecommendations: () => []
    });
    const normalized = ui.normalize({ summary: {}, alerts: [], incidents: [] });
    assert.equal(normalized.summary.securityScore, null);
    assert.equal(ui.metrics(normalized).securityScore, 'Temporarily unavailable');
});
