const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const client = fs.readFileSync(require.resolve('../js/clientportal.js'), 'utf8');
const section = (start, end) => {
    const from = client.indexOf(start);
    const to = client.indexOf(end, from);
    assert.notEqual(from, -1, `Missing source marker: ${start}`);
    assert.notEqual(to, -1, `Missing source marker: ${end}`);
    return client.slice(from, to);
};

const securityUi = vm.runInNewContext([
    section('function normalizeNetworkSecurityData', 'function getCurrentNetworkSecurityData'),
    section('function getNetworkSecurityObservedCount', 'function updateNetworkSecurityProjectCard'),
    section('function renderNetworkMetricsGraph', 'function getNetworkEvidenceItems'),
    '\n({ normalizeNetworkSecurityData, getCloudflareSecurityHealthBreakdown, getNetworkSecurityScore, renderNetworkMetricsGraph });'
].join('\n'), {
    escapeIdentityText: value => String(value)
});

function completeSecuritySnapshot() {
    const collections = [
        'apps', 'identityProviders', 'policies', 'devices', 'deviceRegistrations', 'devicePosture',
        'warpProfiles', 'accessGroups', 'accessCertificates', 'mtlsCertificates', 'gatewayRules',
        'dlpProfiles', 'gatewayLists', 'gatewayAppTypes', 'accessOrganizations', 'teamnetRoutes',
        'apiGatewayOperations', 'cloudforceRequests', 'teamsDexTests', 'securityInsights',
        'applicationSecurityReports', 'casbFindings', 'intelFeeds', 'dnsFirewallRules', 'accessLogs',
        'tunnels', 'warpConnectors', 'virtualNetworks', 'loadBalancerPools', 'loadBalancerMonitors',
        'magicWanSites', 'magicWanRoutes', 'auditLogs', 'accountLogs', 'permissionMatrix'
    ];
    return {
        overview: {
            protectedApps: 0,
            identityProviders: 0,
            enrolledDevices: 0,
            gatewayPolicies: 0,
            activeGatewayPolicies: 0,
            identityProvider: 'Not configured',
            warpProfiles: 0,
            virtualNetworks: 0,
            endpointFamilies: 0,
            endpointFamiliesAvailable: 0,
            endpointFamiliesWithGaps: 0,
            auditLogs: 0,
            accountLogs: 0,
            loadBalancerPools: 0,
            loadBalancerMonitors: 0,
            magicWanSites: 0,
            magicWanRoutes: 0
        },
        sections: {},
        ...Object.fromEntries(collections.map(collection => [collection, []]))
    };
}

test('Security score remains finite when all supporting evidence is observed', () => {
    const snapshot = completeSecuritySnapshot();
    const score = securityUi.getNetworkSecurityScore(snapshot);

    assert.equal(Number.isFinite(score), true);
    assert.ok(score >= 0 && score <= 100);
    assert.equal(securityUi.getCloudflareSecurityHealthBreakdown(snapshot).score, score);
});

test('invalid or missing Security metrics stay unavailable instead of becoming zero', () => {
    const invalid = completeSecuritySnapshot();
    invalid.overview.protectedApps = 'not-a-count';
    const invalidBreakdown = securityUi.getCloudflareSecurityHealthBreakdown(invalid);

    assert.equal(invalidBreakdown.zeroTrustCoverage, null);
    assert.equal(invalidBreakdown.score, null);
    assert.equal(securityUi.getNetworkSecurityScore(invalid), null);

    const missing = completeSecuritySnapshot();
    delete missing.overview.protectedApps;
    delete missing.apps;
    const missingBreakdown = securityUi.getCloudflareSecurityHealthBreakdown(missing);

    assert.equal(missingBreakdown.zeroTrustCoverage, null);
    assert.equal(missingBreakdown.score, null);
});

test('Security metrics rendering labels unavailable values without NaN or zero bars', () => {
    const snapshot = completeSecuritySnapshot();
    snapshot.overview.protectedApps = 'invalid';
    delete snapshot.apps;
    const html = securityUi.renderNetworkMetricsGraph(securityUi.normalizeNetworkSecurityData(snapshot));

    assert.match(html, /Protected Apps<\/span><strong>Unavailable<\/strong>/);
    assert.match(html, /Security Health Score<\/h3>\s*<span>Unavailable<\/span>/);
    assert.doesNotMatch(html, /NaN/);
    assert.match(html, /Protected Apps<\/span><strong>Unavailable<\/strong>\s*<\/div>\s*<i><\/i>/);
});

test('Network Security shows one Sunbird zone on the card and all zones in Overview', () => {
    const project = { id: 10 };
    const ui = vm.runInNewContext([
        section('function normalizeNetworkSecurityData', 'function getCurrentNetworkSecurityData'),
        section('function getNetworkSecurityObservedCount', 'async function fetchNetworkSecurityCardData'),
        section('function renderNetworkSecurityOverview', 'function renderSunbirdNetworkSecurityDashboard'),
        '({ normalizeNetworkSecurityData, updateNetworkSecurityProjectCard, renderNetworkSecurityOverview });'
    ].join('\n'), {
        mockProjects: [project], latestNetworkSecurityData: null,
        compactNetworkIdentityProvider: String, escapeIdentityText: String, saveProjectCardToCache() {},
        buildCloudflareSecuritySignals: () => ({ alerts: [], incidents: [] }), renderNetworkEvidencePopover: () => '',
        formatNetworkSecurityDate: String, networkSecurityBoolLabel: String
    });
    const snapshot = { success: true, sections: { zones: { status: 'ok' } }, zones: [{ name: 'alpha.test' }, { name: 'sunbird.eu' }] };
    ui.updateNetworkSecurityProjectCard(snapshot);
    assert.equal(project.cardFooter, 'Zones: sunbird.eu');
    assert.match(ui.renderNetworkSecurityOverview(ui.normalizeNetworkSecurityData(snapshot)), /Cloudflare Zones<\/span><strong>alpha.test<br>sunbird.eu<\/strong>/);
    for (const [status, label] of [['permission_unavailable', 'Permission unavailable'], ['empty', 'None returned'], ['error', 'Unavailable']]) {
        ui.updateNetworkSecurityProjectCard({ success: true, zones: [], sections: { zones: { status } } });
        assert.equal(project.cardFooter, `Zones: ${label}`);
    }
});
