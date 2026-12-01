const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const { AsyncLocalStorage } = require('node:async_hooks');
const { createTrackedCollectorRegistry } = require('../services/intelligence/collector-runtime');

const { buildIdentityDashboardPayload } = require('../services/intelligence/identity-dashboard-processor');
const { deriveIdentityEvidence } = require('../services/intelligence/identity-evidence-store');

const FIXED_NOW = new Date('2026-11-23T12:00:00.000Z');

test('Identity saves verified inventory before checking MFA and can retry after a failed users request', async () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const start = source.indexOf('async function collectIdentityDashboardPayload');
    const end = source.indexOf('async function getIdentityEvidenceCompanies', start);
    const calls = [];
    const events = [];
    let failUsers = true;
    let refreshMfa = false;
    let claimStatus = 'acquired';
    let rejectPublication = false;
    const identityCollectionTrace = new AsyncLocalStorage();
    const loggerStart = source.indexOf('function logRuntimeOperation');
    const loggerEnd = source.indexOf('const collectorRuntimeLogger', loggerStart);
    const { collect, log } = vm.runInNewContext(source.slice(loggerStart, loggerEnd) + source.slice(start, end) +
        '\n({ collect: collectAndPersistIdentityEvidence, log: logRuntimeOperation });', {
        crypto, identityCollectionTrace, STACKCTRL_COLLECTOR_TIMEOUT_MS: 6000,
        identityEvidenceCollectors: createTrackedCollectorRegistry({ logger: { info: (_prefix, data) => events.push(data) } }),
        runOwnedDashboardCollection: async (_company, _source, _signal, _timeout, run) =>
            claimStatus === 'acquired' ? run() : { status: claimStatus },
        runtimeSnapshot: () => ({}),
        assertSharedGraphTenantForCompany: async () => 'tenant-fixture',
        getMicrosoftGraphToken: async () => 'fixture',
        fetchMicrosoftUsers: async () => {
            calls.push('users');
            if (failUsers) throw new Error('users timeout');
            return [{ id: 'user', userType: 'Member' }];
        },
        fetchMicrosoftRoleAssignments: async () => [],
        readMfaRegistrationReport: async () => ({
            sourceTenantId: 'tenant-fixture',
            status: 'complete',
            collectedAt: FIXED_NOW.toISOString(),
            recordsObserved: 0,
            pages: 0,
            bytesRead: 0,
            lookup: () => ({ status: 'unknown', sourceTenantId: 'tenant-fixture' })
        }),
        processMicrosoftRoleAssignments: roles => roles,
        upsertRoleAssignmentsCache: async () => calls.push('saved roles'),
        fetchMicrosoftSignIns: async () => ({ status: 'complete', records: [] }),
        loadStoredIdentityUsers: async () => [],
        readVerifiedIdentityMfa: () => null,
        resolveIdentityDashboardMfa: async () => {
            calls.push('mfa');
            log('graph_request_failed', { label: 'Microsoft Graph authentication methods for private-user', error: 'private details' });
            if (!refreshMfa) throw new Error('MFA timeout');
            return { enabled: true, count: 1, observedAt: FIXED_NOW.toISOString() };
        },
        identityEvidenceService: {
            recordCollectionFailure: async () => calls.push('failed'),
            persistProcessedEvidence: async ({ payload }) => {
                if (rejectPublication) throw Object.assign(new Error('ownership lost'), { code: 'GRAPH_COLLECTION_OWNERSHIP_LOST' });
                calls.push(payload.users[0].mfaEnabled === true ? 'saved MFA' : 'saved inventory');
                return { snapshotId: 11746, isComplete: true };
            }
        },
        buildIdentityDashboardPayload,
        hasRealMfaMethod: () => true,
        mapWithConcurrency: (items, _limit, worker) => Promise.all(items.map(worker)),
        console: { ...console, log: (_prefix, data) => events.push(JSON.parse(data)) },
        process
    });
    await assert.rejects(collect(1, 'test'), /users timeout/);
    failUsers = false;
    await collect(1, 'test');
    assert.deepEqual(calls, ['users', 'saved roles', 'failed', 'users', 'saved roles', 'saved inventory', 'mfa']);
    refreshMfa = true;
    calls.length = 0;
    await collect(1, 'test');
    assert.deepEqual(calls, ['users', 'saved roles', 'saved inventory', 'mfa', 'saved MFA']);
    assert.ok(events.some(event => event.outcome === 'saved' && event.snapshotId === 11746 && event.attemptId));
    assert.ok(events.some(event => event.event === 'snapshot_source_refresh_failed' && event.attemptId));
    const graphEvent = events.find(event => event.event === 'graph_request_failed');
    assert.equal(graphEvent.label, 'Microsoft Graph authentication methods');
    assert.equal(graphEvent.error, undefined);
    assert.ok(graphEvent.attemptId);
    assert.equal(identityCollectionTrace.getStore(), undefined);
    log('graph_request_start', { label: 'Unrelated Graph request' });
    assert.equal(events.at(-1).attemptId, undefined);

    claimStatus = 'already_running';
    const beforeSkip = events.length;
    assert.equal((await collect(1, 'test')).status, 'already_running');
    const skipped = events.slice(beforeSkip);
    assert.deepEqual(skipped.map(event => event.event), [
        'snapshot_source_refresh_started', 'identity_ownership', 'identity_publication', 'snapshot_source_refresh_skipped'
    ]);
    assert.equal(skipped.at(-1).reason, 'already_running');
    assert.ok(skipped.every(event => event.attemptId === skipped[0].attemptId));
    assert.notEqual(skipped[0].attemptId, graphEvent.attemptId);

    claimStatus = 'acquired';
    rejectPublication = true;
    await assert.rejects(collect(1, 'test'), { code: 'GRAPH_COLLECTION_OWNERSHIP_LOST' });
    assert.ok(events.some(event => event.event === 'identity_publication' && event.outcome === 'rejected'));
    assert.ok(events.some(event => event.event === 'identity_ownership' && event.outcome === 'expired'));
});

test('the client does not request full history and missing dates use a short label', () => {
    const source = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
    assert.doesNotMatch(source, /signInHistory=30d|data-identity-sign-in-history/);
    const start = source.indexOf('function formatIdentityDate');
    const end = source.indexOf('function getIdentityRiskRank', start);
    const format = vm.runInNewContext(source.slice(start, end) + '\nformatIdentityDate;', {
        getIdentityLastSignInTime: () => 0
    });
    assert.equal(format({ lastSignIn: { observationStatus: 'partial' } }), 'Not available');
    assert.equal(format({ historyComplete: true }), 'No sign-in recorded in the last 30 days.');
});

function build(users, options = {}) {
    return buildIdentityDashboardPayload({
        users,
        hasRealMfaMethod: methods => methods.some(method => method.type === 'mfa'),
        loadAuthMethods: async () => [],
        now: () => FIXED_NOW,
        ...options
    });
}

test('24-hour activity excludes older events and a reused username never inherits another ID', async () => {
    const users = [
        { id: 'recent', userType: 'Member' },
        { id: 'older', userType: 'Member' },
        { id: 'new-id', userPrincipalName: 'reused@example.test', userType: 'Member' }
    ];
    const result = await build(users, {
        signInWindowDays: 1,
        signIns: [
            { userId: 'recent', createdDateTime: '2026-11-22T12:00:00Z' },
            { userId: 'older', createdDateTime: '2026-11-22T11:59:59Z' }
        ],
        previousUsers: [{ id: 'old-id', userPrincipalName: 'reused@example.test',
            lastSignIn: { dateTime: '2026-11-23T11:00:00Z' },
            failedSignIn: { dateTime: '2026-11-23T11:00:00Z' } }]
    });
    assert.equal(result.summary.activeUsers24h, 1);
    assert.equal(result.users[2].lastSignIn.dateTime, null);
    assert.equal(result.users[2].failedSignIn, null);
});

test('24-hour partial refresh preserves newer verified events and rejects conflicting user IDs', async () => {
    const user = { id: 'user-1', userPrincipalName: 'user@example.com', userType: 'Member' };
    const verifiedAt = '2026-11-23T11:45:00.000Z';
    const payload = await build([user, { id: 'user-2', userPrincipalName: 'other@example.com' }], {
        signInWindowDays: 1,
        signInCollectionStatus: 'partial',
        previousUsers: [{
            ...user, lastSignIn: { dateTime: verifiedAt, status: 'Success' },
            failedSignIn: { dateTime: verifiedAt, status: 'Failed' }
        }],
        signIns: [
            { userId: 'user-1', createdDateTime: '2026-11-23T10:00:00Z', status: { errorCode: 50074 } },
            { userId: 'wrong-id', userPrincipalName: user.userPrincipalName, createdDateTime: '2026-11-23T11:55:00Z' },
            { userPrincipalName: 'OTHER@example.com', createdDateTime: '2026-11-23T11:55:00Z', status: { errorCode: 50074 } }
        ]
    });
    assert.equal(payload.users[0].lastSignIn.dateTime, verifiedAt);
    assert.equal(payload.users[0].failedSignIn.dateTime, verifiedAt);
    assert.equal(payload.users[1].failedSignIn.status, 'Failed');
    assert.equal(deriveIdentityEvidence(payload).dashboardMetrics.signInCollection.windowDays, 1);
});

test('30-day history restores older events and verifies absence only with complete coverage', () => {
    const source = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
    const start = source.indexOf('function mergeIdentitySignInHistory');
    const end = source.indexOf('function buildSunbirdIdentityModel', start);
    const merge = vm.runInNewContext(source.slice(start, end) + '\nmergeIdentitySignInHistory;');
    const scope = { companyId: 7, sourceTenantId: 'tenant-a', fetchedAt: FIXED_NOW.toISOString() };
    const users = [{ id: 'two-days' }, { id: 'twenty-days' }, { id: 'missing' }, {
        id: 'saved', lastSignIn: { dateTime: '2026-11-23T11:00:00Z' }
    }];
    const history = { ...scope, since: '2026-10-24T12:00:00Z', status: 'partial', records: [
        { userId: 'two-days', createdDateTime: '2026-11-21T12:00:00Z' },
        { userId: 'twenty-days', createdDateTime: '2026-11-03T12:00:00Z' },
        { userId: 'saved', createdDateTime: '2026-11-21T12:00:00Z' }
    ] };
    const rows = merge(users, scope, history, FIXED_NOW.getTime());
    assert.equal(rows[0].lastSignIn.dateTime, '2026-11-21T12:00:00Z');
    assert.equal(rows[1].lastSignIn.dateTime, '2026-11-03T12:00:00Z');
    assert.equal(rows[2].historyComplete, false);
    assert.equal(rows[3].lastSignIn.dateTime, users[3].lastSignIn.dateTime);
    assert.equal(merge(users, scope, { ...history, status: 'complete' }, FIXED_NOW.getTime())[2].historyComplete, true);
    assert.equal(merge(users, scope, { ...history, companyId: 8 }, FIXED_NOW.getTime()), users);
});

test('Identity posture shows a lower bound until 30-day history is complete', () => {
    const source = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
    const start = source.indexOf('function buildSunbirdIdentityModel');
    const end = source.indexOf('function getSunbirdSignInIssueReasons', start);
    const build = vm.runInNewContext(source.slice(start, end) + '\nbuildSunbirdIdentityModel;', {
        mergeIdentitySignInHistory: users => users,
        getSunbirdIdentityUsers: data => data.users,
        readMicrosoftDashboardCache: () => null,
        SUNBIRD_IDENTITY_HISTORY_KEY: 'history',
        isIdentityPrivileged: () => false,
        getIdentityRoleNames: () => [],
        getIdentityDaysSinceSignIn: () => null,
        getIdentityLastSignInTime: user => user.time || 0,
        getSunbirdSignInIssueReasons: () => []
    });
    const data = { signInCollection: { status: 'complete', windowDays: 1 }, users: [
        { time: Date.now() - 15 * 86400000 }, { time: Date.now() - 31 * 86400000 }, {}
    ] };
    assert.equal(build(data).metrics.activityCoverage, 33);
    assert.equal(build(data).metrics.activityComplete, false);
    data.users = data.users.map(user => ({ ...user, historyComplete: true }));
    assert.equal(build(data).metrics.activityComplete, true);
    assert.equal(build(data).metrics.activityCoverage, 33);
});

test('Identity dashboard and legacy history route read saved evidence, while scheduled collection refreshes 24 hours', () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const routeStart = source.indexOf("app.get('/api/sunbird/identity-dashboard'");
    const route = source.slice(routeStart, source.indexOf('\n});', routeStart));
    assert.match(route, /serveSavedSunbirdIdentity|loadStoredIdentityUsers/);
    assert.doesNotMatch(route, /fetchMicrosoftSignIns|getMicrosoftGraphToken/);
    const scheduled = source.slice(source.indexOf('async function collectIdentityDashboardPayload'), source.indexOf('async function performIdentityEvidenceCollection'));
    assert.ok(scheduled.includes('fetchMicrosoftSignIns(token, 1, { withStatus: true, companyId })'));
});

test('saved history fallback retains verified failures and excludes out-of-window events', () => {
    const source = fs.readFileSync(require.resolve('../server'), 'utf8');
    const start = source.indexOf('function savedIdentityHistoryEvents');
    const end = source.indexOf('async function runIdentityBackfillStep', start);
    const events = vm.runInNewContext(source.slice(start, end) + '\nsavedIdentityHistoryEvents;');
    const rows = events([{ id: 'user-1',
        lastSignIn: { dateTime: '2026-10-01T11:00:00Z', status: 'Success' },
        failedSignIn: { dateTime: '2026-11-21T11:00:00Z', status: 'Failed' }
    }], FIXED_NOW.getTime());
    assert.equal(rows.length, 1);
    assert.equal(rows[0].userId, 'user-1');
    assert.equal(rows[0].status.errorCode, 'saved_failure');
});

test('Identity card distinguishes verified zero, a saved count, and a missing count', () => {
    const source = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
    const start = source.indexOf('function identityCardCount');
    const end = source.indexOf('function updateIdentityProjectCardFromDashboard', start);
    const count = vm.runInNewContext(source.slice(start, end) + '\nidentityCardCount;', {
        microsoftDashboardUpdateText: () => 'Last updated 24 Nov'
    });
    const confirmed = count(0, null, FIXED_NOW.toISOString());
    assert.equal(confirmed.text, '0');
    assert.equal(count(null, confirmed.verified).text, '0*');
    assert.equal(count(null, null).title, 'Temporarily unavailable');
});

test('Identity card labels partial scores and exposes score evidence coverage', () => {
    const source = fs.readFileSync(require.resolve('../js/clientportal'), 'utf8');
    const start = source.indexOf('function identityCardCount');
    const end = source.indexOf('async function fetchIdentityAccessData', start);
    const project = { id: 2 };
    const update = vm.runInNewContext(source.slice(start, end) + '\nupdateIdentityProjectCardFromDashboard;', {
        mockProjects: [project],
        readProjectCardCache: () => ({}),
        saveProjectCardToCache() {},
        updateMicrosoftDashboardCardTimestamp() {},
        microsoftDashboardUpdateText: () => 'Last updated'
    });
    update({
        companyId: 1,
        sourceTenantId: 'tenant-a',
        fetchedAt: FIXED_NOW.toISOString(),
        summary: {
            totalUsers: 145,
            activeUsers24h: 43,
            adminUsers: 6,
            securityScore: 94,
            securityScoreStatus: 'partially_assessed',
            securityScoreComponents: {
                mfa: { assessedUsers: 61, population: 61, unknownUsers: 0 },
                privilegedAccess: {
                    roleEvidenceAssessedUsers: 145,
                    roleEvidencePopulation: 145,
                    assessedUsers: 6,
                    population: 6,
                    unknownUsers: 0
                },
                signInRisk: {
                    assessedUsers: 43,
                    eligibleUsers: 43,
                    unknownEligibleUsers: 0,
                    directoryCoveragePercent: 29.7,
                    unknownRiskUsers: 101,
                    usersWithoutWindowActivity: 102
                }
            }
        }
    });

    const scoreCard = project.cardMetrics.find(metric => metric.label.startsWith('Security Score'));
    assert.equal(scoreCard.label, 'Security Score');
    assert.match(scoreCard.value, /94/);
    assert.match(scoreCard.title, /61\/61 known/);
    assert.match(scoreCard.title, /29.7% of directory/);
    assert.match(scoreCard.title, /101 unknown risk overall/);
    assert.doesNotMatch(`${scoreCard.label} ${scoreCard.value} ${scoreCard.title} ${project.cardFooter}`, /partially assessed/i);
    assert.match(project.cardFooter, /Risk evidence: 43\/43 eligible, 29.7% directory/);
});

test('sign-ins are matched by tenant user ID and absent events are not labeled never-signed-in', async () => {
    const payload = await build([
        { id: 'user-1', userPrincipalName: 'current@example.com', userType: 'Member' },
        { id: 'user-2', userPrincipalName: 'quiet@example.com', userType: 'Member' }
    ], {
        signIns: [{
            userId: 'user-1',
            userPrincipalName: 'former@example.com',
            createdDateTime: '2026-11-23T11:00:00.000Z',
            status: { errorCode: 0 },
            location: { city: 'Cape Town', countryOrRegion: 'ZA' },
            deviceDetail: { displayName: 'Managed Laptop' }
        }]
    });

    assert.equal(payload.users[0].lastSignIn.dateTime, '2026-11-23T11:00:00.000Z');
    assert.equal(payload.users[0].lastSignIn.location, 'Cape Town, ZA');
    assert.equal(payload.users[1].lastSignIn.dateTime, null);
    assert.equal(payload.users[1].lastSignIn.daysSince, null);
    assert.equal(payload.users[1].lastSignIn.observationStatus, 'no_recorded_sign_in');
    assert.equal(payload.summary.highRiskBreakdown.noRecordedSignIn, 1);
    assert.equal(Object.hasOwn(payload.summary.highRiskBreakdown, 'neverSignedIn'), false);
    assert.equal(payload.summary.activeUsers24h, 1);
});

test('optional MFA and sign-in failures preserve the complete user inventory as unavailable', async () => {
    const payload = await build([
        { id: 'admin-1', userPrincipalName: 'admin@example.com', userType: 'Member' }
    ], {
        roleAssignments: [{
            principalId: 'admin-1',
            roleDefinition: { displayName: 'Global Administrator' }
        }],
        signInCollectionStatus: 'unavailable',
        loadAuthMethods: async () => {
            const error = new Error('Graph authentication-method request timed out');
            error.code = 'GRAPH_REQUEST_TIMEOUT';
            throw error;
        }
    });

    assert.equal(payload.success, true);
    assert.equal(payload.users.length, 1);
    assert.equal(payload.users[0].mfaEnabled, null);
    assert.equal(payload.users[0].mfaStatus, 'unavailable');
    assert.equal(payload.users[0].riskLevel, 'UNKNOWN');
    assert.equal(payload.summary.mfaEnabledPercentage, null);
    assert.equal(payload.summary.mfaUnknownUsers, 1);
    assert.equal(payload.summary.activeUsers24h, null);
    assert.equal(payload.users[0].lastSignIn.observationStatus, 'unavailable');
});

test('empty Identity inventory and incomplete risk evidence do not produce security scores', async () => {
    const empty = await build([]);
    assert.equal(empty.summary.totalUsers, 0);
    assert.equal(empty.summary.securityScore, null);
    assert.equal(empty.summary.identityRiskScore, null);
    assert.deepEqual(empty.riskDistribution, { HIGH: 0, MEDIUM: 0, SAFE: 0, UNKNOWN: 0 });

    const unknown = await build([{ id: 'user-1', userType: 'Member' }], {
        signInCollectionStatus: 'unavailable',
        loadAuthMethods: async () => { throw new Error('MFA evidence unavailable'); }
    });
    assert.equal(unknown.users[0].riskLevel, 'UNKNOWN');
    assert.equal(unknown.summary.unknownRiskUsers, 1);
    assert.equal(unknown.summary.securityScore, null);
    assert.equal(unknown.summary.identityRiskScore, null);
});

test('Identity score assesses the production-sized active population without classifying inactive users as safe', async () => {
    const users = Array.from({ length: 145 }, (_, index) => ({
        id: `user-${index}`,
        userPrincipalName: `user-${index}@example.test`,
        userType: index < 61 ? 'Member' : 'Guest',
        mfaEnabled: index !== 60
    }));
    const roleAssignments = Array.from({ length: 6 }, (_, index) => ({
        principalId: `user-${55 + index}`,
        roleDefinition: { displayName: 'Global Administrator' }
    }));
    const signIns = Array.from({ length: 43 }, (_, index) => ({
        userId: `user-${index}`,
        createdDateTime: new Date(FIXED_NOW.getTime() - 6 * 60 * 60 * 1000).toISOString(),
        status: { errorCode: 0 }
    }));
    const previousUsers = Array.from({ length: 18 }, (_, index) => ({
        id: `user-${43 + index}`,
        userPrincipalName: `user-${43 + index}@example.test`,
        lastSignIn: {
            dateTime: new Date(FIXED_NOW.getTime() - 3 * 86400000).toISOString(),
            observationStatus: 'observed'
        }
    }));

    const payload = await build(users, {
        roleAssignments,
        signIns,
        previousUsers,
        signInCollectionStatus: 'complete',
        signInWindowDays: 1,
        loadAuthMethods: async user => user.mfaEnabled ? [{ type: 'mfa' }] : []
    });
    const score = payload.summary.securityScoreComponents;

    assert.equal(payload.summary.totalUsers, 145);
    assert.equal(payload.summary.workforceUsers, 61);
    assert.equal(payload.summary.mfaUnknownUsers, 0);
    assert.equal(payload.summary.safeRiskUsers, 43);
    assert.equal(payload.summary.highRiskUsers, 1);
    assert.equal(payload.summary.unknownRiskUsers, 101);
    assert.equal(payload.users.filter(user => user.lastSignIn.observationStatus === 'observed').length, 43);
    assert.equal(payload.users.filter(user => user.lastSignIn.observationStatus === 'no_recent_sign_in').length, 18);
    assert.equal(score.signInRisk.eligibleUsers, 43);
    assert.equal(score.signInRisk.assessedUsers, 43);
    assert.equal(score.signInRisk.evidenceCoveragePercent, 100);
    assert.equal(score.signInRisk.directoryCoveragePercent, 29.7);
    assert.equal(score.signInRisk.unknownRiskUsers, 101);
    assert.equal(score.signInRisk.usersWithoutWindowActivity, 102);
    assert.equal(payload.summary.securityScore, 94);
    assert.equal(payload.summary.securityScoreStatus, 'partially_assessed');
    assert.deepEqual(payload.summary.securityScoreRequirements, []);
    assert.ok(payload.users.filter(user => user.lastSignIn.observationStatus !== 'observed')
        .every(user => user.riskLevel !== 'SAFE'));
});

test('partial sign-in collection retains only dated prior evidence and does not report complete activity metrics', async () => {
    const payload = await build([
        { id: 'user-1', userPrincipalName: 'user@example.com', userType: 'Member' }
    ], {
        signInCollectionStatus: 'partial',
        previousUsers: [{
            id: 'user-1',
            userPrincipalName: 'user@example.com',
            lastSignIn: {
                dateTime: '2026-09-01T10:00:00.000Z',
                daysSince: 83,
                status: 'Failed',
                location: 'Durban, ZA',
                device: 'Laptop'
            },
            failedSignIn: {
                dateTime: '2026-09-01T10:00:00.000Z',
                status: 'Failed'
            },
            roles: []
        }]
    });

    assert.equal(payload.users.length, 1);
    assert.equal(payload.users[0].lastSignIn.dateTime, '2026-09-01T10:00:00.000Z');
    assert.equal(payload.users[0].lastSignIn.observationStatus, 'stale');
    assert.equal(payload.users[0].failedSignIn.observationStatus, 'stale');
    assert.equal(payload.signInCollection.status, 'partial');
    assert.equal(payload.summary.activeUsers24h, null);
    assert.equal(payload.users[0].flags.inactiveOver30Days, true);
});

test('unknown location and device are not sign-in issues, but actual failures remain visible', async () => {
    const payload = await build([
        { id: 'user-1', userPrincipalName: 'user@example.com', userType: 'Member' }
    ], {
        signIns: [
            {
                userId: 'user-1',
                createdDateTime: '2026-11-23T10:00:00.000Z',
                status: { errorCode: 50074, failureReason: 'Strong authentication required' }
            },
            {
                userId: 'user-1',
                createdDateTime: '2026-11-23T11:00:00.000Z',
                status: { errorCode: 0 }
            }
        ]
    });
    const user = payload.users[0];
    const evidence = deriveIdentityEvidence(payload);

    assert.equal(user.lastSignIn.status, 'Success');
    assert.equal(user.failedSignIn.status, 'Failed');
    assert.equal(user.flags.newLocationLogin, false);
    assert.equal(payload.insights.failedSignInUsers.length, 1);
    assert.equal(evidence.dashboardMetrics.signInIssues, 1);
    assert.equal(evidence.dashboardMetrics.unknownDevices, 1);
});
