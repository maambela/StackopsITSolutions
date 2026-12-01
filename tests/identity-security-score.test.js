const test = require('node:test');
const assert = require('node:assert/strict');

const { calculateIdentitySecurityScore } = require('../services/intelligence/identity-security-score');

const ASSESSED_AT = '2026-11-23T12:00:00.000Z';

function makeUsers(riskCount, assessedRiskCount) {
    return Array.from({ length: riskCount }, (_, index) => ({
        isWorkforce: true,
        mfaEnabled: true,
        mfaStatus: 'complete',
        roles: [],
        rolesStatus: 'complete',
        riskLevel: index < assessedRiskCount ? 'SAFE' : 'UNKNOWN',
        lastSignIn: {
            dateTime: new Date(Date.parse(ASSESSED_AT) - 60 * 60 * 1000).toISOString(),
            observationStatus: 'observed'
        }
    }));
}

test('security score requires at least 70 percent risk coverage of a complete sign-in window', () => {
    const belowMinimum = calculateIdentitySecurityScore({
        users: makeUsers(10, 6),
        signInCollectionStatus: 'complete',
        signInWindowDays: 1,
        assessedAt: ASSESSED_AT
    });
    assert.equal(belowMinimum.securityScore, null);
    assert.equal(belowMinimum.securityScoreStatus, 'unavailable');
    assert.equal(belowMinimum.securityScoreComponents.signInRisk.eligibleUsers, 10);
    assert.equal(belowMinimum.securityScoreComponents.signInRisk.evidenceCoveragePercent, 60);
    assert.ok(belowMinimum.securityScoreRequirements.includes('sign_in_risk_coverage_below_minimum'));

    const atMinimum = calculateIdentitySecurityScore({
        users: makeUsers(10, 7),
        signInCollectionStatus: 'complete',
        signInWindowDays: 1,
        assessedAt: ASSESSED_AT
    });
    assert.notEqual(atMinimum.securityScore, null);
    assert.equal(atMinimum.securityScoreStatus, 'partially_assessed');
    assert.equal(atMinimum.securityScoreComponents.signInRisk.evidenceCoveragePercent, 70);

    const roundedUpButBelowMinimum = calculateIdentitySecurityScore({
        users: makeUsers(2000, 1399),
        signInCollectionStatus: 'complete',
        signInWindowDays: 1,
        assessedAt: ASSESSED_AT
    });
    assert.equal(roundedUpButBelowMinimum.securityScore, null);
    assert.equal(roundedUpButBelowMinimum.securityScoreComponents.signInRisk.evidenceCoveragePercent, 70);

    const incompleteWindow = calculateIdentitySecurityScore({
        users: makeUsers(10, 10),
        signInCollectionStatus: 'partial',
        signInWindowDays: 1,
        assessedAt: ASSESSED_AT
    });
    assert.equal(incompleteWindow.securityScore, null);
    assert.equal(incompleteWindow.securityScoreComponents.signInRisk.eligibleUsers, 10);
    assert.equal(incompleteWindow.securityScoreComponents.signInRisk.eligiblePopulationComplete, false);
    assert.equal(incompleteWindow.securityScoreComponents.signInRisk.evidenceCoveragePercent, null);
    assert.ok(incompleteWindow.securityScoreRequirements.includes('sign_in_collection_incomplete'));
});

test('legacy evidence without an explicit assessment window cannot produce a score', () => {
    const result = calculateIdentitySecurityScore({
        users: makeUsers(10, 10),
        signInCollectionStatus: 'complete',
        assessedAt: ASSESSED_AT
    });
    assert.equal(result.securityScore, null);
    assert.equal(result.securityScoreStatus, 'unavailable');
    assert.ok(result.securityScoreRequirements.includes('sign_in_assessment_window_unavailable'));
});

test('security risk weight assigns SAFE, MEDIUM, and HIGH evidence 100, 50, and 0 points', () => {
    const users = makeUsers(10, 10);
    users[7].riskLevel = 'MEDIUM';
    users[8].riskLevel = 'MEDIUM';
    users[9].riskLevel = 'HIGH';
    const result = calculateIdentitySecurityScore({
        users,
        signInCollectionStatus: 'complete',
        signInWindowDays: 1,
        assessedAt: ASSESSED_AT
    });

    assert.equal(result.securityScoreComponents.signInRisk.score, 80);
    assert.equal(result.securityScore, 94);
    assert.equal(result.securityScoreStatus, 'fully_assessed');
});
