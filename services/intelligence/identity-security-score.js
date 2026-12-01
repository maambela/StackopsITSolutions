const SCORE_WEIGHTS = Object.freeze({
    mfa: 40,
    privilegedAccess: 30,
    signInRisk: 30
});

const MINIMUM_SIGN_IN_RISK_COVERAGE = 70;
const KNOWN_RISK_LEVELS = new Set(['SAFE', 'MEDIUM', 'HIGH']);
const PRIVILEGED_ROLE_PATTERN = /(admin|global|privileged|security|directory|exchange|sharepoint|compliance)/i;

function roleName(role) {
    return typeof role === 'string' ? role : role?.name || role?.roleName || role?.displayName || '';
}

function hasPrivilegedRole(user) {
    return user.hasAdminRole === true ||
        (Array.isArray(user.roles) ? user.roles : []).some(role => PRIVILEGED_ROLE_PATTERN.test(roleName(role)));
}

function isKnownMfa(user) {
    return typeof user.mfaEnabled === 'boolean' && ['complete', 'stale'].includes(user.mfaStatus);
}

function percentage(numerator, denominator) {
    return denominator > 0 ? Number((numerator / denominator * 100).toFixed(1)) : null;
}

function calculateIdentitySecurityScore({
    users = [],
    signInCollectionStatus = null,
    signInWindowDays = null,
    assessedAt = null
} = {}) {
    const inventory = Array.isArray(users) ? users : [];
    const totalUsers = inventory.length;
    const workforce = inventory.filter(user => user.isWorkforce === true);
    const workforceMfaAssessed = workforce.filter(isKnownMfa);
    const mfaEnabledUsers = workforceMfaAssessed.filter(user => user.mfaEnabled).length;
    const mfaUnknownUsers = workforce.length - workforceMfaAssessed.length;
    const mfaEvidenceCoverage = percentage(workforceMfaAssessed.length, workforce.length);
    const mfaScore = workforce.length > 0 && mfaUnknownUsers === 0
        ? percentage(mfaEnabledUsers, workforce.length)
        : null;
    const rolesAssessedUsers = inventory.filter(user => user.rolesStatus === 'complete').length;
    const roleEvidenceCoverage = percentage(rolesAssessedUsers, totalUsers);
    const rolesComplete = totalUsers > 0 && rolesAssessedUsers === totalUsers;
    const privilegedUsers = inventory.filter(hasPrivilegedRole);
    const privilegedMfaAssessed = privilegedUsers.filter(isKnownMfa);
    const privilegedMfaEnabled = privilegedMfaAssessed.filter(user => user.mfaEnabled).length;
    const privilegedMfaUnknownUsers = privilegedUsers.length - privilegedMfaAssessed.length;
    const privilegedMfaCoverage = percentage(privilegedMfaAssessed.length, privilegedUsers.length);
    const privilegedAccessScore = rolesComplete && privilegedMfaUnknownUsers === 0
        ? privilegedUsers.length === 0
            ? 100
            : percentage(privilegedMfaEnabled, privilegedUsers.length)
        : null;
    const assessmentTime = Date.parse(assessedAt);
    const windowDays = Number(signInWindowDays);
    const hasAssessmentWindow = Number.isFinite(assessmentTime) && Number.isInteger(windowDays) && windowDays > 0;
    const signInCollectionComplete = signInCollectionStatus === 'complete';
    const activityUsers = hasAssessmentWindow
        ? inventory.filter(user => {
            if (user.lastSignIn?.observationStatus !== 'observed') return false;
            const signInTime = Date.parse(user.lastSignIn.dateTime);
            return Number.isFinite(signInTime) &&
                signInTime >= assessmentTime - windowDays * 86400000 &&
                signInTime <= assessmentTime;
        })
        : [];
    const assessedRiskUsers = activityUsers.filter(user =>
        user.rolesStatus === 'complete' && isKnownMfa(user) &&
        KNOWN_RISK_LEVELS.has(String(user.riskLevel || '').toUpperCase())
    );
    const eligiblePopulationComplete = signInCollectionComplete && hasAssessmentWindow;
    const eligibleRiskCoverageRatio = eligiblePopulationComplete && activityUsers.length > 0
        ? assessedRiskUsers.length / activityUsers.length
        : null;
    const eligibleRiskCoverage = eligiblePopulationComplete
        ? percentage(assessedRiskUsers.length, activityUsers.length)
        : null;
    const directoryRiskCoverage = eligiblePopulationComplete
        ? percentage(assessedRiskUsers.length, totalUsers)
        : null;
    const unknownRiskUsers = inventory.filter(user =>
        String(user.riskLevel || 'UNKNOWN').toUpperCase() === 'UNKNOWN'
    ).length;
    const usersWithoutWindowActivity = eligiblePopulationComplete
        ? totalUsers - activityUsers.length
        : null;
    const signInRiskScore = eligibleRiskCoverageRatio !== null &&
        assessedRiskUsers.length > 0 &&
        eligibleRiskCoverageRatio >= MINIMUM_SIGN_IN_RISK_COVERAGE / 100
        ? Number((
            assessedRiskUsers.reduce((score, user) => {
                const level = String(user.riskLevel).toUpperCase();
                return score + (level === 'SAFE' ? 100 : level === 'MEDIUM' ? 50 : 0);
            }, 0) / assessedRiskUsers.length
        ).toFixed(1))
        : null;
    const missingRequirements = [];
    if (mfaScore === null) {
        if (!workforce.length) missingRequirements.push('workforce_population_unavailable');
        else if (mfaUnknownUsers) missingRequirements.push('workforce_mfa_evidence_incomplete');
    }
    if (!rolesComplete) missingRequirements.push('privileged_role_evidence_incomplete');
    if (privilegedAccessScore === null) missingRequirements.push('privileged_mfa_evidence_incomplete');
    if (!signInCollectionComplete) missingRequirements.push('sign_in_collection_incomplete');
    if (!hasAssessmentWindow) missingRequirements.push('sign_in_assessment_window_unavailable');
    if (eligiblePopulationComplete && !activityUsers.length) missingRequirements.push('no_eligible_sign_in_activity');
    if (eligibleRiskCoverageRatio !== null &&
        eligibleRiskCoverageRatio < MINIMUM_SIGN_IN_RISK_COVERAGE / 100) {
        missingRequirements.push('sign_in_risk_coverage_below_minimum');
    }
    const scoreAvailable = mfaScore !== null && rolesComplete &&
        privilegedAccessScore !== null && signInRiskScore !== null;
    const securityScore = scoreAvailable
        ? Math.round(
            mfaScore * SCORE_WEIGHTS.mfa / 100 +
            privilegedAccessScore * SCORE_WEIGHTS.privilegedAccess / 100 +
            signInRiskScore * SCORE_WEIGHTS.signInRisk / 100
        )
        : null;
    const hasStaleMfa = workforceMfaAssessed.some(user => user.mfaStatus === 'stale') ||
        privilegedMfaAssessed.some(user => user.mfaStatus === 'stale');
    const fullyAssessed = scoreAvailable && !hasStaleMfa &&
        assessedRiskUsers.length === activityUsers.length &&
        assessedRiskUsers.length === totalUsers;
    const status = !scoreAvailable
        ? 'unavailable'
        : fullyAssessed ? 'fully_assessed' : 'partially_assessed';

    return {
        securityScore,
        securityScoreStatus: status,
        securityScoreRequirements: missingRequirements,
        securityScoreComponents: {
            mfa: {
                score: mfaScore,
                weight: SCORE_WEIGHTS.mfa,
                assessedUsers: workforceMfaAssessed.length,
                population: workforce.length,
                evidenceCoveragePercent: mfaEvidenceCoverage,
                unknownUsers: mfaUnknownUsers,
                staleEvidence: workforceMfaAssessed.some(user => user.mfaStatus === 'stale')
            },
            privilegedAccess: {
                score: privilegedAccessScore,
                weight: SCORE_WEIGHTS.privilegedAccess,
                assessedUsers: privilegedMfaAssessed.length,
                population: privilegedUsers.length,
                evidenceCoveragePercent: privilegedMfaCoverage,
                unknownUsers: privilegedMfaUnknownUsers,
                roleEvidenceAssessedUsers: rolesAssessedUsers,
                roleEvidencePopulation: totalUsers,
                roleEvidenceCoveragePercent: roleEvidenceCoverage,
                staleEvidence: privilegedMfaAssessed.some(user => user.mfaStatus === 'stale')
            },
            signInRisk: {
                score: signInRiskScore,
                weight: SCORE_WEIGHTS.signInRisk,
                collectionStatus: signInCollectionStatus,
                windowDays: hasAssessmentWindow ? windowDays : null,
                eligibleUsers: activityUsers.length,
                eligiblePopulationComplete,
                assessedUsers: assessedRiskUsers.length,
                unknownEligibleUsers: activityUsers.length - assessedRiskUsers.length,
                evidenceCoveragePercent: eligibleRiskCoverage,
                directoryAssessedUsers: assessedRiskUsers.length,
                directoryPopulation: totalUsers,
                directoryCoveragePercent: directoryRiskCoverage,
                unknownRiskUsers,
                usersWithoutWindowActivity,
                minimumCoveragePercent: MINIMUM_SIGN_IN_RISK_COVERAGE
            }
        }
    };
}

module.exports = { calculateIdentitySecurityScore };
