function numberValue(value, fallback = 0) {
    if (value === null || value === undefined || value === '') return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
}

function normalizeApp(app = {}) {
    const assignedGroups = Array.isArray(app.assignedGroups)
        ? app.assignedGroups.filter(Boolean)
        : String(app.assignedGroups || '').split(',').map(value => value.trim()).filter(Boolean);
    const explicitType = String(app.type || '').toLowerCase();
    const publisherName = String(app.publisherName || '').toLowerCase();
    const isExternal = explicitType ? explicitType === 'external' : Boolean(app.isExternal || (publisherName && !publisherName.includes('microsoft')));
    const directAssignedUserCount = numberValue(app.directAssignedUserCount ?? app.userCount ?? app.users ?? app.assignmentCount);
    return {
        ...app,
        assignedGroups,
        isExternal,
        scopeCount: numberValue(app.scopeCount ?? app.scopes),
        roleCount: numberValue(app.roleCount ?? app.roles),
        directAssignedUserCount,
        groupAssignedGroupCount: numberValue(app.groupAssignedGroupCount, assignedGroups.length),
        effectiveAccessUserCount: app.effectiveAccessUserCount ?? null,
        userCount: directAssignedUserCount
    };
}

function calculateAppRisk(app) {
    const permissions = (app.scopeCount || 0) + (app.roleCount || 0);
    if (app.isExternal && (permissions > 10 || (app.userCount || 0) > 50)) return 'high';
    if (app.isExternal || permissions > 10 || (app.userCount || 0) >= 20) return 'medium';
    return 'safe';
}

function calculateApplicationsGovernanceScore(apps = [], { inventoryComplete = false, assignmentsComplete = false } = {}) {
    if (!apps.length || !inventoryComplete || !assignmentsComplete) return null;
    const total = apps.length;
    const externalApps = apps.filter(app => app.isExternal).length;
    const highRiskApps = apps.filter(app => calculateAppRisk(app) === 'high').length;
    const excessivePermissionApps = apps.filter(app => (app.scopeCount + app.roleCount) > 10).length;
    const highAccessApps = apps.filter(app => app.directAssignedUserCount >= 20 || app.groupAssignedGroupCount >= 3).length;
    return Math.max(0, Math.round(100 - (
        (externalApps / total * 10) +
        (highRiskApps / total * 30) +
        (excessivePermissionApps / total * 25) +
        (highAccessApps / total * 15)
    )));
}

function buildApplicationsRecommendations(apps, governanceScore) {
    const externalApps = apps.filter(app => app.isExternal);
    const highRiskApps = apps.filter(app => calculateAppRisk(app) === 'high');
    const recs = [];
    if (highRiskApps.length) recs.push({ priority: 'critical', title: 'Review high-risk applications', detail: `${highRiskApps.length} application(s) require governance review.` });
    if (externalApps.length) recs.push({ priority: 'high', title: 'Validate external publishers', detail: `${externalApps.length} non-Microsoft application(s) are registered.` });
    if (governanceScore !== null && governanceScore < 70) recs.push({ priority: 'medium', title: 'Improve application governance score', detail: `Current StackCTRL-derived governance assessment is ${governanceScore}%.` });
    if (governanceScore === null) recs.push({ priority: 'medium', title: 'Complete application evidence', detail: 'A governance assessment requires a verified non-empty application inventory and complete assignment evidence.' });
    if (!recs.length) recs.push({ priority: 'low', title: 'Maintain application inventory baseline', detail: 'No urgent application governance recommendations from current evidence.' });
    return recs;
}

function buildApplicationsDashboardSource({ applicationsRows = [], summary = {}, userCount = 0, groupCount = 0, evidenceCompleteness = {} } = {}) {
    const apps = applicationsRows.map(normalizeApp);
    const inventoryEvidence = evidenceCompleteness.applicationInventory || {};
    const assignmentEvidence = evidenceCompleteness.assignments || {};
    const expectedApplications = Number.isInteger(Number(inventoryEvidence.expectedCount))
        ? Number(inventoryEvidence.expectedCount)
        : null;
    const inventoryComplete = inventoryEvidence.status === 'complete'
        && expectedApplications !== null
        && expectedApplications === apps.length;
    const assignmentExpected = Number.isInteger(Number(assignmentEvidence.expectedApplications))
        ? Number(assignmentEvidence.expectedApplications)
        : null;
    const assignmentCollected = Number.isInteger(Number(assignmentEvidence.completedApplications))
        ? Number(assignmentEvidence.completedApplications)
        : null;
    const assignmentsComplete = assignmentEvidence.status === 'complete'
        && assignmentExpected === apps.length
        && assignmentCollected === apps.length;
    const externalApps = apps.filter(app => app.isExternal);
    const highRiskApps = apps.filter(app => calculateAppRisk(app) === 'high');
    const highAccessApps = apps.filter(app => app.directAssignedUserCount >= 20 || app.groupAssignedGroupCount >= 3);
    const excessivePermissionApps = apps.filter(app => (app.scopeCount + app.roleCount) > 10);
    const groupAssignedApps = apps.filter(app => (app.assignedGroups || []).length > 0);
    const governanceScore = calculateApplicationsGovernanceScore(apps, { inventoryComplete, assignmentsComplete });
    const recommendations = buildApplicationsRecommendations(apps, governanceScore);
    const assignmentCoveragePercent = assignmentExpected > 0 && assignmentCollected !== null
        ? Math.round((assignmentCollected / assignmentExpected) * 100)
        : null;
    const dashboardMetrics = {
        totalApplications: inventoryComplete ? apps.length : null,
        applicationRecordsCollected: apps.length,
        externalApplications: inventoryComplete ? externalApps.length : null,
        highRiskApps: inventoryComplete ? highRiskApps.length : null,
        highAccessApps: inventoryComplete ? highAccessApps.length : null,
        excessivePermissionApps: inventoryComplete ? excessivePermissionApps.length : null,
        groupAssignedApps: groupAssignedApps.length,
        applicationGovernanceScore: governanceScore,
        applicationGovernanceScoreSource: 'StackCTRL-derived assessment',
        applicationGovernanceScoreStatus: governanceScore === null ? 'unavailable' : 'assessed',
        applicationInventoryStatus: inventoryComplete ? 'complete' : 'incomplete',
        assignmentEvidenceStatus: assignmentsComplete ? 'complete' : 'incomplete',
        assignmentCoveragePercent,
        applicationInventoryExpectedCount: expectedApplications,
        applicationsWithCompleteAssignmentEvidence: assignmentCollected,
        directAssignmentsOnly: true,
        groupMembershipExpanded: false,
        userCount: numberValue(summary.userCount, userCount),
        groupCount: numberValue(summary.groupCount, groupCount),
        recommendationsCount: recommendations.length
    };
    return {
        apps,
        recommendations,
        dashboardMetrics,
        isComplete: inventoryComplete && assignmentsComplete,
        completenessPercent: inventoryComplete && (assignmentExpected === 0 || assignmentsComplete)
            ? 100
            : assignmentCoveragePercent,
        expectedApplications,
        inventoryComplete,
        assignmentsComplete
    };
}

module.exports = {
    buildApplicationsDashboardSource,
    normalizeApp,
    calculateAppRisk,
    calculateApplicationsGovernanceScore
};
