const { asArray, buildContext, numberFrom, payloadFromSource } = require('./common');
const { calculateAppRisk } = require('../applications-dashboard-source');

function normalizeApp(app) {
    const assignedGroups = Array.isArray(app.assignedGroups) ? app.assignedGroups.filter(Boolean) : [];
    const explicitType = String(app.type || '').toLowerCase();
    const publisherName = String(app.publisherName || '').toLowerCase();
    const isExternal = explicitType ? explicitType === 'external' : Boolean(app.isExternal || (publisherName && !publisherName.includes('microsoft')));
    const directAssignedUserCount = Number(app.directAssignedUserCount ?? app.userCount ?? 0);
    return {
        ...app,
        assignedGroups,
        isExternal,
        scopeCount: Number(app.scopeCount || 0),
        roleCount: Number(app.roleCount || 0),
        directAssignedUserCount,
        groupAssignedGroupCount: Number(app.groupAssignedGroupCount ?? assignedGroups.length),
        effectiveAccessUserCount: app.effectiveAccessUserCount ?? null,
        userCount: directAssignedUserCount
    };
}

function buildApplicationsDashboardContext(source) {
    const payload = payloadFromSource(source);
    const storedMetrics = source.dashboardMetrics || source.dashboardSourceMetrics || {};
    const summary = { ...(payload.summary || {}), ...storedMetrics };
    const apps = asArray(payload.applications).map(normalizeApp);
    const externalApps = apps.filter(app => app.isExternal);
    const highAccessApps = apps.filter(app => app.userCount >= 20 || app.assignedGroups.length >= 3);
    const excessivePermissionApps = apps.filter(app => app.scopeCount + app.roleCount > 10);
    const highRiskApps = apps.filter(app => calculateAppRisk(app).level === 'high');
    const inventoryComplete = summary.applicationInventoryStatus === 'complete';
    const totalApplications = inventoryComplete
        ? (Array.isArray(payload.applications)
            ? (summary.totalApplications ?? apps.length)
            : numberFrom(summary, ['totalApplications', 'TotalApps'], null))
        : null;
    const governanceScore = numberFrom(summary, ['applicationGovernanceScore'], null);

    return buildContext(source, {
        dashboardMetrics: {
            totalApplications,
            externalApplications: inventoryComplete ? (apps.length ? externalApps.length : numberFrom(summary, ['externalApplications', 'ExternalApps'])) : null,
            highRiskApps: inventoryComplete ? (apps.length ? highRiskApps.length : numberFrom(summary, ['highRiskApps', 'HighRiskApps'])) : null,
            highAccessApps: inventoryComplete ? (apps.length ? highAccessApps.length : numberFrom(summary, ['highAccessApps', 'HighAccessApps'])) : null,
            excessivePermissionApps: inventoryComplete ? (apps.length ? excessivePermissionApps.length : numberFrom(summary, ['excessivePermissionApps'])) : null,
            groupAssignedApps: Array.isArray(payload.applications)
                ? (apps.length ? apps.filter(app => app.assignedGroups.length).length : (summary.groupAssignedApps ?? null))
                : numberFrom(summary, ['groupAssignedApps'], null),
            applicationGovernanceScore: governanceScore,
            applicationGovernanceScoreSource: summary.applicationGovernanceScoreSource || null,
            applicationGovernanceScoreStatus: summary.applicationGovernanceScoreStatus || 'unavailable',
            applicationInventoryStatus: summary.applicationInventoryStatus || 'unknown',
            assignmentEvidenceStatus: summary.assignmentEvidenceStatus || 'unknown',
            assignmentCoveragePercent: numberFrom(summary, ['assignmentCoveragePercent'], null),
            directAssignmentsOnly: summary.directAssignmentsOnly ?? null,
            groupMembershipExpanded: summary.groupMembershipExpanded ?? null,
            userCount: numberFrom(summary, ['userCount']),
            groupCount: numberFrom(summary, ['groupCount']),
            recommendationsCount: numberFrom(summary, ['recommendationsCount'], asArray(payload.recommendations).length)
        },
        calculatedIndicators: {
            applicationGovernanceScore: governanceScore,
            applicationReviewRequired: summary.applicationInventoryStatus === 'complete'
                ? highRiskApps.length > 0 || excessivePermissionApps.length > 0
                : null
        },
        evidenceLists: {
            allApplications: apps,
            externalApps,
            highRiskApps,
            highAccessApps,
            excessivePermissionApps,
            groupAssignedApps: apps.filter(app => app.assignedGroups.length)
        },
        chartsData: {
            permissionBuckets: apps.reduce((buckets, app) => {
                const permissions = app.scopeCount + app.roleCount;
                if (permissions > 10) buckets.high += 1;
                else if (permissions >= 4) buckets.medium += 1;
                else buckets.low += 1;
                return buckets;
            }, { low: 0, medium: 0, high: 0 }),
            publisherTypes: { external: externalApps.length, microsoft: Math.max(0, apps.length - externalApps.length) }
        }
    });
}

module.exports = buildApplicationsDashboardContext;
