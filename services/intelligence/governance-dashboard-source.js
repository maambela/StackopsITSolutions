const { isApiSourcedGovernanceRow } = require('./api-evidence-filters');

function numberValue(value, fallback = 0) {
    if (value === null || value === undefined || value === '') return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
}

function buildGovernanceRecommendations(metrics) {
    const recs = [];

    if (numberValue(metrics.attentionRequiredRows) > 0) {
        recs.push({
            priority: 'high',
            title: 'Review governance evidence requiring attention',
            detail: `${metrics.attentionRequiredRows} API-connected governance row(s) require management review, ownership, or escalation.`
        });
    }

    if (numberValue(metrics.ownerMissingCount) > 0) {
        recs.push({
            priority: 'high',
            title: 'Assign missing governance owners',
            detail: `${metrics.ownerMissingCount} governance item(s) do not show a responsible owner in the available evidence.`
        });
    }

    if (numberValue(metrics.manualRowsExcluded) > 0) {
        recs.push({
            priority: 'medium',
            title: 'Complete manual governance attestations separately',
            detail: `${metrics.manualRowsExcluded} manual governance item(s) are excluded from Azure analysis and remain dashboard-only.`
        });
    }

    if (!recs.length) {
        recs.push({
            priority: 'low',
            title: 'Maintain governance evidence baseline',
            detail: 'No urgent API-connected governance recommendations from current evidence.'
        });
    }

    return recs;
}

function buildGovernanceDashboardSource({ rows = [], summary = {}, sourceFetchedAt = null, now = () => Date.now() } = {}) {
    const allRows = Array.isArray(rows) ? rows : [];

    const normalizedRows = allRows.map((row, index) => {
        const area = row.area || row.controlArea || row.category || row.domain || 'Governance';
        const activity = row.activity || row.title || row.name || row.controlName || 'Governance review item';
        const status = row.status || row.state || row.result || 'unknown';
        const owner = row.owner || row.assignedTo || row.responsibleOwner || row.ownerName || row.ownerEmail || null;
        const dataSource = row.dataSource || row.source || row.sourceSystem || 'StackCTRL';
        const entityName = row.entityName || row.displayName || row.name || row.userPrincipalName || row.deviceName || row.appName || activity;
        const sourceId = row.sourceId || row.id || row.controlId || row.policyId || row.entityId || row.userPrincipalName || null;
        const entityId = sourceId || `governance-row-${index + 1}`;
        const sourceStatus = row.sourceStatus || (row.connected === true ? 'available' : row.connected === false ? 'unavailable' : 'unknown');
        const reviewedAt = row.reviewedAt || row.lastReviewed || null;
        const sourceFetched = row.sourceFetchedAt || sourceFetchedAt || null;
        const fetchedTime = sourceFetched ? new Date(sourceFetched).getTime() : NaN;
        const ageMs = Number.isFinite(fetchedTime) ? Math.max(0, now() - fetchedTime) : null;

        return {
            ...row,
            area,
            activity,
            status,
            owner,
            dataSource,
            sourceId: sourceId || `governance-row-${index + 1}`,
            entityId,
            entityName,
            entityType: row.entityType || row.type || 'GovernanceItem',
            sourceStatus,
            sourceFetchedAt: sourceFetched,
            sourceFreshnessStatus: ageMs === null ? 'unknown' : ageMs > 24 * 60 * 60 * 1000 ? 'stale' : 'fresh',
            reviewFrequency: row.reviewFrequency || row.frequency || null,
            reviewedAt,
            lastReviewed: reviewedAt,
            reviewStatus: row.reviewStatus || (reviewedAt ? 'reviewed' : 'pending'),
            ownerStatus: owner ? 'assigned' : 'missing_or_not_supplied',
            evidenceReference: row.evidenceReference || row.sourceId || entityId,
            governanceIssue: row.governanceIssue || (/attention required|failed|missing|overdue|blocked/i.test(String(status))
                ? `${area} requires management review.`
                : `${area} governance evidence is available.`),
            managementAction: row.managementAction || (/attention required|failed|missing|overdue|blocked/i.test(String(status))
                ? 'Assign an owner, review evidence, document the decision, and track remediation.'
                : 'Maintain governance evidence and include it in the next review cycle.')
        };
    });

    const apiRows = normalizedRows.filter(isApiSourcedGovernanceRow);
    const manualRowsExcluded = normalizedRows.length - apiRows.length;
    const availableRows = apiRows.filter(row => row.sourceStatus === 'available');
    const staleEvidenceRows = availableRows.filter(row => row.sourceFreshnessStatus === 'stale').length;

    const attentionRequiredRows = availableRows.filter(row =>
        /attention required|failed|fail|missing|overdue|blocked|partial|review/i.test(String(row.status || ''))
    ).length;

    const connectedRows = availableRows.length;

    const ownerMissingCount = availableRows.filter(row =>
        !row.owner || /missing_or_not_supplied/i.test(String(row.ownerStatus || ''))
    ).length;

    const reviewedRows = availableRows.filter(row =>
        row.reviewStatus === 'reviewed' && ['passed', 'failed', 'complete', 'incomplete'].includes(String(row.reviewOutcome || '').toLowerCase())
    );
    const governanceScore = reviewedRows.length
        ? Math.round((reviewedRows.filter(row => ['passed', 'complete'].includes(String(row.reviewOutcome).toLowerCase())).length / reviewedRows.length) * 100)
        : null;

    const recommendations = buildGovernanceRecommendations({
        attentionRequiredRows,
        manualRowsExcluded,
        ownerMissingCount
    });

    const dashboardMetrics = {
        totalRows: normalizedRows.length,
        apiConnectedRows: availableRows.length,
        apiSourceRows: apiRows.length,
        availableSourceRows: connectedRows,
        unavailableSourceRows: apiRows.filter(row => row.sourceStatus === 'unavailable').length,
        unknownSourceRows: apiRows.filter(row => row.sourceStatus === 'unknown').length,
        staleEvidenceRows,
        manualRowsExcluded,
        attentionRequiredRows,
        connectedRows,
        ownerMissingCount,
        governanceScore,
        governanceScoreStatus: governanceScore === null ? 'unavailable' : 'assessed',
        reviewedRows: reviewedRows.length,
        pendingReviewRows: apiRows.filter(row => row.reviewStatus !== 'reviewed').length,
        scoreDenominator: reviewedRows.length,
        recommendationsCount: recommendations.length
    };

    return {
        rows: apiRows,
        allRows: normalizedRows,
        recommendations,
        dashboardMetrics
    };
}

module.exports = {
    buildGovernanceDashboardSource,
    buildGovernanceRecommendations
};
