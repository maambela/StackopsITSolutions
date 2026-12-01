const { asArray, buildContext, payloadFromSource } = require('./common');

function buildComplianceDashboardContext(source) {
    const payload = payloadFromSource(source);
    const controls = asArray(payload.controls || payload.evidence || payload.items);
    const summary = payload.summary || source.metrics || {};
    const failedControls = controls.filter(control =>
        control.evidenceCompleteness === 'verified'
        && /fail|non.?compliant/i.test(String(control.complianceStatus || control.status || control.result || ''))
    );
    return buildContext(source, {
        dashboardMetrics: summary,
        calculatedIndicators: {
            ...(payload.calculatedIndicators || payload.scores || {}),
            failedControlCount: failedControls.length,
            complianceValidationAvailable: summary.complianceScoreStatus === 'complete' || summary.complianceScoreStatus === 'partial',
            scoreCoveragePercent: summary.scoreCoveragePercent ?? null,
            assessmentStatus: summary.assessmentStatus || 'insufficient_evidence'
        },
        evidenceLists: {
            controls,
            failedControls,
            validationEvidence: asArray(payload.validationEvidence),
            recommendations: asArray(payload.recommendations)
        },
        chartsData: payload.chartsData || payload.charts || payload.distribution || {}
    });
}

module.exports = buildComplianceDashboardContext;
