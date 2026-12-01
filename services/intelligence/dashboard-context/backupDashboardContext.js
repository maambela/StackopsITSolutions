const { asArray, buildContext, numberFrom, payloadFromSource } = require('./common');

function buildBackupDashboardContext(source) {
    const payload = payloadFromSource(source);
    const storedMetrics = source.dashboardMetrics || source.dashboardSourceMetrics || {};
    const summary = { ...(payload.summary || {}), ...storedMetrics };
    const storage = payload.storage || {};
    const byService = storage.byService || {};
    const users = asArray(storage.users);
    const availability = summary.sourceAvailability || storage.sourceAvailability || payload.sourceAudit?.reports || null;
    const reportAvailable = key => {
        const status = availability?.[key];
        return typeof status === 'boolean' ? status : status?.available === true;
    };
    const reportKnown = key => {
        const status = availability?.[key];
        return typeof status === 'boolean' || typeof status?.available === 'boolean';
    };
    const allReportsKnown = ['oneDrive', 'sharePoint', 'exchange'].every(reportKnown);
    const allReportsAvailable = allReportsKnown && ['oneDrive', 'sharePoint', 'exchange'].every(reportAvailable);
    const activityCoverageComplete = reportAvailable('oneDrive') && reportAvailable('exchange');
    const metric = (keys, fallback = null) => numberFrom(summary, keys, fallback);
    const storageMetric = (keys, fallback, sourceKey) => reportAvailable(sourceKey) ? metric(keys, fallback) : null;
    return buildContext(source, {
        dashboardMetrics: {
            totalStorageGB: allReportsAvailable ? metric(['totalStorageGB']) : null,
            oneDriveStorageGB: storageMetric(['oneDriveStorageGB'], byService.onedrive ?? null, 'oneDrive'),
            sharePointStorageGB: storageMetric(['sharePointStorageGB'], byService.sharepoint ?? null, 'sharePoint'),
            exchangeStorageGB: storageMetric(['exchangeStorageGB'], byService.exchange ?? null, 'exchange'),
            activeUsersCount: activityCoverageComplete ? metric(['activeUsersCount']) : null,
            inactiveUsersCount: activityCoverageComplete ? metric(['inactiveUsersCount']) : null,
            servicesCovered: allReportsKnown ? metric(['servicesCovered']) : null,
            usageReportCoveragePercent: metric(['usageReportCoveragePercent']),
            sourceAvailability: availability,
            reportSourceDates: summary.reportSourceDates || payload.reportSourceDates || null,
            inactiveUserStorageGB: activityCoverageComplete ? metric(['inactiveUserStorageGB'], storage.inactiveUserStorageGB ?? null) : null,
            backupConfigured: null,
            backupCoverageScore: null,
            dataExposureRiskScore: metric(['dataExposureRiskScore']),
            recommendationsCount: numberFrom(summary, ['recommendationsCount'], asArray(payload.recommendations).length)
        },
        calculatedIndicators: {
            usageReportCoveragePercent: metric(['usageReportCoveragePercent']),
            staleBackupEvidence: numberFrom(summary, ['staleRowCount']),
            recoveryEvidenceAvailable: null
        },
        evidenceLists: { users, sites: asArray(storage.sites), inactiveUsers: asArray(storage.inactiveUsers), insights: asArray(payload.insights), recommendations: asArray(payload.recommendations) },
        chartsData: { storageByService: {
            oneDrive: storageMetric(['oneDriveStorageGB'], byService.onedrive ?? null, 'oneDrive'),
            sharePoint: storageMetric(['sharePointStorageGB'], byService.sharepoint ?? null, 'sharePoint'),
            exchange: storageMetric(['exchangeStorageGB'], byService.exchange ?? null, 'exchange')
        } }
    });
}

module.exports = buildBackupDashboardContext;
