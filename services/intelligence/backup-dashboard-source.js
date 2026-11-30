function numberValue(value, fallback = 0) {
    if (value === null || value === undefined || value === '') return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
}

function activityAge(row) {
    const value = row?.lastActivity || row?.lastActivityDate || row?.lastSeen;
    const date = value ? new Date(value) : null;
    return !date || Number.isNaN(date.getTime()) ? 999 : Math.max(0, Math.floor((Date.now() - date.getTime()) / 86400000));
}

function mergeBackupUserRecords(users = [], inactiveUsers = []) {
    const records = new Map();
    [...users, ...inactiveUsers].forEach(user => {
        const service = user.items !== undefined ? 'Exchange' : 'OneDrive';
        const key = `${service}:${String(user.user || user.displayName || '').toLowerCase()}`;
        if (!key.endsWith(':')) records.set(key, user);
    });
    return Array.from(records.values());
}

function buildBackupRows(payload = {}) {
    const storage = payload.storage || {};
    const rows = [];
    mergeBackupUserRecords(storage.users || [], storage.inactiveUsers || []).forEach((user, index) => {
        const service = user.items !== undefined ? 'Exchange' : 'OneDrive';
        const bytes = Number(user.storage || 0);
        const storageGB = Number((bytes / (1024 ** 3)).toFixed(2));
        const lastActivity = user.lastActivity || '';
        rows.push({
            kind: 'user',
            sourceId: `${service}-${String(user.user || index).slice(0, 200)}`,
            title: user.displayName || user.user || 'Unknown user',
            service,
            storageGB,
            lastActivity,
            activityAge: activityAge(user),
            processed: user
        });
    });
    (storage.sites || []).forEach((site, index) => {
        const bytes = Number(site.storage || 0);
        rows.push({
            kind: 'site',
            sourceId: `site-${String(site.url || site.owner || index).slice(0, 200)}`,
            title: site.owner || 'SharePoint site',
            service: 'SharePoint',
            storageGB: Number((bytes / (1024 ** 3)).toFixed(2)),
            lastActivity: site.lastActivity || '',
            activityAge: activityAge(site),
            processed: site
        });
    });
    return rows;
}

function buildBackupRecommendations(summary, evidence) {
    const recs = [];
    if (numberValue(summary.totalStorageGB) > 1000) {
        recs.push({ priority: 'medium', title: 'Review large storage footprint', detail: `${summary.totalStorageGB} GB across Microsoft 365 services.` });
    }
    if (numberValue(summary.inactiveUsersCount) > 0) {
        recs.push({ priority: 'high', title: 'Review inactive user data', detail: `${summary.inactiveUsersCount} inactive user(s) still hold backup evidence.` });
    }
    if (evidence.staleRows > 0) {
        recs.push({ priority: 'warn', title: 'Stale backup activity detected', detail: `${evidence.staleRows} row(s) have not been active in 90+ days.` });
    }
    if (summary.backupConfigured !== true) {
        recs.push({ priority: 'medium', title: 'Verify external backup coverage', detail: 'Microsoft 365 usage reports do not verify backup or recovery status.' });
    }
    if (!recs.length) {
        recs.push({ priority: 'low', title: 'Maintain backup monitoring baseline', detail: 'No urgent backup recommendations from current evidence.' });
    }
    return recs;
}

function buildBackupDashboardSource({ payload = {}, summary = {}, storage = {} } = {}) {
    const mergedSummary = { ...(payload.summary || {}), ...summary };
    const mergedStorage = { ...(payload.storage || {}), ...storage };
    const reportAvailability = payload.sourceAudit?.reports || mergedStorage.sourceAvailability || null;
    const hasReportAvailability = reportAvailability && typeof reportAvailability === 'object';
    const reportAvailable = key => {
        if (!hasReportAvailability) return true;
        const status = reportAvailability[key];
        return typeof status === 'boolean' ? status : status?.available === true;
    };
    const allReportsAvailable = !hasReportAvailability || ['oneDrive', 'sharePoint', 'exchange'].every(reportAvailable);
    const activityCoverageComplete = reportAvailable('oneDrive') && reportAvailable('exchange');
    const rows = buildBackupRows({ storage: mergedStorage });
    const userRows = rows.filter(row => row.service !== 'SharePoint');
    const inactiveRows = activityCoverageComplete
        ? userRows.filter(row => row.lastActivity && row.activityAge > 30)
        : [];
    const staleRows = rows.filter(row => row.lastActivity && row.activityAge > 90);
    const highStorageRows = rows.filter(row => row.storageGB >= 20);
    const servicesCovered = hasReportAvailability
        ? ['oneDrive', 'sharePoint', 'exchange'].filter(reportAvailable).length
        : numberValue(mergedSummary.servicesCovered, 3);
    const backupCoverageScore = Math.round((servicesCovered / 3) * 100);
    const dataExposureRiskScore = allReportsAvailable
        && (!hasReportAvailability || mergedStorage.inactiveUserStorageGB != null)
        ? Math.min(100, Math.round((inactiveRows.length * 3) + (highStorageRows.length * 5) + numberValue(mergedStorage.inactiveUserStorageGB) / 10))
        : null;
    const recommendations = buildBackupRecommendations(mergedSummary, { inactiveRows: inactiveRows.length, staleRows: staleRows.length });
    const storageMetric = (summaryValue, storageValue, sourceKey) => {
        if (!reportAvailable(sourceKey)) return null;
        const value = summaryValue !== undefined ? summaryValue : storageValue;
        return value === null || value === undefined ? (hasReportAvailability ? null : 0) : numberValue(value);
    };
    const hasSummaryMetric = key => Object.prototype.hasOwnProperty.call(mergedSummary, key);
    const oneDriveStorageGB = storageMetric(mergedSummary.oneDriveStorageGB, mergedStorage.byService?.onedrive, 'oneDrive');
    const sharePointStorageGB = storageMetric(mergedSummary.sharePointStorageGB, mergedStorage.byService?.sharepoint, 'sharePoint');
    const exchangeStorageGB = storageMetric(mergedSummary.exchangeStorageGB, mergedStorage.byService?.exchange, 'exchange');
    const totalStorageGB = hasSummaryMetric('totalStorageGB')
        ? (mergedSummary.totalStorageGB == null ? null : numberValue(mergedSummary.totalStorageGB))
        : (allReportsAvailable && [oneDriveStorageGB, sharePointStorageGB, exchangeStorageGB].every(Number.isFinite)
            ? oneDriveStorageGB + sharePointStorageGB + exchangeStorageGB
            : null);
    const dashboardMetrics = {
        totalStorageGB,
        oneDriveStorageGB,
        sharePointStorageGB,
        exchangeStorageGB,
        activeUsersCount: activityCoverageComplete
            ? (hasSummaryMetric('activeUsersCount')
                ? (mergedSummary.activeUsersCount == null ? null : numberValue(mergedSummary.activeUsersCount))
                : 0)
            : null,
        inactiveUsersCount: activityCoverageComplete
            ? (hasSummaryMetric('inactiveUsersCount')
                ? (mergedSummary.inactiveUsersCount == null ? null : numberValue(mergedSummary.inactiveUsersCount))
                : inactiveRows.length)
            : null,
        servicesCovered,
        inactiveUserStorageGB: activityCoverageComplete
            ? (Object.prototype.hasOwnProperty.call(mergedStorage, 'inactiveUserStorageGB')
                ? (mergedStorage.inactiveUserStorageGB == null ? null : numberValue(mergedStorage.inactiveUserStorageGB))
                : 0)
            : null,
        backupConfigured: mergedSummary.backupConfigured ?? null,
        backupCoverageScore,
        dataExposureRiskScore,
        staleRowCount: staleRows.length,
        highStorageRowCount: highStorageRows.length,
        recommendationsCount: recommendations.length
    };
    return { rows, recommendations, dashboardMetrics, userRows, inactiveRows, staleRows, highStorageRows };
}

module.exports = {
    buildBackupDashboardSource,
    buildBackupRows,
    activityAge
};
