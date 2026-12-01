function numberValue(value, fallback = 0) {
    if (value === null || value === undefined || value === '') return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
}

function activityAge(row) {
    const value = row?.lastActivity || row?.lastActivityDate || row?.lastSeen;
    const date = value ? new Date(value) : null;
    return !date || Number.isNaN(date.getTime()) ? null : Math.max(0, Math.floor((Date.now() - date.getTime()) / 86400000));
}

function mergeBackupUserRecords(users = [], inactiveUsers = []) {
    const records = new Map();
    const unidentified = [];
    [...users, ...inactiveUsers].forEach(user => {
        const service = user.items !== undefined ? 'Exchange' : 'OneDrive';
        const sourceId = user.id || user.userId || user.userPrincipalName || user.user || null;
        if (!sourceId) {
            unidentified.push(user);
            return;
        }
        const key = `${service}:${String(sourceId).trim().toLowerCase()}`;
        if (!records.has(key)) records.set(key, user);
    });
    return [...records.values(), ...unidentified];
}

function buildBackupRows(payload = {}) {
    const storage = payload.storage || {};
    const rows = [];
    mergeBackupUserRecords(storage.users || [], storage.inactiveUsers || []).forEach((user, index) => {
        const service = user.items !== undefined ? 'Exchange' : 'OneDrive';
        const bytes = Number(user.storage);
        const storageGB = user.storage === null || user.storage === undefined || user.storage === '' || !Number.isFinite(bytes)
            ? null
            : Number((bytes / (1024 ** 3)).toFixed(2));
        const lastActivity = user.lastActivity || '';
        rows.push({
            kind: 'user',
            sourceId: `${service}-${String(user.id || user.userId || user.userPrincipalName || user.user || `row-${index + 1}`).slice(0, 200)}`,
            title: user.displayName || user.user || 'Unknown user',
            service,
            storageGB,
            lastActivity,
            activityAge: activityAge(user),
            processed: user
        });
    });
    const seenSiteIds = new Set();
    (storage.sites || []).forEach((site, index) => {
        const stableSiteId = site.id || site.siteId || site.url || null;
        if (stableSiteId && seenSiteIds.has(String(stableSiteId).trim().toLowerCase())) return;
        if (stableSiteId) seenSiteIds.add(String(stableSiteId).trim().toLowerCase());
        const bytes = site.storage === null || site.storage === undefined || site.storage === '' ? null : Number(site.storage);
        rows.push({
            kind: 'site',
            sourceId: `site-${String(stableSiteId || `row-${index + 1}`).slice(0, 200)}`,
            title: site.owner || 'SharePoint site',
            service: 'SharePoint',
            storageGB: bytes === null || !Number.isFinite(bytes) ? null : Number((bytes / (1024 ** 3)).toFixed(2)),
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
        recs.push({ priority: 'high', title: 'Review inactive-user report activity', detail: `${summary.inactiveUsersCount} inactive user(s) appear in Microsoft usage-report evidence; this does not verify backup status.` });
    }
    if (evidence.staleRows > 0) {
        recs.push({ priority: 'warn', title: 'Stale usage-report activity detected', detail: `${evidence.staleRows} row(s) have not been active in 90+ days according to Microsoft usage reports.` });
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
        if (!hasReportAvailability) return null;
        const status = reportAvailability[key];
        if (typeof status === 'boolean') return status;
        if (typeof status?.available === 'boolean') return status.available;
        return null;
    };
    const availability = Object.fromEntries(['oneDrive', 'sharePoint', 'exchange'].map(key => [key, reportAvailable(key)]));
    const allReportsKnown = Object.values(availability).every(value => typeof value === 'boolean');
    const allReportsAvailable = allReportsKnown && Object.values(availability).every(Boolean);
    const activityCoverageComplete = availability.oneDrive === true && availability.exchange === true;
    const rows = buildBackupRows({ storage: mergedStorage });
    const userRows = rows.filter(row => row.service !== 'SharePoint');
    const inactiveRows = activityCoverageComplete
        ? userRows.filter(row => row.lastActivity && row.activityAge > 30)
        : [];
    const staleRows = rows.filter(row => row.activityAge !== null && row.activityAge > 90);
    const highStorageRows = rows.filter(row => Number.isFinite(row.storageGB) && row.storageGB >= 20);
    const servicesCovered = allReportsKnown
        ? Object.values(availability).filter(Boolean).length
        : null;
    const usageReportCoveragePercent = allReportsKnown
        ? Math.round((servicesCovered / 3) * 100)
        : null;
    const dataExposureRiskScore = null;
    const recommendations = buildBackupRecommendations(mergedSummary, { inactiveRows: inactiveRows.length, staleRows: staleRows.length });
    const storageMetric = (summaryValue, storageValue, sourceKey) => {
        if (availability[sourceKey] !== true) return null;
        const value = summaryValue !== undefined ? summaryValue : storageValue;
        return value === null || value === undefined ? null : numberValue(value);
    };
    const hasSummaryMetric = key => Object.prototype.hasOwnProperty.call(mergedSummary, key);
    const oneDriveStorageGB = storageMetric(mergedSummary.oneDriveStorageGB, mergedStorage.byService?.onedrive, 'oneDrive');
    const sharePointStorageGB = storageMetric(mergedSummary.sharePointStorageGB, mergedStorage.byService?.sharepoint, 'sharePoint');
    const exchangeStorageGB = storageMetric(mergedSummary.exchangeStorageGB, mergedStorage.byService?.exchange, 'exchange');
    const totalStorageGB = allReportsAvailable && hasSummaryMetric('totalStorageGB')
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
                : null)
            : null,
        inactiveUsersCount: activityCoverageComplete
            ? (hasSummaryMetric('inactiveUsersCount')
                ? (mergedSummary.inactiveUsersCount == null ? null : numberValue(mergedSummary.inactiveUsersCount))
                : null)
            : null,
        servicesCovered,
        usageReportCoveragePercent,
        sourceAvailability: availability,
        reportSourceDates: payload.reportSourceDates || payload.sourceAudit?.reportSourceDates || null,
        inactiveUserStorageGB: activityCoverageComplete
            ? (Object.prototype.hasOwnProperty.call(mergedStorage, 'inactiveUserStorageGB')
                ? (mergedStorage.inactiveUserStorageGB == null ? null : numberValue(mergedStorage.inactiveUserStorageGB))
                : null)
            : null,
        backupConfigured: null,
        backupCoverageScore: null,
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
