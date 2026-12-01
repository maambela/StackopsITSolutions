const { buildDeviceDashboardSource, normalizeCompliance, normalizeDeviceRow, getDeviceRiskLevel } = require('./device-dashboard-source');

function alertPayloadKeys(value) {
    if (!value || typeof value !== 'object') return [];
    return Object.keys(value).slice(0, 20);
}

function normalizeDeviceAlertsPayload(alerts, { logger = console } = {}) {
    if (Array.isArray(alerts)) return { alerts, warnings: [] };
    if (Array.isArray(alerts?.alerts) && typeof alerts.complete === 'boolean') {
        return { alerts: alerts.alerts, warnings: alerts.warnings || [] };
    }

    let normalizedAlerts = null;
    if (Array.isArray(alerts?.value)) normalizedAlerts = alerts.value;
    else if (Array.isArray(alerts?.data)) normalizedAlerts = alerts.data;
    else if (Array.isArray(alerts?.alerts)) normalizedAlerts = alerts.alerts;

    const keys = alertPayloadKeys(alerts);
    const hasUpstreamWarnings = Array.isArray(alerts?.warnings) && alerts.warnings.length > 0;
    const unavailable = !normalizedAlerts || hasUpstreamWarnings;

    if (!normalizedAlerts) {
        logger?.warn?.(`Device alerts payload was not an array.\nType: ${typeof alerts}\nKeys: ${keys.join(', ') || '(none)'}\nUsing empty alerts array and continuing device refresh.`);
    } else {
        logger?.warn?.(`Device alerts payload was not an array.\nType: ${typeof alerts}\nKeys: ${keys.join(', ') || '(none)'}\nUsing nested alerts array and continuing device refresh.`);
    }

    return {
        alerts: normalizedAlerts || [],
        warnings: unavailable ? ['device_security_alerts_unavailable'] : []
    };
}

function buildDeviceDashboardPayload({
    tenantKey = 'sunbird',
    devices = [],
    alerts = [],
    policies = [],
    fetchedAt,
    success = true,
    now = () => new Date(),
    logger = console
} = {}) {
    const collectedAt = fetchedAt || now().toISOString();
    const normalizedAlertPayload = normalizeDeviceAlertsPayload(alerts, { logger });
    const alertRows = normalizedAlertPayload.alerts;
    const processedDevices = devices.map(device => {
        const normalized = normalizeDeviceRow(device);
        const rawLastSync = device.lastSyncDateTime ?? null;
        const lastSyncTime = rawLastSync ? new Date(rawLastSync).getTime() : null;
        return {
        id: device.id,
        deviceName: device.deviceName || 'Unknown Device',
        userPrincipalName: device.userPrincipalName || 'N/A',
        operatingSystem: device.operatingSystem || 'Unknown',
        osVersion: device.osVersion || 'N/A',
        complianceState: normalizeCompliance(device),
        isEncrypted: normalized.isEncrypted,
        encryptionStatus: normalized.encryptionStatus,
        managementAgent: device.managementAgent || 'Unknown',
        lastSyncDateTime: Number.isFinite(lastSyncTime) && lastSyncTime <= Date.now()
            ? new Date(lastSyncTime).toISOString()
            : rawLastSync,
        azureADRegistered: Boolean(device.azureADRegistered),
        deviceEnrollmentType: device.deviceEnrollmentType || 'Unknown',
        deviceType: device.deviceType || 'Unknown',
        activationLockEnabled: Boolean(device.activationLockEnabled),
        serialNumber: device.serialNumber || 'N/A',
        physicalIds: device.physicalIds || [],
        hasPendingActions: Boolean(device.hasPendingActions),
        complianceGracePeriodExpirationDateTime: device.complianceGracePeriodExpirationDateTime || null
    };
    });
    const processedAlerts = alertRows.slice(0, 50).map(alert => ({
        id: alert.id,
        title: alert.title || 'Unknown Alert',
        description: alert.description || '',
        severity: alert.severity || 'medium',
        status: alert.status || 'newAlert',
        createdDateTime: alert.createdDateTime || collectedAt,
        eventDateTime: alert.eventDateTime || alert.firstActivityDateTime || collectedAt,
        sourceMaterials: alert.sourceMaterials || (alert.alertWebUrl ? [alert.alertWebUrl] : []),
        vendorInformation: alert.vendorInformation?.provider || alert.serviceSource || 'Unknown'
    }));
    const dashboardSource = buildDeviceDashboardSource({
        devicesRows: processedDevices,
        alertsRows: processedAlerts
    });
    const osDistribution = processedDevices.reduce((counts, device) => {
        const key = device.operatingSystem || 'Unknown';
        counts[key] = (counts[key] || 0) + 1;
        return counts;
    }, {});
    const managementStatus = {
        managed: processedDevices.filter(device => device.managementAgent && !/unknown/i.test(String(device.managementAgent))).length,
        unmanaged: dashboardSource.dashboardMetrics.unmanagedDevices,
        aadRegistered: processedDevices.filter(device => device.azureADRegistered).length
    };

    return {
        success,
        tenant: tenantKey,
        fetchedAt: collectedAt,
        summary: {
            totalDevices: dashboardSource.dashboardMetrics.totalDevices,
            compliantDevices: dashboardSource.dashboardMetrics.compliantDevices,
            nonCompliantDevices: dashboardSource.dashboardMetrics.nonCompliantDevices,
            unknownDevices: dashboardSource.dashboardMetrics.unknownDevices,
            encryptedDevices: dashboardSource.dashboardMetrics.encryptedDevices,
            notEncryptedDevices: dashboardSource.dashboardMetrics.notEncryptedDevices,
            assessedComplianceDevices: dashboardSource.dashboardMetrics.assessedComplianceDevices,
            assessedEncryptionDevices: dashboardSource.dashboardMetrics.assessedEncryptionDevices,
            unknownEncryptionDevices: dashboardSource.dashboardMetrics.unknownEncryptionDevices,
            devicesWithSyncEvidence: dashboardSource.dashboardMetrics.devicesWithSyncEvidence,
            unknownSyncDevices: dashboardSource.dashboardMetrics.unknownSyncDevices,
            activeDevices24h: dashboardSource.dashboardMetrics.activeDevices24h,
            registeredDevices: managementStatus.aadRegistered,
            staleDevices: dashboardSource.dashboardMetrics.staleDevices,
            highRiskDevices: dashboardSource.dashboardMetrics.highRiskDevices,
            compliancePercentage: dashboardSource.dashboardMetrics.complianceRate,
            encryptionPercentage: dashboardSource.dashboardMetrics.encryptionRate,
            deviceSecurityScore: dashboardSource.dashboardMetrics.deviceSecurityScore,
            securityAlerts: dashboardSource.dashboardMetrics.securityAlerts
        },
        devices: processedDevices,
        alerts: processedAlerts,
        policies: Array.isArray(policies) ? policies.slice(0, 10) : [],
        policyCount: Array.isArray(policies) ? policies.length : null,
        compliance: dashboardSource.complianceBreakdown,
        osDistribution,
        managementStatus,
        activityBreakdown: dashboardSource.activityBreakdown,
        highRiskDevices: processedDevices.filter(device => getDeviceRiskLevel(device) === 'high').slice(0, 10),
        warnings: [...new Set(normalizedAlertPayload.warnings)]
    };
}

module.exports = {
    buildDeviceDashboardPayload,
    normalizeDeviceAlertsPayload
};
