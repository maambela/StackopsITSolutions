function numberValue(value, fallback = 0) {
    if (value === null || value === undefined || value === '') return fallback;
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
}

function booleanValue(value) {
    if (typeof value === 'boolean') return value;
    if (typeof value === 'number') return value > 0;
    return ['1', 'true', 'yes', 'enabled'].includes(String(value || '').trim().toLowerCase());
}

function nullableBoolean(value) {
    if (typeof value === 'boolean') return value;
    if (value === 1 || value === '1' || ['true', 'yes', 'enabled'].includes(String(value ?? '').trim().toLowerCase())) return true;
    if (value === 0 || value === '0' || ['false', 'no', 'disabled'].includes(String(value ?? '').trim().toLowerCase())) return false;
    return null;
}

function normalizeCompliance(device) {
    const value = String(device?.complianceState || 'unknown').toLowerCase().replace(/[_\s-]/g, '');
    if (value === 'noncompliant') return 'noncompliant';
    if (value === 'compliant') return 'compliant';
    return 'unknown';
}

function lastSyncTime(device) {
    const raw = device?.lastSyncDateTime || device?.lastSync || device?.lastSeenDateTime;
    if (!raw) return null;
    const time = new Date(raw).getTime();
    return Number.isFinite(time) && time <= Date.now() ? time : null;
}

function daysSinceLastSync(device) {
    const time = lastSyncTime(device);
    if (time === null) return null;
    return Math.floor((Date.now() - time) / (24 * 60 * 60 * 1000));
}

function normalizeDeviceRow(row = {}) {
    const isEncrypted = nullableBoolean(row.isEncrypted ?? row.is_encrypted ?? row.encryptionStatus);
    return {
        id: row.id || row.ID || null,
        deviceName: row.deviceName || row.device_name || 'Unknown Device',
        userPrincipalName: row.userPrincipalName || row.user_principal_name || 'N/A',
        operatingSystem: row.operatingSystem || row.operating_system || 'Unknown',
        osVersion: row.osVersion || row.os_version || 'N/A',
        complianceState: normalizeCompliance(row),
        isEncrypted,
        encryptionStatus: isEncrypted === null ? 'Unknown' : isEncrypted ? 'Encrypted' : 'Not Encrypted',
        managementAgent: row.managementAgent || row.management_agent || 'Unknown',
        lastSyncDateTime: row.lastSyncDateTime || row.last_sync_datetime || null,
        azureADRegistered: booleanValue(row.azureADRegistered ?? row.azure_ad_registered),
        deviceEnrollmentType: row.deviceEnrollmentType || row.device_enrollment_type || 'Unknown',
        deviceType: row.deviceType || row.device_type || 'Unknown',
        activationLockEnabled: booleanValue(row.activationLockEnabled ?? row.activation_lock_enabled),
        serialNumber: row.serialNumber || row.serial_number || 'N/A',
        hasPendingActions: booleanValue(row.hasPendingActions ?? row.has_pending_actions)
    };
}

function getDeviceIssueReasons(device) {
    const reasons = [];
    const compliance = normalizeCompliance(device);
    const days = daysSinceLastSync(device);
    if (compliance !== 'compliant') reasons.push(compliance === 'unknown' ? 'Unknown compliance' : 'Non-compliant');
    if (device.isEncrypted === false) reasons.push('Not encrypted');
    else if (device.isEncrypted === null || device.isEncrypted === undefined) reasons.push('Encryption status unknown');
    if (days !== null && days > 30) reasons.push('Dead 30+ days');
    else if (days !== null && days > 7) reasons.push('Stale 7+ days');
    if (days === null) reasons.push('Sync status unknown');
    if (!String(device.managementAgent || '').trim() || /unknown|none/i.test(String(device.managementAgent || ''))) {
        reasons.push('Unmanaged');
    }
    if (device.hasPendingActions) reasons.push('Pending actions');
    return reasons;
}

function getDeviceRiskLevel(device) {
    const reasons = getDeviceIssueReasons(device);
    if ((device.isEncrypted === false && normalizeCompliance(device) === 'noncompliant') || reasons.includes('Dead 30+ days')) {
        return 'high';
    }
    const confirmedIssue = reasons.some(reason => !/unknown/i.test(reason));
    if (confirmedIssue) return 'medium';
    if (reasons.some(reason => /unknown/i.test(reason))) return 'unknown';
    return 'safe';
}

function calculateDeviceSecurityScore(compliantDevices, assessedComplianceDevices, encryptedDevices, assessedEncryptionDevices, active24h, devicesWithSyncEvidence) {
    if (!assessedComplianceDevices || !assessedEncryptionDevices || !devicesWithSyncEvidence) return null;
    const compliance = compliantDevices / assessedComplianceDevices;
    const encryption = encryptedDevices / assessedEncryptionDevices;
    const activity = active24h / devicesWithSyncEvidence;
    return Math.round(((compliance + encryption + activity) / 3) * 100);
}

function buildDeviceDashboardSource({ devicesRows = [], alertsRows = [], metricsRow = {}, summary = {} } = {}) {
    const devices = devicesRows.map(normalizeDeviceRow);
    const alerts = Array.isArray(alertsRows) ? alertsRows : [];
    const hasDevices = devices.length > 0;
    const totalDevices = hasDevices ? devices.length : numberValue(summary.totalDevices ?? metricsRow.totalDevices ?? metricsRow.TotalDevices);
    const compliantDevices = hasDevices
        ? devices.filter(device => normalizeCompliance(device) === 'compliant').length
        : numberValue(summary.compliantDevices ?? metricsRow.compliantDevices);
    const nonCompliantDevices = hasDevices
        ? devices.filter(device => normalizeCompliance(device) === 'noncompliant').length
        : numberValue(summary.nonCompliantDevices ?? metricsRow.nonCompliant ?? metricsRow.NonCompliant);
    const unknownDevices = hasDevices
        ? devices.filter(device => normalizeCompliance(device) === 'unknown').length
        : numberValue(summary.unknownDevices ?? metricsRow.unknownDevices);
    const assessedComplianceDevices = hasDevices
        ? compliantDevices + nonCompliantDevices
        : numberValue(summary.assessedComplianceDevices ?? metricsRow.assessedComplianceDevices, null);
    const encryptedDevices = hasDevices
        ? devices.filter(device => device.isEncrypted).length
        : numberValue(summary.encryptedDevices ?? metricsRow.encryptedDevices);
    const notEncryptedDevices = hasDevices
        ? devices.filter(device => device.isEncrypted === false).length
        : numberValue(summary.notEncryptedDevices ?? metricsRow.notEncryptedDevices, null);
    const assessedEncryptionDevices = hasDevices
        ? encryptedDevices + notEncryptedDevices
        : numberValue(summary.assessedEncryptionDevices ?? metricsRow.assessedEncryptionDevices,
            encryptedDevices !== null && notEncryptedDevices !== null ? encryptedDevices + notEncryptedDevices : null);
    const unknownEncryptionDevices = hasDevices
        ? totalDevices - assessedEncryptionDevices
        : numberValue(summary.unknownEncryptionDevices ?? metricsRow.unknownEncryptionDevices, null);
    const devicesWithSyncEvidence = hasDevices
        ? devices.filter(device => daysSinceLastSync(device) !== null).length
        : numberValue(summary.devicesWithSyncEvidence ?? metricsRow.devicesWithSyncEvidence, null);
    const unknownSyncDevices = hasDevices
        ? totalDevices - devicesWithSyncEvidence
        : numberValue(summary.unknownSyncDevices ?? metricsRow.unknownSyncDevices, null);
    const staleDevices = hasDevices
        ? devices.filter(device => daysSinceLastSync(device) !== null && daysSinceLastSync(device) > 7 && daysSinceLastSync(device) <= 30).length
        : numberValue(summary.staleDevices ?? metricsRow.staleDevices ?? metricsRow.StaleDevices);
    const dead30Days = hasDevices
        ? devices.filter(device => daysSinceLastSync(device) !== null && daysSinceLastSync(device) > 30).length
        : numberValue(summary.dead30Days ?? summary.dead30days ?? metricsRow.dead30Days);
    const activeDevices24h = hasDevices
        ? devicesWithSyncEvidence
            ? devices.filter(device => daysSinceLastSync(device) !== null && daysSinceLastSync(device) <= 1).length
            : null
        : numberValue(summary.active24h ?? summary.activeDevices24h ?? metricsRow.activeDevices24h);
    const highRiskDevices = hasDevices
        ? devices.filter(device => getDeviceRiskLevel(device) === 'high').length
        : numberValue(summary.highRiskDevices ?? metricsRow.highRiskDevices);
    const mediumRiskDevices = hasDevices
        ? devices.filter(device => getDeviceRiskLevel(device) === 'medium').length
        : 0;
    const unmanagedDevices = hasDevices
        ? devices.filter(device => !String(device.managementAgent || '').trim() || /unknown|none/i.test(String(device.managementAgent || ''))).length
        : numberValue(summary.unmanagedDevices ?? metricsRow.unmanagedDevices);
    const securityAlerts = alerts.length || numberValue(summary.securityAlerts ?? metricsRow.securityAlerts);
    const complianceRate = assessedComplianceDevices
        ? Math.round((compliantDevices / assessedComplianceDevices) * 100) : null;
    const encryptionRate = assessedEncryptionDevices
        ? Math.round((encryptedDevices / assessedEncryptionDevices) * 100) : null;
    const deviceSecurityScore = calculateDeviceSecurityScore(
        compliantDevices, assessedComplianceDevices, encryptedDevices, assessedEncryptionDevices,
        activeDevices24h, devicesWithSyncEvidence
    );
    const unknownRiskDevices = devices.filter(device => getDeviceRiskLevel(device) === 'unknown').length;
    const riskDistribution = {
        safe: hasDevices ? devices.filter(device => getDeviceRiskLevel(device) === 'safe').length : null,
        medium: mediumRiskDevices,
        high: highRiskDevices,
        unknown: unknownRiskDevices
    };
    const activityBreakdown = {
        active24h: activeDevices24h,
        stale7days: staleDevices,
        dead30days: dead30Days
    };
    const complianceBreakdown = {
        compliant: compliantDevices,
        nonCompliant: nonCompliantDevices,
        unknown: unknownDevices
    };
    const dashboardMetrics = {
        totalDevices,
        compliantDevices,
        nonCompliantDevices,
        unknownDevices,
        encryptedDevices,
        notEncryptedDevices,
        assessedComplianceDevices,
        assessedEncryptionDevices,
        unknownEncryptionDevices,
        devicesWithSyncEvidence,
        unknownSyncDevices,
        complianceRate,
        encryptionRate,
        activeDevices24h,
        staleDevices,
        dead30Days,
        highRiskDevices,
        mediumRiskDevices,
        unmanagedDevices,
        securityAlerts,
        deviceSecurityScore,
        riskDistribution,
        activityBreakdown,
        complianceBreakdown
    };
    return {
        devices,
        alerts,
        dashboardMetrics,
        activityBreakdown,
        complianceBreakdown,
        riskDistribution
    };
}

module.exports = {
    buildDeviceDashboardSource,
    normalizeDeviceRow,
    normalizeCompliance,
    daysSinceLastSync,
    getDeviceIssueReasons,
    getDeviceRiskLevel,
    calculateDeviceSecurityScore
};
