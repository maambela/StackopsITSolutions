const { asArray, buildContext, numberFrom } = require('./common');
const { calculateDeviceSecurityScore, daysSinceLastSync, getDeviceRiskLevel } = require('../device-dashboard-source');

function isDevice(item) {
    return item && typeof item === 'object' && Boolean(item.deviceName || item.operatingSystem || item.complianceState || item.lastSyncDateTime);
}

function compliance(device) {
    return String(device?.complianceState || 'unknown').toLowerCase().replace(/[_\s-]/g, '');
}

function lastSyncDays(device) {
    return daysSinceLastSync(device);
}

function buildDevicesDashboardContext(source) {
    const storedDevices = asArray(source.evidence?.find(item => item?.evidenceType === 'devices')?.data);
    const devices = storedDevices.length ? storedDevices : asArray(source.evidence).filter(isDevice);
    const stored = source.metrics || {};
    const dashboardSource = source.dashboardSourceMetrics || {};
    const totalDevices = numberFrom(dashboardSource, ['totalDevices'], devices.length || numberFrom(stored, ['TotalDevices', 'totalDevices']));
    const nonCompliantDevices = devices.filter(device => compliance(device) === 'noncompliant');
    const unknownDevices = devices.filter(device => compliance(device) === 'unknown');
    const notEncryptedDevices = devices.filter(device => device.isEncrypted === false);
    const unknownEncryptionDevices = devices.filter(device => device.isEncrypted !== true && device.isEncrypted !== false);
    const staleDevicesList = devices.filter(device => lastSyncDays(device) !== null && lastSyncDays(device) > 7 && lastSyncDays(device) <= 30);
    const deadDevices = devices.filter(device => lastSyncDays(device) !== null && lastSyncDays(device) > 30);
    const devicesWithSyncEvidence = devices.filter(device => lastSyncDays(device) !== null).length;
    const unknownSyncDevices = devices.length ? devices.length - devicesWithSyncEvidence : numberFrom(dashboardSource, ['unknownSyncDevices'], null);
    const unmanagedDevices = devices.filter(device => !device.managementAgent || String(device.managementAgent).toLowerCase() === 'unknown');
    const compliant = numberFrom(dashboardSource, ['compliantDevices'], devices.length
        ? devices.filter(device => compliance(device) === 'compliant').length
        : Math.max(0, totalDevices - numberFrom(stored, ['NonCompliant', 'nonCompliant'])));
    const encrypted = numberFrom(dashboardSource, ['encryptedDevices'], devices.filter(device => device.isEncrypted === true).length);
    const nonCompliant = numberFrom(dashboardSource, ['nonCompliantDevices'], devices.length ? nonCompliantDevices.length : numberFrom(stored, ['NonCompliant', 'nonCompliant']));
    const notEncrypted = numberFrom(dashboardSource, ['notEncryptedDevices'], devices.length ? notEncryptedDevices.length : numberFrom(stored, ['NotEncrypted', 'notEncrypted']));
    const stale = numberFrom(dashboardSource, ['staleDevices'], devices.length ? staleDevicesList.length : numberFrom(stored, ['StaleDevices', 'staleDevices']));
    const dead30Days = numberFrom(dashboardSource, ['dead30Days'], deadDevices.length);
    const activeDevices24h = numberFrom(dashboardSource, ['activeDevices24h'],
        devicesWithSyncEvidence ? devices.filter(device => lastSyncDays(device) !== null && lastSyncDays(device) <= 1).length : null);
    const highRiskDevices = numberFrom(dashboardSource, ['highRiskDevices'], devices.length
        ? devices.filter(device => getDeviceRiskLevel(device) === 'high').length
        : numberFrom(stored, ['HighRiskDevices', 'highRiskDevices']));
    const unmanagedCount = numberFrom(dashboardSource, ['unmanagedDevices'], unmanagedDevices.length);
    const securityAlerts = numberFrom(dashboardSource, ['securityAlerts'], 0);
    const assessedComplianceDevices = numberFrom(dashboardSource, ['assessedComplianceDevices'],
        devices.length ? compliant + nonCompliant : null);
    const assessedEncryptionDevices = numberFrom(dashboardSource, ['assessedEncryptionDevices'],
        devices.length ? encrypted + notEncrypted : null);
    const complianceRate = assessedComplianceDevices
        ? Math.round((compliant / assessedComplianceDevices) * 100)
        : devices.length ? null : numberFrom(dashboardSource, ['complianceRate'], null);
    const encryptionRate = assessedEncryptionDevices
        ? Math.round((encrypted / assessedEncryptionDevices) * 100)
        : devices.length ? null : numberFrom(dashboardSource, ['encryptionRate'], null);
    const calculatedDeviceSecurityScore = calculateDeviceSecurityScore(
        compliant, assessedComplianceDevices, encrypted, assessedEncryptionDevices,
        activeDevices24h, devicesWithSyncEvidence || numberFrom(dashboardSource, ['devicesWithSyncEvidence'], null)
    );
    const deviceSecurityScore = devices.length
        ? calculatedDeviceSecurityScore
        : numberFrom(dashboardSource, ['deviceSecurityScore'], null);

    const osDistribution = devices.reduce((counts, device) => {
        const key = device.operatingSystem || 'Unknown';
        counts[key] = (counts[key] || 0) + 1;
        return counts;
    }, {});

    return buildContext(source, {
        dashboardMetrics: {
            totalDevices,
            compliantDevices: compliant,
            nonCompliantDevices: nonCompliant,
            encryptedDevices: encrypted,
            notEncryptedDevices: notEncrypted,
            unknownEncryptionDevices: devices.length ? unknownEncryptionDevices.length : numberFrom(dashboardSource, ['unknownEncryptionDevices'], null),
            assessedComplianceDevices,
            assessedEncryptionDevices,
            devicesWithSyncEvidence,
            unknownSyncDevices,
            complianceRate,
            encryptionRate,
            activeDevices24h,
            staleDevices: stale,
            dead30Days,
            highRiskDevices,
            unmanagedDevices: unmanagedCount,
            unknownDevices: unknownDevices.length,
            securityAlerts,
            deviceSecurityScore
        },
        calculatedIndicators: {
            deviceSecurityScore,
            deviceComplianceStatus: complianceRate >= 90 ? 'healthy' : complianceRate >= 70 ? 'attention' : 'high_risk',
            deviceExposureCount: nonCompliant + notEncrypted + stale + dead30Days
        },
        evidenceLists: {
            allDevices: devices,
            nonCompliantDevices,
            notEncryptedDevices,
            staleDevices: staleDevicesList,
            deadDevices,
            unmanagedDevices,
            unknownDevices
        },
        chartsData: {
            compliance: { compliant, nonCompliant, unknown: unknownDevices.length },
            encryption: { encrypted, notEncrypted, unknown: unknownEncryptionDevices.length },
            activity: {
                active24Hours: activeDevices24h,
                stale7To30Days: stale,
                dead30Days
            },
            osDistribution
        }
    });
}

module.exports = buildDevicesDashboardContext;
