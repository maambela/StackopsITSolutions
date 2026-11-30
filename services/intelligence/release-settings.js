// Changing a release setting requires rebuilding and deploying the application.
const reportingMode = 'disabled';

module.exports = {
    reportingMode: () => reportingMode,
    manualCompanyId: () => 1,
    reportingEnabled: () => reportingMode === 'enabled',
    chunkedSnapshotsEnabled: () => false
};
