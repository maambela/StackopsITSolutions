const fs = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');
const { exportArchive, verifyArchive, reconcileArchive, restoreArchive } = require('../services/intelligence/company-archive');
const { planTenantSnapshotRetention } = require('../services/intelligence/company-archive-retention');

async function openWith(prefix, localOnly = false) {
    const settings = suffix => process.env[prefix + suffix];
    const host = settings('HOST');
    const socketPath = settings('SOCKET_PATH');
    const user = settings('USER');
    const database = settings('NAME');
    const port = Number(settings('PORT') || 3306);
    if ((!host && !socketPath) || (host && socketPath) || !user || !database ||
        !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error('Supply explicit ' + prefix + ' connection settings.');
    }
    const local = Boolean(socketPath) || ['127.0.0.1', '::1', 'localhost'].includes(host);
    if (localOnly && (!local || !/^stackctrl_archive_restore_[a-z0-9]+$/.test(database))) {
        throw new Error('Restore uses a dedicated local connection and stackctrl_archive_restore_ database.');
    }
    const caFile = settings('SSL_CA');
    if (!local && !caFile) throw new Error('Direct remote source connections require ' + prefix + 'SSL_CA.');
    const ssl = caFile ? { ca: await fs.readFile(caFile), rejectUnauthorized: true, verifyIdentity: true } : undefined;
    return mysql.createConnection({
        host, socketPath, port, user, database, password: settings('PASSWORD'), ssl,
        charset: 'UTF8MB4_UNICODE_CI', connectTimeout: 10000
    });
}

async function main() {
    const [operation, folder, cutoff, afterId, ...extra] = process.argv.slice(2);
    if (!folder || extra.length || !['export', 'verify', 'reconcile', 'restore', 'plan'].includes(operation) ||
        (operation !== 'plan' && cutoff !== undefined)) {
        throw new Error('Usage: export|verify|reconcile|restore archive-folder, or plan archive-folder YYYY-MM-DD [afterId]');
    }
    const directory = path.resolve(folder);
    let result;
    if (operation === 'export') {
        await exportArchive(directory, () => openWith('DB_'));
        result = await verifyArchive(directory);
    } else if (operation === 'verify') {
        result = await verifyArchive(directory);
    } else if (operation === 'reconcile') {
        result = await reconcileArchive(directory, () => openWith('DB_'));
    } else if (operation === 'plan') {
        result = await planTenantSnapshotRetention(directory, { before: cutoff, afterId });
    } else {
        result = await restoreArchive(directory, () => openWith('RESTORE_DB_', true));
    }
    console.log(JSON.stringify(result, null, 2));
}

main().catch(error => {
    const context = error.archiveTable ? ' [' + error.archiveTable + ' ' + error.archiveCheckpoint + ']' : '';
    console.error((error.code || error.message) + context);
    process.exitCode = 1;
});
