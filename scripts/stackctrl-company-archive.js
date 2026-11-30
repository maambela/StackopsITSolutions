const fs = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');
const { exportArchive, verifyArchive, reconcileArchive, restoreArchive, verifiedArchive } = require('../services/intelligence/company-archive');
const { planTenantSnapshotRetention } = require('../services/intelligence/company-archive-retention');
const { planArchiveCleanup, applyIsolatedArchiveCleanup } = require('../services/intelligence/company-archive-cleanup');
const { buildSnapshotCoverage, planSnapshotMaintenance, reconcileSnapshotCoverage, prepareFirstSnapshotBatch, restoreSnapshotGroup, applyIsolatedSnapshotGroup } = require('../services/intelligence/snapshot-cleanup-verification');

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
    if (operation === 'snapshot-maintenance-plan') {
        if (!folder || !cutoff || afterId !== undefined) throw new Error('Supply coverage JSON and a new maintenance plan output path.');
        const plan = planSnapshotMaintenance(JSON.parse(await fs.readFile(folder, 'utf8')));
        await fs.writeFile(cutoff, JSON.stringify(plan) + '\n', { flag: 'wx', mode: 0o600 });
        const { groups, batches, oversized, ...summary } = plan;
        console.log(JSON.stringify({ ...summary, groups: groups.length, batches: batches.length, oversized: oversized.length,
            records: groups.reduce((total, group) => total + group.records, 0),
            serializedBytes: groups.reduce((total, group) => total + group.serializedBytes, 0) }, null, 2));
        return;
    }
    if (operation === 'snapshot-restore-one') {
        if (!folder || !cutoff || !afterId || extra.length > 1) throw new Error('Supply archive folder, coverage JSON, one snapshot ID and optionally a restore journal.');
        const plan = JSON.parse(await fs.readFile(cutoff, 'utf8'));
        const result = await restoreSnapshotGroup(folder, plan, afterId, () => openWith('RESTORE_DB_', true));
        if (extra[0]) {
            const journal = await fs.open(extra[0], 'a', 0o600);
            try {
                await journal.writeFile(JSON.stringify({ ...result.verification, at: new Date().toISOString() }) + '\n');
                await journal.sync();
            } finally { await journal.close(); }
        }
        console.log(JSON.stringify(result));
        return;
    }
    if (operation === 'snapshot-first-batch') {
        if (!folder || !cutoff || !afterId || extra.length !== 1) throw new Error('Supply coverage JSON, live journal, restore journal, and reader review JSON.');
        const read = name => fs.readFile(name, 'utf8');
        const parseLog = data => data.trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
        const [coverage, live, restored, review] = await Promise.all([folder, cutoff, afterId, extra[0]].map(read));
        console.log(JSON.stringify(prepareFirstSnapshotBatch(JSON.parse(coverage), parseLog(live), parseLog(restored), JSON.parse(review)), null, 2));
        return;
    }
    if (['snapshot-coverage', 'snapshot-reconcile', 'snapshot-reconcile-ready', 'snapshot-reconcile-one', 'snapshot-restore-check', 'snapshot-apply-isolated'].includes(operation)) {
        if (!folder || !cutoff || extra.length > (operation === 'snapshot-coverage' ? 1 : 0)) throw new Error('Invalid snapshot verification arguments. See the historical cleanup runbook.');
        const file = async name => JSON.parse(await fs.readFile(name, 'utf8'));
        if (operation === 'snapshot-coverage') {
            if (!/^[a-f0-9]{64}$/.test(afterId || '')) throw new Error('Supply the independently recorded original archive SHA-256.');
            const coverage = await buildSnapshotCoverage(folder, await file(cutoff), afterId);
            if (extra[0]) {
                await fs.writeFile(extra[0], JSON.stringify(coverage) + '\n', { flag: 'wx', mode: 0o600 });
                console.log(JSON.stringify({ coverageFile: extra[0], coverageCounts: coverage.coverageCounts, heldGroups: coverage.heldGroups }));
            } else console.log(JSON.stringify(coverage));
            return;
        }
        const plan = await file(folder);
        const isApply = operation === 'snapshot-apply-isolated';
        const restoreOnly = operation === 'snapshot-restore-check';
        const reconcileOne = operation === 'snapshot-reconcile-one';
        const log = isApply ? afterId : cutoff;
        const limit = isApply ? 0 : reconcileOne ? 1 : Number(afterId ?? 25);
        if (!log || !Number.isSafeInteger(limit) || limit < 0 || limit > 10000 || (!isApply && limit < 1)) throw new Error('Supply a progress file and a valid bounded group limit.');
        if (reconcileOne && !afterId) throw new Error('An exact snapshot ID is required.');
        const progress = {
            async read() {
                const data = await fs.readFile(log, 'utf8').catch(error => {
                    if (error.code === 'ENOENT') return '';
                    throw error;
                });
                return data.trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
            },
            async record(event) {
                const handle = await fs.open(log, 'a', 0o600);
                try {
                    await handle.writeFile(JSON.stringify({ ...event, at: new Date().toISOString() }) + '\n');
                    await handle.sync();
                } finally { await handle.close(); }
                console.error(JSON.stringify(event));
            }
        };
        const connection = await openWith(restoreOnly ? 'RESTORE_DB_' : 'DB_', restoreOnly);
        let restored;
        try {
            if (isApply) restored = await openWith('RESTORE_DB_', true);
            const result = isApply ? await applyIsolatedSnapshotGroup(connection, restored, plan, await file(cutoff), progress)
                : await reconcileSnapshotCoverage(connection, plan, progress, restoreOnly, limit, reconcileOne ? afterId : undefined,
                    operation === 'snapshot-reconcile-ready');
            console.log(JSON.stringify(result));
        } finally {
            connection.destroy();
            restored?.destroy();
        }
        return;
    }
    if (['cleanup-dry-run', 'cleanup-apply-isolated'].includes(operation)) {
        if (!folder || !cutoff || extra.length || (operation === 'cleanup-apply-isolated' && afterId !== undefined)) {
            throw new Error('Usage: cleanup-dry-run archive-folder table [after-key], or cleanup-apply-isolated archive-folder approval.json');
        }
        const archive = operation === 'cleanup-dry-run' ? await verifiedArchive(folder) : null;
        const source = await openWith('DB_');
        let target;
        try {
            if (operation === 'cleanup-dry-run') {
                console.log(JSON.stringify(await planArchiveCleanup(archive, source, cutoff, afterId), null, 2));
                return;
            }
            const approval = JSON.parse(await fs.readFile(cutoff, 'utf8'));
            const progressFile = cutoff + '.progress.ndjson';
            const progress = {
                async hasIntent(batch) {
                    const data = await fs.readFile(progressFile, 'utf8').catch(error => {
                        if (error.code === 'ENOENT') return '';
                        throw error;
                    });
                    return data.trim().split('\n').filter(Boolean).map(line => JSON.parse(line))
                        .some(event => event.batch === batch && event.event === 'intent');
                },
                async record(event) {
                    const handle = await fs.open(progressFile, 'a', 0o600);
                    try {
                        await handle.writeFile(JSON.stringify({ ...event, at: new Date().toISOString() }) + '\n');
                        await handle.sync();
                    } finally { await handle.close(); }
                    console.error(JSON.stringify(event));
                }
            };
            target = await openWith('RESTORE_DB_', true);
            console.log(JSON.stringify(await applyIsolatedArchiveCleanup(folder, source, target, approval, progress)));
        } finally {
            source.destroy();
            if (target) target.destroy();
        }
        return;
    }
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

if (require.main === module) {
    main().catch(error => {
        const context = error.archiveTable ? ' [' + error.archiveTable + ' ' + error.archiveCheckpoint + ']' : '';
        console.error((error.code || error.message) + context);
        process.exitCode = 1;
    });
}

module.exports = { openWith };
