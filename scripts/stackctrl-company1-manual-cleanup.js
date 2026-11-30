const fs = require('node:fs/promises');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { openWith } = require('./stackctrl-company-archive');
const { sha, serialized } = require('../services/intelligence/snapshot-cleanup-verification');
const { manualScope, prepareManualCleanup, validateManualReview, checkManualWriters, lockManualWriters, assertManualFence, renderBatch, header } =
    require('../services/intelligence/company1-manual-cleanup');

const read = async file => JSON.parse((await fs.readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
const save = (file, data) => fs.writeFile(file, data, { flag: 'wx', mode: 0o600 });
const coverageHash = '239a8dea489ca47899423375aabe1faf5c2a02c5f29bb043dc8bb2e4e40e924b';

async function main() {
    const [command, coverage, ...args] = process.argv.slice(2);
    const lengths = new Map([['scope', 2], ['prepare', 2], ['check-review', 1], ['check-writers', 1], ['lock-writers', 2], ['drain-writers', 1]]);
    if (!coverage || !lengths.has(command) || args.length !== lengths.get(command)) {
        throw new Error('Invalid maintenance command. See docs/stackctrl-company1-manual-cleanup.md.');
    }
    const plan = await read(coverage);
    if (sha(serialized(plan)) !== coverageHash || plan.source.schemaName !== 'consultation_db') {
        throw new Error('Use the independently verified Company 1 production coverage.');
    }
    if (command === 'scope') {
        const scope = manualScope(plan);
        await save(args[0], serialized(scope));
        const rows = scope.groups.map(({ snapshotId, counts }) =>
            [1, snapshotId, counts.StackCTRLTenantEvidenceSnapshots, counts.StackCTRLIntelligenceMetrics, counts.StackCTRLIntelligenceSourceStatus].join(','));
        await save(args[1], ['CompanyID,SnapshotID,SnapshotRows,MetricRows,SourceStatusRows', ...rows].join('\r\n') + '\r\n');
        console.log(JSON.stringify({ scopeHash: sha(serialized(scope)), groups: scope.groups.length,
            rows: scope.groups.reduce((total, group) => total + group.records, 0) }));
        return;
    }
    const review = await read(args[0]);
    const { scopeHash } = validateManualReview(plan, review, command === 'prepare');
    if (command === 'check-review') {
        console.log(JSON.stringify({ scopeHash, recordedReviewValid: true }));
        return;
    }
    const db = await openWith('DB_');
    try {
        if (['lock-writers', 'drain-writers', 'check-writers'].includes(command)) {
            const result = command === 'lock-writers'
                ? await lockManualWriters(db, plan, review.writerAccounts, sql => save(args[1], sql))
                : await checkManualWriters(db, plan, review.writerAccounts);
            console.log(JSON.stringify(result));
            if (result.deleteTriggers || (command === 'drain-writers' && !result.fenced)) process.exitCode = 1;
            return;
        }
        const name = 'sc_c1_window_' + randomUUID().replaceAll('-', '');
        const [[lock]] = await db.query('SELECT GET_LOCK(?,0) AS acquired, CONNECTION_ID() AS connectionId', [name]);
        if (Number(lock.acquired) !== 1) throw new Error('Could not establish the maintenance session.');
        const epoch = { name, connectionId: Number(lock.connectionId) };
        const result = await prepareManualCleanup(db, plan, review, event => console.error(JSON.stringify(event)));
        await writeBatches(plan, args[1], review.writerAccounts, result, epoch);
        console.log('Keep this terminal open through the final Studio batch. Press Ctrl+C before reopening any writer.');
        while (true) {
            await delay(5000);
            await assertManualFence(db, review.writerAccounts);
        }
    } finally {
        db.destroy();
    }
}

async function writeBatches(plan, folder, accounts, planResult, epoch) {
    await fs.mkdir(folder);
    const { scopeHash, eligible, held, batches } = planResult;
    const files = [];
    // Use a standalone first batch to measure the Cloud SQL Studio execution.
    // Each subsequent Run contains at most five independently atomic batches.
    for (let i = 0; i < batches.length;) {
        const first = i;
        i += first === 0 ? 1 : 5;
        const last = Math.min(i, batches.length);
        const name = 'apply-' + String(files.length + 1).padStart(3, '0') + '.sql';
        const sql = batches.slice(first, last).map((batch, j) =>
            renderBatch(plan, batch, first + j + 1, accounts, epoch)).join('\n');
        await save(path.join(folder, name), header + sql);
        files.push({ name, firstBatch: first + 1, lastBatch: last, groups: batches.slice(first, last).flat().map(group => group.snapshotId) });
    }
    const summary = { scopeHash, eligibleGroups: eligible.length, heldGroups: held.length,
        eligibleRows: eligible.reduce((sum, group) => sum + group.records, 0), batches: batches.length, files: files.length };
    await save(path.join(folder, 'manifest.json'), serialized({ ...summary, files, held }));
    console.log(JSON.stringify(summary));
}

main().catch(error => {
    console.error(JSON.stringify({ event: 'manual_cleanup_preparation_stopped', reason: error.sql ? error.code : error.message }));
    process.exitCode = 1;
});
