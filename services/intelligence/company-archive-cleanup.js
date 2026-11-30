const { createHash } = require('node:crypto');
const { verifiedArchive, archivedRowsByKey } = require('./company-archive');
const { quote, validKey, scope, readCatalog, rowQuery } = require('./company-archive-catalog');

const rawTable = 'StackCTRLRawSecurityRecords';
const allowed = new Set([
    'StackCTRLTenantEvidenceSnapshots', 'StackCTRLNetworkEvidence', 'StackCTRLIdentityUserEvidence',
    'StackCTRLIntelligenceMetrics', 'StackCTRLSecurityEvidence', 'StackCTRLIntelligenceScheduleRuns',
    'StackCTRLTenantDomainIntelligence', rawTable
]);
const batchSize = 25;
const byteLimit = 8 * 1024 * 1024;
const queryHint = '/*+ MAX_EXECUTION_TIME(3000) */ ';
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const archiveHash = archive => createHash('sha256').update(JSON.stringify(archive.final) + '\n').digest('hex');
const valueAt = (table, row, field) => row[table.columns.findIndex(column => column.name === field)];

async function configure(connection, readOnly = true) {
    await connection.query("SET SESSION time_zone = '+00:00', innodb_lock_wait_timeout = 2, lock_wait_timeout = 2, transaction_read_only = " + (readOnly ? 'ON' : 'OFF'));
    const [[identity]] = await connection.query('SELECT DATABASE() AS schemaName, @@server_uuid AS serverUuid, @@datadir AS datadir');
    return identity;
}

function assertSource(identity, manifest) {
    if (manifest.companyId !== '1' || identity.schemaName !== manifest.source.schemaName || identity.serverUuid !== manifest.source.serverUuid) {
        throw new Error('Database identity differs from the Company 1 archive.');
    }
}

async function assertTable(connection, table) {
    const [live] = (await readCatalog(connection, [table.name])).tables;
    if (!live || hash(live.columns) !== hash(table.columns)) throw new Error('Archive and database table definitions differ.');
}

async function getRow(connection, table, key, lock = false) {
    const columns = table.columns.map(column => quote(column.name)).join(', ');
    const bind = table.key === 'ID' ? 'CAST(? AS UNSIGNED)' : '?';
    const [[row]] = await connection.query(rowQuery(table, 'SELECT ' + queryHint + columns + ' FROM ' + quote(table.name) +
        ' WHERE ' + scope(table.name) + ' AND ' + quote(table.key) + ' = ' + bind + (lock ? ' FOR UPDATE NOWAIT' : ''), [key]));
    return row;
}

function rawAge(table, row, cutoff) {
    const event = valueAt(table, row, 'EventTime');
    const retrieved = valueAt(table, row, 'LastRetrievedAt');
    return [event, retrieved].every(value => typeof value === 'string' && value.endsWith('Z') && Number.isFinite(Date.parse(value))) &&
        Math.max(Date.parse(event), Date.parse(retrieved)) < Date.parse(cutoff) - 30 * 86400000;
}

async function rawSchemaHasDependencies(connection) {
    const [[result]] = await connection.query(
        'SELECT EXISTS(SELECT 1 FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA = DATABASE()' +
        ' AND REFERENCED_TABLE_NAME = ?) AS inboundFK,' +
        ' EXISTS(SELECT 1 FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE()' +
        " AND EVENT_OBJECT_TABLE = ? AND EVENT_MANIPULATION = 'DELETE') AS deleteTrigger", [rawTable, rawTable]);
    return Boolean(result.inboundFK || result.deleteTrigger);
}

async function planArchiveCleanup(directoryOrVerifiedArchive, connection, tableName, after) {
    if (!allowed.has(tableName)) throw new Error('Table is outside the Company 1 cleanup review.');
    const archive = typeof directoryOrVerifiedArchive === 'string'
        ? await verifiedArchive(directoryOrVerifiedArchive) : directoryOrVerifiedArchive;
    const { manifest } = archive;
    const identity = await configure(connection);
    assertSource(identity, manifest);
    const table = manifest.tables.find(item => item.name === tableName);
    if (!table) throw new Error('The verified archive does not contain the reviewed table.');
    if (after !== undefined && !validKey(table.key, after)) throw new Error('Invalid cleanup cursor.');
    await assertTable(connection, table);
    const key = quote(table.key);
    const lower = after === undefined ? '' : ' AND ' + key + ' > ' + (table.key === 'ID' ? 'CAST(? AS UNSIGNED)' : '?');
    const [rows] = await connection.query(rowQuery(table, 'SELECT ' + queryHint + key + ' FROM ' + quote(table.name) +
        ' WHERE ' + scope(table.name) + lower + ' ORDER BY ' + key + ' LIMIT ' + batchSize, after === undefined ? [] : [after]));
    const keys = rows.map(([id]) => id);
    const archived = await archivedRowsByKey(archive, table, keys);
    const capturedAt = manifest.capturedAt;
    if (!Number.isFinite(Date.parse(capturedAt))) throw new Error('The archive has no valid capture date.');
    const hasDependencies = table.name !== rawTable || await rawSchemaHasDependencies(connection);
    const items = [];
    for (const id of keys) {
        const saved = archived.get(id);
        if (!saved) { items.push({ key: id, status: 'missing_from_archive' }); continue; }
        const live = await getRow(connection, table, id);
        const rowHash = hash(saved);
        if (!live || hash(live) !== rowHash) { items.push({ key: id, status: 'changed_or_missing_live' }); continue; }
        const status = hasDependencies ? 'held_for_dependency_closure' : rawAge(table, live, capturedAt)
            ? 'ready_for_isolated_review' : 'preserved_recent_or_unknown_age';
        items.push({ key: id, hash: rowHash, bytes: Buffer.byteLength(JSON.stringify(saved)), status });
    }
    const counts = {};
    let candidateSerializedBytes = 0;
    for (const item of items) {
        counts[item.status] = (counts[item.status] || 0) + 1;
        if (item.status === 'ready_for_isolated_review') candidateSerializedBytes += item.bytes;
    }
    const plan = { table: tableName, companyId: 1, archiveHash: archiveHash(archive), capturedAt, items, counts, candidateSerializedBytes,
        nextAfter: keys.at(-1) ?? null };
    return { ...plan, planHash: hash(plan), deletionAuthorized: false };
}

async function applyIsolatedArchiveCleanup(directory, source, restore, approval, progress) {
    const { plan, planHash, keys, attestation } = approval || {};
    if (attestation !== 'APPROVE ISOLATED COMPANY 1 RAW CLEANUP AFTER DEPENDENCY REVIEW' || hash(plan || null) !== planHash ||
        plan?.table !== rawTable || plan.companyId !== 1 || !Array.isArray(keys) || !keys.length || keys.length > batchSize ||
        new Set(keys).size !== keys.length || keys.some(key => !validKey('RecordKey', key))) throw new Error('Exact batch approval is required.');
    const archive = await verifiedArchive(directory);
    if (plan.archiveHash !== archiveHash(archive) || plan.capturedAt !== archive.manifest.capturedAt) throw new Error('Approved archive changed.');
    const table = archive.manifest.tables.find(item => item.name === rawTable);
    if (!table) throw new Error('Archive table is unavailable.');
    const identity = await configure(source);
    assertSource(identity, archive.manifest);
    const target = await configure(restore);
    const isolated = row => /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i.test(row.datadir);
    if (!isolated(identity) || !isolated(target) || !/^stackctrl_test_[a-f0-9]+$/.test(identity.schemaName) ||
        !/^stackctrl_archive_restore_[a-f0-9]+$/.test(target.schemaName) || target.serverUuid === identity.serverUuid) {
        throw new Error('Apply is currently restricted to two isolated test databases.');
    }
    await assertTable(source, table);
    await assertTable(restore, table);
    const archived = await archivedRowsByKey(archive, table, keys);
    let bytes = 0;
    for (const id of keys) {
        const item = plan.items.find(row => row.key === id && row.status === 'ready_for_isolated_review');
        const saved = archived.get(id);
        if (!item || !saved || hash(saved) !== item.hash || !rawAge(table, saved, plan.capturedAt) ||
            !((bytes += Buffer.byteLength(JSON.stringify(saved))) <= byteLimit)) throw new Error('Approved keys, age, or byte budget failed archive validation.');
        const restored = await getRow(restore, table, id);
        if (!restored || hash(restored) !== item.hash) throw new Error('Approved row failed isolated restore verification.');
    }

    await configure(source, false);
    let committing = false;
    await source.beginTransaction();
    try {
        let absent = 0;
        for (const id of [...keys].sort()) {
            const live = await getRow(source, table, id, true);
            if (!live) absent++;
            else if (hash(live) !== hash(archived.get(id))) throw new Error('A live row changed since approval.');
        }
        if (await rawSchemaHasDependencies(source)) throw new Error('Inbound foreign key or DELETE trigger blocks cleanup.');
        const batch = hash({ planHash, keys });
        if (absent) {
            if (absent !== keys.length || !await progress.hasIntent(batch)) throw new Error('Approved rows are missing. Reconcile before resuming.');
            await source.rollback();
            await progress.record({ event: 'reconciled_absent', batch, rows: absent });
            return { resumed: true, deleted: 0, absent };
        }
        await progress.record({ event: 'intent', batch, rows: keys.length });
        const [result] = await source.query('DELETE FROM ' + rawTable + ' WHERE CompanyID = 1 AND RecordKey IN (?)', [keys]);
        if (result.affectedRows !== keys.length) throw new Error('Deletion count differs from approved batch.');
        committing = true;
        await source.commit();
        await progress.record({ event: 'committed', batch, rows: result.affectedRows });
        return { deleted: result.affectedRows };
    } catch (error) {
        if (!committing) await source.rollback().catch(() => {});
        await progress.record({ event: 'suspended', code: error.code || 'CLEANUP_BLOCKED' }).catch(() => {});
        if (committing) throw new Error('Commit or progress persistence uncertain. Reconcile the approved batch before retrying.', { cause: error });
        throw error;
    } finally {
        source.destroy();
    }
}

module.exports = { planArchiveCleanup, applyIsolatedArchiveCleanup };
