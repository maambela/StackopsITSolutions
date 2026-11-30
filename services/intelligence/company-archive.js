const fs = require('node:fs/promises');
const { createReadStream, createWriteStream } = require('node:fs');
const { createHash, randomUUID } = require('node:crypto');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { setTimeout: delay } = require('node:timers/promises');
const { createGzip, createGunzip } = require('node:zlib');
const {
    policies, companyId, leaseTable, quote, validKey, compareKeys, scope, readCatalog,
    readForeignKeys, restoreOrder, rowQuery, restoreValues, valueType
} = require('./company-archive-catalog');

const version = 1;
const keyWindowPages = 8;
const groupedKeyTables = new Set(['StackCTRLNetworkEvidence', 'StackCTRLTenantEvidenceSnapshots']);
const queryHint = 'SELECT /*+ MAX_EXECUTION_TIME(15000) */ ';
const partName = index => String(index).padStart(9, '0') + '.ndjson.gz';
const encode = value => JSON.stringify(value) + '\n';
const sha256 = value => createHash('sha256').update(value).digest('hex');
const transient = new Set([
    'ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'PROTOCOL_CONNECTION_LOST',
    'PROTOCOL_ENQUEUE_AFTER_FATAL_ERROR', 'ER_SERVER_SHUTDOWN', 'ER_CLIENT_INTERACTION_TIMEOUT'
]);

async function readJson(file, optional = false) {
    try { return JSON.parse(await fs.readFile(file, 'utf8')); }
    catch (error) {
        if (!optional || error.code !== 'ENOENT') throw error;
        return null;
    }
}

async function publish(file, write) {
    const temporary = file + '.' + randomUUID() + '.partial';
    try {
        await write(temporary);
        const handle = await fs.open(temporary, 'r+');
        try { await handle.sync(); } finally { await handle.close(); }
        await fs.link(temporary, file);
        if (process.platform !== 'win32') {
            const folder = await fs.open(path.dirname(file), 'r');
            try { await folder.sync(); } finally { await folder.close(); }
        }
    } finally {
        await fs.rm(temporary, { force: true });
    }
}

const publishJson = (file, value) => publish(file, partial =>
    fs.writeFile(partial, encode(value), { mode: 0o600, flag: 'wx' }));

function empty() {
    return { parts: 0, rows: 0, last: null, digest: null, finished: false };
}

function partHeader(manifest, table, cursor) {
    return { archiveId: manifest.archiveId, table: table.name, sequence: cursor.parts, previous: cursor.digest };
}

function nextCursor(cursor, count, last, digest) {
    return { parts: cursor.parts + 1, rows: cursor.rows + count, last, digest, finished: count === 0 };
}

function testRow(table, row, last) {
    const key = row[table.columns.findIndex(column => column.name === table.key)];
    const company = row[table.columns.findIndex(column => column.name === 'CompanyID')];
    const runType = row[table.columns.findIndex(column => column.name === 'RunType')];
    if (row.length !== table.columns.length || row.some(value => value !== null && typeof value !== 'string') ||
        company !== companyId || (table.name === leaseTable && (runType === 'graph_collection_claim' || runType === null)) ||
        !validKey(table.key, key) || compareKeys(key, last) <= 0 || compareKeys(key, table.upper) > 0) {
        throw new Error('Archive row violates tenant, schema or cursor constraints in ' + table.name);
    }
    return key;
}

function streamRows(connection, table, sql, values) {
    const driver = connection.connection;
    const stream = driver.query(rowQuery(table, sql, values))
        .stream({ highWaterMark: 2 });
    const onDisconnect = error => stream.destroy(error);
    driver.on('error', onDisconnect);
    const timeout = setTimeout(() => stream.destroy(Object.assign(new Error('Archive page timed out.'), {
        code: 'ETIMEDOUT'
    })), 120000);
    timeout.unref();
    stream.once('close', () => {
        clearTimeout(timeout);
        driver.off('error', onDisconnect);
    });
    return stream;
}

async function* checkpointRows(connection, table, after, limit, payloadReadSizes) {
    const key = quote(table.key);
    const bound = table.key === 'ID' ? 'CAST(? AS UNSIGNED)' : '?';
    const conditions = ' WHERE ' + scope(table.name) + ' AND ' + key;
    const keySql = queryHint + key + ' FROM ' + quote(table.name) + conditions + ' <= ' + bound +
        (after === null ? '' : ' AND ' + key + ' > ' + bound) + ' ORDER BY ' + key + ' LIMIT ' + limit;
    const keys = [];
    for await (const [id] of streamRows(connection, table, keySql, after === null ? [table.upper] : [table.upper, after])) {
        if (!validKey(table.key, id) || compareKeys(id, after) <= 0 || compareKeys(id, table.upper) > 0) {
            throw new Error('Archive key query returned an invalid cursor for ' + table.name);
        }
        keys.push(id);
        after = id;
    }

    const keyIndex = table.columns.findIndex(column => column.name === table.key);
    const columns = table.columns.map(column => quote(column.name)).join(', ');
    const payloadPrefix = queryHint + columns + ' FROM ' + quote(table.name) + ' FORCE INDEX (PRIMARY)' + conditions;
    // Read at most one checkpoint of payloads per statement. Only out-of-order rows need buffering.
    const defaultReadSize = table.pageSize < 64 ? Math.min(table.pageSize, 16) : table.pageSize;
    for (let offset = 0; offset < keys.length;) {
        const checkpointRemaining = table.pageSize - offset % table.pageSize;
        const readSize = Math.min(checkpointRemaining, payloadReadSizes.get(table.name) || defaultReadSize);
        const batch = keys.slice(offset, offset + readSize);
        const requested = new Set(batch);
        const buffered = new Map();
        const payloadSql = payloadPrefix + ' IN (' + batch.map(() => bound).join(', ') + ')';
        let emitted = 0;
        try {
            for await (const row of streamRows(connection, table, payloadSql, batch)) {
                const id = row[keyIndex];
                if (!requested.delete(id)) throw new Error('Archive payload query returned an unexpected key for ' + table.name);
                buffered.set(id, row);
                while (buffered.has(batch[emitted])) {
                    const nextKey = batch[emitted++];
                    const nextRow = buffered.get(nextKey);
                    buffered.delete(nextKey);
                    offset++;
                    yield nextRow;
                }
            }
        } catch (error) {
            if (error.code !== 'ER_QUERY_TIMEOUT' || batch.length === 1 || emitted === batch.length) throw error;
            payloadReadSizes.set(table.name, Math.floor(batch.length / 2));
            continue;
        }
        if (requested.size) throw new Error('A selected archive row disappeared or changed scope in ' + table.name);
    }
}

function checkpointSource(connection, table, after, limit, payloadReadSizes) {
    if (table.upper === null) return Readable.from([]);
    return Readable.from(checkpointRows(connection, table, after, limit, payloadReadSizes), { highWaterMark: 1 });
}

async function writePart(directory, manifest, table, cursor, first, rows, endOfWindow) {
    const file = path.join(directory, table.name, partName(cursor.parts));
    let count = 0;
    let last = cursor.last;
    let digest;
    const hash = createHash('sha256');
    async function* contents() {
        const header = encode(partHeader(manifest, table, cursor));
        hash.update(header);
        yield header;
        for (let item = first; !item.done; item = await rows.next()) {
            last = testRow(table, item.value, last);
            const line = encode(item.value);
            hash.update(line);
            yield line;
            if (++count === table.pageSize) {
                if (endOfWindow && !(await rows.next()).done) throw new Error('Archive query exceeded its row limit.');
                break;
            }
        }
        digest = hash.digest('hex');
        yield encode({ count, last, digest });
    }
    await publish(file, temporary => pipeline(
        Readable.from(contents(), { objectMode: false, highWaterMark: 16384 }),
        createGzip({ level: 3 }),
        createWriteStream(temporary, { mode: 0o600, flags: 'wx' })
    ));
    return nextCursor(cursor, count, last, digest);
}

async function writeWindow(directory, manifest, table, entry, connection, pages, settings) {
    const limit = table.pageSize * pages;
    const source = checkpointSource(connection, table, entry.cursor.last, limit, settings);
    const rows = source[Symbol.asyncIterator]();
    try {
        for (let part = 0; part < pages; part++) {
            const first = await rows.next();
            // Only an empty query from the latest sealed cursor can close a table.
            if (first.done && part > 0) return;
            const before = entry.cursor;
            entry.cursor = await writePart(directory, manifest, table, before, first, rows, part === pages - 1);
            if (entry.cursor.rows - before.rows < table.pageSize) return;
        }
    } finally {
        source.destroy();
    }
}

async function* archiveLines(stream) {
    const decoder = new StringDecoder('utf8');
    let pieces = [];
    for await (const block of stream) {
        const lines = decoder.write(block).split('\n');
        const tail = lines.pop();
        if (lines.length) {
            yield pieces.join('') + lines[0];
            pieces = [];
            for (const line of lines.slice(1)) yield line;
        }
        if (tail) pieces.push(tail);
    }
    if (pieces.length || decoder.end()) throw new Error('Truncated archive segment.');
}

async function readPart(file, manifest, table, cursor, onRow) {
    const inflated = createGunzip();
    const transferring = pipeline(createReadStream(file), inflated);
    transferring.catch(() => {});
    const hash = createHash('sha256');
    let header, footer;
    let count = 0;
    let last = cursor.last;
    try {
        for await (const line of archiveLines(inflated)) {
            const value = JSON.parse(line);
            if (!header) {
                header = partHeader(manifest, table, cursor);
                if (encode(value) !== encode(header)) throw new Error('Archive segment chain is invalid for ' + table.name);
            } else if (Array.isArray(value) && !footer) {
                last = testRow(table, value, last);
                if (++count > table.pageSize) throw new Error('Archive segment exceeds the row limit.');
                if (onRow) await onRow(value);
            } else {
                if (footer || !value || typeof value !== 'object') throw new Error('Invalid archive segment footer.');
                footer = value;
                continue;
            }
            hash.update(line + '\n');
        }
        await transferring;
    } finally {
        inflated.destroy();
        await transferring.catch(() => {});
    }
    const digest = hash.digest('hex');
    if (!header || !footer || footer.count !== count || footer.last !== last || footer.digest !== digest) {
        throw new Error('Archive segment failed verification for ' + table.name);
    }
    return nextCursor(cursor, count, last, digest);
}

function validateManifest(manifest) {
    const names = [...manifest.tables.map(table => table.name), ...manifest.missing];
    if (manifest.version !== version || manifest.companyId !== companyId ||
        typeof manifest.archiveId !== 'string' || !/^[a-f0-9-]{36}$/.test(manifest.archiveId) ||
        new Set(names).size !== names.length ||
        Object.keys(policies).some(name => name !== 'StackCTRLIntelligencePayloadChunks' && !names.includes(name)) ||
        names.some(name => !Object.hasOwn(policies, name)) || manifest.missing.some(name => policies[name].required)) {
        throw new Error('Invalid archive manifest or incomplete mandatory scope.');
    }
    for (const table of manifest.tables) {
        const policy = policies[table.name];
        if (table.key !== (policy.key || 'ID') || table.pageSize !== (policy.pageSize || 512) ||
            (table.upper !== null && !validKey(table.key, table.upper)) ||
            new Set(table.columns.map(column => column.name)).size !== table.columns.length ||
            table.columns.some(column => typeof column.name !== 'string' || !valueType.test(column.type)) ||
            !table.columns.some(column => column.name === table.key) ||
            !table.columns.some(column => column.name === 'CompanyID')) {
            throw new Error('Invalid archive table metadata for ' + table.name);
        }
    }
}

async function verifyParts(directory, manifest, table, onRow, stopAfterPart) {
    let cursor = empty();
    const parts = [];
    const tablePath = path.join(directory, table.name);
    const filenames = await fs.readdir(tablePath).catch(error => {
        if (error.code !== 'ENOENT') throw error;
        return [];
    });
    for (const name of filenames.filter(file => file.endsWith('.ndjson.gz')).sort()) {
        if (cursor.finished || name !== partName(cursor.parts)) throw new Error('Archive part is missing or out of sequence: ' + table.name);
        const file = path.join(tablePath, name);
        const before = cursor;
        cursor = await readPart(file, manifest, table, before, onRow);
        parts.push({ file, before, after: cursor });
        if (stopAfterPart?.()) break;
    }
    return { cursor, parts };
}

function certificate(manifest, tables) {
    const summaries = Object.fromEntries(manifest.tables.map(table => [table.name, tables.get(table.name).cursor]));
    return { archiveId: manifest.archiveId, companyId, manifestSha256: sha256(encode(manifest)), tables: summaries };
}

async function inspectArchive(directory, onRow) {
    const manifest = await readJson(path.join(directory, 'manifest.json'));
    validateManifest(manifest);
    const tables = new Map();
    for (const table of manifest.tables) {
        tables.set(table.name, await verifyParts(directory, manifest, table, onRow?.(table)));
    }
    const final = await readJson(path.join(directory, 'complete.json'), true);
    if (final && ([...tables.values()].some(entry => !entry.cursor.finished) ||
        encode(final) !== encode(certificate(manifest, tables)))) {
        throw new Error('Archive completion certificate failed verification.');
    }
    return { manifest, tables, final };
}

async function sourceIdentity(connection) {
    const [[identity]] = await connection.query('SELECT DATABASE() AS schemaName, @@server_uuid AS serverUuid');
    if (!identity.schemaName || !identity.serverUuid) throw new Error('A database and source UUID are required.');
    return identity;
}

function sameSource(actual, expected) {
    if (actual.schemaName !== expected.schemaName || actual.serverUuid !== expected.serverUuid) {
        throw new Error('Archive source changed. Reconnect to the original database server before resuming.');
    }
}

async function buildManifest(connection, source) {
    const catalog = await readCatalog(connection);
    const names = catalog.tables.map(table => table.name);
    const foreignKeys = await readForeignKeys(connection, names);
    for (const table of catalog.tables) {
        const [[ddl]] = await connection.query('SHOW CREATE TABLE ' + quote(table.name));
        table.createTableSql = ddl['Create Table'];
    }
    await connection.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
    for (const table of catalog.tables) {
        const where = table.key === 'ID' ? '' : ' WHERE CompanyID = 1';
        // The numeric ceiling is a primary-key lookup; all exported rows are filtered by company.
        const [[row]] = await connection.query('SELECT CAST(MAX(' + quote(table.key) + ') AS CHAR) AS upperKey FROM ' +
            quote(table.name) + where);
        table.upper = row.upperKey;
    }
    await connection.commit();
    return { version, archiveId: randomUUID(), companyId, source, capturedAt: new Date().toISOString(),
        ...catalog, foreignKeys };
}

async function checkedSource(open, expected, work) {
    let connection;
    let successful = false;
    try {
        connection = await open();
        await connection.query("SET SESSION time_zone = '+00:00', transaction_read_only = ON, transaction_isolation = 'REPEATABLE-READ'");
        const source = await sourceIdentity(connection);
        if (expected) sameSource(source, expected);
        const result = await work(connection, source);
        successful = true;
        return result;
    } finally {
        if (successful) {
            try { await connection.end(); } catch { connection.destroy(); }
        } else {
            connection?.destroy();
        }
    }
}

function validateSchema(manifest, catalog) {
    for (const table of manifest.tables) {
        const actual = catalog.tables.find(entry => entry.name === table.name);
        if (!actual || encode(actual.columns) !== encode(table.columns)) {
            throw new Error('Column schema changed or is incompatible for ' + table.name);
        }
    }
}

const constraintSignature = constraints => constraints.map(({ ParentSchema, ...edge }) => encode(
    [Number(edge.SameSchema) ? '' : ParentSchema, ...Object.values(edge)].map(value => String(value).toLowerCase())
)).sort().join('');

async function exportArchive(directory, openSource) {
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    const manifestFile = path.join(directory, 'manifest.json');
    if (!await readJson(manifestFile, true)) {
        const initial = await checkedSource(openSource, null, buildManifest);
        validateManifest(initial);
        await publishJson(manifestFile, initial);
    }
    const archive = await inspectArchive(directory);
    if (archive.final) return archive.final;
    const { manifest, tables } = archive;
    const settings = new Map();
    let retries = 0;
    while (true) {
        try {
            await checkedSource(openSource, manifest.source, async connection => {
                const names = manifest.tables.map(table => table.name);
                validateSchema(manifest, await readCatalog(connection, names));
                for (const table of manifest.tables) {
                    const entry = tables.get(table.name);
                    let pages = groupedKeyTables.has(table.name) ? keyWindowPages : 1;
                    await fs.mkdir(path.join(directory, table.name), { recursive: true, mode: 0o700 });
                    while (!entry.cursor.finished) {
                        const before = entry.cursor.parts;
                        try {
                            await writeWindow(directory, manifest, table, entry, connection, pages, settings);
                        } catch (error) {
                            if (entry.cursor.parts > before) retries = 0;
                            if (pages === 1 || error.code !== 'ER_QUERY_TIMEOUT') {
                                error.archiveTable = table.name;
                                error.archiveCheckpoint = partName(entry.cursor.parts);
                                throw error;
                            }
                            pages = 1;
                            continue;
                        }
                        retries = 0;
                    }
                }
                validateSchema(manifest, await readCatalog(connection, names));
                if (constraintSignature(await readForeignKeys(connection, names)) !== constraintSignature(manifest.foreignKeys)) {
                    throw new Error('Source foreign keys changed during export.');
                }
            });
            break;
        } catch (error) {
            if (!transient.has(error.code) || ++retries > 3) throw error;
            await delay(retries * 500);
        }
    }
    const final = certificate(manifest, tables);
    await publishJson(path.join(directory, 'complete.json'), final);
    return final;
}

async function verifiedArchive(directory, onRow) {
    const archive = await inspectArchive(directory, onRow);
    if (!archive.final) throw new Error('Archive is incomplete. Rerun export to resume.');
    return archive;
}

async function verifiedArchiveTables(directory, names, expectedFingerprint, onRow, groupComplete) {
    const manifest = await readJson(path.join(directory, 'manifest.json'));
    validateManifest(manifest);
    const final = await readJson(path.join(directory, 'complete.json'));
    if (sha256(encode(final)) !== expectedFingerprint || final.archiveId !== manifest.archiveId ||
        final.manifestSha256 !== sha256(encode(manifest)) || final.companyId !== companyId) {
        throw new Error('Archive manifest or certificate differs from the verified fingerprint.');
    }
    for (const name of names) {
        const table = manifest.tables.find(item => item.name === name);
        if (!table) throw new Error('Required archive table is missing: ' + name);
        const complete = groupComplete ? () => groupComplete(table) : undefined;
        if (complete?.()) continue;
        const checked = await verifyParts(directory, manifest, table, onRow?.(table), complete);
        // An early exit is valid only for a targeted group whose exact digest
        // is checked by the caller against the prior full archive coverage.
        if (complete?.() && !checked.cursor.finished) continue;
        if (!checked.cursor.finished || encode(checked.cursor) !== encode(final.tables[name])) {
            throw new Error('Archive table differs from its verified certificate: ' + name);
        }
    }
    return { manifest, final };
}

async function forArchivedRows(archive, tableName, onRow) {
    const table = archive.manifest.tables.find(entry => entry.name === tableName);
    if (!table) return false;
    const fields = table.columns.map(column => column.name);
    for (const part of archive.tables.get(tableName).parts) {
        const checked = await readPart(part.file, archive.manifest, table, part.before, row => onRow(fields, row));
        if (encode(checked) !== encode(part.after)) throw new Error('Archive changed during read.');
    }
    return true;
}

async function archivedRowsByKey(archive, table, keys) {
    const entry = archive.tables.get(table.name);
    if (!entry) return new Map();
    const remaining = new Set(keys);
    const found = new Map();
    const offset = table.columns.findIndex(column => column.name === table.key);
    for (const part of entry.parts) {
        if (!remaining.size) break;
        if (part.after.finished || ![...remaining].some(key =>
            compareKeys(key, part.before.last) > 0 && compareKeys(key, part.after.last) <= 0)) continue;
        const checked = await readPart(part.file, archive.manifest, table, part.before, row => {
            if (remaining.delete(row[offset])) found.set(row[offset], row);
        });
        if (encode(checked) !== encode(part.after)) throw new Error('Archive changed during row lookup.');
    }
    return found;
}

function report(archive) {
    return { ...archive.final, archiveSha256: sha256(encode(archive.final)), missingOptionalTables: archive.manifest.missing };
}

async function verifyArchive(directory) {
    return report(await verifiedArchive(directory));
}

async function reconcileArchive(directory, openSource) {
    const archive = await verifiedArchive(directory);
    const { manifest, tables } = archive;
    const settings = new Map();
    await checkedSource(openSource, manifest.source, async connection => {
        validateSchema(manifest, await readCatalog(connection, manifest.tables.map(table => table.name)));
        for (const table of manifest.tables) {
            for (const part of tables.get(table.name).parts) {
                const source = checkpointSource(connection, table, part.before.last, table.pageSize, settings);
                const iterator = source[Symbol.asyncIterator]();
                try {
                    const checked = await readPart(part.file, manifest, table, part.before, async row => {
                        const upstream = await iterator.next();
                        if (upstream.done || encode(row) !== encode(upstream.value)) {
                            throw new Error('Source row changed, was removed or arrived behind the cursor in ' + table.name);
                        }
                    });
                    if (!(await iterator.next()).done || encode(checked) !== encode(part.after)) {
                        throw new Error('Source coverage or archive segment changed in ' + table.name);
                    }
                } finally {
                    source.destroy();
                }
            }
        }
    });
    return { ...report(archive), reconciledAt: new Date().toISOString() };
}

async function restoreArchive(directory, openTarget) {
    const archive = await verifiedArchive(directory);
    const { manifest, tables } = archive;
    const connection = await openTarget();
    let successful = false;
    try {
        const target = await sourceIdentity(connection);
        if (!/^stackctrl_archive_restore_[a-z0-9]+$/.test(target.schemaName) ||
            target.serverUuid === manifest.source.serverUuid || target.schemaName === manifest.source.schemaName) {
            throw new Error('Restore requires a separate server and a dedicated stackctrl_archive_restore_ database.');
        }
        await connection.query("SET SESSION time_zone = '+00:00'");
        const [[settings]] = await connection.query('SELECT @@SESSION.sql_mode AS sqlMode, @@SESSION.foreign_key_checks AS fkChecks');
        if (!/(^|,)STRICT_(ALL|TRANS)_TABLES(,|$)/.test(settings.sqlMode) || Number(settings.fkChecks) !== 1) {
            throw new Error('Restore requires strict SQL mode and enabled foreign key checks.');
        }
        const names = manifest.tables.map(table => table.name);
        validateSchema(manifest, await readCatalog(connection, names));
        const links = await readForeignKeys(connection, names);
        const [[trigger]] = await connection.query('SELECT COUNT(*) AS n FROM INFORMATION_SCHEMA.TRIGGERS ' +
            'WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE IN (?)', [names]);
        if (links.some(link => Number(link.SameSchema) !== 1) || Number(trigger.n)) {
            throw new Error('Restore schema must have no cross-schema foreign keys or archive table triggers.');
        }
        if (constraintSignature(links) !== constraintSignature(manifest.foreignKeys) ||
            manifest.foreignKeys.some(link => Number(link.SameSchema) !== 1)) {
            throw new Error('Restore foreign keys do not match the archived source schema.');
        }
        for (const table of restoreOrder(manifest.tables, links)) {
            await restoreTable(connection, manifest, table, tables.get(table.name).parts);
        }
        successful = true;
        return { ...report(archive), restoredSchema: target.schemaName };
    } finally {
        if (successful) {
            try { await connection.end(); } catch { connection.destroy(); }
        } else {
            connection.destroy();
        }
    }
}

async function restoreTable(connection, manifest, table, parts) {
    const columnList = table.columns.map(column => quote(column.name)).join(', ');
    const tableName = quote(table.name);
    const placeholders = table.columns.map(() => '?').join(', ');
    const insert = 'INSERT INTO ' + tableName + ' (' + columnList + ') VALUES (' + placeholders + ')';
    const keyOffset = table.columns.findIndex(column => column.name === table.key);
    const bound = table.key === 'ID' ? 'CAST(? AS UNSIGNED)' : '?';
    const lookup = 'SELECT ' + columnList + ' FROM ' + tableName +
        ' WHERE CompanyID = 1 AND ' + quote(table.key) + ' = ' + bound + ' FOR UPDATE';
    for (const part of parts) {
        if (part.after.finished) continue;
        await connection.beginTransaction();
        let committing = false;
        try {
            const checked = await readPart(part.file, manifest, table, part.before, async row => {
                try {
                    const [result] = await connection.execute(insert, restoreValues(table, row));
                    if (result.warningStatus) throw new Error('Restore insertion returned a SQL warning in ' + table.name);
                } catch (error) {
                    if (error.code !== 'ER_DUP_ENTRY') throw error;
                }
                const [[existing]] = await connection.query(rowQuery(table, lookup, [row[keyOffset]]));
                if (!existing || encode(existing) !== encode(row)) {
                    throw new Error('Restore row differs or conflicts in ' + table.name);
                }
            });
            if (encode(checked) !== encode(part.after)) throw new Error('Archive changed during restore.');
            committing = true;
            await connection.commit();
        } catch (error) {
            if (!committing) {
                try { await connection.rollback(); } catch { /* Discard the connection without replacing the error. */ }
            } else {
                throw Object.assign(new Error('Restore commit outcome is uncertain. Re-run against the same isolated target to verify.'), { cause: error });
            }
            throw error;
        }
    }
}

module.exports = { exportArchive, verifyArchive, reconcileArchive, restoreArchive, verifiedArchive, verifiedArchiveTables, forArchivedRows, archivedRowsByKey };
