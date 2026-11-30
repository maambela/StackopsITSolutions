const { createHash } = require('node:crypto');
const { verifiedArchive, verifiedArchiveTables } = require('./company-archive');
const { quote, validKey, rowQuery, readCatalog, restoreValues } = require('./company-archive-catalog');

const roots = 'StackCTRLTenantEvidenceSnapshots';
const metrics = 'StackCTRLIntelligenceMetrics';
const statuses = 'StackCTRLIntelligenceSourceStatus';
const tables = [roots, metrics, statuses];
const lineagePattern = /^(?:(?:tenant|enterprise|current|baseline|previous|source|evidence|reference|parent|related|linked|recordSource|target))?snapshotids?$/i;
const reportPayloadTables = new Set([
    ...tables, 'SunbirdReports', 'SunbirdReportAuditLogs', 'StackCTRLCompactIntelligenceContexts',
    'StackCTRLIntelligenceScheduleRuns', 'StackCTRLIntelligenceRuns', 'StackCTRLEnterpriseReportRuns',
    'StackCTRLTenantAIOutputs', 'StackCTRLTenantDomainIntelligence', 'StackCTRLTenantDomainIntelligenceBatches',
    'StackCTRLIntelligenceEvidenceAudit', 'StackCTRLIntelligencePeriods', 'StackCTRLEnterpriseSynthesis',
    'StackCTRLEnterpriseIntelligenceItems', 'StackCTRLTenantRiskRegister', 'StackCTRLTenantRecommendations',
    'StackCTRLTenantTrendAnalysis'
]);
const sha = value => createHash('sha256').update(value).digest('hex');
const serialized = value => JSON.stringify(value) + '\n';
const dateMillis = value => typeof value === 'string' && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?$/.test(value)
    ? Date.parse(value.replace(' ', 'T') + 'Z') : NaN;

function parseCandidateReport(input) {
    if (Array.isArray(input) && input[0] && Object.hasOwn(input[0], 'ExportStatus')) {
        const first = input[0];
        if (input.some(row => row.ExportStatus !== 'ready' || row.CutoffUTC !== first.CutoffUTC ||
            Number(row.TotalCandidateGroups) !== input.length || (row.ReviewGates != null && row.ReviewGates !== '') ||
            !/^\d+$/.test(String(row.MetricRows)) || !/^\d+$/.test(String(row.SourceStatusRows)))) {
            throw new Error('The exact-key export is blocked or incomplete. Export every row from the key query.');
        }
        input = {
            CutoffUTC: first.CutoffUTC, GlobalReviewGates: [], RemainingPotentialDeletionCandidates: input.length,
            OwnedMetricRowsForRemaining: input.reduce((total, row) => total + Number(row.MetricRows), 0),
            OwnedSourceStatusRowsForRemaining: input.reduce((total, row) => total + Number(row.SourceStatusRows), 0),
            CandidateGroups: input.map(row => ({ snapshotId: row.SnapshotID,
                metricRows: Number(row.MetricRows), sourceStatusRows: Number(row.SourceStatusRows) }))
        };
    }
    const report = Array.isArray(input) && input.length === 1 ? input[0] : input;
    const asJson = value => typeof value === 'string' ? JSON.parse(value) : value;
    const groups = asJson(report?.CandidateGroups);
    const result = new Map();
    if (!Array.isArray(groups) || !groups.length || groups.length > 10000 || !Array.isArray(asJson(report.GlobalReviewGates)) ||
        asJson(report.GlobalReviewGates).length || groups.length !== Number(report.RemainingPotentialDeletionCandidates) ||
        !Number.isFinite(dateMillis(report.CutoffUTC))) throw new Error('A complete, ungated SQL Studio key export is required.');
    for (const { snapshotId, metricRows, sourceStatusRows } of groups) {
        if (!validKey('ID', snapshotId) || result.has(snapshotId) ||
            [metricRows, sourceStatusRows].some(count => !Number.isSafeInteger(count) || count < 0)) throw new Error('Invalid group in key export.');
        result.set(snapshotId, { [roots]: 1, [metrics]: metricRows, [statuses]: sourceStatusRows });
    }
    for (const [table, count] of [[metrics, report.OwnedMetricRowsForRemaining], [statuses, report.OwnedSourceStatusRowsForRemaining]]) {
        if ([...result.values()].reduce((sum, group) => sum + group[table], 0) !== Number(count)) throw new Error('Exported group counts do not match the report totals.');
    }
    return { groups: result, cutoff: report.CutoffUTC };
}

function accumulator() { return { count: 0, bytes: 0, hash: createHash('sha256') }; }

function add(acc, row) {
    const line = serialized(row);
    acc.count++;
    acc.bytes += Buffer.byteLength(line);
    acc.hash.update(line);
}

function finish(acc) { return { count: acc.count, serializedBytes: acc.bytes, sha256: acc.hash.digest('hex') }; }

function verifyFingerprint(archive, expected) {
    const fingerprint = sha(serialized(archive.final));
    if (expected !== fingerprint) throw new Error('Archive fingerprint does not match the independently recorded source fingerprint.');
    return fingerprint;
}

function extractRefs(document, callback) {
    const pending = [document];
    while (pending.length) {
        const value = pending.pop();
        if (!value || typeof value !== 'object') continue;
        for (const [key, entry] of Object.entries(value)) {
            if (lineagePattern.test(key.replaceAll('_', ''))) {
                for (const item of Array.isArray(entry) ? entry : [entry]) {
                    if (typeof item === 'number' && !Number.isSafeInteger(item)) throw new Error('Unverifiable numeric snapshot ID in JSON lineage.');
                    if (validKey('ID', String(item))) callback(String(item));
                }
            }
            if (entry && typeof entry === 'object') pending.push(entry);
            else if (typeof entry === 'string' && /^[\[{]/.test(entry.trimStart())) {
                let embedded;
                try { embedded = JSON.parse(entry); } catch { continue; }
                pending.push(embedded);
            }
        }
    }
}

async function buildSnapshotCoverage(directory, input, expectedFingerprint) {
    const { groups, cutoff } = parseCandidateReport(input);
    const checks = new Map([...groups].map(([id]) => [id, { accumulators: new Map(tables.map(name => [name, accumulator()])), holds: new Set() }]));
    const archive = await verifiedArchive(directory, table => {
        const index = name => table.columns.findIndex(column => column.name === name);
        const ownIndex = index(table.name === roots ? 'ID' : 'SnapshotID');
        const jsonOffsets = table.columns.flatMap((column, i) =>
            column.type === 'json' || ['Payload', 'Metadata'].includes(column.name) ? [i] : []);
        const inspectLineage = reportPayloadTables.has(table.name);
        if (!tables.includes(table.name) && !inspectLineage) return undefined;
        return row => {
            const own = row[ownIndex];
            const holdReference = ref => {
                if (checks.has(ref) && !(tables.includes(table.name) && own === ref)) {
                    checks.get(ref).holds.add('archived_json_reference:' + table.name);
                }
            };
            if (tables.includes(table.name) && checks.has(own)) {
                const check = checks.get(own);
                add(check.accumulators.get(table.name), row);
                if (table.name === roots && !(dateMillis(row[index('CreatedAt')]) < dateMillis(cutoff))) check.holds.add('cutoff_mismatch');
            }
            if (inspectLineage) for (const offset of jsonOffsets) {
                const raw = row[offset];
                if (typeof raw !== 'string' || !/^[\[{]/.test(raw.trimStart())) continue;
                let value;
                try { value = JSON.parse(raw); } catch { throw new Error('Unverifiable report JSON in ' + table.name); }
                extractRefs(value, holdReference);
            }
            if (table.name === metrics && lineagePattern.test(String(row[index('MetricName')]).replaceAll('_', ''))) {
                for (const column of ['TextValue', 'NumericValue', 'JsonValue']) {
                    const ref = String(row[index(column)]).replace(/\.0+$/, '').replace(/^"(\d+)"$/, '$1');
                    if (validKey('ID', ref)) holdReference(ref);
                }
            }
        };
    });
    const archiveSha256 = verifyFingerprint(archive, expectedFingerprint);
    const definitions = archive.manifest.tables.filter(table => tables.includes(table.name));
    if (definitions.length !== tables.length) throw new Error('One or more required archive tables are missing.');
    const rows = [...checks].map(([snapshotId, check]) => {
        const archived = Object.fromEntries([...check.accumulators].map(([table, acc]) => [table, finish(acc)]));
        const expected = groups.get(snapshotId);
        for (const table of tables) if (archived[table].count !== expected[table]) check.holds.add('archive_count_mismatch:' + table);
        return { snapshotId, expected, archived, holds: [...check.holds].sort() };
    });
    const coverageCounts = Object.fromEntries(tables.map(table => [table, {
        expected: rows.reduce((sum, row) => sum + row.expected[table], 0),
        archived: rows.reduce((sum, row) => sum + row.archived[table].count, 0),
        shortfall: rows.reduce((sum, row) => sum + Math.max(0, row.expected[table] - row.archived[table].count), 0)
    }]));
    return { version: 1, companyId: 1, archiveSha256, source: archive.manifest.source, cutoff, definitions,
        coverageCounts, heldGroups: rows.filter(row => row.holds.length).length, groups: rows };
}

async function configureRead(connection, expectedSource) {
    await connection.query("SET SESSION time_zone = '+00:00', transaction_read_only = ON, innodb_lock_wait_timeout = 2, transaction_isolation = 'REPEATABLE-READ'");
    const [[identity]] = await connection.query('SELECT DATABASE() AS schemaName, @@server_uuid AS serverUuid, @@datadir AS datadir');
    if (expectedSource && (identity.schemaName !== expectedSource.schemaName || identity.serverUuid !== expectedSource.serverUuid)) {
        throw new Error('Live database differs from the archive source.');
    }
    return identity;
}

async function assertDefinitions(connection, definitions) {
    const actual = await readCatalog(connection, tables);
    for (const table of definitions) {
        const live = actual.tables.find(item => item.name === table.name);
        if (!live || serialized(live.columns) !== serialized(table.columns)) throw new Error('Live table definition differs from the archive.');
    }
}

async function getGroupRows(connection, table, snapshotId, maxRows, onRow, lock = false) {
    const field = table.name === roots ? 'ID' : 'SnapshotID';
    const index = table.name === roots ? 'PRIMARY' : table.name === metrics ? 'idx_metric_snapshot' : 'idx_source_status_snapshot';
    const projection = table.columns.map(column => quote(column.name)).join(', ');
    const from = ' FROM ' + quote(table.name) + ' FORCE INDEX (' + quote(index) + ') WHERE ' + field + ' = CAST(? AS UNSIGNED)';
    const [keys] = await connection.query('SELECT /*+ MAX_EXECUTION_TIME(3000) */ CAST(ID AS CHAR) AS rowKey, CompanyID' + from +
        ' ORDER BY ID LIMIT ' + (maxRows + 1) + (lock ? ' FOR UPDATE NOWAIT' : ''), [snapshotId]);
    if (keys.length > maxRows || keys.some(key => String(key.CompanyID) !== '1')) {
        throw Object.assign(new Error('Unexpected owned row count or company scope in ' + table.name), { code: 'SNAPSHOT_GROUP_MISMATCH' });
    }
    const offset = table.columns.findIndex(col => col.name === 'ID');
    for (let start = 0; start < keys.length; start += 64) {
        const ids = keys.slice(start, start + 64).map(key => key.rowKey);
        const placeholders = ids.map(() => 'CAST(? AS UNSIGNED)').join(', ');
        const [rows] = await connection.query(rowQuery(table, 'SELECT /*+ MAX_EXECUTION_TIME(3000) */ ' + projection +
            ' FROM ' + quote(table.name) + ' FORCE INDEX (PRIMARY) WHERE CompanyID = 1 AND ID IN (' + placeholders + ')', ids));
        const byId = new Map(rows.map(row => [row[offset], row]));
        for (const id of ids) {
            if (!byId.has(id)) throw Object.assign(new Error('An owned row disappeared during reconciliation.'), { code: 'SNAPSHOT_GROUP_MISMATCH' });
            onRow(byId.get(id));
        }
    }
    return keys.length;
}

async function verifyGroup(connection, plan, group, lock = false, allowAbsent = false) {
    const countByTable = {};
    const mismatches = [];
    for (const table of plan.definitions) {
        const acc = accumulator();
        await getGroupRows(connection, table, group.snapshotId, group.expected[table.name], row => {
            if (table.name === roots && !(dateMillis(row[table.columns.findIndex(col => col.name === 'CreatedAt')]) < dateMillis(plan.cutoff))) {
                throw Object.assign(new Error('A live snapshot fails the retention cutoff.'), { code: 'SNAPSHOT_GROUP_MISMATCH' });
            }
            add(acc, row);
        }, lock);
        const actual = finish(acc);
        countByTable[table.name] = actual.count;
        if (serialized(actual) !== serialized(group.archived[table.name])) mismatches.push(table.name);
    }
    if (allowAbsent && Object.values(countByTable).every(count => count === 0)) return { absent: true };
    if (mismatches.length) throw Object.assign(new Error('Exact group reconciliation failed in ' + mismatches.join(', ')), { code: 'SNAPSHOT_GROUP_MISMATCH' });
    return { counts: countByTable };
}

function validateCoverage(plan) {
    if (plan?.version !== 1 || plan.companyId !== 1 || !Array.isArray(plan.definitions) ||
        plan.definitions.length !== tables.length || !tables.every(name => plan.definitions.some(table => table.name === name)) ||
        !Array.isArray(plan.groups) || !plan.groups.length || !Number.isFinite(dateMillis(plan.cutoff))) {
        throw new Error('Invalid snapshot coverage report.');
    }
    const ids = new Set();
    for (const group of plan.groups) {
        if (!validKey('ID', group.snapshotId) || ids.has(group.snapshotId) || !Array.isArray(group.holds) ||
            group.expected[roots] !== 1 || tables.some(name => !Number.isSafeInteger(group.expected[name]) || group.expected[name] < 0)) {
            throw new Error('Invalid snapshot coverage group.');
        }
        ids.add(group.snapshotId);
    }
}

function planSnapshotMaintenance(plan) {
    validateCoverage(plan);
    const groups = plan.groups.filter(group => !group.holds.length).map(group => {
        if (tables.some(name => group.archived[name]?.count !== group.expected[name] ||
            !/^[a-f0-9]{64}$/.test(group.archived[name].sha256) ||
            !Number.isSafeInteger(group.archived[name].serializedBytes) || group.archived[name].serializedBytes < 0)) {
            throw new Error('Archive-ready scope contains invalid coverage.');
        }
        return {
            snapshotId: group.snapshotId,
            records: tables.reduce((total, name) => total + group.expected[name], 0),
            serializedBytes: tables.reduce((total, name) => total + group.archived[name].serializedBytes, 0),
            counts: group.expected
        };
    });
    const pilot = groups.find(group => group.snapshotId === '42');
    if (!pilot) throw new Error('Snapshot 42 is outside the archive-ready scope.');
    const limits = { groups: 25, records: 5000, serializedBytes: 16 * 1024 * 1024 };
    const fits = (batch, group) => batch.snapshotIds.length < limits.groups &&
        batch.records + group.records <= limits.records &&
        batch.serializedBytes + group.serializedBytes <= limits.serializedBytes;
    const batches = [];
    const oversized = [];
    let batch = { snapshotIds: [], records: 0, serializedBytes: 0 };
    for (const group of groups.filter(group => group !== pilot).sort((a, b) => a.snapshotId.length - b.snapshotId.length ||
        a.snapshotId.localeCompare(b.snapshotId))) {
        if (group.records > limits.records || group.serializedBytes > limits.serializedBytes) {
            oversized.push(group);
            continue;
        }
        if (!fits(batch, group)) {
            batches.push(batch);
            batch = { snapshotIds: [], records: 0, serializedBytes: 0 };
        }
        batch.snapshotIds.push(group.snapshotId);
        batch.records += group.records;
        batch.serializedBytes += group.serializedBytes;
    }
    if (batch.snapshotIds.length) batches.push(batch);
    if (pilot.records > limits.records || pilot.serializedBytes > limits.serializedBytes) throw new Error('Pilot exceeds batch limits.');
    return {
        companyId: plan.companyId, coverageHash: sha(serialized(plan)), archiveSha256: plan.archiveSha256,
        archiveHeldGroups: plan.groups.length - groups.length, groups, pilot, limits, batches, oversized,
        deletionAuthorized: false
    };
}

async function reconcileSnapshotCoverage(connection, plan, progress, restore = false, limit = Infinity, snapshotId, readyOnly = false) {
    validateCoverage(plan);
    const pilotPreflight = snapshotId !== undefined && !restore;
    const selected = plan.groups.filter(group => (!readyOnly || !group.holds.length) &&
        (snapshotId === undefined || group.snapshotId === snapshotId));
    if (!selected.length) throw new Error('The requested snapshot is outside the exact coverage plan.');
    const identity = await configureRead(connection, restore ? null : plan.source);
    if (restore && (!/^stackctrl_archive_restore_[a-z0-9]+$/.test(identity.schemaName) ||
        identity.serverUuid === plan.source.serverUuid)) throw new Error('A separate restored database is required.');
    await assertDefinitions(connection, plan.definitions);
    const coverageHash = sha(serialized(plan));
    const run = sha(serialized({ coverage: coverageHash, source: identity.serverUuid, schema: identity.schemaName, restore }));
    const previous = await progress.read();
    const current = new Map(previous.filter(event => event.run === run && ['verified','held','suspended'].includes(event.event))
        .map(event => [event.snapshotId, event.event]));
    const verified = new Set([...current].filter(([, status]) => status === 'verified').map(([id]) => id));
    const held = new Set([...current].filter(([, status]) => status === 'held').map(([id]) => id));
    let processed = 0;
    for (const group of selected) {
        if ((!pilotPreflight && (verified.has(group.snapshotId) || held.has(group.snapshotId))) || processed === limit) continue;
        // Archive count mismatches are explicit holds, so this run can verify other groups.
        if (tables.some(name => group.expected[name] !== group.archived[name].count)) continue;
        try {
            await connection.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
            const result = await verifyGroup(connection, plan, group);
            if (pilotPreflight) await checkSnapshotDependencies(connection, group.snapshotId);
            await connection.commit();
            await progress.record({ event: 'verified', run, coverageHash, restore, snapshotId: group.snapshotId, counts: result.counts,
                ...(pilotPreflight ? { relationalDependenciesChecked: true } : {}) });
            verified.add(group.snapshotId);
            held.delete(group.snapshotId);
            processed++;
        } catch (error) {
            let rollbackFailed = false;
            try { await connection.rollback(); } catch { rollbackFailed = true; }
            if (['SNAPSHOT_GROUP_MISMATCH', 'SNAPSHOT_DEPENDENCY_HELD'].includes(error.code) && !rollbackFailed) {
                await progress.record({ event: 'held', run, coverageHash, restore, snapshotId: group.snapshotId, reason: error.message });
                held.add(group.snapshotId);
                verified.delete(group.snapshotId);
                processed++;
                continue;
            }
            await progress.record({ event: 'suspended', run, coverageHash, restore, snapshotId: group.snapshotId,
                code: error.code || 'RECONCILIATION_BLOCKED', rollbackFailed }).catch(() => {});
            throw error;
        }
    }
    return { run, verified: selected.filter(group => verified.has(group.snapshotId)).length,
        held: selected.filter(group => held.has(group.snapshotId)).length, total: selected.length, processed, deletionAuthorized: false };
}

function prepareFirstSnapshotBatch(plan, liveProgress, restoreProgress, readerReview) {
    validateCoverage(plan);
    const coverageHash = sha(serialized(plan));
    const verifiedIds = (events, restore) => {
        const latest = new Map(events.filter(event => event.coverageHash === coverageHash && event.restore === restore &&
            ['verified','held','suspended'].includes(event.event)).map(event => [event.snapshotId, event]));
        return new Set([...latest.values()].filter(event => event.event === 'verified' &&
            (restore || event.relationalDependenciesChecked === true)).map(event => event.snapshotId));
    };
    const live = verifiedIds(liveProgress, false);
    const restored = verifiedIds(restoreProgress, true);
    if (readerReview?.coverageHash !== coverageHash || readerReview?.companyId !== 1 ||
        !Array.isArray(readerReview.clearedSnapshotIds) || !readerReview.powerBiOwner || !readerReview.liveLineageEvidence) {
        throw new Error('The external reader owner and live lineage review must explicitly clear the proposed snapshot IDs.');
    }
    const cleared = new Set(readerReview.clearedSnapshotIds);
    const candidates = plan.groups.filter(group => !group.holds.length && cleared.has(group.snapshotId) &&
        live.has(group.snapshotId) && restored.has(group.snapshotId)).map(group => ({
        snapshotId: group.snapshotId, counts: group.expected, archiveDigests: group.archived,
        serializedBytes: Object.values(group.archived).reduce((sum, table) => sum + table.serializedBytes, 0),
        totalRows: Object.values(group.expected).reduce((sum, count) => sum + count, 0)
    })).filter(group => group.totalRows <= 5000 && group.serializedBytes <= 16 * 1024 * 1024)
        .sort((a, b) => a.totalRows - b.totalRows || a.serializedBytes - b.serializedBytes);
    return { companyId: 1, coverageHash, archiveSha256: plan.archiveSha256, firstGroup: candidates[0] || null,
        completeLiveGroups: live.size, completeRestoreGroups: restored.size, deletionAuthorized: false };
}

async function restoreSnapshotGroup(directory, plan, id, openRestored) {
    validateCoverage(plan);
    const group = plan.groups.find(row => row.snapshotId === id);
    if (!group || group.holds.length || Object.values(group.expected).reduce((sum, count) => sum + count, 0) > 5000 ||
        Object.values(group.archived).reduce((sum, table) => sum + table.serializedBytes, 0) > 16 * 1024 * 1024) {
        throw new Error('A reviewed group within the restore drill budget is required.');
    }
    const collected = new Map(tables.map(table => [table, { acc: accumulator(), rows: [] }]));
    const archive = await verifiedArchiveTables(directory, tables, plan.archiveSha256, table => {
        const entry = collected.get(table.name);
        if (!entry) return undefined;
        const keyIndex = table.columns.findIndex(col => col.name === (table.name === roots ? 'ID' : 'SnapshotID'));
        return row => {
            if (row[keyIndex] !== id) return;
            add(entry.acc, row);
            if (entry.acc.count > group.expected[table.name] || entry.acc.bytes > group.archived[table.name].serializedBytes) {
                throw new Error('The archive group exceeds its reviewed row or byte count.');
            }
            entry.rows.push(row);
        };
    }, table => collected.get(table.name).acc.count === group.expected[table.name]);
    verifyFingerprint(archive, plan.archiveSha256);
    if (serialized(archive.manifest.source) !== serialized(plan.source)) throw new Error('Restore source identity differs from coverage.');
    if (plan.definitions.some(table => serialized(table.columns) !==
        serialized(archive.manifest.tables.find(entry => entry.name === table.name)?.columns))) {
        throw new Error('Restore archive table definitions differ from coverage.');
    }
    for (const [name, entry] of collected) {
        if (serialized(finish(entry.acc)) !== serialized(group.archived[name])) throw new Error('The archived group differs from coverage.');
    }
    const restored = await openRestored();
    let committing = false;
    try {
        const target = await configureRead(restored);
        if (!/^stackctrl_archive_restore_[a-z0-9]+$/.test(target.schemaName) || target.serverUuid === plan.source.serverUuid ||
            !/[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i.test(target.datadir)) {
            throw new Error('Restore drill requires a separate disposable local MySQL database.');
        }
        await assertDefinitions(restored, plan.definitions);
        const [[settings]] = await restored.query('SELECT @@SESSION.foreign_key_checks AS fk, @@SESSION.sql_mode AS mode');
        const [[triggers]] = await restored.query('SELECT EXISTS(SELECT 1 FROM information_schema.TRIGGERS ' +
            'WHERE EVENT_OBJECT_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN (?)) AS present', [tables]);
        if (Number(settings.fk) !== 1 || !/(^|,)STRICT_(ALL|TRANS)_TABLES(,|$)/.test(settings.mode) || triggers.present) {
            throw new Error('Restore drill requires strict SQL, enabled foreign keys and trigger-free target tables.');
        }
        await restored.query('SET SESSION transaction_read_only=OFF');
        await restored.beginTransaction();
        for (const name of [roots, statuses, metrics]) {
            const table = plan.definitions.find(definition => definition.name === name);
            const command = 'INSERT INTO ' + quote(name) + ' (' + table.columns.map(col => quote(col.name)).join(', ') +
                ') VALUES (' + table.columns.map(() => '?').join(', ') + ')';
            for (const row of collected.get(name).rows) {
                try {
                    const [result] = await restored.execute(command, restoreValues(table, row));
                    if (result.warningStatus) throw new Error('Restore insert returned a warning.');
                } catch (error) { if (error.code !== 'ER_DUP_ENTRY') throw error; }
            }
        }
        const verified = await verifyGroup(restored, plan, group);
        committing = true;
        await restored.commit();
        const coverageHash = sha(serialized(plan));
        const run = sha(serialized({ coverage: coverageHash, source: target.serverUuid, schema: target.schemaName, restore: true }));
        return { snapshotId: id, ...verified, archiveSha256: plan.archiveSha256,
            verification: { event: 'verified', run, coverageHash, restore: true, snapshotId: id, counts: verified.counts } };
    } catch (error) {
        if (!committing) await restored.rollback().catch(() => {});
        if (committing) throw new Error('Restore commit uncertain. Repeat on the same isolated target to check exact rows.', { cause: error });
        throw error;
    } finally { restored.destroy(); }
}

function dependencyHeld(message) {
    return Object.assign(new Error(message), { code: 'SNAPSHOT_DEPENDENCY_HELD' });
}

async function checkSnapshotDependencies(connection, id) {
    const payloadNames = new Set([...reportPayloadTables].map(name => name.toLowerCase()));
    const [inbound] = await connection.query(
        'SELECT TABLE_SCHEMA=DATABASE() AS sameSchema, TABLE_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME' +
        ' FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IN (?)', [tables]);
    const [[hazards]] = await connection.query('SELECT EXISTS(SELECT 1 FROM information_schema.TRIGGERS' +
        " WHERE EVENT_OBJECT_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN (?) AND EVENT_MANIPULATION='DELETE') AS triggers", [tables]);
    if (hazards.triggers || inbound.some(key => !key.sameSchema || key.REFERENCED_TABLE_NAME.toLowerCase() !== roots.toLowerCase() ||
        key.REFERENCED_COLUMN_NAME.toLowerCase() !== 'id' || !payloadNames.has(key.TABLE_NAME.toLowerCase()) ||
        !['snapshotid', 'enterprisesnapshotid'].includes(key.COLUMN_NAME.toLowerCase()))) {
        throw dependencyHeld('An unmapped inbound foreign key or DELETE trigger blocks this batch.');
    }
    const [knownColumns] = await connection.query(
        'SELECT c.TABLE_NAME, c.COLUMN_NAME, EXISTS(SELECT 1 FROM information_schema.STATISTICS i' +
        ' WHERE i.TABLE_SCHEMA=c.TABLE_SCHEMA AND i.TABLE_NAME=c.TABLE_NAME AND i.COLUMN_NAME=c.COLUMN_NAME AND i.SEQ_IN_INDEX=1) AS leadingIndex' +
        ' FROM information_schema.COLUMNS c WHERE c.TABLE_SCHEMA=DATABASE()' +
        " AND c.COLUMN_NAME IN ('SnapshotID','EnterpriseSnapshotID','CurrentSnapshotID','BaselineSnapshotID')");
    const known = new Set([...payloadNames, 'stackctrlintelligencehistoricalcomparisons', 'stackctrlintelligencecriticalevents']);
    const owned = new Set(tables.map(name => name.toLowerCase()));
    for (const row of knownColumns.filter(row => known.has(row.TABLE_NAME.toLowerCase()) && !owned.has(row.TABLE_NAME.toLowerCase()))) {
        const table = quote(row.TABLE_NAME);
        const column = quote(row.COLUMN_NAME);
        if (Number(row.leadingIndex)) {
            const [hits] = await connection.query('SELECT /*+ MAX_EXECUTION_TIME(2000) */ 1 FROM ' + table +
                ' WHERE ' + column + ' = CAST(? AS UNSIGNED) LIMIT 1', [id]);
            if (hits.length) throw dependencyHeld('A retained snapshot reference exists in ' + row.TABLE_NAME);
        } else {
            const [[check]] = await connection.query('SELECT /*+ MAX_EXECUTION_TIME(2000) */ COUNT(*) AS inspected,' +
                ' MAX(refs.snapshotRef = CAST(? AS UNSIGNED)) AS hit FROM (SELECT ' + column + ' AS snapshotRef FROM ' + table +
                ' FORCE INDEX (PRIMARY) ORDER BY ID LIMIT 16385) refs', [id]);
            if (Number(check.hit)) throw dependencyHeld('A retained snapshot reference exists in ' + row.TABLE_NAME);
            if (Number(check.inspected) >= 16385) throw dependencyHeld('The bounded reference check reached its limit in ' + row.TABLE_NAME);
        }
    }
    const [recent] = await connection.query('SELECT CAST(ID AS CHAR) AS id FROM ' + roots +
        ' WHERE CompanyID=1 ORDER BY ID DESC LIMIT 2');
    if (recent.some(row => row.id === id)) throw dependencyHeld('A latest snapshot is protected.');
    const [outside] = await connection.query('SELECT /*+ MAX_EXECUTION_TIME(2000) */ 1 FROM ' + statuses + ' s JOIN ' + metrics +
        ' m FORCE INDEX (idx_metric_source_status) ON m.SourceStatusID=s.ID WHERE s.SnapshotID=CAST(? AS UNSIGNED)' +
        ' AND (NOT (m.CompanyID <=> 1) OR NOT (m.SnapshotID <=> s.SnapshotID)) LIMIT 1', [id]);
    if (outside.length) throw dependencyHeld('A retained metric depends on a candidate source status.');
}

async function applyIsolatedSnapshotGroup(connection, restored, plan, approval, progress) {
    validateCoverage(plan);
    const batch = sha(serialized(approval));
    const group = plan.groups.find(row => row.snapshotId === approval?.snapshotId);
    if (!group || group.holds.length || approval.coverageHash !== sha(serialized(plan)) ||
        approval.attestation !== 'APPROVE EXACT ISOLATED COMPANY 1 SNAPSHOT GROUP' ||
        Object.values(group.expected).reduce((sum, count) => sum + count, 0) > 5000 ||
        Object.values(group.archived).reduce((sum, table) => sum + table.serializedBytes, 0) > 16 * 1024 * 1024) {
        throw new Error('Exact approved group or isolated batch budget validation failed.');
    }
    const source = await configureRead(connection, plan.source);
    const target = await configureRead(restored);
    const isolated = row => /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i.test(row.datadir);
    if (!isolated(source) || !isolated(target) || !/^stackctrl_test_[a-f0-9]+$/.test(source.schemaName) ||
        !/^stackctrl_archive_restore_[a-f0-9]+$/.test(target.schemaName) || source.serverUuid === target.serverUuid) {
        throw new Error('Snapshot apply is restricted to separate disposable MySQL databases.');
    }
    await assertDefinitions(connection, plan.definitions);
    await assertDefinitions(restored, plan.definitions);
    await verifyGroup(restored, plan, group);
    const journal = await progress.read();
    const coverageHash = approval.coverageHash;
    const priorIntent = journal.some(event => event.event === 'intent' && event.batch === batch && event.coverageHash === coverageHash);
    let committing = false;
    try {
        await connection.query('SET SESSION transaction_read_only = OFF');
        await connection.beginTransaction();
        const verified = await verifyGroup(connection, plan, group, true, priorIntent);
        if (verified.absent) {
            await connection.rollback();
            await progress.record({ event: 'reconciled_absent', batch, coverageHash, snapshotId: group.snapshotId });
            return { absent: true };
        }
        await checkSnapshotDependencies(connection, group.snapshotId);
        await progress.record({ event: 'intent', batch, coverageHash, snapshotId: group.snapshotId });
        for (const table of [metrics, statuses, roots]) {
            const [result] = await connection.query('DELETE FROM ' + quote(table) + ' WHERE CompanyID=1 AND ' +
                (table === roots ? 'ID' : 'SnapshotID') + ' = CAST(? AS UNSIGNED)', [group.snapshotId]);
            if (result.affectedRows !== group.expected[table]) throw new Error('Deletion row count differs from approval.');
        }
        committing = true;
        await connection.commit();
        await progress.record({ event: 'committed', batch, coverageHash, snapshotId: group.snapshotId, counts: verified.counts });
        return { counts: verified.counts };
    } catch (error) {
        if (!committing) await connection.rollback().catch(() => {});
        await progress.record({ event: 'suspended', batch, coverageHash, snapshotId: group.snapshotId, code: error.code || 'CLEANUP_BLOCKED' }).catch(() => {});
        if (committing) throw new Error('Commit or progress persistence uncertain. Reconcile the exact group before resuming.', { cause: error });
        throw error;
    } finally {
        connection.destroy();
    }
}

module.exports = { buildSnapshotCoverage, planSnapshotMaintenance, reconcileSnapshotCoverage, prepareFirstSnapshotBatch, restoreSnapshotGroup, applyIsolatedSnapshotGroup,
    sha, serialized, validateCoverage, configureRead, assertDefinitions, verifyGroup, reportPayloadTables, extractRefs, lineagePattern };
