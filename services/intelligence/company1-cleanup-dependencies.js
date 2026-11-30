const { createHash } = require('node:crypto');
const { readFile } = require('node:fs/promises');
const { join } = require('node:path');
const { quote, validKey, rowQuery } = require('./company-archive-catalog');
const { reportPayloadTables, extractRefs, lineagePattern, serialized } = require('./snapshot-cleanup-verification');

const roots = 'StackCTRLTenantEvidenceSnapshots';
const metrics = 'StackCTRLIntelligenceMetrics';
const statuses = 'StackCTRLIntelligenceSourceStatus';
const schedule = 'StackCTRLIntelligenceScheduleRuns';
const owned = [metrics, statuses, roots];
const history = 'StackCTRLIntelligenceHistoricalComparisons';
const cleanupTables = [...reportPayloadTables, history].sort();
const forbiddenTables = ['StackCTRLIntelligenceCriticalEvents', 'StackCTRLIntelligencePayloadChunks'];
const fields = (table, predicate) => table.columns.filter(predicate).map(column => column.name);
const payloadFields = table => fields(table, column => column.type === 'json' || /^(payload|metadata)$/i.test(column.name));
const referenceFields = table => fields(table, column => /snapshotids?$/i.test(column.name) &&
    (column.type.endsWith('int') || /^(var)?char$/.test(column.type)));
const columnsIn = (table, names) => names.filter(name => table.columns.some(column => column.name === name));
const canonicalTables = new Map([...cleanupTables, ...forbiddenTables].map(name => [name.toLowerCase(), name]));
const canonicalTable = name => canonicalTables.get(name.toLowerCase()) || name;

async function readCleanupCatalog(db, { requireBase = true } = {}) {
    const [columns] = await db.query(`SELECT c.TABLE_NAME AS tableName, c.COLUMN_NAME AS name,
        c.DATA_TYPE AS type, t.ENGINE AS engine, c.COLUMN_KEY AS columnKey
        FROM information_schema.COLUMNS c JOIN information_schema.TABLES t USING (TABLE_SCHEMA,TABLE_NAME)
        WHERE c.TABLE_SCHEMA=DATABASE() AND c.TABLE_NAME IN (?) AND t.TABLE_TYPE='BASE TABLE'
        ORDER BY c.TABLE_NAME,c.ORDINAL_POSITION`, [[...cleanupTables, ...forbiddenTables]]);
    if (columns.some(column => forbiddenTables.includes(canonicalTable(column.tableName)))) {
        throw new Error('A new chunk or critical-event dependency requires explicit review.');
    }
    const catalog = cleanupTables.flatMap(name => {
        const found = columns.filter(column => canonicalTable(column.tableName) === name);
        if (!found.length) {
            if (requireBase) throw new Error('Cleanup table cannot be inspected: ' + name);
            return [];
        }
        if (found.some(column => column.engine !== 'InnoDB') ||
            !found.some(column => column.name === 'ID' && column.columnKey === 'PRI' && column.type.endsWith('int')) ||
            !found.some(column => column.name === 'CompanyID' && column.type.endsWith('int'))) {
            throw new Error('Cleanup table is missing its InnoDB tenant/key shape: ' + name);
        }
        return [{ name, columns: found.map(({ name, type }) => ({ name, type })) }];
    });
    const [index] = await db.query(`SELECT TABLE_NAME AS tableName, COUNT(*) AS columnsInKey
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND INDEX_NAME='PRIMARY'
        AND TABLE_NAME IN (?) GROUP BY TABLE_NAME`, [catalog.map(table => table.name)]);
    if (index.length !== catalog.length || index.some(key => Number(key.columnsInKey) !== 1)) {
        throw new Error('Cleanup tables require a single ID primary key.');
    }
    const guarded = catalog.map(table => table.name);
    const [foreignKeys] = await db.query(`SELECT k.TABLE_SCHEMA AS childSchema, k.TABLE_NAME AS child,
        k.COLUMN_NAME AS childColumn, k.REFERENCED_TABLE_NAME AS parent, k.REFERENCED_COLUMN_NAME AS parentColumn,
        (k.TABLE_SCHEMA=DATABASE()) AS sameSchema, r.DELETE_RULE AS del, r.UPDATE_RULE AS upd
        FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
        ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME AND r.TABLE_NAME=k.TABLE_NAME
        WHERE (k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME IN (?))
        OR (k.REFERENCED_TABLE_SCHEMA=DATABASE() AND k.REFERENCED_TABLE_NAME IN (?))
        ORDER BY k.TABLE_SCHEMA,k.TABLE_NAME,k.CONSTRAINT_NAME,k.ORDINAL_POSITION`, [guarded, owned]);
    for (const fk of foreignKeys) {
        fk.child = canonicalTable(fk.child);
        fk.parent = canonicalTable(fk.parent);
        if (guarded.includes(fk.child) && Number(fk.sameSchema) && (
            fk.del === 'CASCADE' || fk.upd === 'CASCADE' ||
            ([fk.del, fk.upd].includes('SET NULL') && (owned.includes(fk.child) ||
                /snapshot|sourcestatus|company/i.test(fk.childColumn)))
        )) throw new Error('A cascade affects a retained cleanup dependency: ' + fk.child + '.' + fk.childColumn);
        if (owned.includes(fk.parent) && !(Number(fk.sameSchema) && fk.parentColumn === 'ID' &&
            ((fk.parent === roots && catalog.some(table => table.name === fk.child && referenceFields(table).includes(fk.childColumn))) ||
                (fk.parent === statuses && fk.child === metrics && fk.childColumn === 'SourceStatusID')))) {
            throw new Error('Unexpected inbound cleanup dependency: ' + fk.child + '.' + fk.childColumn);
        }
    }
    return { catalog, foreignKeys };
}

async function baselineEligibility(db, plan, { manualAbsent }) {
    const file = await readFile(join(__dirname, '../../sql/stackctrl-company1-candidate-keys.sql'), 'utf8');
    const withOffset = file.indexOf('\nWITH\n');
    if (withOffset === -1 || plan.cutoff !== '2026-10-23 00:00:00') throw new Error('No reviewed fallback/dependency policy fits this coverage.');
    await db.query('SET @cutoff=CAST(? AS DATETIME)', [plan.cutoff]);
    const query = file.slice(withOffset).replaceAll('consultation_db.', '');
    const cohort = 'historical_count <> 3438 OR comparison_cleared <> 3092';
    if (!Number.isSafeInteger(manualAbsent) || manualAbsent < 1 || manualAbsent > 2336 ||
        query.split(cohort).length !== 2) throw new Error('Invalid manual cleanup cohort.');
    const [rows] = await db.query(query.replace(cohort,
        'historical_count <> ' + (3438 - manualAbsent) + ' OR comparison_cleared <> ' + (3092 - manualAbsent)));
    if (rows.some(row => row.ExportStatus !== 'ready' || row.ReviewGates ||
        !validKey('ID', row.SnapshotID) || Number(row.TotalCandidateGroups) !== rows.length)) {
        throw new Error('The protected snapshot, dependency or schema rule has changed.');
    }
    return new Map(rows.map(row => [row.SnapshotID, [Number(row.MetricRows), Number(row.SourceStatusRows)]]));
}

function scanDocument(raw, hold) {
    if (typeof raw !== 'string' || !/^[\[{]/.test(raw.trimStart())) return;
    try {
        extractRefs(JSON.parse(raw), hold);
    } catch {
        throw new Error('Retained payload lineage is unreadable or ambiguous.');
    }
}

async function scanRetainedLineage(db, catalog, plan, candidates, progress, sqlFingerprint) {
    const held = new Set();
    const changed = new Set();
    let inspectedBytes = 0;
    let inspectedRows = 0;
    const record = (target, owner) => {
        if (!candidates.has(target) || target === owner) return;
        // A candidate can itself be held at apply time. Preserve its
        // dependencies just as we preserve dependencies of retained rows.
        held.add(target);
    };
    for (const table of catalog) {
        const json = payloadFields(table);
        const refs = referenceFields(table);
        const own = table.name === roots ? 'ID' : 'SnapshotID';
        const definition = plan.definitions.find(item => item.name === table.name);
        const digests = new Map();
        const extra = columnsIn(table, [own, ...refs, ...(table.name === metrics ? ['MetricName', 'TextValue', 'NumericValue'] : [])]);
        if (!json.length && !extra.length) continue;
        const requested = [...new Set(['ID', 'CompanyID', ...extra, ...json])];
        const projection = requested.map(col => col === 'ID' || col === 'CompanyID' || extra.includes(col)
            ? 'CAST(' + quote(col) + ' AS CHAR) AS ' + quote(col)
            : 'CAST(' + quote(col) + ' AS CHAR CHARACTER SET utf8mb4) AS ' + quote(col)).join(',');
        const sizes = [...new Set([...json, ...extra.filter(name => ['TextValue', 'NumericValue'].includes(name)),
            ...(definition?.columns || []).filter(col => /text|char|binary|blob/.test(col.type)).map(col => col.name)])];
        const bytes = sizes.map(col => 'COALESCE(OCTET_LENGTH(' + quote(col) + '),0)').join('+') || '0';
        const name = quote(table.name);
        const inspect = row => {
            const owner = definition && row.CompanyID === '1' ? row[own] : null;
            const hold = ref => record(ref, owner);
            for (const field of refs) hold(row[field]);
            for (const field of json) scanDocument(row[field], hold);
            if (table.name === metrics && lineagePattern.test(String(row.MetricName).replaceAll('_', ''))) {
                for (const value of [row.TextValue, row.NumericValue, row.JsonValue]) {
                    hold(String(value).replace(/\.0+$/, '').replace(/^"(\d+)"$/, '$1'));
                }
            }
        };
        let last = '0';
        let tableRows = 0;
        while (true) {
            const ownerProjection = definition ? 'CAST(' + quote(own) + ' AS CHAR) AS owner, CAST(CompanyID AS CHAR) AS company, ' : '';
            const [keys] = await db.query('SELECT /*+ MAX_EXECUTION_TIME(5000) */ CAST(ID AS CHAR) AS rowId, ' + ownerProjection + '(' +
                bytes + ') AS payloadBytes FROM ' + name + ' FORCE INDEX (PRIMARY) WHERE ID>CAST(? AS UNSIGNED)' +
                ' ORDER BY ID LIMIT 256', [last]);
            if (!keys.length) break;
            last = keys.at(-1).rowId;
            const batches = [];
            let entries = [], packed = 0;
            for (const row of keys) {
                const size = Number(row.payloadBytes);
                inspectedBytes += size;
                if (++inspectedRows > 5000000 || inspectedBytes > 24 * 1024 ** 3 || size > 31 * 1024 ** 2) {
                    throw new Error('Retained lineage scan reached its row or byte budget.');
                }
                if (entries.length && packed + size > 8 * 1024 ** 2) {
                    batches.push(entries);
                    entries = [];
                    packed = 0;
                }
                entries.push(row);
                packed += size;
            }
            if (entries.length) batches.push(entries);
            for (const page of batches) {
                const toHash = new Set(page.filter(row => definition && row.company === '1' && candidates.has(row.owner)).map(row => row.rowId));
                const ids = page.map(row => row.rowId);
                const sql = (fields, keys) => 'SELECT /*+ MAX_EXECUTION_TIME(6000) */ ' + fields + ' FROM ' + name +
                    ' FORCE INDEX (PRIMARY) WHERE ID IN (' + keys.map(() => 'CAST(? AS UNSIGNED)').join(',') + ')';
                const inspectIds = ids.filter(id => !toHash.has(id));
                if (inspectIds.length) {
                    const [rows] = await db.query(sql(projection, inspectIds), inspectIds);
                    if (rows.length !== inspectIds.length) throw new Error('Retained lineage row changed during the fenced scan.');
                    for (const row of rows) inspect(row);
                }
                if (toHash.size) {
                    const names = definition.columns.map(col => col.name);
                    const fields = names.map(quote).join(',');
                    const selection = fields + (sqlFingerprint ? ',' + sqlFingerprint.expression(definition) : '');
                    const [rows] = await db.query(rowQuery(definition, sql(selection, [...toHash]), [...toHash]));
                    const byId = new Map(rows.map(row => [row[names.indexOf('ID')], row]));
                    for (const entry of page.filter(row => toHash.has(row.rowId))) {
                        const raw = byId.get(entry.rowId);
                        if (!raw) throw new Error('Candidate row changed during the fenced scan.');
                        if (sqlFingerprint) sqlFingerprint.add(table.name, entry.owner, raw.pop());
                        const body = serialized(raw);
                        if (!digests.has(entry.owner)) digests.set(entry.owner, { count: 0, serializedBytes: 0, hash: createHash('sha256') });
                        const digest = digests.get(entry.owner);
                        digest.count++;
                        digest.serializedBytes += Buffer.byteLength(body);
                        digest.hash.update(body);
                        inspect(Object.fromEntries(names.map((name, i) => [name, raw[i]])));
                    }
                }
            }
            tableRows += keys.length;
        }
        if (definition) for (const group of plan.groups.filter(row => candidates.has(row.snapshotId))) {
            const digest = digests.get(group.snapshotId) || { count: 0, serializedBytes: 0, hash: createHash('sha256') };
            const current = { count: digest.count, serializedBytes: digest.serializedBytes, sha256: digest.hash.digest('hex') };
            if (serialized(current) !== serialized(group.archived[table.name])) changed.add(group.snapshotId);
        }
        progress({ event: 'lineage_table_checked', table: table.name, rows: tableRows, totalBytes: inspectedBytes });
    }
    return { held, changed };
}

module.exports = { roots, metrics, statuses, schedule, owned, cleanupTables, readCleanupCatalog, baselineEligibility, scanRetainedLineage };
