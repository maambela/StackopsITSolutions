const { connectionUnusable } = require('./sql-payload-diagnostics');
const { claimKey } = require('./graph-collection-ownership');
const { matchesNetworkObservation } = require('./network-evidence-reference');
const companyId = 1;
const maxBatch = 25;
const table = 'StackCTRLNetworkEvidenceSnapshots';
const childTable = 'StackCTRLNetworkEvidence';
const timeLimit = '/*+ MAX_EXECUTION_TIME(3000) */';
const emptyFailure = "IsComplete = 0 AND CollectionStatus = 'failed' AND EvidenceRecordCount = 0 " +
    "AND ExpectedRecordCount = 0 AND EvidenceSha256 IS NULL " +
    "AND COALESCE(JSON_CONTAINS_PATH(SourceAuditJson, 'one', '$.recordSourceSnapshotId'), 0) = 0";
const headerBytes = [
    'ServiceCoverageJson', 'AccessActivityJson', 'DashboardMetricsJson', 'SourceAuditJson'
].map(column => 'COALESCE(JSON_STORAGE_SIZE(' + column + '), 0)').concat([
    'COALESCE(OCTET_LENGTH(IncompleteReason), 0)', 'COALESCE(OCTET_LENGTH(ErrorMessage), 0)'
]).join(' + ');

const largeTableSamples = [
    ['StackCTRLTenantEvidenceSnapshots', 'CreatedAt', ['ContextJson', 'EvidenceJson', 'MetricsJson', 'SourceFreshnessJson']],
    ['SunbirdReports', 'CreatedAt', ['Payload']],
    ['StackCTRLIntelligenceScheduleRuns', 'StartedAt', ['CollectionSummaryJson', 'HistoricalContextJson']]
];

function cutoffDate(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) throw new Error('Use an explicit UTC cutoff date YYYY-MM-DD.');
    const date = new Date(value + 'T00:00:00.000Z');
    if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value || date >= new Date()) {
        throw new Error('Use a valid UTC cutoff date in the past.');
    }
    return value;
}

async function dependencyIds(database, ids) {
    if (!ids.length) return new Set();
    const [children] = await database.query(
        "SELECT " + timeLimit + " DISTINCT SnapshotID AS ID FROM " + childTable + " WHERE SnapshotID IN (?)", [ids]
    );
    // Company 1's supported writer can only reference complete snapshots.
    // Also protect a pre-existing malformed reference to a failed header.
    const [references] = await database.query(
        "SELECT " + timeLimit + " DISTINCT JSON_UNQUOTE(JSON_EXTRACT(SourceAuditJson, '$.recordSourceSnapshotId')) AS ID " +
        "FROM " + table + " WHERE CompanyID = ? " +
        "AND JSON_UNQUOTE(JSON_EXTRACT(SourceAuditJson, '$.recordSourceSnapshotId')) IN (?)",
        [companyId, ids.map(String)]
    );
    return new Set([...children, ...references].map(row => Number(row.ID)));
}

async function listLargeSamples(database, before) {
    const samples = {};
    for (const [name, dateColumn, payloadColumns] of largeTableSamples) {
        const keep = name === 'StackCTRLIntelligenceScheduleRuns'
            ? " AND RunType NOT IN ('graph_collection_claim', 'manual_execution_claim')" : '';
        const lengths = payloadColumns.map(column => "COALESCE(OCTET_LENGTH(rowdata." + column + "), 0) AS " + column + "Bytes");
        const [rows] = await database.query(
            "SELECT " + timeLimit + " rowdata.ID, rowdata." + dateColumn + " AS ObservedAt, " + lengths.join(', ') +
            " FROM (SELECT ID FROM " + name + " WHERE CompanyID = ? AND " + dateColumn + " < ?" + keep +
            " ORDER BY ID DESC LIMIT 5) candidate JOIN " + name + " rowdata ON rowdata.ID = candidate.ID ORDER BY rowdata.ID DESC",
            [companyId, before]
        );
        samples[name] = { status: 'protected_pending_dependency_review', rows };
    }
    return samples;
}

async function planCompany1Retention(database, { before, afterId = 0 } = {}) {
    before = cutoffDate(before);
    if (!Number.isSafeInteger(afterId) || afterId < 0) throw new Error('Invalid plan cursor.');
    const [headers] = await database.query(
        "SELECT " + timeLimit + " ID, CollectedAt, " + headerBytes + " AS LogicalPayloadBytes FROM " + table +
        " WHERE CompanyID = ? AND ID > ? AND CollectedAt < ? AND " + emptyFailure +
        " ORDER BY ID LIMIT " + maxBatch, [companyId, afterId, before]
    );
    const safeIds = headers.map(row => Number(row.ID)).filter(Number.isSafeInteger);
    if (safeIds.length !== headers.length) throw new Error('A snapshot ID is outside the supported integer range.');
    const protectedIds = await dependencyIds(database, safeIds);
    const rows = headers.map(row => ({ ...row, status: protectedIds.has(Number(row.ID)) ? 'protected_dependency' : 'eligible' }));
    const eligible = rows.filter(row => row.status === 'eligible');
    return {
        dryRun: true,
        approval: { version: 1, companyId, before, snapshotIds: eligible.map(row => Number(row.ID)) },
        nextAfterId: headers.length === maxBatch ? safeIds.at(-1) : null,
        eligibleLogicalPayloadBytes: eligible.reduce((sum, row) => sum + Number(row.LogicalPayloadBytes), 0),
        rows,
        largeTableSamples: await listLargeSamples(database, before)
    };
}

async function assertDeleteSchema(database) {
    const [[engine]] = await database.query(
        "SELECT ENGINE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", [table]
    );
    if (engine?.ENGINE !== 'InnoDB') throw new Error('Expected InnoDB snapshot table. Cleanup blocked.');
    const [foreignKeys] = await database.query(
        "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, REFERENCED_COLUMN_NAME FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE " +
        "WHERE REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = ?", [table]
    );
    const [[current]] = await database.query('SELECT DATABASE() AS DatabaseName');
    if (foreignKeys.length !== 1 || foreignKeys.some(key => key.TABLE_SCHEMA !== current.DatabaseName ||
        key.TABLE_NAME.toLowerCase() !== childTable.toLowerCase() ||
        key.COLUMN_NAME !== 'SnapshotID' || key.REFERENCED_COLUMN_NAME !== 'ID')) {
        throw new Error('Expected Network Evidence foreign key metadata is missing or another dependency exists. Cleanup blocked.');
    }
    const [[triggers]] = await database.query(
        "SELECT COUNT(*) AS DeleteTriggers FROM INFORMATION_SCHEMA.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = DATABASE() " +
        "AND EVENT_OBJECT_TABLE = ? AND EVENT_MANIPULATION = 'DELETE'", [table]
    );
    if (Number(triggers.DeleteTriggers)) throw new Error('Unexpected DELETE trigger. Cleanup blocked.');
}

async function applyCompany1Retention(pool, approval) {
    const ids = approval?.snapshotIds;
    if (approval?.version !== 1 || approval.companyId !== companyId || !Array.isArray(ids) ||
        !ids.length || ids.length > maxBatch || ids.some(id => !Number.isSafeInteger(id) || id <= 0) ||
        new Set(ids).size !== ids.length) throw new Error('Supply a reviewed Company 1 batch from a dry run.');
    const before = cutoffDate(approval.before);
    const connection = await pool.getConnection();
    let reusable = true;
    let committing = false;
    try {
        await connection.beginTransaction();
        const condition = 'ID IN (?) AND CompanyID = ? AND CollectedAt < ? AND ' + emptyFailure;
        const params = [ids, companyId, before];
        const [locked] = await connection.query('SELECT ID FROM ' + table + ' WHERE ' + condition + ' FOR UPDATE NOWAIT', params);
        if (locked.length !== ids.length) throw new Error('The approved batch changed. Generate a new dry run.');
        await assertDeleteSchema(connection);
        if ((await dependencyIds(connection, ids)).size) throw new Error('An approved row has evidence or a reference. Cleanup blocked.');
        const [deleted] = await connection.query('DELETE FROM ' + table + ' WHERE ' + condition, params);
        if (deleted.affectedRows !== ids.length) throw new Error('Cleanup count mismatch.');
        committing = true;
        await connection.commit();
        return { companyId, deletedHeaders: deleted.affectedRows, snapshotIds: ids };
    } catch (error) {
        const lost = connectionUnusable(connection, error);
        reusable = !committing && !lost;
        if (!lost) {
            try { await connection.rollback(); } catch { reusable = false; }
        }
        if (committing) throw Object.assign(new Error('Cleanup commit could not be verified. Reconcile these IDs before retrying.'), { cause: error });
        throw error;
    } finally {
        if (reusable) connection.release();
        else connection.destroy();
    }
}

const historyQuery = '/* network_history_retention */';
const networkSource = 'cloudflare_network_security';
const reportTable = 'StackCTRLIntelligenceSourceStatus';
const completeStatuses = new Set(['complete', 'completed_with_warnings']);
const headerPageSize = 256;
const evidencePageSize = 2048;
const maxInventoryRows = 65536;
const maxEvidenceRows = 100000;
const referencePath = "'$.recordSourceSnapshotId'";
const scopePath = "'$.accountScope'";
const timestamp = "DATE_FORMAT(CollectedAt, '%Y-%m-%d %H:%i:%s.%f')";
const identityColumns = `CAST(ID AS CHAR) AS id, CAST(CompanyID AS CHAR) AS company, TenantKey AS tenant,
    ${timestamp} AS collectedAt, IsComplete AS complete, CollectionStatus AS status,
    CASE WHEN JSON_TYPE(JSON_EXTRACT(SourceAuditJson, ${scopePath}))='STRING'
        THEN LEFT(JSON_UNQUOTE(JSON_EXTRACT(SourceAuditJson, ${scopePath})),65) END AS account,
    COALESCE(JSON_CONTAINS_PATH(SourceAuditJson,'one',${referencePath}),0) AS hasReference,
    LEFT(JSON_UNQUOTE(JSON_EXTRACT(SourceAuditJson, ${referencePath})),21) AS reference,
    JSON_TYPE(JSON_EXTRACT(SourceAuditJson, ${referencePath})) AS referenceType`;
const observationScope = row => JSON.stringify([row.company, row.tenant, row.account]);
const validAccount = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
const completeObservation = row => Number(row.complete) === 1 && completeStatuses.has(row.status);
const compareIds = (a, b) => a.length - b.length || (a === b ? 0 : a < b ? -1 : 1);
const validId = id => typeof id === 'string' && /^[1-9][0-9]{0,19}$/.test(id) && id.trim() === id &&
    compareIds(id, '18446744073709551615') <= 0;
const newer = (a, b) => !b || a.collectedAt > b.collectedAt ||
    (a.collectedAt === b.collectedAt && compareIds(a.id, b.id) > 0);

function reviewHolds(value, company, before) {
    if (value === undefined) return null;
    if (value?.companyId !== company || value.before !== before || value.reportsReviewed !== true ||
        value.externalConsumersReviewed !== true || typeof value.evidence !== 'string' || !value.evidence.trim() ||
        !Array.isArray(value.protectedSnapshotIds) || value.protectedSnapshotIds.length > maxInventoryRows ||
        value.protectedSnapshotIds.some(id => !validId(id)) || new Set(value.protectedSnapshotIds).size !== value.protectedSnapshotIds.length) {
        throw new Error('Supply an exact company/cutoff consumer review with evidence and protected snapshot IDs as strings.');
    }
    return new Set(value.protectedSnapshotIds);
}

async function hasActiveNetworkClaim(db, company) {
    const [rows] = await db.query(`SELECT ${timeLimit} ${historyQuery}
        CASE WHEN JSON_TYPE(JSON_EXTRACT(CollectionSummaryJson,'$.expiresAt')) IN ('INTEGER','DOUBLE','DECIMAL')
            THEN JSON_EXTRACT(CollectionSummaryJson,'$.expiresAt') + 0 > UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000
            ELSE NULL END AS active, CompanyID AS company, RunType AS kind, ScheduleKey AS source
        FROM StackCTRLIntelligenceScheduleRuns WHERE DeduplicationKey=? LIMIT 2`,
    [claimKey(company, 'cloudflare-network', networkSource)]);
    if (!rows.length) return false;
    const [claim] = rows;
    return rows.length !== 1 || Number(claim.company) !== company || claim.kind !== 'graph_collection_claim' ||
        claim.source !== networkSource || claim.active === null || Number(claim.active) === 1;
}

async function scanInventory(database, name, projection, visit) {
    let after = '0', scanned = 0;
    while (scanned < maxInventoryRows) {
        const [page] = await database.query(`SELECT ${timeLimit} ${historyQuery} ${projection}
            FROM ${name} inventory FORCE INDEX (PRIMARY) WHERE inventory.ID>CAST(? AS UNSIGNED)
            ORDER BY inventory.ID LIMIT ${headerPageSize}`, [after]);
        for (const row of page) visit(row);
        scanned += page.length;
        if (page.length < headerPageSize) return { scanned, complete: true };
        after = page.at(-1).id;
    }
    const [more] = await database.query(`SELECT ${timeLimit} ${historyQuery} ID FROM ${name} FORCE INDEX (PRIMARY)
        WHERE ID>CAST(? AS UNSIGNED) ORDER BY ID LIMIT 1`, [after]);
    return { scanned, complete: !more.length };
}

async function classifyHistory(database, candidates, company, reviewedIds) {
    const ids = new Map(candidates.map(row => [row.id, { ...row, protections: new Set() }]));
    const protect = (id, reason) => ids.get(id)?.protections.add(reason);
    const protectPage = reason => { for (const id of ids.keys()) protect(id, reason); };
    const scopedLatest = new Map(candidates.filter(row => validAccount(row.account)).map(row => [observationScope(row), null]));
    const sources = new Map(candidates.filter(row => validId(row.reference)).map(row => [row.reference, null]));
    let latest, ambiguousReference = false;
    const headerInventory = await scanInventory(database, table, identityColumns + ', EvidenceRecordCount, EvidenceSha256', row => {
        if (Number(row.hasReference)) {
            if (validId(row.reference)) protect(row.reference, 'referenced_physical_source');
            else ambiguousReference = true;
        }
        if (sources.has(row.id)) sources.set(row.id, row);
        if (row.company !== String(company) || !completeObservation(row)) return;
        if (newer(row, latest)) latest = row;
        const key = observationScope(row);
        if (scopedLatest.has(key) && newer(row, scopedLatest.get(key))) scopedLatest.set(key, row);
    });
    if (!headerInventory.complete || ambiguousReference) protectPage('network_reference_inventory_incomplete');
    if (latest) protect(latest.id, 'latest_complete_for_company');
    for (const row of scopedLatest.values()) if (row) protect(row.id, 'latest_complete_for_scope');

    const [[knownReports]] = await database.query(`SELECT ${historyQuery} COUNT(*) AS n FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME IN ('ID','SourceKey','RawReferenceJson')`, [reportTable]);
    const reportInventory = Number(knownReports.n) === 3 ? await scanInventory(database, reportTable,
        `CAST(ID AS CHAR) AS id, SourceKey AS source,
        LEFT(JSON_UNQUOTE(JSON_EXTRACT(RawReferenceJson,'$.table')),128) AS referenceTable,
        JSON_CONTAINS_PATH(RawReferenceJson,'one','$."$stackctrlPayload"') AS chunked,
        LEFT(JSON_UNQUOTE(JSON_EXTRACT(RawReferenceJson,'$.recordId')),21) AS networkId`, row => {
        if (row.source === networkSource && Number(row.chunked)) protectPage('report_reference_inventory_incomplete');
        if (/\bstackctrlnetworkevidencesnapshots\b/i.test(row.referenceTable || '')) {
            if (validId(row.networkId)) protect(row.networkId, 'stored_report_reference');
            // A null recordId is the documented unavailable-evidence shape.
            else if (row.networkId !== null && row.networkId !== 'null') protectPage('report_reference_inventory_incomplete');
        }
    }) : { scanned: 0, complete: false };
    if (!reportInventory.complete) protectPage('report_reference_inventory_incomplete');

    const [foreignKeys] = await database.query(`SELECT ${historyQuery} TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME,
        REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME, DATABASE() AS CurrentSchema FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE
        WHERE REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IN (?)`, [[table, childTable]]);
    if (foreignKeys.length !== 1 || foreignKeys.some(row => row.TABLE_SCHEMA !== row.CurrentSchema ||
        row.TABLE_NAME.toLowerCase() !== childTable.toLowerCase() || row.COLUMN_NAME !== 'SnapshotID' ||
        row.REFERENCED_TABLE_NAME.toLowerCase() !== table.toLowerCase() || row.REFERENCED_COLUMN_NAME !== 'ID')) {
        protectPage('unreviewed_foreign_key');
    }
    const [[trigger]] = await database.query(`SELECT ${historyQuery} COUNT(*) AS n FROM INFORMATION_SCHEMA.TRIGGERS
        WHERE EVENT_OBJECT_SCHEMA=DATABASE() AND EVENT_MANIPULATION='DELETE' AND EVENT_OBJECT_TABLE IN (?)`, [[table, childTable]]);
    if (Number(trigger.n)) protectPage('unreviewed_delete_trigger');
    for (const row of ids.values()) {
        if (!completeObservation(row)) row.protections.add('unconfirmed_collection_status');
        if (!validAccount(row.account)) row.protections.add('unknown_account_scope');
        if (reviewedIds?.has(row.id)) row.protections.add('reviewed_consumer_hold');
        if (!Number(row.hasReference)) continue;
        const source = sources.get(row.reference);
        if (!source || row.referenceType !== 'INTEGER' || compareIds(row.reference, row.id) >= 0 ||
            Number(source.hasReference) || !matchesNetworkObservation({
                CompanyID: source.company, TenantKey: source.tenant, IsComplete: source.complete, CollectionStatus: source.status,
                EvidenceRecordCount: source.EvidenceRecordCount, EvidenceSha256: source.EvidenceSha256,
                SourceAuditJson: { accountScope: source.account }
            }, { companyId: company, tenantKey: row.tenant, accountScope: row.account,
                evidenceHash: row.EvidenceSha256, recordCount: Number(row.EvidenceRecordCount) })) {
            row.protections.add('unverified_reference');
        }
    }
    return { rows: [...ids.values()], headerInventory, reportInventory };
}

const evidenceBytes = ['JSON_STORAGE_SIZE(ProcessedEvidenceJson)', 'OCTET_LENGTH(EvidenceKind)', 'OCTET_LENGTH(SourceID)',
    'OCTET_LENGTH(Name)', 'OCTET_LENGTH(Status)'].map(part => 'COALESCE(' + part + ',0)').join(' + ');

async function measureHistoryRows(database, rows) {
    let scanned = 0;
    for (const row of rows) {
        if (row.protections.size) continue;
        let last = '0', children = 0, bytes = 0, wrongScope = 0, finished = false;
        while (scanned < maxEvidenceRows) {
            const limit = Math.min(evidencePageSize, maxEvidenceRows - scanned);
            const [[batch]] = await database.query(`SELECT ${timeLimit} ${historyQuery}
                COUNT(*) AS n, CAST(MAX(ID) AS CHAR) AS lastId, SUM(payloadBytes) AS payloadBytes, SUM(wrongScope) AS wrongScope
                FROM (SELECT ID, (${evidenceBytes}) AS payloadBytes,
                    (NOT (CompanyID <=> ?) OR NOT (BINARY TenantKey <=> BINARY ?)) AS wrongScope
                    FROM ${childTable} FORCE INDEX (ix_network_evidence_snapshot)
                    WHERE SnapshotID=CAST(? AS UNSIGNED) AND ID>CAST(? AS UNSIGNED)
                    ORDER BY ID LIMIT ${limit}) evidencePage`, [row.company, row.tenant, row.id, last]);
            const count = Number(batch.n);
            children += count;
            scanned += count;
            bytes += Number(batch.payloadBytes || 0);
            wrongScope += Number(batch.wrongScope || 0);
            if (count < limit) { finished = true; break; }
            last = batch.lastId;
        }
        if (!finished) row.protections.add('evidence_scan_budget');
        else if (wrongScope || children !== (Number(row.hasReference) ? 0 : Number(row.EvidenceRecordCount))) {
            row.protections.add('evidence_count_or_scope_mismatch');
        } else {
            row.evidenceRows = children;
            row.logicalPayloadBytes = Number(row.headerPayloadBytes) + bytes;
        }
    }
    return scanned;
}

async function planNetworkHistoryRetention(pool, { companyId: company, before, cursor, pageSize = 25, consumerReview } = {}) {
    before = cutoffDate(before);
    if (!Number.isSafeInteger(company) || company < 1 || !Number.isInteger(pageSize) || pageSize < 1 || pageSize > 25) {
        throw new Error('Use one explicit positive company ID and a page size of 1–25.');
    }
    if (cursor !== undefined && (!validId(cursor?.id) || typeof cursor.collectedAt !== 'string' || cursor.collectedAt.length !== 26 ||
        !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6}$/.test(cursor.collectedAt) ||
        cursor.collectedAt.slice(0, 10) >= before || cursor.companyId !== company || cursor.before !== before)) {
        throw new Error('Use the exact nextCursor for this company and UTC cutoff.');
    }
    const reviewedIds = reviewHolds(consumerReview, company, before);
    const database = await pool.getConnection();
    let reusable = true;
    try {
        const base = { dryRun: true, deletionAuthorized: false, companyId: company, before, consumerReviewRecorded: reviewedIds !== null };
        const active = () => ({ ...base, status: 'collector_active_or_unverified', nextCursor: cursor || null,
            eligible: { snapshots: 0, evidenceRows: 0, logicalPayloadBytes: 0 }, rows: [] });
        if (await hasActiveNetworkClaim(database, company)) return active();
        await database.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await database.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
        const previous = cursor ? ' AND (CollectedAt > ? OR (CollectedAt = ? AND ID > CAST(? AS UNSIGNED)))' : '';
        const parameters = [company, before, ...(cursor ? [cursor.collectedAt, cursor.collectedAt, cursor.id] : [])];
        const [headers] = await database.query(`SELECT ${timeLimit} ${historyQuery} ${identityColumns},
            EvidenceRecordCount, EvidenceSha256, (${headerBytes}) AS headerPayloadBytes FROM ${table} history
            FORCE INDEX (ix_network_evidence_latest) WHERE CompanyID=? AND IsComplete=1 AND CollectedAt<?${previous}
            ORDER BY history.CollectedAt, history.ID LIMIT ${pageSize + 1}`, parameters);
        const page = headers.slice(0, pageSize);
        const inventory = page.length ? await classifyHistory(database, page, company, reviewedIds) : { rows: [] };
        const evidenceRowsScanned = await measureHistoryRows(database, inventory.rows);
        await database.commit();
        if (await hasActiveNetworkClaim(database, company)) return active();

        const rows = inventory.rows.map(row => {
            const protections = [...row.protections].sort();
            if (reviewedIds === null && !protections.length) protections.push('consumer_review_pending');
            return { snapshotId: row.id, tenantKey: row.tenant, accountScope: row.account, collectedAt: row.collectedAt,
                storage: Number(row.hasReference) ? 'reference' : 'physical',
                status: protections.length ? 'protected' : 'eligible', protections,
                evidenceRows: row.evidenceRows ?? null, logicalPayloadBytes: row.logicalPayloadBytes ?? null };
        });
        const totals = filter => rows.filter(filter).reduce((sum, row) => ({
            snapshots: sum.snapshots + 1, evidenceRows: sum.evidenceRows + row.evidenceRows,
            logicalPayloadBytes: sum.logicalPayloadBytes + row.logicalPayloadBytes
        }), { snapshots: 0, evidenceRows: 0, logicalPayloadBytes: 0 });
        const nextCursor = headers.length > pageSize ? { companyId: company, before, id: page.at(-1).id, collectedAt: page.at(-1).collectedAt } : null;
        return { ...base, status: 'planned', nextCursor, rows, evidenceRowsScanned,
            headerInventory: inventory.headerInventory, reportInventory: inventory.reportInventory,
            eligible: totals(row => row.status === 'eligible'),
            pendingConsumerReview: totals(row => row.protections.includes('consumer_review_pending')),
            physicalStorageSavingsBytes: null };
    } catch (error) {
        if (connectionUnusable(database, error)) reusable = false;
        else try { await database.rollback(); } catch { reusable = false; }
        throw error;
    } finally {
        if (reusable) database.release();
        else database.destroy();
    }
}

module.exports = { planCompany1Retention, applyCompany1Retention, planNetworkHistoryRetention };
