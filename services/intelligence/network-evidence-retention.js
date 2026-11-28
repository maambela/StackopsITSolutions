const { connectionUnusable } = require('./sql-payload-diagnostics');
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
        const keep = name === 'StackCTRLIntelligenceScheduleRuns' ? " AND RunType <> 'graph_collection_claim'" : '';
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

module.exports = { planCompany1Retention, applyCompany1Retention };
