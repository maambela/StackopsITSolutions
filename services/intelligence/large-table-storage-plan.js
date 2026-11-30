const { escapeId } = require('mysql2');

const tenantSnapshots = 'StackCTRLTenantEvidenceSnapshots';
const scheduleRuns = 'StackCTRLIntelligenceScheduleRuns';
const idWindow = 256;
const sampleSize = 8;
const readBudget = '/*+ MAX_EXECUTION_TIME(3000) */';
const quote = name => escapeId(name, true);

function evidencePolicy(parent) {
    return {
        date: 'CollectedAt',
        json: ['ProcessedEvidenceJson'],
        parent,
        retention: "CASE WHEN parent.ID IS NULL THEN 'hold_missing_or_foreign_parent' " +
            "WHEN parent.IsComplete = 1 THEN 'preserve_complete_observation' ELSE 'hold_incomplete_observation' END"
    };
}

const policies = {
    [tenantSnapshots]: {
        date: 'CreatedAt',
        json: ['ContextJson', 'EvidenceJson', 'MetricsJson', 'SourceFreshnessJson'],
        retention: "'preserve_frozen_snapshot'",
        duplicates: [
            ['ContextJson', '$.evidence', 'EvidenceJson', 'r'],
            ['ContextJson', '$.metrics', 'MetricsJson', 'r']
        ]
    },
    StackCTRLNetworkEvidence: evidencePolicy('StackCTRLNetworkEvidenceSnapshots'),
    SunbirdReports: {
        date: 'CreatedAt',
        text: ['Payload'],
        retention: "CASE WHEN r.IsCurrent = 1 OR r.PublishedAt IS NOT NULL THEN 'preserve_published_or_current' " +
            "WHEN r.EnterpriseRunID IS NOT NULL OR r.EnterpriseSnapshotID IS NOT NULL THEN 'preserve_linked_report' " +
            "ELSE 'hold_report_dependencies' END"
    },
    StackCTRLIdentityUserEvidence: {
        ...evidencePolicy('StackCTRLIdentityEvidenceSnapshots'),
        json: ['ProcessedEvidenceJson', 'RolesJson'],
        text: ['RolesText']
    },
    StackCTRLIntelligenceMetrics: {
        date: 'PeriodEnd',
        json: ['JsonValue'],
        text: ['TextValue'],
        parent: tenantSnapshots,
        retention: "IF(parent.ID IS NULL, 'hold_missing_or_foreign_parent', 'preserve_snapshot_metrics')"
    },
    StackCTRLSecurityEvidence: evidencePolicy('StackCTRLSecurityEvidenceSnapshots'),
    [scheduleRuns]: {
        date: 'StartedAt',
        json: ['CollectionSummaryJson', 'HistoricalContextJson', 'RequestedOutputTypes'],
        text: ['ErrorMessage'],
        parent: tenantSnapshots,
        retention: "CASE WHEN r.RunType = 'graph_collection_claim' THEN 'preserve_collector_lease' " +
            "WHEN r.RunType = 'manual_execution_claim' THEN 'preserve_manual_execution_claim' " +
            "WHEN r.CompletedAt IS NULL OR r.Status IN ('started', 'running', 'queued') THEN 'preserve_open_run' " +
            "WHEN r.SnapshotID IS NOT NULL OR r.IntelligenceRunID IS NOT NULL OR r.ParentRunID IS NOT NULL THEN 'preserve_linked_run' " +
            "ELSE 'hold_schedule_dependencies' END",
        duplicates: [['CollectionSummaryJson', '$.context', 'ContextJson', 'parent']]
    }
};

function compressionPlan(schema, table, settings, space) {
    const qualified = quote(schema) + '.' + quote(table.TableName);
    const eligible = table.Engine === 'InnoDB' && table.RowFormat === 'Dynamic' && space &&
        space.SpaceType === 'Single' && Number(settings.PageSize) === 16384 &&
        Number(settings.FilePerTable) === 1 && Number(settings.StrictMode) === 1;
    if (!eligible) return { status: 'hold_for_engine_or_tablespace_review' };
    return {
        status: 'requires_rebuild_approval',
        applySql: 'ALTER TABLE ' + qualified + ' ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=8, ALGORITHM=INPLACE, LOCK=NONE',
        rollbackSql: 'ALTER TABLE ' + qualified + ' ROW_FORMAT=DYNAMIC KEY_BLOCK_SIZE=0, ALGORITHM=INPLACE, LOCK=NONE'
    };
}

async function sampleRows(connection, name, policy, before, minId, maxId) {
    const fields = [
        'r.ID', 'r.' + policy.date + ' AS ObservedAt', policy.retention + ' AS Retention'
    ];
    for (const column of policy.json || []) fields.push(
        'COALESCE(JSON_STORAGE_SIZE(r.' + column + '), 0) AS ' + column + 'Bytes'
    );
    for (const column of policy.text || []) fields.push(
        'COALESCE(OCTET_LENGTH(r.' + column + '), 0) AS ' + column + 'Bytes'
    );
    for (const [column, path, target, alias] of policy.duplicates || []) {
        const value = "JSON_EXTRACT(r." + column + ", '" + path + "')";
        fields.push('IF(' + value + ' = ' + alias + '.' + target + ', JSON_STORAGE_SIZE(' + value +
            '), 0) AS ' + target + 'DuplicateBytes');
    }
    const parent = policy.parent
        ? ' LEFT JOIN ' + quote(policy.parent) + ' parent ON parent.ID = r.SnapshotID AND parent.CompanyID = r.CompanyID' +
            (policy.date === 'CollectedAt' ? ' AND BINARY parent.TenantKey = BINARY r.TenantKey' : '')
        : '';
    const [rows] = await connection.query(
        'SELECT ' + readBudget + ' ' + fields.join(', ') + ' FROM (' +
            'SELECT ID FROM (SELECT ID FROM ' + quote(name) +
            ' FORCE INDEX (PRIMARY) WHERE ID BETWEEN ? AND ? ORDER BY ID DESC LIMIT ' + idWindow + ') bounded ' +
            'JOIN ' + quote(name) + ' candidate USING (ID) WHERE candidate.CompanyID = 1 AND candidate.' + policy.date +
            ' < ? ORDER BY ID DESC LIMIT ' + sampleSize + ') selected ' +
            'JOIN ' + quote(name) + ' r ON r.ID = selected.ID' + parent + ' ORDER BY r.ID DESC',
        [minId, maxId, before]
    );
    return rows;
}

async function assessLargeTableStorage(connection, { before, windows = {} } = {}) {
    if (typeof before !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(before) ||
        new Date(before + 'T00:00:00Z').toJSON()?.slice(0, 10) !== before || before >= new Date().toISOString().slice(0, 10)) {
        throw new Error('Supply a valid UTC cutoff date in the past.');
    }
    if (!windows || Array.isArray(windows) || typeof windows !== 'object' ||
        Object.entries(windows).some(([name, bounds]) => !Object.hasOwn(policies, name) ||
            !Array.isArray(bounds) || bounds.length !== 2 || bounds.some(id => !Number.isSafeInteger(id) || id < 1) ||
            bounds[0] > bounds[1])) {
        throw new Error('Each range must map a supported table to two ascending positive integer IDs.');
    }
    const names = Object.keys(policies);
    const [[settings]] = await connection.query(
        'SELECT DATABASE() AS SchemaName, VERSION() AS Version, @@innodb_page_size AS PageSize, ' +
        '@@innodb_file_per_table AS FilePerTable, @@SESSION.innodb_strict_mode AS StrictMode'
    );
    const [metadata] = await connection.query(
        'SELECT TABLE_NAME AS TableName, ENGINE AS Engine, ROW_FORMAT AS RowFormat, TABLE_ROWS AS EstimatedRows, ' +
        'DATA_LENGTH AS EstimatedDataBytes, INDEX_LENGTH AS EstimatedIndexBytes, DATA_FREE AS FreeBytes ' +
        'FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?) AND TABLE_TYPE = \'BASE TABLE\'', [names]
    );
    const [foreignKeys] = await connection.query(
        'SELECT TABLE_SCHEMA AS ChildSchema, TABLE_NAME AS ChildTable, COLUMN_NAME AS ChildColumn, ' +
        'REFERENCED_TABLE_SCHEMA AS ParentSchema, REFERENCED_TABLE_NAME AS ParentTable, ' +
        'REFERENCED_COLUMN_NAME AS ParentColumn FROM information_schema.KEY_COLUMN_USAGE ' +
        'WHERE (TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?) AND REFERENCED_TABLE_NAME IS NOT NULL) ' +
        'OR (REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IN (?)) ' +
        'ORDER BY ChildSchema, ChildTable, ChildColumn, ParentSchema, ParentTable, ParentColumn', [names, names]
    );
    let spaces;
    try {
        if (metadata.length) {
            [spaces] = await connection.query(
                'SELECT NAME AS SpaceName, SPACE_TYPE AS SpaceType, FILE_SIZE AS FileBytes, ALLOCATED_SIZE AS AllocatedBytes ' +
                'FROM information_schema.INNODB_TABLESPACES WHERE NAME IN (?)',
                [metadata.map(table => settings.SchemaName + '/' + table.TableName)]
            );
        }
    } catch (error) {
        if (error.code !== 'ER_SPECIFIC_ACCESS_DENIED_ERROR') throw error;
    }
    const tables = {};
    for (const [name, policy] of Object.entries(policies)) {
        const table = metadata.find(item => item.TableName.toLowerCase() === name.toLowerCase());
        if (!table) {
            tables[name] = { status: 'unavailable_or_not_visible' };
            continue;
        }
        const space = spaces?.find(item => item.SpaceName === settings.SchemaName + '/' + table.TableName);
        let rows;
        let sampleStatus = 'sampled';
        try {
            rows = await sampleRows(connection, name, policy, before, ...(windows[name] || [1, Number.MAX_SAFE_INTEGER]));
        } catch (error) {
            if (!['ER_BAD_FIELD_ERROR', 'ER_NO_SUCH_TABLE', 'ER_QUERY_TIMEOUT',
                'ER_INVALID_JSON_TEXT', 'ER_INVALID_JSON_TEXT_IN_PARAM', 'ER_KEY_DOES_NOT_EXITS'].includes(error.code)) throw error;
            sampleStatus = error.code;
        }
        tables[name] = {
            ...table, space, compression: compressionPlan(settings.SchemaName, table, settings, space),
            sampleStatus, rows
        };
    }
    return { dryRun: true, companyId: 1, before, settings, foreignKeys, tables };
}

module.exports = { assessLargeTableStorage };
