const { escapeId } = require('mysql2');

const domains = [
    ['Network', 'NetworkEvidence'], ['Identity', 'IdentityUserEvidence'], ['Security', 'SecurityEvidence'],
    ...['Applications', 'Backup', 'Compliance', 'Device', 'Email', 'Governance', 'Operations'].map(name => [name, name + 'Evidence'])
];
const policies = Object.fromEntries([
    ...domains.flatMap(([domain, children]) => [
        ['StackCTRL' + domain + 'EvidenceSnapshots', { required: ['Network', 'Identity', 'Security'].includes(domain), pageSize: 32 }],
        ['StackCTRL' + children, { required: ['Network', 'Identity', 'Security'].includes(domain) }]
    ]),
    ...[
        'StackCTRLTenantEvidenceSnapshots', 'StackCTRLIntelligenceMetrics', 'SunbirdReports', 'StackCTRLIntelligenceScheduleRuns'
    ].map(name => [name, { required: true, pageSize: name === 'StackCTRLIntelligenceMetrics' ? 512 : 16 }]),
    ...[
        'StackCTRLIntelligenceSourceStatus', 'StackCTRLIntelligenceRuns', 'StackCTRLTenantAIOutputs',
        'StackCTRLTenantRiskRegister', 'StackCTRLTenantRecommendations', 'StackCTRLTenantTrendAnalysis',
        'StackCTRLCompactIntelligenceContexts', 'StackCTRLIntelligencePeriods', 'SunbirdReportAuditLogs',
        'StackCTRLEnterpriseReportRuns', 'StackCTRLTenantDomainIntelligence', 'StackCTRLTenantDomainIntelligenceBatches',
        'StackCTRLEnterpriseSynthesis', 'StackCTRLIntelligenceEvidenceAudit', 'StackCTRLEnterpriseIntelligenceItems'
    ].map(name => [name, { pageSize: 32 }]),
    ['StackCTRLRawSecurityRecords', { key: 'RecordKey', pageSize: 64 }],
    ['StackCTRLIntelligencePayloadChunks', { pageSize: 4 }]
]);

const leaseTable = 'StackCTRLIntelligenceScheduleRuns';
const companyId = '1';
const quote = name => escapeId(name, true);
const binaryType = /^(bit|binary|varbinary|tinyblob|blob|mediumblob|longblob)$/;
const valueType = /^(bit|tinyint|smallint|mediumint|int|bigint|decimal|float|double|date|datetime|timestamp|time|year|char|varchar|binary|varbinary|tinytext|text|mediumtext|longtext|tinyblob|blob|mediumblob|longblob|enum|set|json)$/;

function compareKeys(left, right) {
    if (left === right) return 0;
    if (left === null) return -1;
    if (right === null) return 1;
    // Numeric IDs are canonical unsigned decimal strings without leading zeros.
    if (left.length !== right.length) return left.length - right.length;
    return left < right ? -1 : 1;
}

function validKey(key, value) {
    return typeof value === 'string' && (key === 'ID' ? /^[1-9][0-9]{0,19}$/ : /^[a-f0-9]{64}$/).test(value);
}

function scope(name) {
    return 'CompanyID = 1' + (name === leaseTable
        ? " AND RunType NOT IN ('graph_collection_claim', 'manual_execution_claim')" : '');
}

async function describe(connection, name, policy) {
    const [rows] = await connection.query(
        'SELECT c.COLUMN_NAME AS name, c.DATA_TYPE AS type, c.COLUMN_TYPE AS definition, c.IS_NULLABLE AS nullable,' +
        ' c.CHARACTER_SET_NAME AS charset, c.COLLATION_NAME AS collation, c.EXTRA AS extra, t.ENGINE AS engine' +
        ' FROM INFORMATION_SCHEMA.COLUMNS c JOIN INFORMATION_SCHEMA.TABLES t USING (TABLE_SCHEMA, TABLE_NAME)' +
        " WHERE c.TABLE_SCHEMA = DATABASE() AND c.TABLE_NAME = ? AND t.TABLE_TYPE = 'BASE TABLE' ORDER BY c.ORDINAL_POSITION",
        [name]
    );
    if (!rows.length) return null;
    const key = policy.key || 'ID';
    const [primary] = await connection.query(
        "SELECT COLUMN_NAME AS name FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() " +
        "AND TABLE_NAME = ? AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX", [name]
    );
    const expected = key === 'ID' ? [key] : ['CompanyID', key];
    if (JSON.stringify(primary.map(row => row.name)) !== JSON.stringify(expected) ||
        !rows.some(column => column.name === 'CompanyID' && /int$/.test(column.type)) ||
        (key === 'ID' && !rows.some(column => column.name === key && /int$/.test(column.type))) ||
        (name === leaseTable && !rows.some(column => column.name === 'RunType')) ||
        rows.some(column => column.engine !== 'InnoDB' || !valueType.test(column.type) ||
            /VIRTUAL GENERATED|STORED GENERATED/i.test(column.extra))) {
        throw new Error('Unsupported archive schema for ' + name);
    }
    return {
        name, key, pageSize: policy.pageSize || 512,
        columns: rows.map(({ name, type, definition, nullable, charset, collation }) =>
            ({ name, type, definition, nullable, charset, collation }))
    };
}

async function readCatalog(connection, selected = Object.keys(policies)) {
    const tables = [], missing = [];
    for (const name of selected) {
        if (!Object.hasOwn(policies, name)) throw new Error('Archive table is outside the historical allowlist.');
        const table = await describe(connection, name, policies[name]);
        if (table) tables.push(table);
        else if (policies[name].required) throw new Error('Required historical table is unavailable: ' + name);
        else missing.push(name);
    }
    return { tables, missing };
}

async function readForeignKeys(connection, names) {
    const [rows] = await connection.query(
        'SELECT k.TABLE_NAME AS ChildTable, k.COLUMN_NAME AS ChildColumn, k.CONSTRAINT_NAME AS ConstraintName,' +
        ' k.REFERENCED_TABLE_SCHEMA AS ParentSchema, k.REFERENCED_TABLE_NAME AS ParentTable, k.REFERENCED_COLUMN_NAME AS ParentColumn,' +
        ' k.ORDINAL_POSITION AS Ordinal, (k.REFERENCED_TABLE_SCHEMA = DATABASE()) AS SameSchema,' +
        ' r.UPDATE_RULE AS UpdateRule, r.DELETE_RULE AS DeleteRule FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE k' +
        ' JOIN INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA' +
        ' AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME' +
        ' WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME IN (?) AND k.REFERENCED_TABLE_NAME IS NOT NULL' +
        ' ORDER BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION', [names]
    );
    return rows;
}

function restoreOrder(tables, links) {
    const names = new Set(tables.map(table => table.name.toLowerCase()));
    const pending = [...tables];
    const sorted = [];
    while (pending.length) {
        const index = pending.findIndex(table => links.every(link =>
            link.ChildTable.toLowerCase() !== table.name.toLowerCase() ||
            !names.has(link.ParentTable.toLowerCase()) ||
            sorted.some(parent => parent.name.toLowerCase() === link.ParentTable.toLowerCase())));
        if (index < 0) throw new Error('Restore schema contains cyclic or self-referencing foreign keys requiring a DBA-reviewed restore.');
        sorted.push(pending.splice(index, 1)[0]);
    }
    return sorted;
}

function rowQuery(table, sql, values) {
    const binaryColumns = new Set(table.columns.filter(column => binaryType.test(column.type)).map(column => column.name));
    return {
        sql, values, rowsAsArray: true,
        typeCast(field) {
            const value = field.buffer();
            return value === null ? null : value.toString(binaryColumns.has(field.name) ? 'base64' : 'utf8');
        }
    };
}

function restoreValues(table, row) {
    return row.map((value, offset) => value !== null && binaryType.test(table.columns[offset].type)
        ? Buffer.from(value, 'base64') : value);
}

module.exports = { policies, companyId, leaseTable, quote, binaryType, valueType, validKey, compareKeys, scope,
    readCatalog, readForeignKeys, restoreOrder, rowQuery, restoreValues };
