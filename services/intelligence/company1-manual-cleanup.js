const { createHash } = require('node:crypto');
const { quote, compareKeys, validKey } = require('./company-archive-catalog');
const { sha, serialized, configureRead, assertDefinitions, planSnapshotMaintenance } = require('./snapshot-cleanup-verification');
const { owned, roots, metrics, statuses, readCleanupCatalog, baselineEligibility, scanRetainedLineage } = require('./company1-cleanup-dependencies');

const approval = 'APPROVE VERIFIED COMPANY 1 BULK CLEANUP';
const freeze = 'CONFIRM ALL COMPANY 1 HISTORY WRITERS PAUSED AND DRAINED';
const literal = value => "'" + value.replaceAll("'", "''") + "'";
const budgets = { groups: 100, rows: 5000, bytes: 32 * 1024 * 1024 };
const names = new Map([[roots, 'roots'], [metrics, 'metrics'], [statuses, 'statuses']]);
const header = '-- Run the entire file in ONE Cloud SQL Studio execution. Keep the manual writer fence active.\n';

function manualScope(plan) {
    const queue = planSnapshotMaintenance(plan);
    return {
        companyId: 1, schema: plan.source.schemaName, coverageHash: queue.coverageHash, archiveSha256: queue.archiveSha256,
        excludedPilot: '42', tables: owned,
        groups: queue.groups.filter(group => group.snapshotId !== '42').sort((a, b) => compareKeys(a.snapshotId, b.snapshotId))
    };
}

function writerIdentities(accounts) {
    if (!Array.isArray(accounts) || !accounts.length || accounts.length > 50 || accounts.some(record =>
        typeof record?.user !== 'string' || !/^[a-zA-Z0-9_-]{1,32}$/.test(record.user) ||
        typeof record.host !== 'string' || !/^[a-zA-Z0-9_.:%-]{1,255}$/.test(record.host))) throw new Error('Use the DBA-verified writer account inventory.');
    const pairs = new Set(accounts.map(({ user, host }) => '(' + literal(user) + ',' + literal(host) + ')'));
    if (pairs.size !== accounts.length) throw new Error('Duplicate writer account identity.');
    return { pairs: [...pairs], users: [...new Set(accounts.map(({ user }) => literal(user)))] };
}

function writerPredicate(accounts) {
    const { pairs, users } = writerIdentities(accounts);
    return `(SELECT COUNT(*) FROM mysql.user WHERE (User,Host) IN (${pairs}) AND account_locked='Y')=${accounts.length}
AND NOT EXISTS (SELECT 1 FROM information_schema.PROCESSLIST WHERE USER IN (${users}))
AND NOT EXISTS (SELECT 1 FROM information_schema.INNODB_TRX WHERE TRX_STATE='ROLLING BACK')
AND NOT EXISTS (SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE()
    AND EVENT_MANIPULATION='DELETE' AND EVENT_OBJECT_TABLE IN (${owned.map(literal)}))`;
}

function sqlRowHash(definition, alias = '') {
    const columns = definition.columns.map(column => alias + quote(column.name));
    return 'SHA2(CONCAT(' + columns.map(name =>
        `IF(${name} IS NULL,'N',CONCAT('V',SHA2(CAST(${name} AS BINARY),256)))`).join(',') + '),256)';
}

async function assertManualFence(db, accounts) {
    const [[result]] = await db.query('SELECT (' + writerPredicate(accounts) + ') AS fenced');
    if (Number(result.fenced) !== 1) throw new Error('Manual writer lock, transaction drain, or trigger check failed.');
}

function validateManualReview(plan, scopeReview, requireFence = true) {
    const scope = manualScope(plan);
    const scopeHash = sha(serialized(scope));
    if (scopeReview?.scopeHash !== scopeHash || scopeReview.approval !== approval ||
        (requireFence && scopeReview.writerFence !== freeze) ||
        !['fabricOwner', 'sqlOwner', 'evidence'].every(field => typeof scopeReview[field] === 'string' && scopeReview[field].trim()) ||
        scopeReview.fullRefreshReviewed !== true || scopeReview.directSqlReviewed !== true ||
        !Array.isArray(scopeReview.excludedSnapshotIds)) throw new Error('Exact scope approval, full reader clearance and manual fence attestation are required.');
    const all = new Set(scope.groups.map(group => group.snapshotId));
    const excluded = new Set(scopeReview.excludedSnapshotIds);
    if (excluded.size !== scopeReview.excludedSnapshotIds.length || [...excluded].some(id => !all.has(id))) {
        throw new Error('Invalid exact reader exclusions.');
    }
    writerIdentities(scopeReview.writerAccounts);
    return { scope, scopeHash, all, excluded };
}

async function checkManualWriters(db, plan, accounts) {
    const { pairs, users } = writerIdentities(accounts);
    await configureRead(db, plan.source);
    const [[operator]] = await db.query("SELECT SUBSTRING_INDEX(USER(),'@',1) AS username, SUBSTRING_INDEX(CURRENT_USER(),'@',1) AS grantUser");
    if (accounts.some(account => account.user === operator.username || account.user === operator.grantUser)) {
        throw new Error('Use a DBA connection separate from all writer accounts.');
    }
    const [grants] = await db.query(
        'SELECT User AS user,Host AS host,account_locked AS locked FROM mysql.user WHERE (User,Host) IN (' + pairs + ')');
    if (grants.length !== accounts.length) throw new Error('A verified writer account or grant host was not found.');
    const [sessions] = await db.query(`SELECT p.ID AS connectionId,p.USER AS user,p.COMMAND AS command,
        p.TIME AS seconds,t.TRX_STATE AS transactionState FROM information_schema.PROCESSLIST p
        LEFT JOIN information_schema.INNODB_TRX t ON t.TRX_MYSQL_THREAD_ID=p.ID
        WHERE p.USER IN (${users}) ORDER BY p.ID`);
    const [[triggers]] = await db.query(`SELECT COUNT(*) AS n FROM information_schema.TRIGGERS
        WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_MANIPULATION='DELETE' AND EVENT_OBJECT_TABLE IN (?)`, [owned]);
    const [[check]] = await db.query(`SELECT (${writerPredicate(accounts)}) AS fenced`);
    return { grants, sessions, deleteTriggers: Number(triggers.n), fenced: Number(check.fenced) === 1 };
}

async function lockManualWriters(db, plan, accounts, saveRollback) {
    const before = await checkManualWriters(db, plan, accounts);
    if (before.deleteTriggers) throw new Error('DELETE triggers on the cleanup tables must be resolved before taking writer locks.');
    const changed = before.grants.filter(row => row.locked === 'N').map(row => literal(row.user) + '@' + literal(row.host));
    await saveRollback('-- Run only after Studio has finished and the preparation terminal has stopped.\n' +
        changed.map(account => 'ALTER USER ' + account + ' ACCOUNT UNLOCK;\n').join(''));
    await db.query('SET SESSION transaction_read_only=OFF');
    for (const account of changed) await db.query('ALTER USER ' + account + ' ACCOUNT LOCK');
    return checkManualWriters(db, plan, accounts);
}

async function prepareManualCleanup(db, plan, scopeReview, progress) {
    const { scope, scopeHash, all, excluded } = validateManualReview(plan, scopeReview);
    await configureRead(db, plan.source);
    await assertManualFence(db, scopeReview.writerAccounts);
    await assertDefinitions(db, plan.definitions);
    const { catalog } = await readCleanupCatalog(db);
    const tableHashes = new Map();
    const sqlFingerprint = {
        expression: sqlRowHash,
        add(table, id, digest) {
            if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error('Invalid SQL fingerprint.');
            const key = table + ':' + id;
            if (!tableHashes.has(key)) tableHashes.set(key, createHash('sha256'));
            tableHashes.get(key).update(digest);
        }
    };
    await db.query('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY');
    try {
        for (const table of owned) {
            const field = table === roots ? 'ID' : 'SnapshotID';
            const [pilot] = await db.query('SELECT 1 FROM ' + quote(table) + ' WHERE ' + field + '=42 LIMIT 1');
            if (pilot.length) throw new Error('Manually deleted pilot rows are unexpectedly still present.');
        }
        const [present] = await db.query('SELECT CAST(ID AS CHAR) AS id FROM ' + quote(roots) + ' WHERE ID IN (?)', [[...all]]);
        const remaining = new Set(present.map(row => row.id));
        const absent = [...all].filter(id => !remaining.has(id));
        if (absent.length) for (const table of [metrics, statuses]) {
            const [orphans] = await db.query('SELECT /*+ MAX_EXECUTION_TIME(3000) */ 1 FROM ' + quote(table) +
                ' WHERE SnapshotID IN (?) LIMIT 1', [absent]);
            if (orphans.length) throw new Error('A missing snapshot has remaining owned rows. Resolve before regenerating batches.');
        }
        const baseline = await baselineEligibility(db, plan, { manualAbsent: 1 + absent.length });
        const { held: refs, changed } = await scanRetainedLineage(db, catalog, plan, all, progress, sqlFingerprint);
        const eligible = [], held = [];
        for (const group of scope.groups) {
            const counts = baseline.get(group.snapshotId);
            const reason = !remaining.has(group.snapshotId) ? 'already_absent' : excluded.has(group.snapshotId) ? 'external_reader' :
                !counts || counts[0] !== group.counts[metrics] || counts[1] !== group.counts[statuses] ? 'protected_or_count_drift' :
                refs.has(group.snapshotId) ? 'retained_live_reference' :
                changed.has(group.snapshotId) ? 'archive_hash_mismatch' :
                group.records > budgets.rows || group.serializedBytes > budgets.bytes ? 'batch_limit' : null;
            if (reason) held.push({ snapshotId: group.snapshotId, reason });
            else eligible.push({ ...group, hashes: Object.fromEntries(owned.map(table =>
                [table, tableHashes.get(table + ':' + group.snapshotId)?.digest('hex') || sha('')])) });
        }
        await db.commit();
        await assertManualFence(db, scopeReview.writerAccounts);
        return { scopeHash, held, eligible, batches: pack(eligible) };
    } catch (error) {
        await db.rollback().catch(() => {});
        throw error;
    }
}

function pack(groups) {
    const batches = [];
    let items = [], rows = 0, bytes = 0;
    for (const group of groups) {
        if (items.length === budgets.groups || rows + group.records > budgets.rows || bytes + group.serializedBytes > budgets.bytes) {
            batches.push(items);
            items = [];
            rows = 0;
            bytes = 0;
        }
        items.push(group);
        rows += group.records;
        bytes += group.serializedBytes;
    }
    if (items.length) batches.push(items);
    return batches;
}

function renderBatch(plan, batch, number, accounts, epoch) {
    if (!batch.length || batch.length > budgets.groups || batch.some(group => !validKey('ID', group.snapshotId) ||
        group.snapshotId === '42' || !Number.isSafeInteger(group.serializedBytes) || group.serializedBytes < 0 ||
        group.counts[roots] !== 1 || owned.some(table => !Number.isSafeInteger(group.counts[table]) ||
            group.counts[table] < 0 || !/^[a-f0-9]{64}$/.test(group.hashes[table])))) throw new Error('Invalid Studio batch.');
    if (!/^sc_c1_window_[a-f0-9]{32}$/.test(epoch?.name) || !Number.isSafeInteger(epoch.connectionId) || epoch.connectionId < 1) {
        throw new Error('A live manual maintenance session is required.');
    }
    const rows = batch.reduce((sum, group) => sum + owned.reduce((n, table) => n + group.counts[table], 0), 0);
    if (rows > budgets.rows || batch.reduce((sum, group) => sum + group.serializedBytes, 0) > budgets.bytes ||
        new Set(batch.map(group => group.snapshotId)).size !== batch.length) throw new Error('Studio batch exceeds the reviewed limits.');
    const stats = table => 'sc_c1_' + names.get(table);
    const observed = owned.map(table => `CREATE TEMPORARY TABLE ${stats(table)} (
    id BIGINT UNSIGNED PRIMARY KEY, n INT NOT NULL, invalid INT NOT NULL, digest CHAR(64) NOT NULL
) ENGINE=InnoDB;`).join('\n');
    const hashQueries = owned.map(table => {
        const definition = plan.definitions.find(item => item.name === table);
        const key = table === roots ? 'ID' : 'SnapshotID';
        const index = table === roots ? 'PRIMARY' : table === metrics ? 'idx_metric_snapshot' : 'idx_source_status_snapshot';
        const invalid = table === roots ? ` OR NOT COALESCE(t.CreatedAt < '${plan.cutoff}',FALSE)` : '';
        return `INSERT INTO ${stats(table)}
SELECT b.id, COUNT(t.ID),
    SUM(IF(t.ID IS NOT NULL AND (NOT (t.CompanyID <=> 1)${invalid}),1,0)),
    SHA2(COALESCE(GROUP_CONCAT(IF(t.ID IS NULL,NULL,${sqlRowHash(definition, 't.')}) ORDER BY t.ID SEPARATOR ''),''),256)
FROM sc_c1_batch b
LEFT JOIN ${quote(table)} t FORCE INDEX (${quote(index)}) ON t.${key}=b.id
GROUP BY b.id;
`;
    }).join('\n');
    const deletes = owned.map(table => {
        const key = table === roots ? 'ID' : 'SnapshotID';
        return `DELETE t FROM sc_c1_result v STRAIGHT_JOIN ${quote(table)} t ON t.${key}=v.id
WHERE v.status='verified' AND t.CompanyID=1 AND v.id<>42;
SET @sc_deleted_${names.get(table)}=ROW_COUNT();`;
    }).join('\n');
    const expectedCount = table => '(SELECT COALESCE(SUM(' + names.get(table) + '_rows),0) FROM sc_c1_result WHERE status=\'verified\')';
    const expectedValues = batch.map(group => '(' + [group.snapshotId, group.serializedBytes, group.counts[metrics], group.counts[statuses],
        ...owned.map(table => literal(group.hashes[table]))].join(',') + ')').join(',\n');
    const expectedHashes = owned.map(table => `${names.get(table)}_sha CHAR(64) NOT NULL`).join(', ');
    return `-- Batch ${number}. Expected snapshots ${batch.length}; maximum owned rows ${rows}.
SET SESSION time_zone='+00:00', group_concat_max_len=640001, innodb_lock_wait_timeout=2;
CREATE TEMPORARY TABLE sc_c1_assert (ok TINYINT NOT NULL CHECK (ok=1)) ENGINE=InnoDB;
CREATE TEMPORARY TABLE sc_c1_batch (
    id BIGINT UNSIGNED PRIMARY KEY, archive_bytes BIGINT UNSIGNED NOT NULL,
    metrics_rows INT NOT NULL, statuses_rows INT NOT NULL, ${expectedHashes}
) ENGINE=InnoDB;
${observed}
CREATE TEMPORARY TABLE sc_c1_result (id BIGINT UNSIGNED PRIMARY KEY, status VARCHAR(18) NOT NULL,
    archive_bytes BIGINT NOT NULL, roots_rows INT NOT NULL, metrics_rows INT NOT NULL, statuses_rows INT NOT NULL
) ENGINE=InnoDB;
INSERT INTO sc_c1_batch VALUES
${expectedValues};
START TRANSACTION;
INSERT INTO sc_c1_assert VALUES (IF(DATABASE()=${literal(plan.source.schemaName)}
    AND @@server_uuid=${literal(plan.source.serverUuid)} AND @@foreign_key_checks=1 AND @@session.binlog_format='ROW'
    AND IS_USED_LOCK(${literal(epoch.name)})=${epoch.connectionId}
    AND GET_LOCK('stackctrl:company1:studio_batch',0)=1
    AND @@session.group_concat_max_len>=640001 AND (${writerPredicate(accounts)}),1,0));
${hashQueries}
INSERT INTO sc_c1_result
SELECT b.id, CASE
    WHEN r.n=0 AND m.n=0 AND s.n=0 THEN 'already_absent'
    WHEN r.n=1 AND m.n=b.metrics_rows AND s.n=b.statuses_rows AND r.invalid+m.invalid+s.invalid=0
      AND r.digest=b.roots_sha AND m.digest=b.metrics_sha AND s.digest=b.statuses_sha THEN 'verified'
    ELSE 'held'
END, b.archive_bytes, r.n, m.n, s.n
FROM sc_c1_batch b JOIN sc_c1_roots r USING(id) JOIN sc_c1_metrics m USING(id) JOIN sc_c1_statuses s USING(id);
${deletes}
${owned.map(table => `INSERT INTO sc_c1_assert VALUES (IF(@sc_deleted_${names.get(table)}=${expectedCount(table)},1,0));
INSERT INTO sc_c1_assert VALUES (IF(NOT EXISTS (SELECT 1 FROM sc_c1_result v STRAIGHT_JOIN ${quote(table)} t ON t.${table === roots ? 'ID' : 'SnapshotID'}=v.id
    WHERE v.status='verified'),1,0));`).join('\n')}
INSERT INTO sc_c1_assert VALUES (IF(IS_USED_LOCK(${literal(epoch.name)})=${epoch.connectionId} AND (${writerPredicate(accounts)}),1,0));
COMMIT;
SELECT ${number} AS BatchNo, COUNT(*) AS GroupsChecked, SUM(status='verified') AS GroupsDeleted,
    SUM(status='held') AS GroupsHeld, SUM(status='already_absent') AS GroupsAlreadyAbsent,
    @sc_deleted_roots AS SnapshotsDeleted, @sc_deleted_metrics AS MetricsDeleted, @sc_deleted_statuses AS SourceStatusesDeleted,
    COALESCE(SUM(IF(status='verified',archive_bytes,0)),0) AS LogicalArchiveBytesDeleted
FROM sc_c1_result;
SELECT ${number} AS BatchNo, id AS SnapshotID, status AS Outcome, roots_rows, metrics_rows, statuses_rows
FROM sc_c1_result WHERE status<>'verified' ORDER BY id;
DROP TEMPORARY TABLE sc_c1_result,sc_c1_roots,sc_c1_metrics,sc_c1_statuses,sc_c1_batch,sc_c1_assert;
SET @sc_released=RELEASE_LOCK('stackctrl:company1:studio_batch');
`;
}

module.exports = { manualScope, prepareManualCleanup, validateManualReview, checkManualWriters, lockManualWriters, assertManualFence,
    renderBatch, pack, header, approval, freeze, sqlRowHash };
