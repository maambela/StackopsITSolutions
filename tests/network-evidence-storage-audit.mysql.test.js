const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const test = require('node:test');
const mysql = require('mysql2/promise');
const { NETWORK_EVIDENCE_SCHEMA, createNetworkEvidenceStore } = require('../services/intelligence/network-evidence-store');

test('Company 1 audit attributes a publication and distinguishes physical, reused and invalid records', {
    skip: process.env.STACKCTRL_ISOLATED_MYSQL_TEST !== '1'
}, async () => {
    const options = { host: '127.0.0.1', port: 13387, user: 'root', password: '', timezone: 'Z' };
    const admin = await mysql.createConnection(options);
    const database = 'stackctrl_test_' + randomUUID().replaceAll('-', '');
    let pool, created;
    try {
        const [[instance]] = await admin.query('SELECT VERSION() AS version, @@datadir AS datadir');
        assert.equal(instance.version, '8.4.7');
        assert.match(instance.datadir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        await admin.query('CREATE DATABASE ??', [database]);
        created = true;
        pool = mysql.createPool({ ...options, database });
        for (const schema of NETWORK_EVIDENCE_SCHEMA) await pool.query(schema);
        await pool.query('ALTER TABLE StackCTRLNetworkEvidenceSnapshots AUTO_INCREMENT = 4893');
        const store = createNetworkEvidenceStore({
            pool, reuseIdenticalEvidence: true, deduplicationCompanyIds: '1', logger: { log() {} }
        });
        const apps = Array.from({ length: 26 }, (_, id) => ({ id: String(id), name: 'Évidence' }));
        const collect = (companyId, fetchedAt) => store.persistProcessedEvidence({
            companyId, accountScope: 'a'.repeat(64),
            payload: { success: true, fetchedAt, overview: { identityProviders: 0 }, apps }
        });
        const first = await collect(1, '2026-11-27T09:00:00Z');
        const other = await collect(25, '2026-11-27T09:00:00Z');
        const repeat = await collect(1, '2026-11-27T10:00:00Z');
        assert.equal(first.snapshotId, 4893);
        await pool.query(fs.readFileSync(require.resolve('../sql/stackctrl-network-evidence-consumer-view.sql'), 'utf8'));
        await pool.query('CREATE PROCEDURE fixture_network_consumer() SELECT ID FROM StackCTRLNetworkEvidence LIMIT 1');
        const [inventory] = await pool.query(fs.readFileSync(require.resolve('../sql/stackctrl-network-evidence-reader-inventory.sql'), 'utf8'));
        assert.deepEqual(inventory.filter(row => row.ObjectSchema === database).map(row => [row.ObjectType, row.ObjectName.toLowerCase(), row.SecurityMode]), [
            ['PROCEDURE', 'fixture_network_consumer', 'DEFINER'],
            ['VIEW', 'vw_stackctrlnetworkevidencerecords', 'INVOKER']
        ]);
        const viewRecords = async id => (await pool.query(
            'SELECT SnapshotID, RecordSourceSnapshotID, ProcessedEvidenceJson FROM vw_StackCTRLNetworkEvidenceRecords ' +
            'WHERE CompanyID = 1 AND SnapshotID = ? ORDER BY RecordID', [id]
        ))[0];
        const aliasRecords = await viewRecords(repeat.snapshotId);
        assert.equal(aliasRecords.length, apps.length);
        assert.ok(aliasRecords.every(row => row.SnapshotID === repeat.snapshotId && row.RecordSourceSnapshotID === first.snapshotId));
        assert.deepEqual(aliasRecords.map(row => row.ProcessedEvidenceJson), (await viewRecords(first.snapshotId)).map(row => row.ProcessedEvidenceJson));
        assert.deepEqual(await viewRecords(other.snapshotId), []);

        const attributionSql = `SELECT CompanyID, EvidenceRecordCount
            FROM StackCTRLNetworkEvidenceSnapshots WHERE ID = ? AND CompanyID = ?`;
        const inventorySql = fs.readFileSync(require.resolve('../sql/stackctrl-company-1-network-evidence-audit.sql'), 'utf8');
        const [[attribution]] = await pool.query(attributionSql, [first.snapshotId, 1]);
        assert.equal(attribution.CompanyID, 1);
        assert.equal(attribution.EvidenceRecordCount, 26);
        const [excluded] = await pool.query(attributionSql, [other.snapshotId, 1]);
        assert.deepEqual(excluded, []);

        const [rows] = await pool.query(inventorySql);
        assert.deepEqual(rows.map(row => [row.ID, row.StorageStatus, row.RecordSourceID, row.PhysicalRows]), [
            [repeat.snapshotId, 'reused', first.snapshotId, 26],
            [first.snapshotId, 'physical', first.snapshotId, 26]
        ]);
        assert.ok(Number(rows[1].NewNativeRecordBytes) > 0);
        assert.equal(rows[0].NewNativeRecordBytes, null);
        assert.equal(rows[0].ReusedNativeRecordBytes, rows[1].NewNativeRecordBytes);
        await pool.query(`UPDATE StackCTRLNetworkEvidenceSnapshots
            SET SourceAuditJson = JSON_SET(SourceAuditJson, '$.recordSourceSnapshotId', ?)
            WHERE ID = ? AND CompanyID = 1`, [other.snapshotId, repeat.snapshotId]);
        const [[invalid]] = await pool.query(inventorySql);
        assert.equal(invalid.StorageStatus, 'invalid_reference');
        assert.equal(invalid.ReusedNativeRecordBytes, null);
        assert.deepEqual(await viewRecords(repeat.snapshotId), []);
    } finally {
        try {
            await pool?.end();
            if (created) await admin.query('DROP DATABASE ??', [database]);
        } finally {
            await admin.end();
        }
    }
});
