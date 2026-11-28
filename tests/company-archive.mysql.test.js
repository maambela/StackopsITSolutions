const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { Readable } = require('node:stream');
const test = require('node:test');
const { promisify } = require('node:util');
const mysql = require('mysql2/promise');
const { policies } = require('../services/intelligence/company-archive-catalog');
const { exportArchive, verifyArchive, reconcileArchive, restoreArchive } = require('../services/intelligence/company-archive');
const { planTenantSnapshotRetention } = require('../services/intelligence/company-archive-retention');
const { NETWORK_EVIDENCE_SCHEMA } = require('../services/intelligence/network-evidence-store');

test('Company 1 archive checkpoints, source reconciliation and isolated restoration on real MySQL', {
    skip: process.env.STACKCTRL_ARCHIVE_ISOLATED_MYSQL_TEST !== '1',
    timeout: 45000
}, async t => {
    const options = { host: '127.0.0.1', user: 'root', password: '', charset: 'UTF8MB4_UNICODE_CI' };
    const sourceOptions = { ...options, port: 13387 };
    const targetOptions = { ...options, port: 13388 };
    const id = randomUUID().replaceAll('-', '');
    const sourceSchema = 'stackctrl_test_' + id;
    const targetSchema = 'stackctrl_archive_restore_' + id;
    const readerName = 'archive_' + id.slice(0, 16);
    const readerPassword = randomUUID();
    const openSource = () => mysql.createConnection({ ...sourceOptions, database: sourceSchema });
    const openReader = () => mysql.createConnection({ ...sourceOptions, database: sourceSchema, user: readerName, password: readerPassword });
    const openTarget = () => mysql.createConnection({ ...targetOptions, database: targetSchema });
    const sourceAdmin = await mysql.createConnection(sourceOptions);
    let targetAdmin, source, target, archive, sourceCreated, targetCreated, accountCreated;
    async function check(admin) {
        const [[server]] = await admin.query('SELECT VERSION() AS version, @@datadir AS datadir, @@server_uuid AS uuid, @@max_allowed_packet AS packet');
        assert.equal(server.version, '8.4.7');
        assert.equal(server.packet, 33554432);
        assert.match(server.datadir, /[\\/]stackctrl-mysql-test-[a-f0-9]{32}[\\/]data[\\/]?$/i);
        return server.uuid;
    }
    async function prepare(connection) {
        await connection.query('CREATE TABLE Companies (ID BIGINT PRIMARY KEY, Name VARCHAR(40)) ENGINE=InnoDB');
        await connection.query("INSERT INTO Companies VALUES (1, 'Shared local fixture');");
        for (const statement of NETWORK_EVIDENCE_SCHEMA) await connection.query(statement);
        for (const [name, policy] of Object.entries(policies)) {
            if (!policy.required || name.startsWith('StackCTRLNetworkEvidence')) continue;
            const extra = name === 'StackCTRLIntelligenceScheduleRuns' ? ', RunType VARCHAR(40) NOT NULL' : '';
            await connection.query('CREATE TABLE ?? (ID BIGINT UNSIGNED PRIMARY KEY, CompanyID BIGINT NOT NULL, ' +
                'Body JSON, Bits BIT(8), BinaryData BLOB, Amount DECIMAL(30,10), ObservedAt TIMESTAMP(6), ' +
                'CreatedAt DATETIME NOT NULL DEFAULT \'2020-01-01 00:00:00\', ' +
                'CONSTRAINT FOREIGN KEY (CompanyID) REFERENCES Companies(ID)' + extra + ') ENGINE=InnoDB', [name]);
        }
        await connection.query('CREATE TABLE StackCTRLTenantAIOutputs (ID BIGINT PRIMARY KEY, CompanyID BIGINT, SnapshotID BIGINT UNSIGNED, ' +
            'FOREIGN KEY (SnapshotID) REFERENCES StackCTRLTenantEvidenceSnapshots(ID)) ENGINE=InnoDB');
        await connection.query('CREATE TABLE StackCTRLRawSecurityRecords (CompanyID BIGINT NOT NULL, RecordKey CHAR(64) NOT NULL, ' +
            'RecordJson JSON, PRIMARY KEY (CompanyID,RecordKey)) ENGINE=InnoDB');
    }
    try {
        targetAdmin = await mysql.createConnection(targetOptions);
        assert.notEqual(await check(sourceAdmin), await check(targetAdmin));
        archive = await fs.mkdtemp(path.join(os.tmpdir(), 'stackctrl-archive-fixture-'));
        await sourceAdmin.query('CREATE DATABASE ??', [sourceSchema]); sourceCreated = true;
        await targetAdmin.query('CREATE DATABASE ??', [targetSchema]); targetCreated = true;
        await sourceAdmin.query('CREATE USER ?@? IDENTIFIED BY ?', [readerName, 'localhost', readerPassword]); accountCreated = true;
        await sourceAdmin.query('GRANT SELECT ON ??.* TO ?@?', [sourceSchema, readerName, 'localhost']);
        source = await openSource();
        target = await openTarget();
        await prepare(source);
        await prepare(target);
        await source.query("INSERT INTO Companies VALUES (25, 'Excluded local fixture')");
        await source.query("SET SESSION time_zone = '+00:00'");
        const payload = JSON.stringify({ details: 'quote\\backslash\n🚀é', jsonNumericPrecision: '9007199254740993' });
        const preciseIds = ['9007199254740992', '9007199254740993'];
        for (const rowId of preciseIds) {
            await source.query('INSERT INTO StackCTRLTenantEvidenceSnapshots (ID,CompanyID,Body,Bits,BinaryData,Amount,ObservedAt) VALUES (?,1,?,b\'10110001\',?,?,?)',
                [rowId, payload, Buffer.from([0, 0xff, 0x2f]), '12345678901234567890.0123456789', '2020-01-01 08:10:00.123456']);
        }
        await source.query('INSERT INTO StackCTRLTenantEvidenceSnapshots (ID,CompanyID,Body) VALUES (2,25,JSON_OBJECT())');
        await source.query('INSERT INTO StackCTRLTenantEvidenceSnapshots (ID,CompanyID) VALUES (3,1),(4,1)');
        await source.query('INSERT INTO StackCTRLTenantAIOutputs VALUES (9,1,3)');
        await source.query("INSERT INTO StackCTRLIntelligenceScheduleRuns (ID,CompanyID,RunType) VALUES (1,1,'graph_collection_claim'),(2,1,'manual_snapshot')");
        await source.query('INSERT INTO StackCTRLRawSecurityRecords VALUES (1, ?, ?), (25, ?, ?)',
            ['a'.repeat(64), payload, 'b'.repeat(64), payload]);
        await source.query(
            'INSERT INTO StackCTRLNetworkEvidenceSnapshots (ID,CompanyID,TenantKey,CollectionTrigger,SourceEndpoint,CollectionStatus,' +
            'IsComplete,CollectedAt,EvidenceRecordCount,ServiceCoverageJson,AccessActivityJson,DashboardMetricsJson,SourceAuditJson,EvidenceSha256) ' +
            'VALUES (4893,1,\'sunbird\',\'scheduled\',\'fixture\',\'complete\',1,\'2020-01-01\',1,JSON_OBJECT(),JSON_OBJECT(),JSON_OBJECT(),?,?),' +
            '(4894,1,\'sunbird\',\'scheduled\',\'fixture\',\'complete\',1,\'2020-01-02\',1,JSON_OBJECT(),JSON_OBJECT(),JSON_OBJECT(),?,?)',
            [JSON.stringify({ accountScope: 'a'.repeat(64) }), 'b'.repeat(64),
                JSON.stringify({ accountScope: 'a'.repeat(64), recordSourceSnapshotId: 4893 }), 'b'.repeat(64)]
        );
        await source.query("INSERT INTO StackCTRLNetworkEvidence (SnapshotID,CompanyID,TenantKey,EvidenceKind,Name,ProcessedEvidenceJson,CollectedAt) VALUES (4893,1,'sunbird','access_app','Fixture',?,'2020-01-01')", [payload]);
        await source.query(
            'INSERT INTO StackCTRLNetworkEvidenceSnapshots (ID,CompanyID,TenantKey,CollectionTrigger,SourceEndpoint,' +
            'CollectionStatus,CollectedAt,ServiceCoverageJson,AccessActivityJson,DashboardMetricsJson) ' +
            "VALUES (4895,1,'sunbird','scheduled','fixture','failed','2020-01-02',JSON_OBJECT(),JSON_OBJECT(),JSON_OBJECT())"
        );
        await source.query(
            'INSERT INTO StackCTRLNetworkEvidence (SnapshotID,CompanyID,TenantKey,EvidenceKind,Name,ProcessedEvidenceJson,CollectedAt) VALUES ?',
            [Array.from({ length: 4100 }, (_, index) => [4895, 1, 'sunbird', 'access_app', String(index), payload, '2020-01-02'])]
        );

        const isNetworkRead = sql => sql?.includes('FROM ' + mysql.escapeId('StackCTRLNetworkEvidence')) && sql.includes('ORDER BY ');
        let groupedReads = 0;
        await assert.rejects(exportArchive(archive, async () => {
            const connection = await openReader();
            const query = connection.connection.query.bind(connection.connection);
            connection.connection.query = function (argument, ...rest) {
                if (isNetworkRead(argument?.sql)) {
                    assert.match(argument.sql, /LIMIT 4096$/);
                    if (++groupedReads === 2) throw new Error('simulated command stop');
                }
                return query(argument, ...rest);
            };
            return connection;
        }), /command stop/);
        await assert.rejects(verifyArchive(archive), /incomplete/);
        const networkFolder = path.join(archive, 'StackCTRLNetworkEvidence');
        assert.equal((await fs.readdir(networkFolder)).length, 8, 'one SELECT published eight regular checkpoints');
        const networkLast = path.join(networkFolder, '000000007.ndjson.gz');
        const networkCheckpoint = await fs.readFile(networkLast);
        const first = path.join(archive, 'StackCTRLNetworkEvidenceSnapshots', '000000000.ndjson.gz');
        const initialBytes = await fs.readFile(first);
        await fs.writeFile(first + '.test.partial', 'unpublished interrupted output');
        await source.query("INSERT INTO StackCTRLTenantEvidenceSnapshots (ID,CompanyID) VALUES (9007199254740994,1)");
        let killed = false, timedOut = false, singlePageReads = 0;
        const tenantReadLimits = [];
        await exportArchive(archive, async () => {
            const connection = await openReader();
            const query = connection.connection.query.bind(connection.connection);
            connection.connection.query = function (argument, ...rest) {
                const networkRead = isNetworkRead(argument?.sql);
                if (networkRead && killed && !timedOut) {
                    assert.match(argument.sql, /LIMIT 4096$/);
                    timedOut = true;
                    return { stream: () => new Readable({
                        objectMode: true,
                        read() { this.destroy(Object.assign(new Error('simulated MySQL timeout'), { code: 'ER_QUERY_TIMEOUT' })); }
                    }) };
                }
                if (networkRead && timedOut) {
                    assert.match(argument.sql, /LIMIT 512$/);
                    singlePageReads++;
                }
                const command = query(argument, ...rest);
                if (argument?.sql?.includes('FROM ' + mysql.escapeId('StackCTRLTenantEvidenceSnapshots')) &&
                    argument.sql.includes('ORDER BY ')) {
                    tenantReadLimits.push(Number(argument.sql.match(/LIMIT (\d+)$/)[1]));
                    if (tenantReadLimits.length === 1) {
                        const original = command.stream.bind(command);
                        command.stream = (...options) => Readable.from((async function* () {
                            let count = 0;
                            for await (const row of original(...options)) {
                                if (count++ < 2) yield row;
                            }
                            throw Object.assign(new Error('simulated timeout after two tenant rows'), { code: 'ER_QUERY_TIMEOUT' });
                        })());
                    }
                }
                if (networkRead && !killed) {
                    killed = true;
                    const original = command.stream.bind(command);
                    command.stream = (...options) => {
                        const stream = original(...options);
                        connection.connection.stream.destroy();
                        return stream;
                    };
                }
                return command;
            };
            return connection;
        });
        assert.ok(killed);
        assert.ok(timedOut);
        assert.equal(singlePageReads, 2, 'remaining short page and fresh empty query close the table');
        assert.deepEqual(tenantReadLimits, [4, 1, 1, 1, 1], 'tenant snapshot timeout resumes after streamed rows');
        assert.deepEqual(await fs.readFile(networkLast), networkCheckpoint);
        assert.deepEqual(await fs.readFile(first), initialBytes);
        const args = [require.resolve('../scripts/stackctrl-company-archive.js'), 'verify', archive];
        const { stdout } = await promisify(execFile)(process.execPath, args);
        const checked = JSON.parse(stdout);
        assert.equal(checked.tables.StackCTRLNetworkEvidence.rows, 4101);
        assert.equal(checked.tables.StackCTRLNetworkEvidence.parts, 10);
        assert.equal(checked.tables.StackCTRLTenantEvidenceSnapshots.rows, 4);
        assert.equal(checked.tables.StackCTRLTenantEvidenceSnapshots.parts, 2, 'archive keeps a single data checkpoint');
        assert.equal(checked.tables.StackCTRLTenantEvidenceSnapshots.last, preciseIds[1]);
        assert.equal(checked.tables.StackCTRLIntelligenceScheduleRuns.rows, 1);
        assert.equal(checked.tables.StackCTRLRawSecurityRecords.rows, 1);
        const plan = await planTenantSnapshotRetention(archive, { before: '2025-01-01' });
        assert.equal(plan.deletionAuthorized, false);
        assert.equal(plan.rows.length, 4);
        assert.equal(plan.rows[0].snapshotId, '3');
        assert.deepEqual(plan.rows[0].holds, ['StackCTRLTenantAIOutputs']);
        assert.equal(plan.rows[1].disposition, 'pending_live_and_external_dependency_checks');
        assert.ok(plan.rows.slice(2).every(row => row.holds.includes('latest_or_previous_snapshot')));
        assert.ok(plan.unverifiedDependencyColumns.includes('StackCTRLIntelligenceSourceStatus.SnapshotID'));
        assert.equal((await reconcileArchive(archive, openReader)).archiveSha256, checked.archiveSha256);
        await assert.rejects(restoreArchive(archive, openSource), /separate server/);
        await restoreArchive(archive, openTarget);
        await restoreArchive(archive, openTarget);
        await target.query("SET SESSION time_zone = '+00:00'");
        const [restored] = await target.query('SELECT CAST(ID AS CHAR) AS ID, HEX(Bits) AS Bits, HEX(BinaryData) AS Bytes,' +
            ' Amount, DATE_FORMAT(ObservedAt, \'%Y-%m-%d %H:%i:%s.%f\') AS ObservedAt, Body FROM StackCTRLTenantEvidenceSnapshots WHERE ID > 4 ORDER BY ID');
        assert.deepEqual(restored.map(row => row.ID), preciseIds);
        assert.equal(restored[0].Bits, 'B1');
        assert.equal(restored[0].Bytes, '00FF2F');
        assert.equal(restored[0].Amount, '12345678901234567890.0123456789');
        assert.equal(restored[0].ObservedAt, '2020-01-01 08:10:00.123456');
        assert.deepEqual(restored[0].Body, JSON.parse(payload));
        await target.query(await fs.readFile(require.resolve('../sql/stackctrl-network-evidence-consumer-view.sql'), 'utf8'));
        const [projection] = await target.query('SELECT SnapshotID, RecordSourceSnapshotID FROM vw_StackCTRLNetworkEvidenceRecords WHERE CompanyID = 1 ORDER BY SnapshotID');
        assert.deepEqual(projection, [{ SnapshotID: 4893, RecordSourceSnapshotID: 4893 }, { SnapshotID: 4894, RecordSourceSnapshotID: 4893 }]);
        const [[company]] = await target.query('SELECT COUNT(*) AS n FROM Companies');
        assert.equal(company.n, 1);

        await target.query('UPDATE StackCTRLTenantEvidenceSnapshots SET Body = JSON_OBJECT() WHERE ID = CAST(? AS UNSIGNED)', [preciseIds[1]]);
        await assert.rejects(restoreArchive(archive, openTarget), /differs or conflicts/);
        await source.query('INSERT INTO StackCTRLTenantEvidenceSnapshots (ID,CompanyID) VALUES (5,1)');
        await assert.rejects(reconcileArchive(archive, openReader), /Source row changed|coverage/);
        await source.query('DELETE FROM StackCTRLTenantEvidenceSnapshots WHERE ID = 5');
        await source.query('UPDATE StackCTRLTenantEvidenceSnapshots SET Body = JSON_OBJECT() WHERE ID = CAST(? AS UNSIGNED)', [preciseIds[1]]);
        await assert.rejects(reconcileArchive(archive, openReader), /Source row changed/);
        await fs.writeFile(first, initialBytes.subarray(0, 24));
        await assert.rejects(verifyArchive(archive), /archive segment|unexpected end/i);
        t.diagnostic('Verified immutable resume, a disconnected source socket, lossless field types, Phase 4 reads, and drift and corruption detection.');
    } finally {
        await source?.end();
        await target?.end();
        if (sourceCreated) await sourceAdmin.query('DROP DATABASE ??', [sourceSchema]);
        if (targetCreated) await targetAdmin.query('DROP DATABASE ??', [targetSchema]);
        if (accountCreated) await sourceAdmin.query('DROP USER ?@?', [readerName, 'localhost']);
        await targetAdmin?.end();
        await sourceAdmin.end();
        if (archive) await fs.rm(archive, { recursive: true, force: true });
    }
});
