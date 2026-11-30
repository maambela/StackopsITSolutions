const fs = require('node:fs/promises');
const mysql = require('mysql2/promise');
const { planCompany1Retention, applyCompany1Retention, planNetworkHistoryRetention } = require('../services/intelligence/network-evidence-retention');
const { assessLargeTableStorage } = require('../services/intelligence/large-table-storage-plan');

async function assess(pool, before, rangeFile) {
    const windows = rangeFile ? JSON.parse(await fs.readFile(rangeFile, 'utf8')) : {};
    const inventorySql = await fs.readFile(require.resolve('../sql/stackctrl-network-evidence-reader-inventory.sql'), 'utf8');
    const connection = await pool.getConnection();
    try {
        await connection.query('START TRANSACTION READ ONLY');
        const result = await assessLargeTableStorage(connection, { before, windows });
        const [visibleNetworkEvidenceConsumers] = await connection.query(inventorySql);
        return { ...result, visibleNetworkEvidenceConsumers };
    } finally {
        connection.destroy();
    }
}

async function main() {
    const [mode, value, cursor, ...extra] = process.argv.slice(2);
    if (!['--dry-run', '--apply-approved', '--assess-large-tables', '--plan-network-history'].includes(mode) || !value ||
        extra.length > (mode === '--plan-network-history' ? 1 : 0) ||
        (mode === '--plan-network-history' && !/^[1-9][0-9]*$/.test(cursor || '')) ||
        (mode === '--apply-approved' && cursor !== undefined)) {
        throw new Error('Usage: --plan-network-history YYYY-MM-DD companyId [options.json], --assess-large-tables YYYY-MM-DD [id-ranges.json], --dry-run YYYY-MM-DD [afterId], or --apply-approved reviewed-approval.json');
    }
    const { DB_HOST, DB_SOCKET_PATH, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME } = process.env;
    if ((!DB_HOST && !DB_SOCKET_PATH) || !DB_USER || !DB_NAME) throw new Error('Supply explicit database connection settings.');
    const pool = mysql.createPool({
        host: DB_HOST, socketPath: DB_SOCKET_PATH, port: Number(DB_PORT || 3306), user: DB_USER,
        password: DB_PASSWORD, database: DB_NAME, timezone: 'Z', connectionLimit: 1, connectTimeout: 10000
    });
    try {
        let result;
        if (mode === '--assess-large-tables') result = await assess(pool, value, cursor);
        else if (mode === '--dry-run') result = await planCompany1Retention(pool, { before: value, afterId: Number(cursor ?? 0) });
        else if (mode === '--plan-network-history') {
            const options = extra[0] ? JSON.parse((await fs.readFile(extra[0], 'utf8')).replace(/^\uFEFF/, '')) : {};
            result = await planNetworkHistoryRetention(pool, { ...options, before: value, companyId: Number(cursor) });
        }
        else result = await applyCompany1Retention(pool, JSON.parse(await fs.readFile(value, 'utf8')));
        console.log(JSON.stringify(result, null, 2));
    } finally {
        await pool.end();
    }
}

main().catch(error => {
    console.error(error.code || error.message);
    process.exitCode = 1;
});
