const fs = require('node:fs/promises');
const mysql = require('mysql2/promise');
const { planCompany1Retention, applyCompany1Retention } = require('../services/intelligence/network-evidence-retention');

async function main() {
    const [mode, value, cursor, ...extra] = process.argv.slice(2);
    if (!['--dry-run', '--apply-approved'].includes(mode) || !value ||
        extra.length || (mode === '--apply-approved' && cursor !== undefined)) {
        throw new Error('Usage: --dry-run YYYY-MM-DD [afterId] or --apply-approved reviewed-approval.json');
    }
    const { DB_HOST, DB_SOCKET_PATH, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME } = process.env;
    if ((!DB_HOST && !DB_SOCKET_PATH) || !DB_USER || !DB_NAME) throw new Error('Supply explicit database connection settings.');
    const pool = mysql.createPool({
        host: DB_HOST, socketPath: DB_SOCKET_PATH, port: Number(DB_PORT || 3306), user: DB_USER,
        password: DB_PASSWORD, database: DB_NAME, timezone: 'Z', connectionLimit: 1, connectTimeout: 10000
    });
    try {
        const result = mode === '--dry-run'
            ? await planCompany1Retention(pool, { before: value, afterId: Number(cursor ?? 0) })
            : await applyCompany1Retention(pool, JSON.parse(await fs.readFile(value, 'utf8')));
        console.log(JSON.stringify(result, null, 2));
    } finally {
        await pool.end();
    }
}

main().catch(error => {
    console.error(error.code || error.message);
    process.exitCode = 1;
});
