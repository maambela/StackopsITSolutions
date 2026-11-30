const { serializeJsonChunks, serializedJsonBytes } = require('./intelligence-payload-chunks');

const powerBiBudget = 8 * 1024 ** 2;
const schedulerBudget = 48 * 1024 ** 2;
let active = false;
const waiting = [];

function reportingSizeError(message = 'Reporting data exceeds the response limit. Use a smaller page or a narrower filter.') {
    return Object.assign(new Error(message), { statusCode: 413, code: 'REPORTING_RESPONSE_TOO_LARGE' });
}

async function withReportingRead(response, work) {
    if (active) {
        const busy = () => Object.assign(new Error('A reporting read is in progress. Retry shortly.'), { statusCode: 503, code: 'REPORTING_READ_BUSY' });
        if (waiting.length >= 4) throw busy();
        await new Promise((resolve, reject) => {
            const remove = () => {
                clearTimeout(timer);
                response.off('close', abandon);
                const index = waiting.indexOf(admit);
                if (index !== -1) waiting.splice(index, 1);
            };
            const abandon = () => { remove(); reject(busy()); };
            const admit = () => { remove(); resolve(); };
            const timer = setTimeout(abandon, 2000);
            timer.unref();
            response.once('close', abandon);
            waiting.push(admit);
        });
    } else active = true;
    let completed = false;
    const release = () => {
        response.off('finish', release);
        response.off('close', release);
        if (waiting.length) waiting.shift()();
        else active = false;
    };
    try {
        const result = response.destroyed ? undefined : await work();
        completed = true;
        return result;
    } finally {
        if (!completed || !response.writableEnded || response.writableFinished || response.destroyed) release();
        else {
            response.once('finish', release);
            response.once('close', release);
        }
    }
}

async function sendBoundedReport(response, value, limit = powerBiBudget) {
    const bytes = serializedJsonBytes(value, limit);
    if (bytes > limit) throw reportingSizeError();
    if (bytes <= 1024 ** 2) return response.json(value);
    response.type('application/json');
    try {
        for (const chunk of serializeJsonChunks(value)) {
            if (response.destroyed) return;
            // The encoder reuses its chunk buffer, so wait until the socket
            // has consumed this chunk before advancing the iterator.
            await new Promise((resolve, reject) => {
                const onClose = () => resolve();
                response.once('close', onClose);
                response.write(chunk, error => {
                    response.off('close', onClose);
                    if (error) reject(error);
                    else resolve();
                });
            });
        }
        if (!response.destroyed) response.end();
    } catch (error) {
        if (!response.destroyed) response.destroy(error);
    }
}

function createReportingRowBudget(limit = powerBiBudget) {
    let remaining = limit;
    return row => {
        remaining -= serializedJsonBytes(row, remaining) + 1;
        if (remaining < 0) throw reportingSizeError();
        return row;
    };
}

// The Promise API would collect the complete SQL result before its size can be
// checked. Pause the underlying driver between rows and discard an unfinished
// connection if the budget is hit, so the rest of the query cannot accumulate.
async function readReportingRows(database, sql, params, measure = createReportingRowBudget()) {
    if (!database.pool || typeof database.getConnection !== 'function') {
        const [rows] = await database.query(sql, params);
        return rows.map(measure);
    }
    const connection = await database.getConnection();
    const driver = connection.connection;
    let stream;
    const onDisconnect = error => stream?.destroy(error);
    driver.on('error', onDisconnect);
    let timer;
    try {
        stream = driver.query(sql, params).stream({ highWaterMark: 1 });
        timer = setTimeout(() => stream.destroy(Object.assign(new Error('Reporting database read timed out.'), { statusCode: 504 })), 30000);
        timer.unref();
        const rows = [];
        for await (const row of stream) rows.push(measure(row));
        connection.release();
        return rows;
    } catch (error) {
        connection.destroy();
        throw error;
    } finally {
        clearTimeout(timer);
        driver.off('error', onDisconnect);
    }
}

module.exports = {
    createReportingRowBudget, powerBiBudget, readReportingRows, reportingSizeError, schedulerBudget,
    sendBoundedReport, withReportingRead
};
