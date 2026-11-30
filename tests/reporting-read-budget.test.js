const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const test = require('node:test');
const { sendBoundedReport, withReportingRead } = require('../services/intelligence/reporting-read-budget');

class TestResponse extends EventEmitter {
    destroyed = false;
    writableEnded = false;
    writableFinished = false;

    finish() {
        this.writableFinished = true;
        this.emit('finish');
    }
}

test('reporting reads admit two concurrent responses and drain a bounded burst without 503s', async () => {
    const requestCount = 12;
    let active = 0;
    let peak = 0;
    let completed = 0;
    const requests = Array.from({ length: requestCount }, (_, id) => {
        const response = new TestResponse();
        return withReportingRead(response, async () => {
            active++;
            peak = Math.max(peak, active);
            await new Promise(resolve => setTimeout(resolve, 5));
            active--;
            response.writableEnded = true;
            setImmediate(() => {
                response.finish();
                completed++;
            });
            return id;
        });
    });

    assert.deepEqual(await Promise.all(requests), Array.from({ length: requestCount }, (_, id) => id));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(peak, 2);
    assert.equal(completed, requestCount);
});

test('reporting reads reject only after the active slots and bounded queue are full', async () => {
    let releaseFirst;
    let releaseSecond;
    const first = withReportingRead(new TestResponse(), () => new Promise(resolve => { releaseFirst = resolve; }));
    const second = withReportingRead(new TestResponse(), () => new Promise(resolve => { releaseSecond = resolve; }));
    const queued = Array.from({ length: 12 }, () => withReportingRead(new TestResponse(), async () => {}));
    const overflow = withReportingRead(new TestResponse(), async () => {});

    await assert.rejects(overflow, error => error.code === 'REPORTING_READ_BUSY' && error.statusCode === 503);
    releaseFirst();
    releaseSecond();
    await Promise.all([first, second, ...queued]);
});

test('oversized report validation yields to the event loop before rejecting', async () => {
    let timerRan = false;
    setImmediate(() => { timerRan = true; });
    await assert.rejects(
        sendBoundedReport({ destroyed: false }, { payload: 'x'.repeat(2 * 1024 * 1024) }, 1024 * 1024),
        error => error.code === 'REPORTING_RESPONSE_TOO_LARGE' && error.statusCode === 413
    );
    assert.equal(timerRan, true);
});
