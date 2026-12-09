const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const { TextDecoder, TextEncoder } = require('node:util');

const source = fs.readFileSync(require.resolve('../js/clientportal.js'), 'utf8');
const start = source.indexOf('async function fetchSunbirdSecurityEventsData(');
const end = source.indexOf('\nasync function fetchSunbirdBackupRecoveryData(', start);
const implementation = source.slice(start, end);

function createContext(fetch) {
    const context = vm.createContext({
        localStorage: { getItem: key => key === 'authToken' ? 'test-token' : null },
        AbortController,
        setTimeout,
        clearTimeout,
        fetch,
        TextDecoder,
        normalizeSunbirdSecurityData: data => data
    });
    vm.runInContext(implementation, context);
    return context;
}

test('mobile security refresh aborts a stalled request and reports a timeout', async () => {
    const context = createContext((url, options) => new Promise((resolve, reject) => {
        options.signal.addEventListener('abort', () => reject(new Error('aborted')));
    }));

    await assert.rejects(
        context.fetchSunbirdSecurityEventsData({ timeoutMs: 10 }),
        /timed out after 10 ms/
    );
});

test('security refresh still returns a completed response before its deadline', async () => {
    const context = createContext(async () => ({
        ok: true,
        json: async () => ({ success: true, findings: [] })
    }));

    const result = await context.fetchSunbirdSecurityEventsData({ timeoutMs: 1000 });
    assert.equal(result.success, true);
    assert.deepEqual(result.findings, []);
});

test('mobile security refresh consumes streamed progress and the completed dashboard payload', async () => {
    const streamEvents = [
        { type: 'start' },
        { type: 'records', records: [] },
        { type: 'complete', payload: { success: true, findings: [{ id: 'finding-1' }] } }
    ];
    const encoder = new TextEncoder();
    let requestedUrl;
    const context = createContext(async url => {
        requestedUrl = url;
        let index = 0;
        return {
            ok: true,
            body: {
                getReader: () => ({
                    async read() {
                        if (index >= streamEvents.length) return { value: undefined, done: true };
                        return { value: encoder.encode(JSON.stringify(streamEvents[index++]) + '\n'), done: false };
                    },
                    releaseLock() {}
                })
            }
        };
    });
    const received = [];

    const result = await context.fetchSunbirdSecurityEventsData({
        timeoutMs: 1000,
        onEvent: event => received.push(event.type)
    });

    assert.match(requestedUrl, /\/api\/security-events\?stream=1/);
    assert.deepEqual(received, ['start', 'records', 'complete']);
    assert.equal(result.findings[0].id, 'finding-1');
});

test('streamed security refresh rejects an unsuccessful dashboard payload', async () => {
    const encoder = new TextEncoder();
    const context = createContext(async () => ({
        ok: true,
        body: {
            getReader: () => {
                let sent = false;
                return {
                    async read() {
                        if (sent) return { value: undefined, done: true };
                        sent = true;
                        return {
                            value: encoder.encode(JSON.stringify({
                                type: 'complete',
                                payload: { success: false, message: 'No verified dashboard result' }
                            }) + '\n'),
                            done: false
                        };
                    },
                    releaseLock() {}
                };
            }
        }
    }));

    await assert.rejects(
        context.fetchSunbirdSecurityEventsData({ timeoutMs: 1000, onEvent() {} }),
        /No verified dashboard result/
    );
});
