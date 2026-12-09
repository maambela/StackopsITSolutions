const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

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
