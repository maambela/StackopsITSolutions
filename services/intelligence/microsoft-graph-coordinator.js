const { performance } = require('node:perf_hooks');
const { createHash } = require('node:crypto');

function createGraphCoordinator({ concurrency = 6, maxQueued = 64, maxBackgroundActive = 2, now = Date.now } = {}) {
    let active = 0;
    let activeBackground = 0;
    let yieldToOldest = false;
    const pending = new Set();
    const cooldowns = new Map();
    const rejectedTokens = new Set();
    const tokenKey = token => createHash('sha256').update(String(token)).digest('hex');

    function isTokenRejected(token) {
        if (!rejectedTokens.size) return false;
        return rejectedTokens.has(tokenKey(token));
    }

    function rejectToken(token) {
        const key = tokenKey(token);
        if (rejectedTokens.has(key)) return;
        if (rejectedTokens.size >= 128) rejectedTokens.delete(rejectedTokens.values().next().value);
        rejectedTokens.add(key);
        console.warn('[Runtime]', JSON.stringify({ event: 'graph_bearer_rejected', httpStatus: 401 }));
    }

    function assertTokenUsable(token) {
        if (!isTokenRejected(token)) return;
        throw Object.assign(new Error('Microsoft Graph authentication was rejected for this bearer.'), {
            code: 'GRAPH_TOKEN_REJECTED', status: 401
        });
    }

    function throttleKey(url, token) {
        const path = String(url).split('?')[0].toLowerCase();
        const family = path.endsWith('/auditlogs/signins') ? 'signins'
            : path.endsWith('/authentication/methods') ? 'auth-methods' : null;
        return family && tokenKey(token) + ':' + family;
    }

    function recordThrottle(key, retryAfterMs) {
        if (!key) return;
        if (!cooldowns.has(key) && cooldowns.size >= 128) cooldowns.delete(cooldowns.keys().next().value);
        cooldowns.set(key, Math.max(cooldowns.get(key) || 0, now() + (retryAfterMs ?? 1500)));
    }

    function assertAvailable(key) {
        const until = cooldowns.get(key);
        if (until === undefined) return;
        if (until <= now()) {
            cooldowns.delete(key);
            return;
        }
        throw Object.assign(new Error('Microsoft Graph request deferred during provider backoff.'), {
            code: 'GRAPH_THROTTLE_ACTIVE', status: 429, retryAfterMs: until - now()
        });
    }

    function drain() {
        while (active < concurrency && pending.size) {
            const normalEntries = [...pending].filter(entry => !entry.background);
            const backgroundEntries = [...pending].filter(entry => entry.background);
            if (!normalEntries.length && activeBackground >= maxBackgroundActive) break;
            const dispatchableEntries = normalEntries.length ? normalEntries : backgroundEntries;
            const oldest = dispatchableEntries[0];
            const preferred = !yieldToOldest && dispatchableEntries.find(entry => entry.preferDispatch);
            const entry = preferred || oldest;
            yieldToOldest = entry !== oldest;
            pending.delete(entry);
            entry.signal.removeEventListener('abort', entry.abort);
            active++;
            if (entry.background) activeBackground++;
            entry.resolve(() => {
                active--;
                if (entry.background) activeBackground--;
                drain();
            });
        }
    }

    async function run(signal, operation, { preferDispatch = false, background = false } = {}) {
        signal.throwIfAborted();
        if (active >= concurrency && pending.size >= maxQueued) {
            const error = new Error('Microsoft Graph request queue is full');
            error.code = 'GRAPH_QUEUE_FULL';
            throw error;
        }
        const queuedAt = performance.now();
        const release = await new Promise((resolve, reject) => {
            const entry = { signal, resolve, preferDispatch, background, abort() {
                pending.delete(entry);
                reject(signal.reason);
            } };
            pending.add(entry);
            signal.addEventListener('abort', entry.abort, { once: true });
            drain();
        });
        try {
            signal.throwIfAborted();
            return await operation(performance.now() - queuedAt);
        } finally {
            release();
        }
    }

    return { run, throttleKey, recordThrottle, assertAvailable, isTokenRejected, rejectToken, assertTokenUsable };
}

const graphCoordinator = createGraphCoordinator();

module.exports = { createGraphCoordinator, graphCoordinator };
