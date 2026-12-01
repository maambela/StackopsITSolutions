const { fetchGraphCollectionWithRetry } = require('./microsoft-graph-collection');

const GRAPH_ORIGIN = 'https://graph.microsoft.com';
const GRAPH_PAGE_BYTES = 4 * 1024 * 1024;
const GRAPH_RUN_BYTES = 8 * 1024 * 1024;
const GRAPH_RUN_MS = 60_000;

function isGraphContinuation(value, path) {
    if (typeof value !== 'string' || value.length > 16_384 || value.trim() !== value) return false;
    const url = URL.parse(value);
    return Boolean(url && url.origin === GRAPH_ORIGIN && !url.username && !url.password &&
        !url.hash && url.pathname.toLowerCase() === path.toLowerCase());
}

function graphLimit(value, maximum, name) {
    if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
        throw new RangeError(`Invalid Graph ${name} limit`);
    }
    return value;
}

async function readText(response, maxBytes, budget, successfulResponse) {
    const reader = response.body?.getReader();
    if (!reader) return '';
    const decoder = new TextDecoder();
    let bytes = 0;
    let text = '';
    let ended = false;
    try {
        while (!ended) {
            const { done, value } = await reader.read();
            ended = done;
            if (done) break;
            bytes += value.byteLength;
            budget.remaining -= value.byteLength;
            if (bytes > maxBytes || budget.remaining < 0) {
                if (successfulResponse && bytes > maxBytes) budget.limit = 'page_bytes';
                else if (budget.remaining < 0) budget.limit = 'run_bytes';
                throw new Error('Microsoft Graph response exceeds its byte budget');
            }
            text += decoder.decode(value, { stream: true });
        }
        return text + decoder.decode();
    } finally {
        if (!ended) void reader.cancel().catch(() => {});
        reader.releaseLock();
    }
}

function fetchBoundedGraphPage({ url, token, signal, fetchImpl = globalThis.fetch, now, timeoutMs, maxPageBytes, budget, label }) {
    signal?.throwIfAborted();
    budget.limit = null;
    return fetchGraphCollectionWithRetry({
        url, token, now, timeoutMs, label, background: true,
        fetchImpl: (address, options) => {
            signal?.throwIfAborted();
            if (budget.remaining <= 0) throw new Error('Microsoft Graph run byte budget is exhausted');
            return fetchImpl(address, {
                ...options, redirect: 'error',
                signal: signal ? AbortSignal.any([signal, options.signal]) : options.signal
            });
        },
        readJson: async response => JSON.parse(await readText(response, maxPageBytes, budget, true)),
        readError: response => readText(response, 8192, budget, false)
    });
}

module.exports = {
    GRAPH_ORIGIN, GRAPH_PAGE_BYTES, GRAPH_RUN_BYTES, GRAPH_RUN_MS,
    isGraphContinuation, graphLimit, fetchBoundedGraphPage
};
