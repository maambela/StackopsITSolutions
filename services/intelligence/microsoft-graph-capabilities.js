const RISKY_USERS = '/v1.0/identityProtection/riskyUsers';
const HUNTING_TABLES = new Set(['EmailEvents', 'IdentityLogonEvents']);

function classifyGraphCapabilityFailure(source, failure) {
    const status = failure?.httpStatus ?? failure?.status;
    const detail = failure?.errorDetail || failure?.message || '';
    if (source === RISKY_USERS && status === 403 &&
        /\b(?:your|this|the) tenant is not licen[sc]ed for this feature\b/i.test(detail)) {
        return 'risk_source_unlicensed';
    }
    if (status !== 400 || !HUNTING_TABLES.has(source)) return null;

    const namedTable = new RegExp(
        "\\bfailed to resolve table(?: or column expression)? named ['\x22`]" + source + "['\x22`]", 'i'
    );
    return namedTable.test(detail) ? 'hunting_table_unavailable' : null;
}

function createGraphCapabilityCooldown({
    now = Date.now,
    cooldownMs = 15 * 60_000,
    maxEntries = 128,
    maxActive = 32
} = {}) {
    if (!Number.isSafeInteger(cooldownMs) || cooldownMs < 1 || cooldownMs > 60 * 60_000 ||
        !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1024 ||
        !Number.isSafeInteger(maxActive) || maxActive < 1 || maxActive > 128) {
        throw new RangeError('Invalid Graph capability cooldown limits');
    }
    const blocked = new Map();
    const active = new Map();

    function run({ companyId, tenantId, applicationId, source }, probe) {
        if (!Number.isSafeInteger(Number(companyId)) || Number(companyId) < 1 ||
            ![tenantId, applicationId, source].every(value => typeof value === 'string' && value.trim().length && value.length <= 200) ||
            typeof probe !== 'function') {
            throw new TypeError('A scoped Graph capability probe is required');
        }
        const key = JSON.stringify([Number(companyId), tenantId.trim().toLowerCase(), applicationId.trim().toLowerCase(), source]);
        const existing = active.get(key);
        if (existing) return existing;

        const previous = blocked.get(key);
        if (previous?.retryAt > now()) return Promise.resolve({ status: 'cooldown', ...previous });
        blocked.delete(key);
        if (active.size >= maxActive) return Promise.resolve({ status: 'probe_busy' });

        function rememberFailure(failure) {
            const reason = classifyGraphCapabilityFailure(source, failure);
            if (!reason) return;
            if (blocked.size >= maxEntries) blocked.delete(blocked.keys().next().value);
            blocked.set(key, { reason, retryAt: now() + cooldownMs });
        }

        const pending = Promise.resolve().then(probe).then(result => {
            rememberFailure(result);
            return { status: 'probed', result };
        }, error => {
            rememberFailure(error);
            throw error;
        }).finally(() => active.delete(key));
        active.set(key, pending);
        return pending;
    }

    return { run };
}

module.exports = { classifyGraphCapabilityFailure, createGraphCapabilityCooldown };
