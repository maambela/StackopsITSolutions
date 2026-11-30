const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual } = require('node:util');
const { loadIntelligencePayload, serializedJsonBytes } = require('./intelligence-payload-chunks');

const markerKey = '$stackctrlSnapshotStorage';
const columnsByField = { evidence: 'EvidenceJson', metrics: 'MetricsJson' };
const markerPath = `$."${markerKey}"`;
const markerPresentSql = `JSON_CONTAINS_PATH(ContextJson, 'one', '${markerPath}')`;
const canonicalEvidenceSql = `IF(${markerPresentSql}, EvidenceJson, NULL) AS EvidenceJson`;
const fieldSizeSql = (field, column, type) => `IF(JSON_CONTAINS(JSON_EXTRACT(ContextJson, '${markerPath}.fields'), '"${field}"'),
                        IF(JSON_TYPE(${column}) = '${type}', ${Buffer.byteLength(JSON.stringify(field)) + 4} + OCTET_LENGTH(${column}), NULL), 0)`;
// MySQL JSON text renders each member as a quoted key, colon-space, and value.
// Counting one comma-space per member cancels the missing comma on the final member.
const logicalContextBytesSql = `CASE
                    WHEN NOT ${markerPresentSql} THEN OCTET_LENGTH(ContextJson)
                    WHEN JSON_EXTRACT(ContextJson, '${markerPath}.version') = CAST('2' AS JSON)
                    THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(ContextJson, '${markerPath}.logicalBytes')) AS UNSIGNED)
                    WHEN JSON_EXTRACT(ContextJson, '${markerPath}.version') = CAST('1' AS JSON)
                        AND JSON_TYPE(JSON_EXTRACT(ContextJson, '${markerPath}.fields')) = 'ARRAY'
                        AND JSON_LENGTH(ContextJson, '${markerPath}.fields') BETWEEN 1 AND 2
                    THEN OCTET_LENGTH(ContextJson) - OCTET_LENGTH(JSON_EXTRACT(ContextJson, '${markerPath}'))
                        - ${Buffer.byteLength(JSON.stringify(markerKey)) + 4}
                        + ${fieldSizeSql('evidence', 'EvidenceJson', 'ARRAY')}
                        + ${fieldSizeSql('metrics', 'MetricsJson', 'OBJECT')}
                END`;

const reported = new Set();

function parsed(value) {
    if (typeof value !== 'string') return value;
    try {
        return JSON.parse(value);
    } catch {
        return undefined;
    }
}

function object(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function invalid(logger, code, message) {
    if (logger?.warn && !reported.has(code)) {
        reported.add(code);
        logger.warn({ event: 'tenant_snapshot_storage_invalid', code });
    }
    throw Object.assign(new Error(message), { code });
}

function compareNativeJsonKeys(left, right) {
    // MySQL binary JSON sorts object keys by UTF-8 byte length, then byte value.
    const a = Buffer.from(left);
    const b = Buffer.from(right);
    return a.length - b.length || a.compare(b);
}

function hydrateTenantSnapshot(row, { companyId, tenantKey, logger, nativeJsonOrder = true } = {}) {
    const expected = Number(companyId);
    if (!Number.isSafeInteger(expected) || expected < 1 || Number(row?.CompanyID) !== expected ||
        (tenantKey !== undefined && row.TenantKey !== tenantKey)) {
        invalid(logger, 'TENANT_SNAPSHOT_SCOPE_MISMATCH', 'Snapshot scope mismatch');
    }

    const start = performance.now();
    const context = parsed(row.ContextJson);
    if (!object(context) || !Object.hasOwn(context, markerKey)) return row;

    // This top-level name is reserved by the storage format. The legacy writer
    // constructs its top-level fields explicitly and never emits this key.
    const marker = context[markerKey];
    if (!object(marker) || !Number.isSafeInteger(marker.version) || marker.version < 1) {
        invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid snapshot storage marker');
    }
    if (marker.version !== 1) {
        invalid(logger, 'TENANT_SNAPSHOT_UNSUPPORTED_VERSION', 'Unsupported snapshot storage version');
    }
    const { fields, order } = marker;
    if (Object.keys(marker).length !== 3 ||
        !Array.isArray(fields) || !fields.length || new Set(fields).size !== fields.length ||
        !fields.every(field => typeof field === 'string' && Object.hasOwn(columnsByField, field) && !Object.hasOwn(context, field)) ||
        !Array.isArray(order) || new Set(order).size !== order.length ||
        order.length !== Object.keys(context).length - 1 + fields.length ||
        !order.every(key => typeof key === 'string' && key !== markerKey && (Object.hasOwn(context, key) || fields.includes(key)))) {
        invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid snapshot storage marker');
    }
    if (typeof row.TenantKey !== 'string' || !row.TenantKey ||
        (Object.hasOwn(context, 'tenant') && (!object(context.tenant) ||
            (Object.hasOwn(context.tenant, 'companyId') && Number(context.tenant.companyId) !== expected) ||
            (Object.hasOwn(context.tenant, 'tenantKey') && context.tenant.tenantKey !== row.TenantKey)))) {
        invalid(logger, 'TENANT_SNAPSHOT_SCOPE_MISMATCH', 'Snapshot scope mismatch');
    }

    const restored = new Map();
    for (const field of fields) {
        const value = parsed(row[columnsByField[field]]);
        if (field === 'evidence' ? !Array.isArray(value) : !object(value)) {
            invalid(logger, `TENANT_SNAPSHOT_MISSING_${field.toUpperCase()}`, `Missing canonical ${field}`);
        }
        restored.set(field, value);
    }

    const keys = nativeJsonOrder ? [...order].sort(compareNativeJsonKeys) : order;
    const logicalContext = Object.fromEntries(keys.map(key => [key, restored.has(key) ? restored.get(key) : context[key]]));
    const serialized = typeof row.ContextJson === 'string';
    const result = { ...row, ContextJson: serialized ? JSON.stringify(logicalContext) : logicalContext };
    if (logger?.info && !reported.has(marker.version)) {
        reported.add(marker.version);
        logger.info({
            event: 'tenant_snapshot_hydrated',
            storageVersion: marker.version,
            storedContextBytes: Buffer.byteLength(serialized ? row.ContextJson : JSON.stringify(context)),
            logicalContextBytes: Buffer.byteLength(serialized ? result.ContextJson : JSON.stringify(logicalContext)),
            hydrationMs: Number((performance.now() - start).toFixed(2))
        });
    }
    return result;
}

function prepareChunkedSnapshot(built, payloadWriter) {
    const context = { ...built.context };
    const topEvidence = isDeepStrictEqual(context.evidence, built.evidence);
    const topMetrics = isDeepStrictEqual(context.metrics, built.metrics);
    const sourceReferences = [];
    if (topEvidence) delete context.evidence;
    if (topMetrics) delete context.metrics;
    const evidenceGroups = new Map();
    built.evidence.forEach((entry, index) => {
        const group = evidenceGroups.get(entry.sourceKey);
        if (!group) evidenceGroups.set(entry.sourceKey, { start: index, data: [entry.data] });
        else if (group.start + group.data.length === index) group.data.push(entry.data);
        else group.contiguous = false;
    });
    if (Array.isArray(context.sources)) {
        context.sources = context.sources.map((item, index) => {
            if (!object(item)) return item;
            const source = { ...item };
            const ref = { index };
            const group = evidenceGroups.get(item.sourceKey);
            if (group && group.contiguous !== false && isDeepStrictEqual(group.data, item.evidence)) {
                ref.evidence = [group.start, group.data.length];
                delete source.evidence;
            }
            if (typeof item.sourceKey === 'string' && Object.hasOwn(built.metrics, item.sourceKey) &&
                isDeepStrictEqual(built.metrics[item.sourceKey], item.metrics)) {
                ref.metrics = item.sourceKey;
                delete source.metrics;
            }
            if (Object.keys(ref).length > 1) sourceReferences.push(ref);
            return source;
        });
    }
    return JSON.stringify({
        [markerKey]: {
            version: 2,
            logicalBytes: serializedJsonBytes(built.context),
            document: payloadWriter.reference({ context, topEvidence, topMetrics, sourceReferences })
        }
    });
}

function tenantPayloadScope(row, companyId) {
    return { companyId, ownerType: 'snapshot', ownerId: row.ID };
}

async function loadTenantSnapshot(database, row, { companyId, tenantKey, logger } = {}) {
    const marker = parsed(row?.ContextJson)?.[markerKey];
    if (marker?.version !== 2) return hydrateTenantSnapshot(row, { companyId, tenantKey, logger });
    const expected = Number(companyId);
    if (!Number.isSafeInteger(expected) || expected < 1 || Number(row.CompanyID) !== expected ||
        !row.TenantKey || (tenantKey !== undefined && row.TenantKey !== tenantKey)) {
        invalid(logger, 'TENANT_SNAPSHOT_SCOPE_MISMATCH', 'Snapshot scope mismatch');
    }
    const scope = tenantPayloadScope(row, companyId);
    const stored = await loadIntelligencePayload(database, scope, marker.document);
    const evidence = parsed(await loadIntelligencePayload(database, scope, row.EvidenceJson));
    const metrics = parsed(await loadIntelligencePayload(database, scope, row.MetricsJson));
    if (!object(stored?.context) || !Array.isArray(evidence) || !object(metrics) || !Array.isArray(stored.sourceReferences)) {
        invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid chunked snapshot');
    }
    const { context, sourceReferences } = stored;
    if (context.tenant && (Number(context.tenant.companyId ?? expected) !== expected ||
        (context.tenant.tenantKey ?? row.TenantKey) !== row.TenantKey)) {
        invalid(logger, 'TENANT_SNAPSHOT_SCOPE_MISMATCH', 'Snapshot scope mismatch');
    }
    if (stored.topEvidence) context.evidence = evidence;
    if (stored.topMetrics) context.metrics = metrics;
    for (const ref of sourceReferences) {
        const source = context.sources?.[ref.index];
        if (!object(source)) invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid source reference');
        if (ref.evidence) {
            const [offset, count] = ref.evidence;
            if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(count) || offset < 0 || count < 1 ||
                offset + count > evidence.length) invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid evidence reference');
            const entries = evidence.slice(offset, offset + count);
            if (!entries.every(entry => entry.sourceKey === source.sourceKey)) {
                invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid evidence scope');
            }
            source.evidence = entries.map(entry => entry.data);
        }
        if (ref.metrics !== undefined) {
            if (ref.metrics !== source.sourceKey || !Object.hasOwn(metrics, ref.metrics)) {
                invalid(logger, 'TENANT_SNAPSHOT_INVALID_MARKER', 'Invalid metrics scope');
            }
            source.metrics = metrics[ref.metrics];
        }
    }
    const result = { ...row, ContextJson: context, MetricsJson: metrics, EvidenceJson: evidence };
    if (Object.hasOwn(row, 'SourceFreshnessJson')) {
        result.SourceFreshnessJson = await loadIntelligencePayload(database, scope, row.SourceFreshnessJson);
    }
    return result;
}

module.exports = {
    hydrateTenantSnapshot, canonicalEvidenceSql, logicalContextBytesSql,
    prepareChunkedSnapshot, loadTenantSnapshot, tenantPayloadScope
};
