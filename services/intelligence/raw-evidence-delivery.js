const { presentRawEvidence } = require('./raw-evidence-interpretation');
// Leave headroom below Cloud Run's 32 MiB non-streaming HTTP/1 response limit.
const SECURITY_DASHBOARD_RESPONSE_MAX_BYTES = 24 * 1024 * 1024;
const SECURITY_EVIDENCE_PREVIEW_MAX_BYTES = 2 * 1024 * 1024;
const SECURITY_EVIDENCE_PREVIEW_MAX_RECORDS = 500;
const DETAIL_LIST_MAX_BYTES = 256 * 1024;
const DETAIL_ROW_MAX_CHARS = 16 * 1024;

// Project display data before serializing. The raw record endpoint still serves
// the original, and collection and report code keep their full evidence.
function boundedDetail(value, budget = { remaining: DETAIL_ROW_MAX_CHARS, truncated: false }, depth = 0) {
    if (value == null || typeof value === 'boolean' || typeof value === 'number') return value;
    if (value instanceof Date) return value.toJSON();
    if (typeof value === 'string') {
        const length = Math.min(value.length, 8192, budget.remaining);
        budget.remaining -= length;
        if (length === value.length) return value;
        budget.truncated = true;
        return value.slice(0, length) + '…';
    }
    if (depth >= 12) { budget.truncated = true; return null; }
    const result = Array.isArray(value) ? [] : Object.create(null);
    for (const key in value) {
        if (!Object.hasOwn(value, key) || key === 'rawPayload') continue;
        if (budget.remaining < key.length + 8) { budget.truncated = true; break; }
        budget.remaining -= key.length + 8;
        result[key] = boundedDetail(value[key], budget, depth + 1);
    }
    return result;
}

function securityEvidencePreview(record) {
    const budget = { remaining: 4096, truncated: false };
    const projected = boundedDetail(presentRawEvidence(record), budget);
    if (budget.truncated) projected.detailTruncated = true;
    return projected;
}

function securityEvidencePage(records, next, cursorOf) {
    const page = [];
    let remaining = SECURITY_EVIDENCE_PREVIEW_MAX_BYTES;
    for (const record of records) {
        const preview = securityEvidencePreview(record);
        const bytes = Buffer.byteLength(JSON.stringify(preview)) + 1;
        if (bytes > remaining) return { records: page, next: cursorOf(records[page.length - 1]) };
        remaining -= bytes;
        page.push(preview);
    }
    return { records: page, next };
}

function projectSecurityDashboard(dashboard) {
    const detailPreview = {};
    const project = (name, rows) => {
        if (!Array.isArray(rows)) return rows;
        const shown = [];
        let remaining = DETAIL_LIST_MAX_BYTES;
        let shortened = false;
        for (const row of rows) {
            if (shown.length >= SECURITY_EVIDENCE_PREVIEW_MAX_RECORDS) break;
            const budget = { remaining: DETAIL_ROW_MAX_CHARS, truncated: false };
            const value = boundedDetail(row, budget);
            const bytes = Buffer.byteLength(JSON.stringify(value ?? null)) + 1;
            if (bytes > remaining) break;
            remaining -= bytes;
            shortened ||= budget.truncated;
            shown.push(value);
        }
        if (shortened || shown.length < rows.length) detailPreview[name] = { total: rows.length, shown: shown.length };
        return shown;
    };
    const result = {};
    for (const [key, value] of Object.entries(dashboard)) {
        if (key === 'threatIndicators' && value === dashboard.threats) continue;
        if (key === 'identityRisk' || key === 'signIns') {
            result[key] = Object.fromEntries(Object.entries(value || {}).map(([field, rows]) =>
                [field, Array.isArray(rows) ? project(`${key}.${field}`, rows) : boundedDetail(rows)]));
        } else {
            result[key] = Array.isArray(value) ? project(key, value) : boundedDetail(value);
        }
    }
    if (dashboard.threatIndicators && dashboard.threatIndicators === dashboard.threats) result.threatIndicators = result.threats;
    if (dashboard.dashboardCoverage) {
        const requirements = {
            totalAlerts: ['alerts'], highSeverityAlerts: ['alerts'], activeIncidents: ['incidents'],
            suspiciousSignIns: ['signIns'], usersUnderAttack: ['alerts', 'signIns'], securityScore: ['alerts', 'incidents', 'signIns']
        };
        for (const field of ['summary', 'dashboardMetrics']) {
            if (!result[field]) continue;
            for (const [metric, sources] of Object.entries(requirements)) {
                if (Object.hasOwn(result[field], metric) && sources.some(source => dashboard.dashboardCoverage[source] !== true) &&
                    (metric === 'securityScore' || result[field][metric] === 0)) result[field][metric] = null;
            }
        }
        if (result.signIns?.all === 0 && dashboard.dashboardCoverage.signIns !== true) result.signIns.all = null;
    }
    const count = (rows, key, known, other) => {
        const counts = Object.fromEntries(known.map(value => [value, 0]));
        for (const row of rows || []) {
            const value = String(row?.[key] || '').trim().toLowerCase();
            counts[Object.hasOwn(counts, value) ? value : other]++;
        }
        return counts;
    };
    result.detailTotals = {
        alerts: dashboard.alerts?.length || 0, incidents: dashboard.incidents?.length || 0,
        findings: dashboard.findings?.length || 0,
        highFindings: (dashboard.findings || []).reduce((total, row) => total + Number(['high', 'critical'].includes(String(row?.severity || '').toLowerCase())), 0),
        alertSeverity: count(dashboard.alerts, 'severity', ['critical', 'high', 'medium', 'low', 'unassessed'], 'unassessed'),
        incidentStatus: count(dashboard.incidents, 'status', ['active', 'inprogress', 'newalert', 'resolved', 'other'], 'other')
    };
    if (Object.keys(detailPreview).length) result.detailPreview = detailPreview;
    return result;
}
function canViewSecurityDiagnostics(user) { return String(user?.role || '').toLowerCase() === 'admin'; }
function securityCoverage(sources = [], payload = {}) {
    return ['Microsoft Graph', 'Cloudflare'].map(provider => {
        const rows = sources.filter(row => row.provider === provider);
        if (provider === 'Cloudflare' && payload.rawEvidence?.cloudflare?.status) rows.push({ status: payload.rawEvidence.cloudflare.status });
        if (provider === 'Microsoft Graph') for (const [name, row] of Object.entries(payload.collection?.sources || {})) {
            if (['alerts', 'incidents', 'signIns', 'directoryAudit', 'identityRisk'].includes(name)) rows.push(row);
        }
        const unavailable = row => /unavailable|failed|error|not_configured/.test(String(row.status || ''));
        const limited = row => unavailable(row) || /partial|warning|not_observed/.test(String(row.status || '')) || Boolean(row.limitation);
        const status = rows.length && rows.every(unavailable) ? 'unavailable' : rows.some(limited) ? 'partial' : rows.some(row => /complete|available|receiving/.test(String(row.status || ''))) ? 'available' : 'checking';
        const label = provider === 'Microsoft Graph' ? 'Microsoft' : provider;
        const message = status === 'unavailable' ? `${label} security monitoring is unavailable. Recent activity may be missing.`
            : status === 'partial' ? `${label} security monitoring has partial coverage. Some security data is currently unavailable.`
            : status === 'checking' ? `${label} security monitoring coverage is being checked.` : null;
        return { provider, status, message };
    });
}
function presentSecurityPayload(payload, diagnostics = false) {
    const coverage = securityCoverage(payload.retrieval?.sources, payload);
    return { ...payload, rawRecords: (payload.rawRecords || []).map(presentRawEvidence), canViewDiagnostics: diagnostics,
        ...(!diagnostics && payload.identityRisk?.sources ? { identityRisk: { ...payload.identityRisk,
            sources: Object.fromEntries(Object.entries(payload.identityRisk.sources).map(([key, source]) =>
                [key, { status: source.status, recordsFetched: source.recordsFetched }])) } } : {}),
        retrieval: diagnostics ? { ...payload.retrieval, coverage, storageMode: 'memory_only', storageMessage: 'Security alert database storage is disabled. Original evidence is held temporarily in bounded memory; history is retrieved from provider APIs.' } : { coverage },
        collection: diagnostics ? payload.collection : undefined,
        rawEvidence: diagnostics ? payload.rawEvidence : { cloudflare: { status: payload.rawEvidence?.cloudflare?.status || 'not_reported' } },
        warnings: diagnostics ? payload.warnings : coverage.map(row => row.message).filter(Boolean) };
}

function serializeSecurityDashboardResponse(payload, { diagnostics = false, tenant = payload.tenant, range, source = 'api' } = {}) {
    const records = payload.rawRecords || [];
    const dashboard = presentSecurityPayload({ ...payload, rawRecords: [] }, diagnostics);
    delete dashboard.rawRecords;
    const summary = JSON.stringify({ ...projectSecurityDashboard(dashboard), tenant, source });
    const query = range?.explicit ? '?' + new URLSearchParams({ since: range.since, until: range.until }) : '';
    const preview = {
        total: Math.max(records.length, Number(payload.rawEvidence?.rawRecordCount) || 0),
        shown: records.length,
        truncated: false,
        historyEndpoint: '/api/security-events/history' + query
    };
    const prefix = summary.slice(0, -1) + ',"rawRecords":[';
    const suffix = () => '],"evidencePreview":' + JSON.stringify(preview) + '}';
    // The full count and false flag reserve at least as much space as the final metadata.
    const remaining = SECURITY_DASHBOARD_RESPONSE_MAX_BYTES - Buffer.byteLength(prefix) - Buffer.byteLength(suffix());
    if (remaining < 0) {
        const error = new Error('The Security dashboard summary exceeds the response budget. Use the live dashboard or paginated evidence history.');
        error.code = 'SECURITY_DASHBOARD_RESPONSE_TOO_LARGE';
        error.historyEndpoint = preview.historyEndpoint;
        throw error;
    }

    const encodedRecords = [];
    let availableBytes = Math.min(remaining, SECURITY_EVIDENCE_PREVIEW_MAX_BYTES);
    for (const record of records.slice(0, SECURITY_EVIDENCE_PREVIEW_MAX_RECORDS)) {
        const encoded = JSON.stringify(securityEvidencePreview(record));
        const bytes = Buffer.byteLength(encoded) + Number(encodedRecords.length > 0);
        if (bytes > availableBytes) break;
        availableBytes -= bytes;
        encodedRecords.push(encoded);
    }
    preview.shown = encodedRecords.length;
    preview.truncated = preview.shown < preview.total;
    return prefix + encodedRecords.join(',') + suffix();
}

function presentSecurityEvent(event, diagnostics = false, sources = []) {
    if (!diagnostics && event.type === 'error') return { type: 'error', message: 'Security monitoring could not refresh. Some recent activity may be missing.' };
    if (event.type === 'complete') return { ...event, payload: presentSecurityPayload(event.payload, diagnostics) };
    const { source, ...safe } = event;
    return { ...safe, ...(event.records ? { records: event.records.map(securityEvidencePreview) } : {}),
        ...(source ? { ...(diagnostics ? { source } : {}), coverage: securityCoverage(sources) } : {}) };
}
module.exports = { canViewSecurityDiagnostics, securityCoverage, presentSecurityPayload, serializeSecurityDashboardResponse, presentSecurityEvent,
    securityEvidencePreview, securityEvidencePage, SECURITY_EVIDENCE_PREVIEW_MAX_RECORDS };
