const crypto = require('crypto');
const { providerTimestamp } = require('./raw-security-records');

const SUPPORTED_DATASETS = new Set([
    'firewall_events',
    'http_requests',
    'network_analytics_logs',
    'access_requests',
    'audit_logs',
    'gateway_dns',
    'gateway_http'
]);

function text(value) {
    return value === null || value === undefined ? '' : String(value).trim();
}

function first(record = {}, keys = []) {
    for (const key of keys) {
        const value = record[key];
        if (value !== null && value !== undefined && value !== '') return value;
    }
    return null;
}

function eventTime(record = {}) {
    const value = first(record, ['datetime', 'Datetime', 'timestamp', 'Timestamp', 'CreatedAt', 'created_at', 'EdgeStartTimestamp']);
    const normalized = providerTimestamp(value);
    return normalized && Number.isFinite(Date.parse(normalized)) ? new Date(normalized).toISOString() : null;
}

function normaliseDataset(value) {
    const dataset = text(value).toLowerCase();
    return SUPPORTED_DATASETS.has(dataset) ? dataset : null;
}

function normaliseCloudflareLogpushRecord(record = {}, { dataset, accountId } = {}) {
    const resolvedDataset = normaliseDataset(dataset || record.dataset || record.Dataset);
    if (!resolvedDataset || !record || typeof record !== 'object' || Array.isArray(record)) return null;
    const sourceEventId = text(first(record, ['RayID', 'ray_id', 'RequestID', 'request_id', 'ID', 'id', 'EventID', 'event_id'])) || null;
    const normalised = {
        dataset: resolvedDataset,
        cloudflareAccountId: text(accountId || first(record, ['AccountID', 'account_id', 'AccountId'])) || null,
        sourceEventId,
        eventTime: eventTime(record),
        action: text(first(record, ['Action', 'action', 'Allowed', 'allowed', 'Decision', 'decision'])) || null,
        user: text(first(record, ['Email', 'email', 'UserID', 'user_id', 'UserEmail', 'user_email'])) || null,
        ipAddress: text(first(record, ['ClientIP', 'client_ip', 'IPAddress', 'ip_address', 'SourceIP', 'source_ip'])) || null,
        resource: text(first(record, ['ZoneName', 'zone_name', 'AppDomain', 'app_domain', 'HTTPHost', 'http_host', 'URL', 'url', 'QueryName', 'query_name', 'PolicyName', 'policy_name'])) || null,
        policy: text(first(record, ['PolicyName', 'policy_name', 'RuleID', 'rule_id', 'RuleMessage', 'rule_message'])) || null,
        raw: record
    };
    const compositeId = sourceEventId && (record.RuleID || record.ruleId) ? sourceEventId + ':' + crypto.createHash('sha256').update(JSON.stringify([record.RuleID || record.ruleId, record.Source || record.source, normalised.eventTime, normalised.action])).digest('hex') : sourceEventId;
    const stable = compositeId || crypto.createHash('sha256').update(JSON.stringify(record)).digest('hex');
    return { ...normalised, eventKey: `${normalised.dataset}:${stable}` };
}

function normaliseCloudflareLogpushPayload(payload, options = {}) {
    payload = parseCloudflareLogpushPayload(payload);
    const records = Array.isArray(payload) ? payload : [payload];
    const results = records.map(record => normaliseCloudflareLogpushRecord(record, options)).filter(Boolean);
    const unique = new Map(results.map(record => [record.eventKey, record]));
    return [...unique.values()];
}

function parseCloudflareLogpushPayload(payload) {
    if (Buffer.isBuffer(payload)) {
        // HTTP destinations also send gzip files without Content-Encoding.
        if (payload[0] === 0x1f && payload[1] === 0x8b) payload = require('node:zlib').gunzipSync(payload, { maxOutputLength: 20 * 1024 * 1024 });
        payload = payload.toString('utf8');
    }
    if (typeof payload !== 'string') return payload;
    const body = payload.trim();
    if (!body) return [];
    try { return JSON.parse(body); }
    catch { return body.split(/\r?\n/).filter(line => line.trim()).map(line => JSON.parse(line)); }
}

function isBlocked(record = {}) {
    const action = text(record.action).toLowerCase();
    return action === 'false' || /block|deny|drop|challenge|reject|quarantine/.test(action);
}

function findingId(detectionId, anchor) {
    return crypto.createHash('sha256').update(`${detectionId}|${anchor}`).digest('hex').slice(0, 32);
}

function logpushEvidence(record, summary) {
    return {
        sourceType: 'cloudflare_logpush',
        sourceId: record.sourceEventId || record.eventKey,
        eventTime: record.eventTime,
        summary,
        details: {
            provider: 'Cloudflare',
            dataset: record.dataset,
            action: record.action,
            user: record.user || null,
            ipAddress: record.ipAddress || null,
            resource: record.resource || null,
            policy: record.policy || null
        }
    };
}

function buildCloudflareLogpushFindings(records = [], { minimumRepeatedBlocks = 5 } = {}) {
    const findings = [];
    const blockedGroups = new Map();
    records.filter(isBlocked).forEach(record => {
        if (!['firewall_events', 'gateway_dns', 'gateway_http'].includes(record.dataset)) return;
        const time = Date.parse(record.eventTime);
        if (!Number.isFinite(time) || !(record.ipAddress || record.user) || !record.resource) return;
        const key = [record.dataset, record.resource, record.ipAddress || record.user, Math.floor(time / 1800000)].join('|').toLowerCase();
        const group = blockedGroups.get(key) || [];
        if (!group.some(item => (item.eventKey || JSON.stringify(item)) === (record.eventKey || JSON.stringify(record)))) group.push(record);
        blockedGroups.set(key, group);
    });
    blockedGroups.forEach(group => {
        if (group.length < minimumRepeatedBlocks) return;
        const firstRecord = group[0];
        const entity = firstRecord.resource || firstRecord.ipAddress || firstRecord.user || 'an unidentified entity';
        findings.push({
            id: findingId('cloudflare_repeated_security_blocks', `${firstRecord.dataset}|${entity}`),
            detectionId: 'cloudflare_repeated_security_blocks',
            title: `Repeated Cloudflare ${firstRecord.dataset.replace(/_/g, ' ')} blocks affecting ${entity}`,
            description: `${group.length} returned Cloudflare block or deny event(s) for the same resource and actor within a 30-minute interval. This is an aggregated provider pattern, not proof of a successful attack.`,
            impact: 'Repeated security blocks may indicate hostile probing, an application issue, or an overly broad policy. The available events show blocking, not successful compromise.',
            severity: 'unassessed',
            confidence: 'medium',
            confidenceReason: `The finding is based on ${group.length} separate Cloudflare events sharing the same dataset and available entity value. Historical baseline and full traffic coverage are not yet available.`,
            status: 'needs_investigation',
            source: 'Cloudflare',
            affectedEntities: {
                users: [...new Set(group.map(item => item.user).filter(Boolean))],
                devices: [],
                ipAddresses: [...new Set(group.map(item => item.ipAddress).filter(Boolean))],
                resources: [...new Set(group.map(item => item.resource).filter(Boolean))]
            },
            evidence: group.slice(0, 8).map(record => logpushEvidence(record, `${record.dataset} ${record.action || 'security'} event`)),
            recommendedAction: 'Review the affected resource, policy, actor context, and adjacent Cloudflare/Microsoft evidence before taking containment action.',
            assessmentBasis: 'Stack CTRL aggregated returned Cloudflare blocked events by dataset and the available resource or actor. It does not infer attack success or account compromise.',
            collectionLimitations: group.length > 8 ? [`${group.length - 8} additional grouped event(s) are retained in evidence storage but omitted from the AI package.`] : []
        });
    });
    return findings;
}

// Raw Logpush rows belong in the provider ledger even if they do not meet a
// deterministic finding threshold.  They are deliberately not marked as an
// API/webhook finding candidate: correlation remains a separate decision.
function buildCloudflareLogpushRawAlerts(events = []) {
    return (Array.isArray(events) ? events : []).map((event, index) => {
        if (!event || typeof event !== 'object') return null;
        const dataset = text(event.dataset || 'security event').replace(/_/g, ' ');
        const action = text(event.action || 'observed');
        return {
            id: `cloudflare-logpush-${text(event.eventKey || event.sourceEventId || index).slice(0, 180)}`,
            title: `Cloudflare ${dataset} ${action} event`,
            description: [event.user, event.resource, event.ipAddress, event.policy].filter(Boolean).join(' | ') || 'Cloudflare Logpush returned a security event.',
            severity: event.raw?.severity ?? null,
            sourceSeverity: event.raw?.severity ?? null,
            rawPayload: event.raw || null,
            status: 'observed',
            created: event.eventTime || null,
            eventTime: event.eventTime || null,
            category: `Cloudflare Logpush / ${dataset}`,
            source: 'Cloudflare Logpush',
            reportingSecuritySystem: 'Cloudflare',
            vendor: 'Cloudflare',
            user: event.user || null,
            ipAddress: event.ipAddress || null,
            domain: event.resource || null,
            cloudflareLogpush: true,
            rawProviderEvent: true
        };
    }).filter(Boolean);
}

function apiEvidence(sourceType, record, summary) {
    return {
        sourceType,
        sourceId: text(record.id || record.rayId || record.uuid) || null,
        eventTime: record.timestamp || record.created_at || record.createdAt || record.updatedAt || null,
        summary,
        details: {
            provider: 'Cloudflare',
            action: record.action || record.decision || null,
            user: record.userEmail || record.email || null,
            ipAddress: record.ipAddress || record.ip || null,
            resource: record.appName || record.resource || record.zoneName || record.zone || null
        }
    };
}

function buildCloudflareAuditFinding(record) {
    const hasStructuredAction = record.action && typeof record.action === 'object';
    const action = text(hasStructuredAction ? record.action.type : record.action || record.action_type || record.type || record.operation).toLowerCase();
    const resource = text(record.resource?.display_name || record.resource?.name || record.resource?.product || record.resource?.type ||
        record.resource_type || record.zone_name || record.zone?.name || record.name || (typeof record.resource === 'string' ? record.resource : null)).slice(0, 200);
    const method = text(record.raw?.method).toUpperCase();
    const path = text(record.raw?.uri).split('?')[0];
    const target = `${resource} ${path} ${hasStructuredAction ? record.action.description || '' : action}`.toLowerCase().replace(/_/g, ' ');
    const mutation = /\b(?:creat(?:e|ed)|updat(?:e|ed)|delet(?:e|ed)|modif(?:y|ied)|chang(?:e|ed))\b/.test(action);
    if (!mutation || method === 'GET' || method === 'HEAD' ||
        !/\b(?:security|firewall|waf|gateway|access|polic(?:y|ies)|dns|rules?|rulesets?|tunnels?|members?|roles?|tokens?|ssl|tls)\b/.test(target)) return null;

    const result = hasStructuredAction ? record.action.result : record.result;
    const statusCode = Number(record.raw?.status_code);
    const failed = result === false || /^(?:failure|failed)$/i.test(text(result)) || statusCode >= 400;
    const succeeded = !failed && (result === true || /^(?:success|successful)$/i.test(text(result)) || (statusCode >= 200 && statusCode < 300));
    const outcome = failed ? 'failed' : succeeded ? 'successful' : 'unverified';
    const occurredAt = record.action?.time || record.timestamp || record.created_at || null;
    const actor = text(record.actor?.email || record.actor?.token_name || record.actor?.token?.name || record.actor?.name).slice(0, 200);
    const zone = text(record.zone?.name).slice(0, 200);
    const id = text(record.id) || (occurredAt && `${action}|${resource}|${actor}|${occurredAt}`);
    if (!id) return null;
    const detectionId = failed ? 'cloudflare_security_configuration_change_failed' : 'cloudflare_security_configuration_change';
    return {
        id: findingId(detectionId, id), detectionId,
        title: failed ? 'Cloudflare security configuration change attempt failed' : 'Cloudflare security configuration change reported',
        description: `Cloudflare reported a ${outcome} ${action} operation${resource ? ` affecting ${resource}` : ''}. Review the actor and change approval.`,
        impact: 'Changes to security controls can affect protection or access. This finding records the provider outcome and requires a review of the intended configuration.',
        severity: 'unassessed', confidence: succeeded || failed ? 'medium' : 'low',
        confidenceReason: 'Cloudflare supplied the administrative action. Approval and downstream impact require independent verification.',
        status: 'needs_investigation', source: 'Cloudflare',
        affectedEntities: { users: record.actor?.email ? [actor] : [], devices: [], ipAddresses: [], resources: [resource, zone].filter(Boolean) },
        evidence: [{ sourceType: 'cloudflare_audit_log', sourceId: record.id || null, eventTime: occurredAt,
            summary: `Provider-reported ${action}: ${outcome}`, details: { provider: 'Cloudflare', action, actor: actor || null, outcome,
                resource: resource || null, zone: zone || null, httpStatus: statusCode || null } }],
        recommendedAction: 'Review the Cloudflare audit entry and resource history, compare with the approved change, and verify the affected control.',
        assessmentBasis: 'Cloudflare account audit evidence.'
    };
}

function buildCloudflareDdosFindings(records) {
    const findings = new Map();
    for (const { recordType, payload } of records) {
        if (recordType !== 'notificationHistory' || !payload) continue;
        const type = payload.alert_type;
        if (type !== 'dos_attack_l7' && type !== 'dos_attack_l4') continue;
        const eventTime = providerTimestamp(payload.sent || payload.ts);
        const alertId = payload.alert_correlation_id || (payload.policy_id && eventTime ? `${payload.policy_id}|${eventTime}` : payload.id);
        if (!alertId || !eventTime) continue;
        const id = findingId(type, alertId);
        const layer = type === 'dos_attack_l7' ? 'HTTP' : 'network';
        const resource = text(payload.data?.zone_name || payload.data?.hostname || payload.zone_name).slice(0, 200);
        findings.set(id, {
            id, detectionId: 'cloudflare_ddos_notification', title: `Cloudflare reported a mitigated ${layer} DDoS attack`,
            description: `Cloudflare issued a ${layer} DDoS attack notification${resource ? ` for ${resource}` : ''}. Check the reported event and affected service.`,
            impact: 'Cloudflare detected and mitigated attack traffic. Availability and origin impact require separate verification.',
            severity: 'unassessed', confidence: 'high', confidenceReason: 'Cloudflare issued a native DDoS attack notification.',
            status: 'needs_investigation', source: 'Cloudflare',
            affectedEntities: { users: [], devices: [], ipAddresses: [], resources: resource ? [resource] : [] },
            evidence: [{ sourceType: 'cloudflare_notification', sourceId: payload.id || null, eventTime,
                summary: 'Cloudflare DDoS notification', details: { provider: 'Cloudflare', type, resource: resource || null } }],
            recommendedAction: 'Review the DDoS event and compare it with service availability and origin telemetry.',
            assessmentBasis: 'Cloudflare notification history.'
        });
    }
    return [...findings.values()];
}

function buildCloudflareApiFindings(summary = {}, { minimumRepeatedAccessDenials = 3 } = {}) {
    const findings = [];
    const deniedGroups = new Map();
    (Array.isArray(summary.accessLogs) ? summary.accessLogs : []).forEach(log => {
        if (!isBlocked(log)) return;
        const time = Date.parse(log.timestamp);
        if (!Number.isFinite(time) || !log.appName || !(log.userEmail || log.ipAddress)) return;
        const key = [log.appName, log.userEmail || log.ipAddress, Math.floor(time / 1800000)].join('|').toLowerCase();
        const group = deniedGroups.get(key) || [];
        if (!group.some(item => (item.id || JSON.stringify(item)) === (log.id || JSON.stringify(log)))) group.push(log);
        deniedGroups.set(key, group);
    });
    deniedGroups.forEach(group => {
        if (group.length < minimumRepeatedAccessDenials) return;
        const firstLog = group[0];
        const resource = firstLog.appName || 'a protected application';
        const actor = firstLog.userEmail || firstLog.ipAddress || 'an unidentified actor';
        findings.push({
            id: findingId('cloudflare_repeated_access_denials', `${resource}|${actor}`),
            detectionId: 'cloudflare_repeated_access_denials',
            title: `Repeated Cloudflare Access denials for ${resource}`,
            description: `${group.length} denied or blocked Access request(s) for ${actor} were returned in the same 30-minute interval. This does not establish unauthorised access or compromise.`,
            impact: 'Repeated denials can indicate a user access problem, probing, or a policy issue. The returned records show denied requests rather than successful access.',
            severity: 'unassessed',
            confidence: 'medium',
            confidenceReason: `${group.length} returned Cloudflare Access records share the same available application and actor. The current API collection is limited to returned records and is not a full event stream.`,
            status: 'needs_investigation',
            source: 'Cloudflare',
            affectedEntities: {
                users: [...new Set(group.map(item => item.userEmail).filter(Boolean))],
                devices: [],
                ipAddresses: [...new Set(group.map(item => item.ipAddress).filter(Boolean))],
                resources: [...new Set(group.map(item => item.appName).filter(Boolean))]
            },
            evidence: group.slice(0, 8).map(log => apiEvidence('cloudflare_access_log', log, `Access ${log.action || 'denied'} event`)),
            recommendedAction: 'Review the Access policy, the affected application, and the user or IP context before changing a policy or taking containment action.',
            assessmentBasis: 'Stack CTRL aggregated returned Cloudflare Access deny/block records with the same available application and actor. It does not infer successful access.',
            collectionLimitations: ['Access activity is limited to records returned by the configured Cloudflare API query.']
        });
    });

    const auditIds = new Set();
    for (const records of [summary.accountLogs, summary.auditLogs]) {
        for (const record of Array.isArray(records) ? records : []) {
            if (!record) continue;
            const auditFinding = buildCloudflareAuditFinding(record);
            if (!auditFinding) continue;
            const id = record.id || auditFinding.id;
            if (auditIds.has(id)) continue;
            auditIds.add(id);
            findings.push(auditFinding);
        }
    }
    return [...findings, ...buildCloudflareDdosFindings(summary.rawSecurityRecords || [])];
}

module.exports = {
    parseCloudflareLogpushPayload,
    SUPPORTED_DATASETS,
    normaliseCloudflareLogpushRecord,
    normaliseCloudflareLogpushPayload,
    buildCloudflareLogpushFindings,
    buildCloudflareLogpushRawAlerts,
    buildCloudflareApiFindings
};
