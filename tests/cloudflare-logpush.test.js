const test = require('node:test');
const assert = require('node:assert/strict');
const {
    normaliseCloudflareLogpushPayload,
    buildCloudflareLogpushFindings,
    buildCloudflareLogpushRawAlerts,
    buildCloudflareApiFindings
} = require('../services/intelligence/cloudflare-logpush');

test('normalises supported Cloudflare Logpush records and rejects unsupported datasets', () => {
    const records = normaliseCloudflareLogpushPayload([{ RayID: 'ray-1', Action: 'block', ClientIP: '203.0.113.8', ZoneName: 'app.example.com', datetime: '2026-10-30T09:00:00Z' }], {
        dataset: 'firewall_events', accountId: 'account-1'
    });
    assert.equal(records.length, 1);
    assert.equal(records[0].cloudflareAccountId, 'account-1');
    assert.equal(records[0].eventKey, 'firewall_events:ray-1');
    assert.equal(records[0].resource, 'app.example.com');
    assert.deepEqual(normaliseCloudflareLogpushPayload([{ hello: 'world' }], { dataset: 'unsupported_dataset' }), []);
});

test('aggregates current Cloudflare API Access denials without requiring Logpush', () => {
    const findings = buildCloudflareApiFindings({
        accessLogs: Array.from({ length: 3 }, (_, index) => ({
            id: `access-${index}`, action: 'blocked', userEmail: 'user@example.com', ipAddress: '203.0.113.8', appName: 'portal.example.com', timestamp: `2026-10-30T10:0${index}:00Z`
        })),
        auditLogs: [{ id: 'audit-1', action: 'update', resource_type: 'Gateway policy', created_at: '2026-10-30T11:00:00Z' }]
    });
    assert.equal(findings.length, 2);
    assert.equal(findings[0].detectionId, 'cloudflare_repeated_access_denials');
    assert.equal(findings[0].severity, 'unassessed');
    assert.match(findings[0].description, /does not establish/i);
    assert.equal(findings[1].detectionId, 'cloudflare_security_configuration_change');
});

test('turns Audit Logs v2 security writes into findings and excludes successful polling reads', () => {
    const time = '2026-11-29T06:15:00Z';
    const change = { id: 'same-audit', action: { type: 'update', description: 'Update WAF policy', result: 'success', time },
        resource: { product: 'rulesets' }, raw: { method: 'PATCH', uri: '/zones/zone-1/rulesets/rule-1', status_code: 200 } };
    const findings = buildCloudflareApiFindings({ accountLogs: [
        { id: 'poll', action: { type: 'view', result: 'success' }, raw: { method: 'GET', uri: '/accounts/a/logs/audit', status_code: 200 } },
        { ...change, id: 'mislabeled-read', raw: { ...change.raw, method: 'GET' } },
        change,
        { ...change, id: 'denied', action: { ...change.action, result: 'failure' }, raw: { ...change.raw, status_code: 403 } }
    ], auditLogs: [{ ...change, action: 'update' }] });
    assert.deepEqual(findings.map(item => item.detectionId), [
        'cloudflare_security_configuration_change', 'cloudflare_security_configuration_change_failed'
    ]);
    assert.equal(findings[0].evidence[0].eventTime, time);
    assert.equal(findings[1].evidence[0].details.outcome, 'failed');
    assert.ok(findings.every(item => item.status === 'needs_investigation' && item.severity === 'unassessed'));
});

test('shows native DDoS history as provider findings without treating other notices as attacks', () => {
    const sent = '2026-11-29T06:15:00Z';
    const records = [
        { id: 'a', policy_id: 'policy', sent, alert_type: 'dos_attack_l7' },
        { id: 'b', policy_id: 'policy', sent, alert_type: 'dos_attack_l7' },
        { id: 'c', sent, alert_type: 'incident_alert' }
    ];
    const findings = buildCloudflareApiFindings({ rawSecurityRecords: records.map(payload => ({ recordType: 'notificationHistory', payload })) });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].detectionId, 'cloudflare_ddos_notification');
    assert.equal(findings[0].evidence[0].eventTime, sent);
    assert.match(findings[0].title, /mitigated HTTP DDoS/);
});

test('aggregates repeated Cloudflare blocks without claiming compromise', () => {
    const records = normaliseCloudflareLogpushPayload(Array.from({ length: 5 }, (_, index) => ({
        RayID: `ray-${index}`, Action: 'block', ClientIP: '203.0.113.8', ZoneName: 'app.example.com', datetime: `2026-10-30T09:0${index}:00Z`
    })), { dataset: 'firewall_events', accountId: 'account-1' });
    const [finding] = buildCloudflareLogpushFindings(records);
    assert.equal(finding.detectionId, 'cloudflare_repeated_security_blocks');
    assert.equal(finding.severity, 'unassessed');
    assert.equal(finding.confidence, 'medium');
    assert.match(finding.description, /not proof/i);
    assert.equal(finding.evidence.length, 5);
});

test('retains Logpush rows in the raw provider ledger without creating a finding marker', () => {
    const [rawAlert] = buildCloudflareLogpushRawAlerts([{
        eventKey: 'gateway_dns:row-1', dataset: 'gateway_dns', action: 'blocked',
        eventTime: '2026-10-30T12:00:00Z', user: 'person@example.com', resource: 'example.test', ipAddress: '203.0.113.9'
    }]);
    assert.equal(rawAlert.source, 'Cloudflare Logpush');
    assert.equal(rawAlert.cloudflareLogpush, true);
    assert.equal(rawAlert.cloudflareApiSignal, undefined);
    assert.equal(rawAlert.rawProviderEvent, true);
    assert.match(rawAlert.title, /gateway dns blocked/i);
});
