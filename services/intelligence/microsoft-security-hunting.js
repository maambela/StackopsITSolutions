const { graphCoordinator } = require('./microsoft-graph-coordinator');
const { createGraphCapabilityCooldown } = require('./microsoft-graph-capabilities');
const GRAPH_HUNTING_ENDPOINT = 'https://graph.microsoft.com/v1.0/security/runHuntingQuery';
const graphCapabilityCooldown = createGraphCapabilityCooldown();

function emailDetectionQuery(id, days) {
    return Object.freeze({
        id,
        title: 'Defender email detections',
        description: `Counts distinct messages with Defender email detections in the past ${days} day(s).`,
        timespan: `P${days}D`,
        query: [
            'EmailEvents',
            `| where Timestamp >= ago(${days}d) and isnotempty(NetworkMessageId)`,
            '| extend IsPhish = ThreatTypes has "Phish", IsMalware = ThreatTypes has "Malware"',
            '| extend IsThreat = IsPhish or IsMalware, InInbox = DeliveryLocation =~ "Inbox/Folder"',
            '| summarize Phish=max(toint(IsPhish)), Malware=max(toint(IsMalware)), Spam=max(toint(ThreatTypes has "Spam")), Impersonation=max(toint(EmailActionPolicy contains "impersonation")), PhishInbox=max(toint(IsPhish and InInbox)), MalwareInbox=max(toint(IsMalware and InInbox)), ThreatBlocked=max(toint(IsThreat and DeliveryAction =~ "Blocked")), ThreatQuarantined=max(toint(IsThreat and DeliveryLocation =~ "Quarantine")) by NetworkMessageId',
            '| summarize Observed=count(), Phishing=countif(Phish == 1), Malware=countif(Malware == 1), Spam=countif(Spam == 1), Impersonation=countif(Impersonation == 1), PhishingInInbox=countif(PhishInbox == 1), MalwareInInbox=countif(MalwareInbox == 1), ThreatsBlocked=countif(ThreatBlocked == 1), ThreatsQuarantined=countif(ThreatQuarantined == 1)'
        ].join('\n')
    });
}

const SECURITY_HUNTING_QUERIES = Object.freeze({
    identityLogons30d: Object.freeze({
        id: 'identityLogons30d',
        title: 'Recent Defender identity logons',
        description: 'Returns a bounded set of identity logon telemetry for correlation with Microsoft Entra sign-ins.',
        timespan: 'P30D',
        query: [
            'IdentityLogonEvents',
            '| where Timestamp >= ago(30d)',
            '| project Timestamp, AccountUpn, AccountObjectId, IPAddress, ActionType, Application, FailureReason, LogonType, Location, ISP',
            '| order by Timestamp desc',
            '| take 100'
        ].join('\n')
    }),
    emailDetections24h: emailDetectionQuery('emailDetections24h', 1),
    emailDetections30d: emailDetectionQuery('emailDetections30d', 30)
});

function buildHuntingErrorMessage(status, body) {
    const graphMessage = body?.error?.message;
    const detail = typeof graphMessage === 'string' ? `: ${graphMessage.slice(0, 600)}` : '';
    return `Microsoft Graph hunting query failed (${status})${detail}`;
}

async function runMicrosoftSecurityHuntingQuery({
    token,
    queryId,
    fetchImpl = globalThis.fetch,
    companyId,
    tenantId,
    applicationId,
    timeoutMs = 60000
} = {}) {
    if (!token) throw new Error('A Microsoft Graph access token is required');
    if (typeof fetchImpl !== 'function') throw new Error('A fetch implementation is required');

    if (!Object.hasOwn(SECURITY_HUNTING_QUERIES, queryId)) {
        const error = new Error('Unsupported security hunting query');
        error.code = 'UNSUPPORTED_SECURITY_HUNTING_QUERY';
        throw error;
    }
    const queryDefinition = SECURITY_HUNTING_QUERIES[queryId];

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    const collect = () => graphCoordinator.run(controller.signal, async () => {
        graphCoordinator.assertTokenUsable(token);
        const response = await fetchImpl(GRAPH_HUNTING_ENDPOINT, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/json',
                Accept: 'application/json'
            },
            body: JSON.stringify({
                Query: queryDefinition.query,
                Timespan: queryDefinition.timespan
            }),
            signal: controller.signal
        });

        if (!response.ok) {
            if (response.status === 401) {
                graphCoordinator.rejectToken(token);
                response.body?.cancel().catch(() => {});
                throw Object.assign(new Error('Microsoft Graph rejected the access token.'), { status: 401, code: 'GRAPH_HTTP_401' });
            }
            const body = await response.json().catch(() => ({}));
            const error = new Error(buildHuntingErrorMessage(response.status, body));
            error.status = response.status;
            error.code = response.status === 403
                ? 'SECURITY_HUNTING_PERMISSION_DENIED'
                : 'SECURITY_HUNTING_QUERY_FAILED';
            throw error;
        }

        const body = await response.json();
        if (!Array.isArray(body?.results) || !Array.isArray(body?.schema)) {
            const error = new Error('Microsoft Graph hunting query returned an invalid results/schema response');
            error.code = 'INVALID_SECURITY_HUNTING_RESPONSE';
            throw error;
        }

        const results = body.results.slice(0, 100);
        return {
            query: {
                id: queryDefinition.id,
                title: queryDefinition.title,
                description: queryDefinition.description,
                timespan: queryDefinition.timespan
            },
            schema: body.schema,
            results,
            recordsFetched: results.length,
            resultLimit: 100,
            isResultLimitReached: body.results.length >= 100
        };
    });

    try {
        if (companyId != null || tenantId != null || applicationId != null) {
            const source = queryDefinition.query.split(/\r?\n/, 1)[0].trim();
            const probe = await graphCapabilityCooldown.run({
                companyId: Number(companyId), tenantId, applicationId, source
            }, collect);
            if (probe.status !== 'probed') {
                throw Object.assign(new Error(`Microsoft Graph hunting source probe ${probe.status}.`), {
                    code: probe.reason ? `GRAPH_${probe.reason.toUpperCase()}` : 'GRAPH_CAPABILITY_PROBE_BUSY'
                });
            }
            return probe.result;
        }
        return await collect();
    } catch (error) {
        if (error?.name === 'AbortError') {
            const timeoutError = new Error(`Microsoft Graph hunting query timed out after ${timeoutMs}ms`);
            timeoutError.code = 'SECURITY_HUNTING_QUERY_TIMEOUT';
            throw timeoutError;
        }
        throw error;
    } finally {
        clearTimeout(timeout);
    }
}

module.exports = {
    GRAPH_HUNTING_ENDPOINT,
    SECURITY_HUNTING_QUERIES,
    runMicrosoftSecurityHuntingQuery
};
