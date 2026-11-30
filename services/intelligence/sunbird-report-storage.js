const { chunkedSnapshotsEnabled, createIntelligencePayloadWriter, loadIntelligencePayload, storedPayloadReference } =
    require('./intelligence-payload-chunks');
const { connectionUnusable, createSqlPayloadDiagnostics } = require('./sql-payload-diagnostics');

const reportReference = '$stackctrlReportPayload';
const isChunkedSunbirdReport = payload => Boolean(payload && Object.hasOwn(payload, reportReference));

async function loadSunbirdReportPayload(database, companyId, row) {
    let payload = row.Payload;
    if (typeof payload === 'string') {
        try { payload = JSON.parse(payload); } catch { return null; }
    }
    if (!isChunkedSunbirdReport(payload)) return payload;
    const reference = payload[reportReference];
    if (!reference?.$stackctrlPayload) {
        throw Object.assign(new Error('Stored report reference is invalid.'), { code: 'INTELLIGENCE_PAYLOAD_INVALID' });
    }
    return loadIntelligencePayload(database, { companyId, ownerId: row.ID, ownerType: 'report' }, reference);
}

async function persistSunbirdReport(database, {
    companyId, reportType, periodStart, periodEnd, payload, generatedByUserId, enterpriseRunId, publishCurrent, logger
}) {
    const connection = await database.getConnection();
    let reusable = true;
    let committing = false;
    let started = false;
    const diagnostics = createSqlPayloadDiagnostics(connection, { companyId, logger, table: 'SunbirdReports' });
    try {
        const writer = chunkedSnapshotsEnabled() ? createIntelligencePayloadWriter(diagnostics, companyId, 'report') : null;
        const encoded = writer ? writer.json(payload) : JSON.stringify(payload);
        const reference = writer ? storedPayloadReference(encoded) : null;
        const stored = reference ? JSON.stringify({
            [reportReference]: JSON.parse(encoded),
            generatedWithAi: payload.generatedWithAi === true,
            hasDomains: Array.isArray(payload.domainInsights?.domains) && payload.domainInsights.domains.length > 0,
            hasIntelligence: Boolean(payload.finalSynthesis) || /Final enterprise synthesis/i.test(String(payload.analysis?.generatedBy || '')),
            summary: {
                healthScore: payload.summary.healthScore,
                status: payload.summary.status,
                failures: payload.summary.failures,
                successes: payload.summary.successes,
                totalEvents: payload.summary.totalEvents
            }
        }) : encoded;
        await connection.beginTransaction();
        started = true;
        const publish = publishCurrent && reportType === 'daily';
        if (publish) await connection.query('SELECT ID FROM Companies WHERE ID = ? FOR UPDATE', [companyId]);
        const [result] = await diagnostics.query('sunbird_report_insert',
            `INSERT INTO SunbirdReports
             (CompanyID, ReportType, PeriodStart, PeriodEnd, HealthScore, ReportStatus, Payload, GeneratedByUserID,
              EnterpriseRunID, EnterpriseSnapshotID, IsCurrent, PublishedAt)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)`,
            [companyId, reportType, periodStart, periodEnd, payload.summary.healthScore, payload.summary.status,
                stored, generatedByUserId, Number(payload.enterpriseRunId || enterpriseRunId || 0) || null,
                Number(payload.domainInsights?.latestSnapshotId || 0) || null],
            { columns: { Payload: 6 } });
        await writer?.persist(result.insertId);
        if (publish) {
            await connection.query("UPDATE SunbirdReports SET IsCurrent = 0 WHERE CompanyID = ? AND ReportType = 'daily' AND IsCurrent = 1", [companyId]);
            await connection.query("UPDATE SunbirdReports SET IsCurrent = 1, PublishedAt = NOW() WHERE ID = ? AND CompanyID = ?", [result.insertId, companyId]);
        }
        committing = true;
        await connection.commit();
        return result.insertId;
    } catch (error) {
        reusable = !committing && !connectionUnusable(connection, error);
        if (started && reusable) {
            try { await connection.rollback(); }
            catch (rollbackError) {
                diagnostics.failure('snapshot_transaction_rollback_failed', 'sunbird_report_insert', rollbackError);
                reusable = false;
            }
        }
        if (committing) {
            throw Object.assign(new Error('Report commit outcome is uncertain.'), { code: 'SUNBIRD_REPORT_COMMIT_OUTCOME_UNKNOWN' });
        }
        throw error;
    } finally {
        if (reusable) connection.release();
        else connection.destroy();
    }
}

module.exports = { isChunkedSunbirdReport, loadSunbirdReportPayload, persistSunbirdReport };
