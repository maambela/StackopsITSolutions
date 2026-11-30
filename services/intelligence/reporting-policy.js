const { AsyncLocalStorage } = require('node:async_hooks');
const { randomUUID } = require('node:crypto');
const releaseSettings = require('./release-settings');

const admission = new AsyncLocalStorage();
const inFlight = new Set();
const message = 'Intelligence reporting is temporarily suspended.';
let draining = false;
let manualExecution = null;
let manualExecutionPool = null;
const manualExecutionClaimKey = 'stackctrl:manual-intelligence-execution';
const manualExecutionOwnerPrefix = 'stackctrl-manual-claim:';

function reportingMode() {
    const mode = releaseSettings.reportingMode();
    if (!['disabled', 'manual', 'enabled'].includes(mode)) {
        throw new Error(`Unsupported Intelligence reporting mode: ${mode}`);
    }
    return mode;
}

function manualCompanyId() {
    const companyId = Number(releaseSettings.manualCompanyId());
    if (!Number.isSafeInteger(companyId) || companyId <= 0) {
        throw new Error('Manual Intelligence company ID must be a positive integer');
    }
    return companyId;
}

function reportingEnabled() {
    return !draining && reportingMode() === 'enabled';
}

function reportingAllowed() {
    return Boolean(admission.getStore()?.active) || reportingEnabled();
}

function reportingModeError(code, statusCode, errorMessage) {
    return Object.assign(new Error(errorMessage), { code, statusCode });
}

function assertReportingAllowed() {
    if (!reportingAllowed()) {
        throw Object.assign(new Error(message), { code: 'INTELLIGENCE_REPORTING_SUSPENDED', statusCode: 409 });
    }
}

function requireReporting(_req, res, next) {
    if (reportingAllowed() || reportingMode() === 'manual') return next();
    return res.status(409).json({ success: false, code: 'INTELLIGENCE_REPORTING_SUSPENDED', message });
}

function configureManualExecutionPool(pool) {
    if (pool != null && typeof pool.getConnection !== 'function') {
        throw new TypeError('Manual Intelligence execution requires a MySQL pool');
    }
    manualExecutionPool = pool;
}

function executionBusyError() {
    return reportingModeError(
        'INTELLIGENCE_EXECUTION_BUSY',
        409,
        'Another manual Intelligence execution is already in progress.'
    );
}

function executionClaimError(cause) {
    return Object.assign(
        new Error('Manual Intelligence execution ownership could not be verified; processing was refused.', { cause }),
        { code: 'INTELLIGENCE_EXECUTION_CLAIM_UNCERTAIN', statusCode: 503 }
    );
}

async function claimQuery(sql, params) {
    const connection = await manualExecutionPool.getConnection();
    let destroyed = false;
    try {
        return await connection.query(sql, params);
    } catch (error) {
        connection.destroy();
        destroyed = true;
        throw error;
    } finally {
        if (!destroyed) connection.release();
    }
}

async function readManualExecutionClaim() {
    const [rows] = await claimQuery(
        `SELECT ID, CreatedByEmail FROM StackCTRLIntelligenceScheduleRuns
         WHERE DeduplicationKey = ? LIMIT 1`,
        [manualExecutionClaimKey]
    );
    return rows[0] || null;
}

async function acquireManualExecutionClaim() {
    if (!manualExecutionPool) {
        throw reportingModeError(
            'INTELLIGENCE_EXECUTION_CLAIM_UNAVAILABLE',
            503,
            'Manual Intelligence execution ownership is not configured.'
        );
    }

    const owner = manualExecutionOwnerPrefix + randomUUID();
    let claimId;
    try {
        const [result] = await claimQuery(
            `INSERT INTO StackCTRLIntelligenceScheduleRuns
             (CompanyID, ScheduleKey, RunType, TriggerType, DeduplicationKey, Status, CreatedByEmail)
             VALUES (?, 'manual_execution_claim', 'manual_execution_claim', 'manual', ?, 'started', ?)`,
            [manualCompanyId(), manualExecutionClaimKey, owner]
        );
        claimId = String(result.insertId);
    } catch (error) {
        if (error?.code === 'ER_DUP_ENTRY') throw executionBusyError();

        try {
            const claim = await readManualExecutionClaim();
            if (claim?.CreatedByEmail === owner) claimId = String(claim.ID);
            else if (claim) throw executionBusyError();
            else throw executionClaimError(error);
        } catch (verificationError) {
            if (verificationError?.code === 'INTELLIGENCE_EXECUTION_BUSY' ||
                verificationError?.code === 'INTELLIGENCE_EXECUTION_CLAIM_UNCERTAIN') {
                throw verificationError;
            }
            throw executionClaimError(verificationError);
        }
    }

    return { id: claimId, owner, companyId: manualCompanyId() };
}

async function releaseManualExecutionClaim(claim) {
    let releaseError = null;
    try {
        const [result] = await claimQuery(
            `DELETE FROM StackCTRLIntelligenceScheduleRuns
             WHERE ID = ? AND CompanyID = ? AND DeduplicationKey = ?
               AND CreatedByEmail = ? AND Status = 'started'`,
            [claim.id, claim.companyId, manualExecutionClaimKey, claim.owner]
        );
        if (result.affectedRows === 1) return;
    } catch (error) {
        releaseError = error;
    }

    let current;
    try {
        current = await readManualExecutionClaim();
    } catch (error) {
        throw executionClaimError(releaseError || error);
    }
    if (String(current?.ID) === claim.id && current?.CreatedByEmail === claim.owner) {
        throw executionClaimError(releaseError || new Error('The persistent execution claim remains after release.'));
    }
    if (current) {
        throw executionClaimError(releaseError || new Error('The persistent execution claim owner changed unexpectedly.'));
    }
    if (!releaseError) {
        throw executionClaimError(new Error('The persistent execution claim was not deleted by its owner.'));
    }
}

async function withManualExecutionClaim(work) {
    const claim = await acquireManualExecutionClaim();
    let result;
    let workError;
    try {
        result = await work();
    } catch (error) {
        workError = error;
    }
    try {
        await releaseManualExecutionClaim(claim);
    } catch (releaseError) {
        if (workError) {
            throw new AggregateError(
                [workError, releaseError],
                'Manual Intelligence work failed and its persistent execution claim could not be verified.',
                { cause: releaseError }
            );
        }
        throw releaseError;
    }
    if (workError) throw workError;
    return result;
}

function runManualIntelligence(companyId, work) {
    if (typeof work !== 'function') return Promise.reject(new TypeError('Manual Intelligence work must be a function'));
    if (draining) {
        return Promise.reject(reportingModeError(
            'INTELLIGENCE_EXECUTION_DRAINING',
            503,
            'The server is shutting down and cannot start Intelligence execution.'
        ));
    }
    const mode = reportingMode();
    if (mode === 'enabled') return runReporting(work);
    if (mode === 'disabled') {
        return Promise.reject(reportingModeError('INTELLIGENCE_REPORTING_SUSPENDED', 409, message));
    }

    const requestedCompanyId = Number(companyId);
    const allowedCompanyId = manualCompanyId();
    if (!Number.isSafeInteger(requestedCompanyId) || requestedCompanyId !== allowedCompanyId) {
        return Promise.reject(reportingModeError(
            'INTELLIGENCE_MANUAL_COMPANY_FORBIDDEN',
            403,
            `Manual Intelligence execution is restricted to Company ${allowedCompanyId}.`
        ));
    }
    const currentScope = admission.getStore();
    if (currentScope?.active && currentScope.manual && currentScope.companyId === allowedCompanyId) {
        return Promise.resolve().then(work);
    }
    if (manualExecution) {
        return Promise.reject(reportingModeError(
            'INTELLIGENCE_EXECUTION_BUSY',
            409,
            'Another manual Intelligence execution is already in progress.'
        ));
    }

    const scope = { active: true, manual: true, companyId: allowedCompanyId };
    const task = Promise.resolve().then(() => admission.run(scope, () => withManualExecutionClaim(work)));
    manualExecution = task;
    inFlight.add(task);
    return task.finally(() => {
        scope.active = false;
        inFlight.delete(task);
        if (manualExecution === task) manualExecution = null;
    });
}

async function runReporting(work, skipWhenPaused = false) {
    if (admission.getStore()?.active) return work();
    if (skipWhenPaused && !reportingEnabled()) return { status: 'disabled', code: 'INTELLIGENCE_REPORTING_SUSPENDED' };
    assertReportingAllowed();
    const scope = { active: true };
    const task = Promise.resolve().then(() => admission.run(scope, work));
    inFlight.add(task);
    try {
        return await task;
    } finally {
        scope.active = false;
        inFlight.delete(task);
    }
}

function reportingTask(work, skipWhenPaused = false) {
    return (...args) => runReporting(() => work(...args), skipWhenPaused);
}

function drainReporting() {
    draining = true;
    return Promise.allSettled([...inFlight]);
}

module.exports = {
    reportingMode,
    manualCompanyId,
    configureManualExecutionPool,
    reportingEnabled,
    reportingAllowed,
    assertReportingAllowed,
    requireReporting,
    runManualIntelligence,
    reportingTask,
    runReporting,
    drainReporting
};
