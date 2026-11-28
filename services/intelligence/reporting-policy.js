const { AsyncLocalStorage } = require('node:async_hooks');

const admission = new AsyncLocalStorage();
const inFlight = new Set();
const message = 'Intelligence reporting is temporarily suspended.';
let draining = false;

function reportingEnabled() {
    return !draining && !['false', '0', 'no'].includes(
        String(process.env.STACKCTRL_INTELLIGENCE_REPORTING_ENABLED || 'true').trim().toLowerCase()
    );
}

function reportingAllowed() {
    return Boolean(admission.getStore()?.active) || reportingEnabled();
}

function assertReportingAllowed() {
    if (!reportingAllowed()) {
        throw Object.assign(new Error(message), { code: 'INTELLIGENCE_REPORTING_SUSPENDED', statusCode: 409 });
    }
}

function requireReporting(_req, res, next) {
    if (reportingAllowed()) return next();
    return res.status(409).json({ success: false, code: 'INTELLIGENCE_REPORTING_SUSPENDED', message });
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

module.exports = { reportingEnabled, reportingAllowed, assertReportingAllowed, requireReporting, reportingTask, runReporting, drainReporting };
